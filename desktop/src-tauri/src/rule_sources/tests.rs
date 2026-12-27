use super::{Client::*, scan::Files};
use serde_json::{Value, json};
use std::fs;
use uuid::Uuid;

fn parse(client: super::Client, bytes: &[u8]) -> super::Result<super::Import> {
    super::projection::parse(client, bytes, false)
}

const BACKUP: &str = r#"[{"processNames":"client.exe; helper.exe","protocol":"TCP","enabled":true,"targetHosts":"*","targetPorts":"*","action":"PROXY"}]"#;

fn assert_private(value: &Value) {
    for s in [
        "sensitive",
        "example.test",
        "password",
        "secret",
        "192.0.2.1",
        "ProgramData",
        "Downloads",
    ] {
        assert!(!value.to_string().contains(s))
    }
}

#[test]
fn current_settings_empty_and_dated_export_are_distinct_and_change_invalidates_handle() {
    let root = std::env::temp_dir().join(Uuid::new_v4().to_string());
    let app = root.join("ProxyBridge");
    let downloads = root.join("Downloads");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir(&downloads).unwrap();
    let config = app.join("config.json");
    let exe = app.join("ProxyBridge.exe");
    let backup = downloads.join("ProxyBridge-Rules.json");
    let other = downloads.join("other.json");
    fs::write(&config, r#"{"ProxyRules":[],"password":"secret"}"#).unwrap();
    fs::write(&exe, []).unwrap();
    fs::write(&backup, BACKUP).unwrap();
    fs::write(&other, BACKUP).unwrap();
    let mut files = Files::default();
    files.collect(&[(root.clone(), "roaming")], Some(&root));
    let sources = files.discover();
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0].kind, "settings");
    assert_eq!(sources[0].count, Some(0));
    assert_eq!(sources[1].kind, "export");
    assert_eq!(sources[1].count, Some(1));
    assert_private(&serde_json::to_value(&sources).unwrap());
    assert!(files.read(other.to_str().unwrap()).is_err());
    let id = &sources[1].id;
    let preview = serde_json::to_value(files.read(id).unwrap()).unwrap();
    assert_eq!(
        preview["rows"][0],
        json!({"apps":"client.exe;helper.exe","protocol":"tcp","direct":false,"enabled":true})
    );
    fs::write(&backup, "[]").unwrap();
    assert!(files.read(id).is_err());
    for path in [config, backup, other] {
        fs::remove_file(path).unwrap()
    }
    let mut empty = Files::default();
    empty.collect(&[(root.clone(), "roaming")], Some(&root));
    let sources = empty.discover();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].kind, "installed");
    assert!(empty.read(&sources[0].id).is_err());
    fs::remove_file(exe).unwrap();
    for dir in [downloads, app, root] {
        fs::remove_dir(dir).unwrap()
    }
}

#[test]
fn bridge_returns_only_approved_selectors_and_constant_skip_codes() {
    let good = json!({"ProcessName":"sample.exe","IsEnabled":false,"Protocol":"BOTH","Action":"PROXY","ProxyConfigId":1,"TargetHosts":"*","TargetPorts":"*"});
    let mut rows = vec![good.clone()];
    for (field, value) in [
        ("ProcessName", json!("https://example.test/secret.exe")),
        ("TargetHosts", json!("192.0.2.1")),
        ("TargetPorts", json!("443")),
        ("ProxyConfigId", json!(2)),
        ("Protocol", json!("UDP")),
        ("RuleName", json!("sensitive")),
        ("TargetDomains", json!("example.test")),
        ("ProcessName", json!("\"C:\\Parts;partial.exe;end.exe\"")),
    ] {
        let mut r = good.clone();
        r[field] = value;
        rows.push(r)
    }
    let file = json!({"ProxyRules":rows,"ProxyConfigs":[{"Id":1,"Type":"SOCKS5","password":"secret"},{"Id":2,"Type":"CHAIN"}]});
    let result =
        serde_json::to_value(parse(ProxyBridge, file.to_string().as_bytes()).unwrap()).unwrap();
    let rows = result["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 9);
    assert_eq!(
        rows[0],
        json!({"apps":"sample.exe","protocol":"both","direct":false,"enabled":false})
    );
    for row in &rows[1..] {
        assert!(row.get("skip").is_some())
    }
    assert_private(&result)
}

#[test]
fn proxifier_projects_utf16_fields_and_keeps_restrictions() {
    let xml = r#"<ProxifierProfile platform="Windows"><ProxyList><Proxy><password>secret</password></Proxy></ProxyList>
        <RuleList>
        <Rule enabled="true"><Action type="Direct"/><Targets>localhost; 127.0.0.1; ::1; %ComputerName%</Targets></Rule>
        <Rule enabled="true"><Applications>editor.exe; &quot;C:\Моя программа\helper.exe&quot;</Applications><Name>sensitive</Name><Action type="Proxy">100</Action></Rule>
        <Rule enabled="false"><Applications>mail.exe</Applications><Action type="Direct"/></Rule>
        <Rule enabled="true"><Applications>client.exe</Applications><Targets>example.test</Targets><Action type="Direct"/></Rule>
        <Rule enabled="true"><Applications>client.exe</Applications><Interface>secret</Interface><Action type="Direct"/></Rule>
        <Rule enabled="true"><Applications>unknown.exe</Applications><Action type="Chain">2</Action></Rule>
        <Rule enabled="true"><Action type="Direct"/></Rule>
        </RuleList></ProxifierProfile>"#;
    let bytes: Vec<_> = std::iter::once(0xfeff)
        .chain(xml.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    let result = serde_json::to_value(parse(Proxifier, &bytes).unwrap()).unwrap();
    let rows = &result["rows"];
    assert_eq!(rows[0]["skip"], "loopback");
    assert_eq!(
        rows[1],
        json!({"apps":"editor.exe;C:\\Моя программа\\helper.exe","enabled":true,"direct":false,"protocol":"tcp"})
    );
    assert_eq!(
        rows[2],
        json!({"apps":"mail.exe","enabled":false,"direct":true,"protocol":"tcp"})
    );
    for n in 3..6 {
        assert_eq!(rows[n]["harmless"], false)
    }
    assert_eq!(rows[6]["skip"], "default");
    assert_private(&result);
    for input in [
        format!("<!DOCTYPE fake>{xml}"),
        xml.replace("Windows", "Mac"),
        xml.replace("<RuleList>", "<Hidden><RuleList>"),
        xml.replace("</RuleList>", "</RuleList><RuleList/>"),
    ] {
        assert!(parse(Proxifier, input.as_bytes()).is_err());
    }
}

#[test]
fn malformed_and_oversized_profiles_cannot_be_read() {
    let root = std::env::temp_dir().join(Uuid::new_v4().to_string());
    let profiles = root.join("Proxifier4").join("Profiles");
    fs::create_dir_all(&profiles).unwrap();
    let large = profiles.join("oversize.ppx");
    let bad = root.join("Proxifier").join("Default.ppx");
    fs::create_dir(bad.parent().unwrap()).unwrap();
    fs::write(&bad, []).unwrap();
    fs::write(&large, vec![0; 1024 * 1024 + 1]).unwrap();
    let mut files = Files::default();
    files.collect(&[(root.clone(), "shared")], None);
    let list = files.discover();
    assert_eq!(list.len(), 2);
    for s in list {
        assert!(s.count.is_none());
        assert!(files.read(&s.id).is_err())
    }
    fs::remove_file(&large).unwrap();
    fs::remove_file(&bad).unwrap();
    for path in [
        profiles.as_path(),
        profiles.parent().unwrap(),
        bad.parent().unwrap(),
        root.as_path(),
    ] {
        fs::remove_dir(path).unwrap()
    }
}

#[test]
fn installed_profiles_are_distinct_active_first_and_safe_to_copy() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let pb = dir.join("ProxyBridge");
    let pp = dir.join("Proxifier4/Profiles");
    fs::create_dir_all(pb.join("profiles")).unwrap();
    fs::create_dir_all(&pp).unwrap();
    fs::write(pb.join("settings.json"), r#"{"ActiveProfileName":"Work"}"#).unwrap();
    fs::write(pb.join("config.json"), r#"{"ProxyRules":[]}"#).unwrap();
    fs::write(pb.join("profiles/Backup.pbprofile"), r#"{"ProxyRules":[]}"#).unwrap();
    let work = pb.join("profiles/Work.pbprofile");
    let current = json!({
        "DefaultProxyConfigId": 2, "ProxyConfigs": [{"Id":2,"Type":"SOCKS5","Password":"secret"}],
        "ProxyRules":[{"Name":"sensitive","ProcessName":"sample.exe","IsEnabled":true,
        "TargetHosts":"*","TargetPorts":"*","TargetDomains":"","Protocol":"TCP",
        "Action":"PROXY","ProxyConfigId":0,"LocalhostViaProxy":false}]
    });
    fs::write(&work, current.to_string()).unwrap();
    let ppx = pp.join("example.test.ppx");
    fs::write(&ppx, r#"<ProxifierProfile platform="Windows"><RuleList><Rule enabled="true"><Action type="Direct"/><Applications>direct.exe</Applications></Rule></RuleList></ProxifierProfile>"#).unwrap();
    let mut files = Files::default();
    files.collect(&[(dir.to_owned(), "roaming")], None);
    let list = files.discover();
    assert_eq!(list.len(), 4);
    assert_private(&serde_json::to_value(&list).unwrap());
    assert!(list[0].active);
    assert_eq!(list[0].title.as_deref(), Some("Work"));
    assert_eq!(list[0].count, Some(1));
    let copied = serde_json::to_value(files.read(&list[0].id).unwrap()).unwrap();
    assert_private(&copied);
    assert_eq!(
        copied,
        serde_json::to_value(super::from_file(&work).unwrap()).unwrap()
    );
    let other = list.iter().find(|s| s.client == Proxifier).unwrap();
    assert_eq!(other.title, None);
    assert_eq!(
        serde_json::to_value(files.read(&other.id).unwrap()).unwrap()["rows"][0]["apps"],
        "direct.exe"
    );
    fs::remove_file(work).unwrap();
    assert!(files.read(&list[0].id).is_err());
    assert_eq!(copied["rows"][0]["apps"], "sample.exe");
}

#[test]
fn active_profile_has_priority_even_at_the_scan_limit() {
    let dir = tempfile::tempdir().unwrap();
    let pb = dir.path().join("ProxyBridge");
    let profiles = pb.join("profiles");
    fs::create_dir_all(&profiles).unwrap();
    fs::write(pb.join("settings.json"), r#"{"ActiveProfileName":"Zulu"}"#).unwrap();
    for n in 0..50 {
        fs::write(profiles.join(format!("Before{n}.pbprofile")), "[]").unwrap();
    }
    fs::write(profiles.join("Zulu.pbprofile"), BACKUP).unwrap();
    let mut files = Files::default();
    files.collect(&[(dir.path().to_owned(), "roaming")], None);
    let list = files.discover();
    assert_eq!(list.len(), 48);
    assert!(list[0].active);
    assert_eq!(list[0].count, Some(1));
}
