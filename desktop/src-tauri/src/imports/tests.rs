use super::*;
use serde_json::{Value, json};
use std::fs;
use uuid::Uuid;

const URL: &str = concat!(
    "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?",
    "type=tcp&encryption=none&security=reality&sni=example.test&fp=firefox&",
    "pbk=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE&sid=00&spx=%2F#test"
);

const PLAIN_LINK: &str = concat!(
    "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:8080?",
    "type=tcp&encryption=none&security=none#Test"
);
static PREVIEW_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn temporary_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wirepilot test #{}", Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    #[cfg(target_os = "macos")]
    let dir = dir.canonicalize().unwrap();
    dir
}

#[path = "coverage.rs"]
mod coverage;

#[test]
fn same_reality_shape_as_core_and_exact_source() {
    for link in [
        URL.to_string(),
        URL.replace("192.0.2.1", "[2001:db8::1]")
            .replace("type=tcp", "type=raw&flow=xtls-rprx-vision"),
    ] {
        let p = Payload::parse(&link).unwrap();
        assert_eq!(p.kind, "vless");
        assert_eq!(p.nodes[0]["fingerprint"], "firefox");
        assert_eq!(p.nodes[0]["short_id"], "00");
        assert!(p.link.as_deref() == Some(&link));
        assert!(wirepilot::validate_vless(p.nodes[0].clone()));
    }
    for (before, after) in [
        ("type=tcp", "type=ws"),
        ("security=reality", "security=tls"),
        ("type=tcp", "type=tcp&flow=unknown"),
        ("type=tcp", "type=tcp&allowInsecure=1"),
        ("sid=00", "sid=11&sid=00"),
        ("sid=00", "sid=1"),
        ("example.test", "invalid"),
        ("192.0.2.1", "127.0.0.1"),
        ("AQEB", "abcd-"),
        (":443", ":"),
        (":443", ":0"),
        ("4000-8000", "invalid"),
    ] {
        assert!(Payload::parse(&URL.replace(before, after)).is_err());
    }
}

#[test]
fn v2raytun_input_unwraps_once_without_changing_user_tokens() {
    let subscription = "https://unit.test/a%2Fb?key=test%2Btest";
    for inner in [
        subscription,
        "https%3A%2F%2Funit.test%2Fa%252Fb%3Fkey%3Dtest%252Btest",
    ] {
        let p = Payload::input(&format!("v2raytun://import/{inner}")).unwrap();
        assert_eq!(p.kind, "subscription");
        assert!(p.link.as_deref() == Some(subscription));
    }
    let node = Payload::input(&format!("v2raytun://import/{URL}")).unwrap();
    assert_eq!(node.nodes.len(), 1);
    for inner in [
        "file:///tmp/test",
        "http://unit.test",
        "https://127.0.0.1",
        "v2raytun://import/https://unit.test",
        "%ff",
    ] {
        assert!(Payload::input(&format!("v2raytun://import/{inner}")).is_err());
    }
}

#[test]
fn refuse_ambiguous_inputs_before_storing_anything() {
    for text in [
        "https:/bad.test",
        "https:///bad.test",
        "https://user@bad.test",
        "https://bad.test:0",
        "https://one.test\nhttps://two.test",
        "http://bad.test",
        "file:///C:/test",
        "vless://example.test",
    ] {
        assert!(Payload::parse(text).is_err());
    }
    let dir = temporary_dir();
    assert!(save(&dir, "preview:invalid".into()).is_err());
    assert!(inspect(Some(URL.into()), Some("other".into())).is_err());
    assert!(inspect(Some("http://bad.test".into()), None).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    fs::remove_dir(dir).unwrap();
}

fn cached_outbound() -> Value {
    json!({
        "type":"vless", "tag":"hidden-label", "server":"192.0.2.2",
        "server_port":443, "uuid":"00000000-0000-4000-8000-000000000001",
        "packet_encoding":"xudp",
        "tls":{"enabled":true, "server_name":"example.test",
            "utls":{"enabled":true,"fingerprint":"chrome"},
            "reality":{"enabled":true,"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","short_id":""}
        }
    })
}

#[cfg(target_os = "macos")]
#[test]
fn mac_uses_separate_hiddify_locations_and_reports_partial_access() {
    use std::os::unix::fs::symlink;
    let home = temporary_dir();
    let library = home.join("Library");
    let db = library.join("Containers/apple.hiddify.com/Data/Library/db.sqlite");
    let configs =
        library.join("Group Containers/group.apple.hiddify.com/Library/Caches/Working/configs");
    fs::create_dir_all(db.parent().unwrap()).unwrap();
    fs::create_dir_all(&configs).unwrap();
    sqlite::fixture(&db);
    sqlite::with_usage(&db);
    let desktop_db = library.join("db.sqlite");
    sqlite::fixture(&desktop_db);
    let data = json!({"outbounds":[cached_outbound()]}).to_string();
    for name in ["remote", "local", "obsolete"] {
        fs::write(configs.join(format!("{name}.json")), &data).unwrap();
    }
    let before = fs::read(&db).unwrap();
    let scan = installed::scan(&home);
    assert!(scan.warnings.is_empty());
    assert_eq!(scan.rows.len(), 3); // Never scan the unrelated desktop DB alone.
    let (source, payload) = &scan.rows[1];
    assert!(source.active);
    assert_eq!(payload.metadata.total, Some(30));
    assert_eq!(payload.nodes.len(), 1);
    assert!(payload.link.is_some());
    let shown = serde_json::to_string(source).unwrap();
    assert!(
        ![
            "https",
            "synthetic",
            "unit.test",
            "192.0.2",
            "remote",
            "Containers"
        ]
        .iter()
        .any(|s| shown.contains(s))
    );
    let desktop = library.join("Application Support/app.hiddify.com/configs");
    fs::create_dir_all(&desktop).unwrap();
    fs::write(desktop.join("remote.json"), &data).unwrap();
    let both = installed::scan(&home);
    assert_eq!(both.rows.len(), 5);
    assert_ne!(both.rows[1].1.origin, both.rows[3].1.origin);
    assert_eq!(source.descriptor.id, both.rows[1].0.descriptor.id);
    assert!(before == fs::read(&db).unwrap());
    fs::rename(&configs, configs.with_extension("old")).unwrap();
    symlink(&desktop, &configs).unwrap();
    let partial = installed::scan(&home);
    assert_eq!(partial.warnings, ["hiddify_cache"]);
    assert!(partial.rows[0].1.nodes.is_empty());
    assert!(partial.rows[0].1.link.is_some());
    assert_ne!(source.descriptor.id, partial.rows[0].0.descriptor.id);
    fs::write(&db, "invalid").unwrap();
    let desktop_only = installed::scan(&home);
    assert_eq!(desktop_only.warnings, ["hiddify_db"]);
    assert_eq!(desktop_only.rows.len(), 2);
    fs::remove_dir_all(&home).unwrap();
}

#[test]
fn cache_projection_rejects_lost_constraints_and_mistyped_options() {
    let dir = temporary_dir();
    let configs = dir.join("configs");
    fs::create_dir(&configs).unwrap();
    let path = configs.join("project.json");
    let mut valid = cached_outbound();
    valid["network"] = json!("tcp");
    valid["multiplex"] = json!({"enabled":false});
    valid["tls"]["disable_sni"] = json!(false);
    valid["tls"]["insecure"] = json!(false);
    valid["tls"]["ech"] = json!({"enabled":false});
    fs::write(&path, json!({"outbounds":[valid]}).to_string()).unwrap();
    assert_eq!(hiddify::scan(&dir).unwrap().len(), 1);
    let mut unsupported = vec![];
    for (field, value) in [
        ("disable_sni", json!(true)),
        ("insecure", json!("false")),
        ("ech", json!({"enabled":true})),
        ("certificate", json!(["test"])),
        ("certificate_path", json!("test.pem")),
        ("certificate_public_key_sha256", json!(["test"])),
        ("alpn", json!(["unknown"])),
        ("min_version", json!("1.3")),
    ] {
        let mut node = valid.clone();
        node["tls"][field] = value;
        unsupported.push(node);
    }
    for (field, value) in [
        ("network", json!(["udp"])),
        ("network", json!(["tcp", "unexpected"])),
        ("network", json!(null)),
        ("packet_encoding", json!(false)),
        ("packet_encoding", json!(null)),
        ("multiplex", json!({"enabled":true})),
        ("detour", json!("other")),
        ("bind_interface", json!("specific")),
    ] {
        let mut node = valid.clone();
        node[field] = value;
        unsupported.push(node);
    }
    fs::write(&path, json!({"outbounds":unsupported}).to_string()).unwrap();
    assert!(hiddify::scan(&dir).unwrap().is_empty());
    fs::remove_file(path).unwrap();
    fs::remove_dir(configs).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn scan_projects_only_valid_nodes_and_invalidates_changed_handles() {
    let dir = temporary_dir();
    let configs = dir.join("configs");
    fs::create_dir(&configs).unwrap();
    let local = configs.join("local.json");
    let remote = configs.join("remote.json");
    let outbound = cached_outbound();
    let mut invalid = outbound.clone();
    invalid["transport"] = json!({"type":"ws"});
    let config = json!({
        "inbounds":[{"type":"tun"}], "route":{"final":"direct"},
        "outbounds":[outbound, invalid, {"type":"block"}]
    });
    fs::write(&local, config.to_string()).unwrap();
    let first = hiddify::scan(&dir).unwrap();
    assert_eq!(first.len(), 1);
    let id = &first[0].0.descriptor.id;
    assert_eq!(first[0].0.descriptor.servers, Some(1));
    assert_eq!(first[0].0.descriptor.kind, "config");
    assert_eq!(*id, hiddify::scan(&dir).unwrap()[0].0.descriptor.id);
    assert_eq!(first[0].1.raw.as_deref(), Some(config.to_string().as_str()));
    let stored = serde_json::to_string(&first[0].1.nodes).unwrap();
    assert_eq!(first[0].1.tags, ["hidden-label"]);
    for field in ["inbounds", "route", "direct", "block"] {
        assert!(!stored.contains(field));
    }

    let mut vision = outbound.clone();
    vision["flow"] = json!("xtls-rprx-vision");
    fs::write(&local, json!({"outbounds":[vision]}).to_string()).unwrap();
    fs::write(&remote, json!({"outbounds":[vision,outbound]}).to_string()).unwrap();
    let db = dir.join("db.sqlite");
    sqlite::fixture(&db);
    let before = fs::read(&db).unwrap();
    let sources = hiddify::scan(&dir).unwrap();
    assert_eq!(sources.len(), 3);
    assert_ne!(*id, sources[0].0.descriptor.id);
    assert_eq!(sources[1].0.descriptor.kind, "subscription");
    assert_eq!(sources[1].0.descriptor.servers, Some(2));
    assert_eq!(sources[2].0.descriptor.servers, None);
    let public = serde_json::to_value(&sources[1].0).unwrap();
    assert_eq!(public.as_object().unwrap().len(), 7);
    assert_eq!(public["title"], "ExampleVPN");
    assert!(sources[2].0.descriptor.metadata.title.is_none());
    assert_eq!(sources[0].0.descriptor.origin, first[0].0.descriptor.origin);
    assert_eq!(public["active"], true);
    assert!(!sources[0].0.active);
    for marker in [
        "https",
        "example.test",
        "192.0.2",
        "hidden-label",
        "synthetic",
        "remote",
    ] {
        assert!(!public.to_string().contains(marker));
    }
    assert!(before == fs::read(&db).unwrap());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    fs::remove_file(db).unwrap();
    fs::remove_file(local).unwrap();
    fs::remove_file(remote).unwrap();
    fs::remove_dir(configs).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "Requires an isolated macOS test account with an unlocked Keychain"
)]
fn only_own_canonical_handles_can_remove_encrypted_sources() {
    let dir = temporary_dir();
    let url = "https://unit.test/a%2Fb?key=synthetic%2Btest#name";
    let safe = vault::write(&dir, &Payload::parse(url).unwrap()).unwrap();
    assert_eq!(safe.kind, "subscription");
    assert!(!serde_json::to_string(&safe).unwrap().contains("unit.test"));
    #[cfg(target_os = "macos")]
    let path = dir.join(format!("wp-{}.wpk", safe.id));
    #[cfg(windows)]
    let path = dir.join(format!("wp-{}.dpapi", safe.id));
    let bytes = fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("synthetic"));
    let payload = vault::read(&dir, &safe.id).unwrap();
    assert!(payload.link.as_deref() == Some(url));
    assert!(catalog(&dir, &safe.id).unwrap().is_empty());
    for bad in [
        "..",
        r"C:\dummy",
        "wp-invalid.dpapi",
        &safe.id.replace('-', ""),
    ] {
        assert!(catalog(&dir, bad).is_err());
        assert!(remove(&dir, bad).is_err());
        assert!(path.exists());
    }
    remove(&dir, &safe.id).unwrap();
    remove(&dir, &safe.id).unwrap();
    fs::write(&path, "other file").unwrap();
    assert!(remove(&dir, &safe.id).is_err());
    assert!(path.exists());
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn mac_vault_rejects_redirected_paths_before_keychain_access() {
    let dir = temporary_dir();
    let redirected = dir.join("redirect");
    let id = Uuid::new_v4().to_string();
    let file = dir.join(format!("wp-{id}.wpk"));
    std::os::unix::fs::symlink(&dir, &redirected).unwrap();
    std::os::unix::fs::symlink(dir.join("missing"), &file).unwrap();
    assert!(remove(&dir, &id).is_err());
    assert!(remove(&redirected, &Uuid::new_v4().to_string()).is_err());
    assert!(remove(&dir.join("subdir/.."), &id).is_err());
    assert!(remove(&dir, &format!("../{id}")).is_err());
    fs::remove_file(file).unwrap();
    fs::remove_file(redirected).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "Requires an isolated macOS test account with an unlocked Keychain"]
fn mac_keychain_binds_large_records_to_their_identity_and_scope() {
    let _guard = PREVIEW_TEST.lock().unwrap();
    use std::os::unix::fs::PermissionsExt;
    let dir = temporary_dir();
    let record = save(&dir, inspect(Some(URL.into()), None).unwrap().id).unwrap();
    let source = dir.join(format!("wp-{}.wpk", record.id));
    let bytes = fs::read(&source).unwrap();
    assert_eq!(
        fs::metadata(&source).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(catalog(&dir, &record.id).unwrap().len(), 1);
    assert_eq!(config_text(&dir, &record.id).unwrap(), URL);
    assert_eq!(metadata(&dir, &record.id).unwrap().servers, Some(1));
    let second = edit_config(&dir, &record.id, URL).unwrap();
    assert_eq!(
        match_node(&dir, &record.id, 0, &second.id).unwrap(),
        Some(0)
    );
    let second_path = dir.join(format!("wp-{}.wpk", second.id));
    assert_ne!(bytes, fs::read(&second_path).unwrap());
    fs::write(&second_path, &bytes).unwrap();
    assert!(catalog(&dir, &second.id).is_err());
    remove(&dir, &second.id).unwrap();
    let mut tampered = bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    fs::write(&source, tampered).unwrap();
    assert!(catalog(&dir, &record.id).is_err());
    remove(&dir, &record.id).unwrap();
    fs::write(&source, bytes).unwrap();
    assert!(catalog(&dir, &record.id).is_err());
    remove(&dir, &record.id).unwrap();

    let secret = "synthetic-secret".repeat(131072);
    let vpn = vault::write_secret(&dir, &secret).unwrap();
    remove(&dir, &vpn).unwrap(); // source removal cannot erase the VPN key
    let actual: String = vault::read_secret(&dir, &vpn).unwrap();
    assert!(actual == secret);
    vault::remove_secret(&dir, &vpn).unwrap();
    vault::remove_secret(&dir, &vpn).unwrap();
    assert!(vault::read_secret::<String>(&dir, &vpn).is_err());
    fs::remove_dir(dir).unwrap();
}

#[test]
fn displays_only_safe_locations_and_human_profile_titles() {
    for (tag, id, label) in [
        ("🇩🇪 Германия | Frankfurt #01 VLESS", "de", "Frankfurt 01"),
        ("Нидерланды — Амстердам 2", "nl", "Амстердам 2"),
        ("🇺🇸 Нью-Йорк №17", "us", "Нью-Йорк 17"),
        ("UK-03", "gb", "Сервер 03"),
        ("🇨🇾 Кипр #4", "cy", "Сервер 4"),
        ("SE2", "se", "Сервер 2"),
        ("Test VPN [NL3]", "nl", "Сервер 3"),
        ("🇿🇿 🇬🇷 Athens", "gr", "Athens"),
        ("WS — Рейкьявик 2", "is", "Рейкьявик 2"),
        ("%F0%9F%87%A9%F0%9F%87%AA", "de", "Сервер 9"),
        ("🇵🇱 server.example.test:443", "pl", "Сервер 9"),
    ] {
        let visible = labels::node(8, tag);
        assert_eq!(visible.index, 8);
        assert_eq!(visible.country.as_deref(), Some(id));
        assert_eq!(visible.label, label);
    }
    for name in [
        "https://example.test/secret",
        "host.example.test",
        "00000000-0000-4000-8000-000000000001",
        "192.0.2.1",
        "user@example.test",
        "api-42",
        "abcdefghijklmnopqrstuvwxyABCDEFGHIJKLMNOPQRST",
        "test?token=hide",
        "AB123456",
    ] {
        assert!(labels::title(name).is_none());
        assert_eq!(labels::node(1, name).label, "Сервер 2");
    }
    assert_eq!(labels::title("Пример 2").as_deref(), Some("Пример 2"));
    assert_eq!(
        labels::title("🇳🇱 ExampleVPN").as_deref(),
        Some("ExampleVPN")
    );
}

#[cfg(windows)]
#[test]
fn hiddify_catalog_survives_restart_and_lost_cache_without_disclosing_nodes() {
    let dir = temporary_dir();
    let configs = dir.join("configs");
    fs::create_dir(&configs).unwrap();
    let path = configs.join("remote.json");
    let db = dir.join("db.sqlite");
    sqlite::fixture(&db);
    let mut list = Vec::new();
    for i in 1..=50 {
        let mut out = cached_outbound();
        let location = if i % 2 == 0 {
            "🇩🇪 Германия Frankfurt"
        } else {
            "🇳🇱 Нидерланды Амстердам"
        };
        out["tag"] = json!(format!("{location} {i} hidden-label"));
        out["server_port"] = json!(8443 + i);
        out["flow"] = json!(if i % 2 == 0 { "xtls-rprx-vision" } else { "" });
        list.push(out);
    }
    fs::write(&path, json!({"outbounds":list}).to_string()).unwrap();
    let orphan = configs.join("old.json");
    let tmp = configs.join("local.tmp.json");
    fs::copy(&path, &orphan).unwrap();
    fs::copy(&path, &tmp).unwrap();
    let rows = hiddify::scan(&dir).unwrap();
    assert_eq!(rows.len(), 2); // remote and the uncached subscription
    let (source, payload) = &rows[0];
    assert_eq!(source.descriptor.servers, Some(50));
    let saved = vault::write(&dir, payload).unwrap();
    assert_eq!(source.descriptor.origin, saved.origin);
    assert_eq!(saved.origin.as_ref().unwrap().len(), 64);
    for p in [db, path, orphan, tmp] {
        fs::remove_file(p).unwrap();
    }
    fs::remove_dir(configs).unwrap();
    let entries = catalog(&dir, &saved.id).unwrap();
    assert_eq!(entries.len(), 50);
    assert_eq!(entries[0].label, "Амстердам 1");
    assert_eq!(entries[49].label, "Frankfurt 50");
    assert_eq!(entries[49].index, 49);
    assert!(!entries[0].vision && entries[49].vision);
    let mut reordered = vault::read(&dir, &saved.id).unwrap();
    reordered.nodes.swap(1, 49);
    reordered.nodes.remove(48);
    reordered.tags = vec!["Frankfurt".to_owned(); 49];
    let updated = vault::write(&dir, &reordered).unwrap();
    assert_eq!(
        match_node(&dir, &saved.id, 49, &updated.id).unwrap(),
        Some(1)
    );
    assert_eq!(match_node(&dir, &saved.id, 48, &updated.id).unwrap(), None);
    remove(&dir, &updated.id).unwrap();
    let public = serde_json::to_string(&entries).unwrap();
    for marker in [
        "192.0.2.",
        "example.test",
        "hidden-label",
        "vless",
        "AQEB",
        "00000000-",
    ] {
        assert!(!public.contains(marker));
    }
    let path = dir.join(format!("wp-{}.dpapi", saved.id));
    let mut blob = fs::read(&path).unwrap();
    assert!(!String::from_utf8_lossy(&blob).contains("hidden-label"));
    *blob.last_mut().unwrap() ^= 1;
    fs::write(path, blob).unwrap();
    assert!(catalog(&dir, &saved.id).is_err());
    remove(&dir, &saved.id).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[cfg(windows)]
#[test]
fn legacy_match_is_one_to_one_and_uses_the_link_or_complete_local_nodes() {
    let dir = temporary_dir();
    let config = dir.join("configs");
    fs::create_dir(&config).unwrap();
    let path = config.join("local.json");
    let other = config.join("other.json");
    let cache = json!({"outbounds":[cached_outbound()]}).to_string();
    fs::write(&path, &cache).unwrap();
    let (_, mut old) = hiddify::scan(&dir).unwrap().pop().unwrap();
    old.tags.clear();
    old.origin = None;
    let stored = vault::write(&dir, &old).unwrap();
    assert_eq!(catalog(&dir, &stored.id).unwrap()[0].label, "Сервер 1");
    let scan = |ids: Vec<String>| match_legacy(&dir, ids, hiddify::scan(&dir).unwrap()).unwrap();
    let list = scan(vec![stored.id.clone()]);
    assert_eq!(list[0].previous.as_ref(), Some(&stored.id));
    let duplicate = vault::write(&dir, &old).unwrap();
    assert!(
        scan(vec![stored.id.clone(), duplicate.id.clone()])[0]
            .previous
            .is_none()
    );
    fs::write(&other, &cache).unwrap();
    assert!(
        scan(vec![stored.id.clone()])
            .iter()
            .all(|s| s.previous.is_none())
    );
    let db = dir.join("db.sqlite");
    sqlite::fixture(&db);
    let link = Payload::parse("https://unit.test/synthetic").unwrap();
    let remote = vault::write(&dir, &link).unwrap();
    let list = scan(vec![stored.id.clone(), remote.id.clone()]);
    assert_eq!(list[0].previous.as_ref(), Some(&stored.id));
    assert_eq!(list[1].previous.as_ref(), Some(&remote.id));
    assert!(list[2].previous.is_none());
    let mut bound = link.replaced(URL).unwrap();
    bound.device_binding = Some([1; 32]);
    let manual = vault::write(&dir, &bound).unwrap();
    assert!(
        scan(vec![manual.id.clone()])
            .iter()
            .all(|s| s.previous.is_none())
    );
    for id in [stored.id, duplicate.id, remote.id, manual.id] {
        remove(&dir, &id).unwrap();
    }
    for file in [db, path, other] {
        fs::remove_file(file).unwrap();
    }
    fs::remove_dir(config).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[cfg(windows)]
#[test]
fn plain_and_base64_lists_use_the_same_validation_and_keep_decoded_fragments() {
    use base64::{Engine, engine::general_purpose};
    let dir = temporary_dir();
    let config = dir.join("configs");
    fs::create_dir(&config).unwrap();
    let path = config.join("list.json");
    let left = URL.replace("#test", "#%F0%9F%87%A9%F0%9F%87%AA%20Frankfurt%201");
    let right = URL
        .replace("sid=00", "sid=01")
        .replace("#test", "#Amsterdam%202");
    let raw = format!(
        "{left}\r\n{}\r\n{right}\r\nhttps://ignored.test",
        URL.replace("type=tcp", "type=ws")
    );
    let encoded = general_purpose::STANDARD.encode(&raw);
    for value in [raw, encoded, json!([left, right]).to_string()] {
        fs::write(&path, value).unwrap();
        let (_, payload) = hiddify::scan(&dir).unwrap().pop().unwrap();
        let saved = vault::write(&dir, &payload).unwrap();
        let entries = catalog(&dir, &saved.id).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].country.as_deref(), Some("de"));
        assert_eq!(entries[0].label, "Frankfurt 1");
        assert_eq!(entries[1].label, "Amsterdam 2");
        remove(&dir, &saved.id).unwrap();
    }
    fs::remove_file(path).unwrap();
    fs::remove_dir(config).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn shared_links_decode_only_the_envelope_and_never_execute_commands() {
    let https = "https://unit.test/feed?token=sample%2B1&b=2#Public%20name";
    for app in [
        "happ://add/",
        "hiddify://import/",
        "incy://add/",
        "incy://import/",
        "v2raytun://import/",
    ] {
        let direct = Payload::input(&format!("{app}{https}")).unwrap();
        assert_eq!(direct.link.as_deref(), Some(https));
        assert_eq!(direct.metadata.title.as_deref(), Some("Public name"));
        assert_eq!(
            Payload::input(&format!("{app}{URL}")).unwrap().nodes.len(),
            1
        );
        assert!(Payload::input(&format!("{app}happ://add/{https}")).is_err());
    }
    let clash = Payload::input(
        "clash://install-config?url=https%3A%2F%2Funit.test%2Fx%3Fa%3Db%252Bc&name=Example",
    )
    .unwrap();
    assert_eq!(clash.link.as_deref(), Some("https://unit.test/x?a=b%2Bc"));
    assert_eq!(clash.metadata.title.as_deref(), Some("Example"));
    let outline = Payload::input("ssconf://unit.test/key#One").unwrap();
    assert_eq!(outline.link.as_deref(), Some("https://unit.test/key#One"));
    for input in [
        "happ://crypt1/test",
        "incy://crypt1/test",
        "v2raytun://crypt/test",
    ] {
        assert_eq!(Payload::input(input).err(), Some("protected_link"));
    }
    for input in [
        "ssconf://127.0.0.1/x",
        "happ://add/http://unit.test",
        "hiddify://connect/https://unit.test",
        "clash://install-config?url=https://unit.test&url=https://next.test",
        "incy://import/https%3A%2F%2Funit.test%0Ahttps%3A%2F%2Funit.test",
        "clash://install-config?url=https://unit.test&script=x",
    ] {
        assert!(Payload::input(input).is_err());
    }
    assert!(input::qr_text(b"not an image").is_err());
}

#[cfg(windows)]
#[test]
fn preview_requires_confirmation_and_clones_the_selected_version() {
    let _guard = PREVIEW_TEST.lock().unwrap();
    let dir = temporary_dir();
    let preview = inspect(Some(URL.into()), None).unwrap();
    assert_eq!(preview.servers, Some(1));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    assert!(
        !serde_json::to_string(&preview)
            .unwrap()
            .contains("192.0.2.")
    );
    let stored = save(&dir, preview.id.clone()).unwrap();
    assert!(save(&dir, preview.id).is_err());
    assert_eq!(config_text(&dir, &stored.id).unwrap(), URL);
    let cancel = inspect(Some("https://unit.test/ignored".into()), None).unwrap();
    discard(&cancel.id);
    assert!(input::take(&cancel.id).is_err());
    remove(&dir, &stored.id).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn plain_download_requires_a_new_preview_and_cannot_replace_a_protected_provider() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let _guard = PREVIEW_TEST.lock().unwrap();
    let dir = temporary_dir();
    let sub = "https://example.test/sub/synthetic";
    let mixed = format!("{sub}\n{PLAIN_LINK}\nhttps://example.test:8443/sub/example");
    assert_eq!(
        inspect(Some(mixed), None).err(),
        Some("separate_subscriptions")
    );
    let first = inspect(Some(sub.into()), None).unwrap();
    assert!(!first.plain_vless);
    // A caller cannot give consent ahead of time, before seeing the response.
    assert_eq!(
        confirm_plain(&dir, &first.id).err(),
        Some("plain_vless_review")
    );
    assert!(input::take(&first.id).is_err());
    let source = Payload::parse(sub).unwrap();
    let text = (1..=3)
        .map(|i| PLAIN_LINK.replace("192.0.2.1", &format!("192.0.2.{i}")))
        .collect::<Vec<_>>()
        .join("\n");
    let body = STANDARD.encode(&text);
    let secure = source.replaced(URL).unwrap();
    assert_eq!(secure.replaced(&body).err(), Some("plain_vless_review"));
    assert_eq!(source.replaced(&body).err(), Some("plain_vless_review"));
    let regular = secure.replaced(&format!("{URL}\n{PLAIN_LINK}")).unwrap();
    assert_eq!(regular.nodes, secure.nodes);
    assert_eq!(regular.metadata.skipped, Some(1));
    let downloaded = source.with_document(&body, true).unwrap();
    assert!(downloaded.plain_vless());
    assert_eq!(downloaded.link, source.link);
    assert_eq!(downloaded.kind, "subscription");
    let edited = downloaded.replaced(PLAIN_LINK).unwrap();
    assert!(edited.plain_vless());
    let upgraded = edited.replaced(URL).unwrap();
    assert!(!upgraded.plain_vless());
    assert!(upgraded.replaced(PLAIN_LINK).is_err());
    let preview = input::preview(downloaded).unwrap();
    assert!(preview.plain_vless);
    assert_eq!(preview.servers, Some(3));
    let public = serde_json::to_string(&preview).unwrap();
    assert!(
        !public.contains("192.0.2.")
            && !public.contains("example.test")
            && !public.contains("00000000-")
    );
    // The ordinary save path can't use this handle.
    assert_eq!(
        save(&dir, preview.id.clone()).err(),
        Some("plain_vless_review")
    );
    assert!(confirm_plain(&dir, &preview.id).is_err());
    let manual = inspect(Some(PLAIN_LINK.into()), None).unwrap();
    assert_eq!(manual.kind, "vless");
    assert!(manual.plain_vless);
    discard(&manual.id);
    assert!(confirm_plain(&dir, &manual.id).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

    #[cfg(windows)]
    for download in [false, true] {
        let preview = if download {
            input::preview(source.with_document(&body, true).unwrap()).unwrap()
        } else {
            inspect(Some(PLAIN_LINK.into()), None).unwrap()
        };
        let saved = confirm_plain(&dir, &preview.id).unwrap();
        assert!(saved.plain_vless);
        assert!(confirm_plain(&dir, &preview.id).is_err());
        assert_eq!(saved.servers, preview.servers);
        assert_eq!(
            config_text(&dir, &saved.id).unwrap(),
            if saved.kind == "vless" {
                PLAIN_LINK
            } else {
                &text
            }
        );
        let nodes = catalog(&dir, &saved.id).unwrap();
        assert_eq!(nodes.len(), saved.servers.unwrap());
        assert!(nodes.iter().all(|n| n.protocol == "VLESS · no TLS"));
        remove(&dir, &saved.id).unwrap();
    }
    fs::remove_dir(dir).unwrap();
}

#[test]
fn clone_and_refresh_device_prompts_keep_the_source_and_reject_a_downgrade() {
    let _guard = PREVIEW_TEST.lock().unwrap();
    let dir = temporary_dir();
    let url = "https://unit.test/sub/example";
    let challenge = |refresh: bool| {
        let mut source = Payload::parse(url).unwrap();
        source.origin = Some("b".repeat(64));
        let request = |link: &str, id: Option<&str>| {
            assert!(link == url && id.is_none());
            Err("subscription_hwid_required")
        };
        if refresh {
            source
                .replaced(URL)
                .unwrap()
                .download_or_challenge(&dir, false, request)
                .unwrap()
        } else {
            source.resolve(&dir, false, request).unwrap()
        }
    };
    for refresh in [true, false] {
        let review = input::preview(challenge(refresh)).unwrap();
        assert!(review.device_required && review.servers.is_none());
        discard(&review.id);
        assert!(confirm_device(&dir, &review.id).is_err());
    }
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    for refresh in [true, false] {
        let downloaded = challenge(refresh)
            .resolve(&dir, true, |link, id| {
                assert!(link == url && id.is_some());
                Ok((URL.into(), Metadata::default()))
            })
            .unwrap()
            .checked()
            .unwrap();
        assert!(downloaded.device_binding.is_some());
        assert!(downloaded.origin == Some("b".repeat(64)));
        assert_eq!(
            challenge(refresh)
                .resolve(&dir, true, |_, _| Ok((
                    PLAIN_LINK.into(),
                    Metadata::default()
                )))
                .err(),
            Some("plain_vless_review")
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn device_challenge_is_one_shot_scoped_to_the_origin_and_independent_of_plain_consent() {
    let _guard = PREVIEW_TEST.lock().unwrap();
    let dir = temporary_dir();
    let url = "https://unit.test/sub/example";
    let challenge = || {
        Payload::parse(url)
            .unwrap()
            .resolve(&dir, true, |link, id| {
                assert!(link == url && id.is_none());
                Err("subscription_hwid_required")
            })
            .unwrap()
    };
    let initial = inspect(Some(url.to_owned()), None).unwrap();
    assert!(confirm_device(&dir, &initial.id).is_err());
    let pending = input::preview(challenge()).unwrap();
    assert!(pending.device_required && !pending.plain_vless);
    assert_eq!(
        save(&dir, pending.id.clone()).err(),
        Some("subscription_hwid_required")
    );
    assert!(confirm_device(&dir, &pending.id).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

    let mut first_id = String::new();
    let downloaded = challenge()
        .resolve(&dir, true, |_, id| {
            first_id = id.unwrap().to_string();
            Ok((URL.into(), Metadata::default()))
        })
        .unwrap()
        .checked()
        .unwrap();
    assert!(downloaded.device_binding.is_some() && !downloaded.device_required());
    let json = serde_json::to_string(&downloaded).unwrap();
    assert!(!json.contains(&first_id));
    let restored: Payload = serde_json::from_str(&json).unwrap();
    let refreshed = restored
        .fetched(&dir, false, |_, id| {
            assert!(id == Some(first_id.as_str()));
            Ok((URL.into(), Metadata::default()))
        })
        .unwrap();
    assert!(refreshed.device_binding == downloaded.device_binding);
    assert!(refreshed.replaced(URL).unwrap().device_binding == downloaded.device_binding);
    assert_eq!(
        refreshed
            .fetched(&dir, false, |_, _| Err("subscription_hwid_required"))
            .err(),
        Some("subscription_device_rejected")
    );
    assert_eq!(
        refreshed
            .fetched(&dir, false, |_, _| Ok((
                PLAIN_LINK.into(),
                Metadata::default()
            )))
            .err(),
        Some("plain_vless_review")
    );
    let plain = challenge()
        .resolve(&dir, true, |_, id| {
            assert!(id == Some(first_id.as_str()));
            Ok((PLAIN_LINK.into(), Metadata::default()))
        })
        .unwrap();
    let review = input::preview(plain).unwrap();
    assert!(!review.device_required && review.plain_vless);
    assert!(confirm_device(&dir, &review.id).is_err());
    let original = Payload::parse(url)
        .unwrap()
        .resolve(&dir, true, |_, id| {
            assert!(id.is_none());
            Ok((URL.into(), Metadata::default()))
        })
        .unwrap();
    assert!(original.device_binding.is_none());
    fs::remove_file(dir.join("subscription.seed")).unwrap();
    device::for_subscription(&dir, "https://other.test/test", true).unwrap();
    assert_eq!(
        refreshed
            .fetched(&dir, false, |_, _| panic!(
                "changed identity must not be sent"
            ))
            .err(),
        Some("device_id_failed")
    );
    fs::remove_dir_all(dir).unwrap();
}
