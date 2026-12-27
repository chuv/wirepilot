use super::super::scan::Files;
use super::*;
use plist::plist;
use std::fs;
use std::os::unix::fs::symlink;

fn temporary() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().canonicalize().unwrap();
    (temp, path)
}

const PREFS: &str = "Library/Containers/com.interceptsuite.ProxyBridge/Data/Library/Preferences/com.interceptsuite.ProxyBridge.plist";
const PPX: &str = "Library/Containers/com.initex.proxifier.v3.macos/Data/Profiles";
const XML: &str = r#"<ProxifierProfile platform="MacOSX"><RuleList>
    <Rule enabled="true"><Applications>org.example.Editor</Applications><Action type="Proxy">100</Action></Rule>
    <Rule enabled="true"><Applications>Editor</Applications><Action type="Direct"/></Rule>
    </RuleList></ProxifierProfile>"#;

#[test]
fn reads_working_keys_and_only_listed_snapshots_with_independent_handles() {
    let (_temp, base) = temporary();
    let prefs = base.join(PREFS);
    fs::create_dir_all(prefs.parent().unwrap()).unwrap();
    let mut v = plist!({
        "activeProfile":"Work",
        "profiles":["Backup","Work","Backup"],
        "defaultProxyId":"example",
        "proxyRules":[{"processNames":"/usr/bin/curl", "targetHosts":"*", "targetPorts":"*", "protocol":"UDP", "action":"DEFAULT","enabled":true}],
        "profile.Work.proxyRules":[],
        "profile.Backup.proxyRules":[{"processNames":"/usr/bin/true", "targetHosts":"*", "targetPorts":"*", "protocol":"BOTH", "action":"DIRECT","enabled":false}],
        "profile.Other.proxyRules":[]
    });
    v.as_dictionary_mut().unwrap().insert(
        "proxyConfigs".into(),
        Value::Data(br#"[{"id":"example","password":"sensitive","type":"socks5"}]"#.to_vec()),
    );
    v.to_file_binary(&prefs).unwrap();
    let mut files = Files::default();
    files.collect_mac(&base, &base);
    let list = files.discover();
    assert_eq!(list.len(), 2);
    assert!(list[0].active);
    assert_eq!(list[0].title.as_deref(), Some("Work"));
    assert_eq!(list[1].title.as_deref(), Some("Backup"));
    assert_ne!(list[0].id, list[1].id);
    let preview = serde_json::to_value(files.read(&list[0].id).unwrap()).unwrap();
    assert_eq!(
        preview["rows"],
        json!([{"apps":"/usr/bin/curl","protocol":"udp","direct":false,"enabled":true}])
    );
    assert_eq!(
        serde_json::to_value(files.read(&list[1].id).unwrap()).unwrap()["rows"][0]["enabled"],
        false
    );
    assert!(!serde_json::to_string(&list).unwrap().contains("example"));
    let legacy = plist!({
        "proxyType":"socks5",
        "proxyRules":[{"processNames":"org.example.Editor; /Applications/Editor.app/*", "targetHosts":"*", "targetPorts":"*", "protocol":"TCP", "action":"PROXY","enabled":true}]
    });
    legacy.to_file_xml(&prefs).unwrap();
    assert!(files.read(&list[0].id).is_err());
    let current = files.discover();
    assert_eq!(current.len(), 1);
    let mut catalogue = Catalogue::default();
    catalogue.insert(
        "org.example.Editor",
        "/Applications/Editor.app/Contents/MacOS/Editor",
    );
    catalogue.insert("/Applications/Editor.app", "/Applications/Editor.app");
    let result = catalogue.apply(files.read(&current[0].id).unwrap());
    assert_eq!(
        serde_json::to_value(result).unwrap()["rows"][0]["apps"],
        "/Applications/Editor.app"
    );
    assert_eq!(preview["rows"][0]["apps"], "/usr/bin/curl");
}

#[test]
fn exact_main_executables_only_and_no_guessing_between_copies() {
    let (_temp, base) = temporary();
    fs::create_dir_all(base.join(PPX)).unwrap();
    fs::write(base.join(PPX).join("Local.ppx"), XML).unwrap();
    let mut files = Files::default();
    files.collect_mac(&base, &base);
    let sources = files.discover();
    assert_eq!(sources.len(), 1);
    let read = || files.read(&sources[0].id).unwrap();
    let mut catalogue = Catalogue::default();
    for index in 1..=2 {
        let dir = base.join(format!("Apps{index}"));
        let app = dir.join("Editor.app/Contents");
        fs::create_dir_all(app.join("MacOS")).unwrap();
        let executable = app.join("MacOS/Editor");
        fs::write(&executable, []).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        plist!({"CFBundleExecutable":"Editor", "CFBundleIdentifier":"org.example.Editor"})
            .to_file_binary(app.join("Info.plist"))
            .unwrap();
        catalogue.applications(&dir);
        let helper = app.join("MacOS/Helper");
        fs::write(&helper, []).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            catalogue.lookup(helper.to_str().unwrap()).as_deref(),
            helper.to_str()
        );
        fs::remove_file(&helper).unwrap();
        symlink(&executable, &helper).unwrap();
        assert!(catalogue.lookup(helper.to_str().unwrap()).is_none());
        let output = serde_json::to_value(catalogue.apply(read())).unwrap();
        for row in output["rows"].as_array().unwrap() {
            if index == 1 {
                assert_eq!(row["apps"], executable.to_str().unwrap());
                assert_eq!(row["protocol"], "tcp");
            } else {
                assert_eq!(row["skip"], "unresolved");
            }
        }
    }
}

#[test]
fn rejects_redirected_containers_and_linked_profiles() {
    let (_temp, base) = temporary();
    let real = base.join("real");
    fs::create_dir_all(&real).unwrap();
    let profiles = base.join(PPX);
    fs::create_dir_all(profiles.parent().unwrap()).unwrap();
    fs::write(real.join("Default.ppx"), XML).unwrap();
    symlink(&real, &profiles).unwrap();
    let mut files = Files::default();
    files.collect_mac(&base, &base);
    assert!(files.discover().is_empty());
    fs::remove_file(&profiles).unwrap();
    fs::create_dir(&profiles).unwrap();
    fs::hard_link(real.join("Default.ppx"), profiles.join("Link.ppx")).unwrap();
    files.collect_mac(&base, &base);
    assert!(files.discover().is_empty());
    assert!(super::super::from_file(&profiles.join("Link.ppx")).is_err());
}
