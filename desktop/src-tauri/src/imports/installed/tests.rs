use super::super::sqlite;
use super::*;
use std::fs;

fn temporary() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    #[cfg(target_os = "macos")]
    let path = path.canonicalize().unwrap();
    (dir, path)
}

#[test]
fn hiddify_reads_live_wal_and_does_not_create_sidecars_after_shutdown() {
    let (_dir, base) = temporary();
    let data = base.join("data");
    fs::create_dir(&data).unwrap();
    let db = data.join("db.sqlite");
    let writer = sqlite::write_fixture(&db, &[
        c"PRAGMA journal_mode=WAL",
        c"CREATE TABLE profile_entries (id TEXT, type TEXT, name TEXT, url TEXT, active INTEGER, upload INTEGER, download INTEGER, total INTEGER, expire TEXT, update_interval INTEGER)",
        c"INSERT INTO profile_entries VALUES ('id','remote','Example','https://unit.test/feed',1,1,2,3,NULL,21600)",
    ]);
    let wal = data.join("db.sqlite-wal");
    let before = fs::read(&wal).unwrap();
    let scan = folder(&base).unwrap();
    assert!(scan.warnings.is_empty());
    assert_eq!(scan.rows.len(), 1);
    assert_eq!(scan.rows[0].1.metadata.interval_hours, Some(6));
    assert!(before == fs::read(&wal).unwrap());
    // Apple's SQLite may retain sidecars after closing the final connection.
    // Test a checkpointed database without sidecars on both platforms.
    sqlite::write_fixture(&db, &[c"PRAGMA wal_checkpoint(TRUNCATE)"]);
    drop(writer);
    let closed = base.join("closed");
    fs::create_dir(&closed).unwrap();
    fs::copy(&db, closed.join("db.sqlite")).unwrap();
    assert_eq!(folder(&closed).unwrap().rows.len(), 1);
    assert_eq!(fs::read_dir(&closed).unwrap().count(), 1);
    fs::write(closed.join("db.sqlite-wal"), "detached").unwrap();
    let stale = folder(&closed).unwrap();
    assert!(stale.rows.is_empty());
    assert_eq!(stale.warnings, ["hiddify_db"]);
}

fn v2rayn_fixture(path: &Path) {
    sqlite::write_fixture(path, &[
        c"CREATE TABLE SubItem (Id TEXT PRIMARY KEY, SubItemType INTEGER, Enabled INTEGER, Url TEXT, Remarks TEXT)",
        c"INSERT INTO SubItem VALUES ('a',2,1,'https://unit.test/private?key=a%2Bb','Remote'),('b',2,0,'https://unit.test/off','Disabled'),('c',1,1,'https://unit.test/not-sub','Folder')",
        c"CREATE TABLE ProfileItem (IndexId TEXT PRIMARY KEY, ConfigVersion INTEGER DEFAULT 4, ConfigType INTEGER DEFAULT 6, Subid TEXT, IsSub INTEGER, Remarks TEXT, Address TEXT DEFAULT 'example.test', Port INTEGER DEFAULT 443, Password TEXT DEFAULT 'synthetic', Network TEXT DEFAULT 'tcp', StreamSecurity TEXT DEFAULT 'tls', CertSha TEXT, ProtoExtra TEXT, TransportExtra TEXT)",
        c"INSERT INTO ProfileItem (IndexId, Subid, IsSub, Remarks, CertSha) VALUES ('1','a',1,'Cache',NULL),('2','a',0,'Independent',NULL),('3','b',1,'Disabled',NULL),('4','unknown',1,'Stale',NULL),('5','a',1,'Pinned','unsupported')",
    ]);
}

#[test]
fn v2rayn_offers_extra_feeds_without_repeating_the_shared_cache_or_copying_headers() {
    let (_dir, base) = temporary();
    let db = base.join("guiNDB.db");
    v2rayn_fixture(&db);
    sqlite::write_fixture(&db, &[
        c"ALTER TABLE SubItem ADD COLUMN MoreUrl TEXT",
        c"ALTER TABLE SubItem ADD COLUMN AutoUpdateInterval INTEGER",
        c"ALTER TABLE SubItem ADD COLUMN RequestHeaders TEXT",
        c"UPDATE SubItem SET MoreUrl='https://unit.test/feed, https://unit.test/feed, file:///invalid', RequestHeaders='private-header', AutoUpdateInterval=120",
    ]);
    let scan = folder(&base).unwrap();
    assert_eq!(scan.warnings, ["v2rayn"]);
    assert_eq!(scan.rows.len(), 3);
    let extra = &scan.rows[2].1;
    assert_eq!(extra.link.as_deref(), Some("https://unit.test/feed"));
    assert!(extra.nodes.is_empty());
    assert_eq!(extra.metadata.interval_hours, Some(2));
    assert_eq!(scan.rows[0].1.nodes.len(), 1);
    for (_, payload) in &scan.rows {
        assert!(
            !serde_json::to_string(payload)
                .unwrap()
                .contains("private-header")
        );
    }
}

#[test]
fn v2rayn_extracts_supported_transports_and_rejects_unhandled_constraints() {
    let (_dir, base) = temporary();
    let db = base.join("guiNDB.db");
    sqlite::write_fixture(&db, &[
        c"CREATE TABLE SubItem (Id TEXT, SubItemType INTEGER, Enabled INTEGER, Url TEXT)",
        c"INSERT INTO SubItem VALUES ('a',2,1,'https://unit.test/feed')",
        c"CREATE TABLE ProfileItem (ConfigVersion INTEGER DEFAULT 4, ConfigType INTEGER, Subid TEXT DEFAULT 'a', IsSub INTEGER DEFAULT 1, Address TEXT DEFAULT 'example.test', Port INTEGER DEFAULT 443, Password TEXT DEFAULT '00000000-0000-4000-8000-000000000001', Username TEXT DEFAULT '00000000-0000-4000-8000-000000000002', Network TEXT, StreamSecurity TEXT, ProtoExtra TEXT, TransportExtra TEXT)",
        cr#"INSERT INTO ProfileItem (ConfigType, Network, StreamSecurity, ProtoExtra, TransportExtra) VALUES
            (5,'xhttp','tls','{"VlessEncryption":"none"}','{"XhttpMode":"stream-up","Path":"/test","Host":"example.test"}'),
            (1,'ws','tls','{"AlterId":"0"}','{"Path":"/test","Host":"example.test"}'),
            (6,'grpc','tls','{}','{"GrpcServiceName":"svc"}'),
            (3,'tcp','','{"SsMethod":"aes-128-gcm"}','{}'),
            (7,'tcp','tls','{"SalamanderPass":"synthetic"}','{}'),
            (8,'tcp','tls','{"CongestionControl":"bbr"}','{}'),
            (5,'xhttp','tls','{}','{"XhttpExtra":"unsupported"}'),
            (5,'tcp','tls','{"VlessEncryption":"unsupported"}','{}')"#,
    ]);
    let scan = folder(&base).unwrap();
    let data = &scan.rows[0].1;
    assert_eq!(data.nodes.len(), 6);
    assert_eq!(data.metadata.skipped, Some(2));
    assert_eq!(data.nodes[0]["transport"]["mode"], "stream-up");
    assert_eq!(
        data.nodes[1]["transport"]["headers"]["Host"],
        "example.test"
    );
    assert_eq!(data.nodes[2]["transport"]["service_name"], "svc");
    assert_eq!(data.nodes[3]["outbound"]["method"], "aes-128-gcm");
    assert_eq!(data.nodes[4]["outbound"]["obfs"]["type"], "salamander");
    assert_eq!(data.nodes[5]["outbound"]["congestion_control"], "bbr");
}

#[test]
fn v2rayn_preserves_cache_and_manual_nodes_without_reviving_stale_or_disabled_records() {
    let (_dir, base) = temporary();
    let configs = base.join("v2rayN/guiConfigs");
    fs::create_dir_all(&configs).unwrap();
    let db = configs.join("guiNDB.db");
    v2rayn_fixture(&db);
    let bytes = fs::read(&db).unwrap();
    let scan = folder(&base).unwrap();
    assert!(scan.warnings.is_empty());
    assert_eq!(scan.rows.len(), 2);
    let (source, payload) = &scan.rows[0];
    assert_eq!(payload.kind, "subscription");
    assert_eq!(
        payload.link.as_deref(),
        Some("https://unit.test/private?key=a%2Bb")
    );
    assert_eq!(payload.tags, ["Cache"]);
    assert_eq!(payload.metadata.skipped, Some(1));
    let public = serde_json::to_string(source).unwrap();
    for secret in [".test", "synthetic", "private", "Cache"] {
        assert!(!public.contains(secret));
    }
    assert_eq!(scan.rows[1].1.kind, "config");
    assert_eq!(scan.rows[1].1.tags, ["Independent"]);
    assert_ne!(payload.origin, scan.rows[1].1.origin);
    assert_eq!(
        source.descriptor.id,
        folder(&configs).unwrap().rows[0].0.descriptor.id
    );
    assert!(bytes == fs::read(&db).unwrap());
    assert_eq!(fs::read_dir(configs).unwrap().count(), 1);
}

const YAML: &str = "proxies:\n- {name: Example, type: ss, server: example.test, port: 443, cipher: aes-128-gcm, password: synthetic}\n";

#[test]
fn an_edited_chain_never_falls_back_to_an_old_subscription_url() {
    let (_dir, base) = temporary();
    let profiles = base.join("profiles");
    fs::create_dir(&profiles).unwrap();
    fs::write(
        base.join("profiles.yaml"),
        "items:\n- {type: remote, uid: remote, url: 'https://unit.test/feed', file: remote.yaml}",
    )
    .unwrap();
    fs::write(
        profiles.join("remote.yaml"),
        format!("{YAML}proxy-groups:\n- {{name: relay, type: relay, proxies: [Example, Other]}}"),
    )
    .unwrap();
    let scan = verge::read(&base).unwrap();
    assert!(scan.rows.is_empty());
    assert_eq!(scan.warnings, [formats::CHAIN]);

    let db = base.join("db.sqlite");
    sqlite::fixture(&db);
    let configs = base.join("configs");
    fs::create_dir(&configs).unwrap();
    fs::write(
        configs.join("remote.json"),
        r#"{"outbounds":[{"type":"trojan","detour":"first"}]}"#,
    )
    .unwrap();
    let scan = hiddify::scan_paths(&db, Some(&configs), "", 0).unwrap();
    // The other, independent URL in the fixture remains available.
    assert_eq!(scan.rows.len(), 1);
    assert_eq!(
        scan.rows[0].1.link.as_deref(),
        Some("https://example.test/node")
    );
    assert_eq!(scan.warnings, [formats::CHAIN]);
}

#[test]
fn verge_uses_index_and_never_opens_paths_outside_profiles() {
    let (_dir, base) = temporary();
    let verge = base.join(VERGE);
    let profiles = verge.join("profiles");
    fs::create_dir_all(&profiles).unwrap();
    fs::write(verge.join("outside.yaml"), YAML).unwrap();
    fs::hard_link(verge.join("outside.yaml"), profiles.join("linked.yaml")).unwrap();
    fs::write(profiles.join("remote.yaml"), YAML).unwrap();
    fs::write(profiles.join("local.yaml"), YAML).unwrap();
    fs::write(verge.join("profiles.yaml"), r#"
current: remote
items:
- {type: remote, uid: remote, name: Example, url: 'https://unit.test/feed', file: remote.yaml, extra: {upload: 5}, option: {update_interval: 360}}
- {type: local, uid: local, file: local.yaml, url: 'https://unit.test/ignored'}
- {type: local, uid: escape, file: ../outside.yaml}
- {type: local, uid: link, file: linked.yaml}
- {type: script, uid: script, file: local.yaml}
"#).unwrap();
    let scan = folder(&base).unwrap();
    assert_eq!(scan.rows.len(), 2);
    assert_eq!(scan.warnings, ["clash_verge"]);
    let (source, payload) = &scan.rows[0];
    assert!(source.active);
    assert_eq!(payload.nodes.len(), 1);
    assert_eq!(payload.link.as_deref(), Some("https://unit.test/feed"));
    assert_eq!(payload.metadata.upload, Some(5));
    assert_eq!(payload.metadata.interval_hours, Some(6));
    assert!(scan.rows[1].1.link.is_none());
    fs::write(profiles.join("remote.yaml"), YAML.replace("443", "8443")).unwrap();
    assert_ne!(
        source.descriptor.id,
        folder(&verge).unwrap().rows[0].0.descriptor.id
    );
    assert_eq!(payload.nodes[0]["server_port"], 443);
    fs::write(verge.join("profiles.yaml"), "not a registry").unwrap();
    assert!(folder(&base).unwrap().rows.is_empty());
}

#[test]
fn default_locations_isolate_broken_clients() {
    let (_dir, base) = temporary();
    #[cfg(windows)]
    let (roaming, local) = (base.join("Roaming"), base.join("Local"));
    #[cfg(target_os = "macos")]
    let (roaming, local) = (
        base.join("Library/Application Support"),
        base.join("Library/Application Support"),
    );
    fs::create_dir_all(roaming.join(VERGE)).unwrap();
    fs::create_dir_all(local.join("v2rayN/guiConfigs")).unwrap();
    v2rayn_fixture(&local.join("v2rayN/guiConfigs/guiNDB.db"));
    fs::write(roaming.join(VERGE).join("profiles.yaml"), "broken").unwrap();
    #[cfg(windows)]
    let found = windows(&roaming, &local);
    #[cfg(target_os = "macos")]
    let found = scan(&base);
    assert_eq!(found.warnings, ["clash_verge"]);
    assert_eq!(found.rows.len(), 2);
}

#[test]
#[cfg(windows)]
fn a_portable_import_is_independent_after_saving_and_expires_before_saving() {
    use super::super::{config_text, metadata, read_node, save, scan_sources, vault};
    let (_source, base) = temporary();
    let (_storage, storage) = temporary();
    let db = base.join("guiNDB.db");
    v2rayn_fixture(&db);
    let list = scan_sources(&storage, vec![], Some(base.clone())).unwrap();
    let handle = &list.sources[0].descriptor.id;
    let copied = save(&storage, handle.clone()).unwrap();
    let text = config_text(&storage, &copied.id).unwrap();
    let before = read_node(&storage, &copied.id, 0).unwrap();
    sqlite::write_fixture(
        &db,
        &[
            c"UPDATE SubItem SET Remarks='Changed', Url='https://unit.test/changed'",
            c"UPDATE ProfileItem SET Port=8443",
        ],
    );
    assert_eq!(save(&storage, handle.clone()).err(), Some("source_missing"));
    assert_eq!(
        metadata(&storage, &copied.id)
            .unwrap()
            .metadata
            .title
            .as_deref(),
        Some("Remote")
    );
    fs::remove_file(db).unwrap();
    assert!(text == config_text(&storage, &copied.id).unwrap());
    assert!(before == read_node(&storage, &copied.id, 0).unwrap());
    assert!(
        vault::read(&storage, &copied.id).unwrap().link.as_deref()
            == Some("https://unit.test/private?key=a%2Bb")
    );
}
