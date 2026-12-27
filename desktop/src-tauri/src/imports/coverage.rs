use super::*;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
#[path = "compat.rs"]
mod compat;

fn shares() -> Vec<(&'static str, String)> {
    let id = "00000000-0000-4000-8000-000000000001";
    let vmess = STANDARD.encode(
        json!({
            "v":"2","ps":"🇱🇻 Riga","add":"192.0.2.6","port":"443","id":id,
            "scy":"auto","aid":"0","net":"ws","type":"none","host":"cdn.example.test",
            "path":"/ws","tls":"tls","sni":"example.test","alpn":"h2,http/1.1","fp":"chrome",
        })
        .to_string(),
    );
    let vmess_grpc = URL_SAFE_NO_PAD.encode(
        json!({"v":2,"add":"node.example.test","id":id,"aid":0,"net":"grpc",
               "path":"demo","tls":"tls","packetEncoding":"xudp"})
        .to_string(),
    );
    let ss = URL_SAFE_NO_PAD.encode("aes-256-gcm:synthetic");
    let old = STANDARD.encode("chacha20-ietf-poly1305:synthetic@192.0.2.10:8443");
    vec![
        ("VLESS + REALITY",URL.into()),
        ("VLESS + REALITY",URL.replace("type=tcp","type=grpc&serviceName=test")),
        ("VLESS + REALITY",URL.replace("vless://","svless://").replace(":443?", "?").replace("type=tcp","net=grpc&service_name=test&packet_encoding=xudp")),
        ("VLESS + TLS",format!("vless://{id}@192.0.2.3:443?security=tls&sni=example.test&type=ws&host=example.test&path=%2Fws%3Fed%3D2048#NL")),
        ("VLESS + TLS",format!("vless://{id}@192.0.2.3:443?security=tls&sni=example.test&type=httpupgrade&host=example.test&path=%2Fws#NL")),
        ("VLESS + XHTTP",format!("vless://{id}@192.0.2.3:443?security=tls&sni=example.test&type=xhttp&mode=auto&host=cdn.example.test&path=%2Fecho%2Fxhttp#NL")),
        ("Trojan","trojan://synthetic%40value@192.0.2.4:443?sni=example.test&type=grpc&serviceName=svc#DE".into()),
        ("Trojan","strojan://synthetic@node.example.test?net=ws&path=socket%3Fa%3D1%26ed%3D2048%26b%3D2".into()),
        ("VMess",format!("vmess://{vmess}")),
        ("VMess",format!("svmess://{vmess_grpc}")),
        ("Shadowsocks",format!("ss://{ss}@192.0.2.7:8443#US")),
        ("Shadowsocks","ss://aes-128-gcm:synthetic@192.0.2.8:8443#NL".into()),
        ("Shadowsocks",format!("ss://{old}#GB")),
        ("Shadowsocks",format!("ss://2022-blake3-aes-128-gcm:{}@192.0.2.8:8443#NL",STANDARD.encode([1;16]))),
        ("Hysteria2","hy2://synthetic@192.0.2.12?sni=example.test&insecure=0#🇺🇸".into()),
        ("Hysteria2","hy2://synthetic@192.0.2.12?hostname=example.test&ALLOW_INSECURE=0&ech=0#🇺🇸".into()),
        ("Hysteria2","hysteria2://user%3Apass@192.0.2.11:8443/?obfs=salamander&obfs-password=test&sni=example.test".into()),
        ("TUIC",format!("tuic://{id}:synthetic@192.0.2.5:443?sni=example.test&congestion_control=bbr&udp_relay_mode=native&alpn=h3")),
        ("TUIC",format!("tuic://{id}:synthetic@192.0.2.5?sni=example.test&congestionControl=bbr&udpRelayMode=native")),
    ]
}

fn outline() -> Value {
    json!({"method":"aes-128-gcm","password":"synthetic:one+two",
        "server":"192.0.2.2","server_port":9443})
}

#[test]
fn outline_json_is_an_exact_untyped_shadowsocks_record() {
    let input = outline();
    let p = formats::document(&input.to_string()).unwrap();
    assert_eq!(p.nodes.len(), 1);
    let out = &render(&p.nodes[0])["outbounds"][0];
    assert_eq!(out["type"], "shadowsocks");
    for (name, value) in input.as_object().unwrap() {
        assert_eq!(&out[name], value);
    }
    for (name, value) in [
        ("plugin", json!("unknown")),
        ("method", json!("none")),
        ("password", json!("")),
        ("server_port", json!(0)),
        ("server", json!("127.0.0.1")),
    ] {
        let mut bad = input.clone();
        bad[name] = value;
        assert!(formats::document(&bad.to_string()).is_err());
    }
}

#[test]
fn flat_xray_array_and_share_links_keep_xhttp_options_and_reject_overrides() {
    let id = Uuid::from_u128(123).to_string();
    let url = format!(
        "vless://{id}@192.0.2.1:443?type=xhttp&security=tls&host=cdn.example.test&path=%2Fdemo"
    );
    let row = json!({"protocol":"vless","settings":{"address":"192.0.2.1","port":443,"id":id},
        "streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{
            "host":"cdn.example.test","path":"/demo"}}});
    let array = json!([{"remarks":"First","outbounds":[row]},xray()]);
    let p = formats::document(&array.to_string()).unwrap();
    assert_eq!(p.nodes.len(), 2);
    assert_eq!(p.tags[0], "First");
    let actual = render(&p.nodes[0]);
    let transport = &actual["outbounds"][0]["transport"];
    assert_eq!(
        *transport,
        json!({"type":"xhttp","mode":"auto","path":"/demo","host":"cdn.example.test"})
    );
    assert_eq!(actual, render(&share::node(&url).unwrap().0));
    for mode in ["auto", "stream-up", "stream-one", "packet-up"] {
        let node = share::node(&format!("{url}&mode={mode}")).unwrap().0;
        assert_eq!(render(&node)["outbounds"][0]["transport"]["mode"], mode);
    }
    for option in [
        "mode=bad",
        "mode=auto&mode=packet-up",
        "extra=unexpected",
        "flow=xtls-rprx-vision",
    ] {
        assert!(share::node(&format!("{url}&{option}")).is_err());
    }
    for change in [
        json!({"xhttpSettings":{"downloadSettings":{"address":"another.test"}}}),
        json!({"tlsSettings":{"certificates":[{"usage":"verify","certificateFile":"root.pem"}]}}),
        json!({"tlsSettings":{"certificates":[{"usage":"verify","certificate":["not PEM"]}]}}),
        json!({"tlsSettings":{"allowInsecure":true}}),
    ] {
        let mut bad = row.clone();
        bad["streamSettings"]
            .as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        assert!(formats::document(&bad.to_string()).is_err());
    }
}

#[test]
fn uri_lists_merge_only_identical_nodes_and_preserve_aliases_in_original() {
    let renamed = URL.replace("#test", "#different");
    let other = URL.replace("sid=00", "sid=01");
    let body = format!(
        "#profile-update-interval: 6\n#hide-url: 1\n{URL}\n{renamed}\n{other}\nunknown://test"
    );
    for raw in [body.clone(), URL_SAFE_NO_PAD.encode(&body)] {
        let mut payload = formats::document(&raw).unwrap();
        assert_eq!(payload.tags, ["test", "test"]);
        assert_eq!(payload.nodes.len(), 2);
        assert_eq!(payload.raw.as_deref(), Some(raw.as_str()));
        assert_eq!(payload.metadata.skipped, Some(2));
        assert_eq!(payload.metadata.hide_url, Some(true));
        assert_eq!(payload.metadata.interval_hours, Some(6));
        let mut headers = Metadata::default();
        headers.header("Profile-Update-Interval: 12");
        headers.header("Hide-URL: true");
        payload.metadata.apply_headers(headers);
        assert_eq!(payload.metadata.interval_hours, Some(12));
        assert_eq!(payload.metadata.hide_url, Some(true));
    }
}

#[test]
fn provider_notices_landing_pages_and_remote_includes_cannot_replace_cached_nodes() {
    let mut previous = Payload::parse("https://example.test/record").unwrap();
    previous.nodes.push(share::node(URL).unwrap().0);
    let notice = URL.replace("4000-8000-000000000001", "0000-0000-000000000000");
    let nested = "proxy-providers:\n  main: { type: http, url: https://example.test/unrequested }";
    for (body, reason) in [
        (notice.clone(), "provider_notice"),
        (STANDARD.encode(notice), "provider_notice"),
        (format!("<html>\n{URL}\n</html>"), UNSUPPORTED),
        (nested.into(), "external_providers"),
    ] {
        assert_eq!(previous.replaced(&body).err(), Some(reason));
        assert_eq!(previous.nodes.len(), 1);
    }
    let mixed = formats::document(&format!("{nested}\n{YAML}")).unwrap();
    assert_eq!(mixed.nodes.len(), 3);
    assert_eq!(mixed.metadata.skipped, Some(2));
}

fn render(node: &Value) -> Value {
    assert!(wirepilot::Profile::valid_provider(node));
    let profile: wirepilot::Profile = serde_json::from_value(node.clone()).unwrap();
    let config = profile.config(2317).unwrap();
    let json: Value = serde_json::from_slice(&config).unwrap();
    assert_eq!(json["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(json["inbounds"][0]["set_system_proxy"], false);
    assert_eq!(json["outbounds"].as_array().unwrap().len(), 1);
    json
}

#[test]
fn share_formats_rebuild_one_outbound_and_expose_only_public_information() {
    for (name, url) in shares() {
        let payload = Payload::parse(&url).unwrap_or_else(|e| panic!("{name} failed {e}"));
        let node = &payload.nodes[0];
        assert_eq!(formats::protocol(node), name);
        let out = &render(node)["outbounds"][0];
        assert_eq!(out["server"], node["server"]);
        assert_eq!(out["server_port"], node["server_port"]);
        assert_eq!(out["tag"], "profile");
        let text = formats::export(&payload).unwrap();
        let exported = formats::document(&text).unwrap();
        assert_eq!(render(&exported.nodes[0]), render(node));
        let public = serde_json::to_string(&payload.describe("id".into())).unwrap();
        for marker in [
            "synthetic",
            "192.0.2",
            "example.test",
            "vless://",
            "user:",
            "AQEB",
            "00000000",
        ] {
            assert!(!public.contains(marker));
        }
    }
}

#[test]
fn insecure_or_unsupported_options_never_fall_back_to_a_different_connection() {
    for text in [
        "trojan://synthetic@192.0.2.4:443?security=none",
        "hy2://synthetic@192.0.2.4?insecure=1",
        "hy2://synthetic@192.0.2.4?pinSHA256=bad",
        "ss://aes-256-gcm:synthetic@192.0.2.8:8443?plugin=test",
        "trojan://synthetic@192.0.2.4:443?type=ws&host=example.test%0Aextra",
        "trojan://synthetic@192.0.2.4:443?type=ws&path=%0D%0A",
        "trojan://synthetic@192.0.2.4:443?type=grpc&detour=other",
        "trojan://synthetic@192.0.2.4:443?type=ws&type=tcp",
        "trojan://synthetic@192.0.2.4:443?type=ws&path=%FF",
    ] {
        assert!(Payload::parse(text).is_err());
    }
    let valid = Payload::parse("trojan://synthetic@192.0.2.4:443?type=ws").unwrap();
    for field in [
        "detour",
        "bind_interface",
        "plugin",
        "certificate_path",
        "type",
    ] {
        let mut node = valid.nodes[0].clone();
        node["outbound"][field] = json!("direct");
        assert!(!wirepilot::Profile::valid_provider(&node));
    }
    for field in [
        "insecure",
        "disable_sni",
        "certificate_path",
        "client_key_path",
    ] {
        let mut node = valid.nodes[0].clone();
        node["tls"][field] = json!(true);
        assert!(!wirepilot::Profile::valid_provider(&node));
    }
    let mut node = valid.nodes[0].clone();
    node["transport"]["headers"] = json!({"Host":"example.test","Authorization":"secret"});
    assert!(!wirepilot::Profile::valid_provider(&node));
}

#[cfg_attr(
    target_os = "macos",
    ignore = "Requires an isolated macOS test account with an unlocked Keychain"
)]
#[test]
fn hy2_and_vless_are_read_from_one_hiddify_record_with_sqlite_counters() {
    let dir = temporary_dir();
    let configs = dir.join("configs");
    fs::create_dir(&configs).unwrap();
    let db = dir.join("db.sqlite");
    sqlite::fixture(&db);
    sqlite::with_usage(&db);
    let path = configs.join("remote.json");
    let mut rows = vec![cached_outbound(); 25];
    rows.extend(vec![
        json!({
            "type":"hysteria2","server":"192.0.2.3","server_port":444,
            "tag":"🇫🇮 Helsinki","password":"synthetic","tls":{"enabled":true,
            "server_name":"example.test","insecure":false,"alpn":"h3"}
        });
        4
    ]);
    rows.push(json!({"type":"selector","outbounds":["hidden-label","🇫🇮 Helsinki"]}));
    fs::write(&path, json!({"outbounds":rows}).to_string()).unwrap();
    let mut list = hiddify::scan(&dir).unwrap();
    let (source, payload) = list.remove(0);
    let public = serde_json::to_value(source).unwrap();
    assert_eq!(public["servers"], 29);
    assert_eq!(public["title"], "ExampleVPN");
    assert_eq!(public["upload"], 10);
    assert_eq!(public["download"], 20);
    assert_eq!(public["total"], 30);
    assert_eq!(public["expire"], 1704067200);
    assert!(public.get("skipped").is_none());
    let id = vault::write(
        &dir,
        &payload
            .resolve(&dir, false, |_, _| panic!("cached import should not fetch"))
            .unwrap(),
    )
    .unwrap()
    .id;
    let nodes = catalog(&dir, &id).unwrap();
    assert_eq!(nodes[28].protocol, "Hysteria2");
    assert_eq!(nodes[28].country.as_deref(), Some("fi"));
    let stored = serde_json::to_value(metadata(&dir, &id).unwrap()).unwrap();
    assert_eq!(stored["expire"], public["expire"]);
    remove(&dir, &id).unwrap();
    fs::remove_file(db).unwrap();
    fs::remove_file(path).unwrap();
    fs::remove_dir(configs).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "Requires an isolated macOS test account with an unlocked Keychain"
)]
fn local_edit_creates_a_new_record_with_same_origin_and_refresh_link() {
    let dir = temporary_dir();
    let source = format!(
        "#profile-title: base64:{}\n#subscription-userinfo: upload=1; download=2; total=1000; expire=1800000000000\n{}\nhttps://ignored.test",
        STANDARD.encode("Unit VPN"),
        URL
    );
    let encoded = STANDARD.encode(&source);
    let mut payload = formats::document(&encoded).unwrap();
    payload.kind = "subscription".into();
    payload.link = Some("https://example.test/record".into());
    payload.origin = Some("a".repeat(64));
    payload.metadata.refreshed_at = Some(1730000000);
    let old = vault::write(&dir, &payload).unwrap();
    assert_eq!(old.metadata.skipped, Some(1));
    assert_eq!(old.metadata.title.as_deref(), Some("Unit VPN"));
    assert_eq!(old.metadata.expire, Some(1800000000));
    assert_eq!(config_text(&dir, &old.id).unwrap(), source);
    assert_eq!(vault::read(&dir, &old.id).unwrap().raw.unwrap(), encoded);
    assert!(edit_config(&dir, &old.id, "https://ignored.test").is_err());
    assert!(edit_config(&dir, &old.id, "{\"type\":\"direct\"}").is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    let updated = edit_config(&dir, &old.id, "hy2://synthetic@192.0.2.1:443#JP").unwrap();
    assert_ne!(updated.id, old.id);
    assert_eq!(updated.origin, old.origin);
    assert_eq!(updated.kind, "subscription");
    assert_eq!(updated.metadata.total, Some(1000));
    assert_eq!(updated.metadata.refreshed_at, Some(1730000000));
    assert_eq!(updated.metadata.skipped, None);
    assert_eq!(vault::read(&dir, &updated.id).unwrap().link, payload.link);
    assert_eq!(catalog(&dir, &updated.id).unwrap()[0].protocol, "Hysteria2");
    assert_eq!(config_text(&dir, &old.id).unwrap(), source);
    assert_eq!(read_node(&dir, &old.id, 0).unwrap()["type"], "vless");
    for id in [old.id, updated.id] {
        remove(&dir, &id).unwrap();
    }
    fs::remove_dir(dir).unwrap();
}

const YAML: &str = r#"
port: 7890
tun: { enable: true }
proxies:
  - name: "🇩🇪 Frankfurt 1"
    type: vless
    server: 192.0.2.4
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    servername: example.test
    network: ws
    ws-opts:
      path: /ws
      headers: { Host: example.test }
  - {name: "NL", type: ss, server: 192.0.2.8, port: 9443, cipher: aes-128-gcm, password: "001234", udp: true}
  - {name: "FI", type: hysteria2, server: 192.0.2.9, port: 443, password: synthetic, sni: example.test}
  - {name: "invalid", type: trojan, server: 192.0.2.9, port: 443, password: test, skip-cert-verify: true}
rules:
  - MATCH,DIRECT
"#;
#[test]
fn yaml_projects_only_supported_fields_rejects_aliases_duplicates_tags_and_unbounded_nesting() {
    let payload = formats::document(YAML).unwrap();
    assert_eq!(payload.nodes.len(), 3);
    assert_eq!(payload.metadata.skipped, Some(1));
    assert_eq!(payload.nodes[1]["outbound"]["password"], "001234");
    let out = render(&payload.nodes[0]);
    assert_eq!(
        out["outbounds"][0]["transport"]["headers"]["Host"],
        "example.test"
    );
    assert_eq!(out["inbounds"][0]["listen_port"], 2317);
    for invalid in [
        YAML.replace("proxies:", "proxies: &all"),
        YAML.replace("proxies:", "proxies: !test"),
        YAML.replace("proxies:", "proxies: []\nproxies:"),
        YAML.replace("port: 443", "port: 443\n    port: 444"),
        format!("{YAML}nested: {}0{}", "[".repeat(128), "]".repeat(128)),
        format!("{YAML}---\nproxies: []"),
    ] {
        assert!(formats::document(&invalid).is_err());
    }
}

fn xray() -> Value {
    json!({
        "remarks":"🇫🇮 Helsinki", "inbounds":[{"protocol":"socks","listen":"0.0.0.0"}],
        "outbounds":[
            {"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.3","port":443,
                "users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none","flow":"xtls-rprx-vision"}]}]},
            "streamSettings":{"security":"reality","network":"tcp","realitySettings":{
                "serverName":"example.test","fingerprint":"firefox","show":false,"spiderX":"/",
                "publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","shortId":"00"}}},
            {"protocol":"freedom"},{"protocol":"blackhole"}
        ]
    })
}

#[test]
fn xray_validates_single_peer_and_requires_all_connection_constraints() {
    let value = xray();
    let p = formats::document(&value.to_string()).unwrap();
    assert_eq!(p.nodes.len(), 1);
    assert_eq!(p.tags, ["🇫🇮 Helsinki"]);
    assert_eq!(p.metadata.skipped, None);
    assert_eq!(p.nodes[0]["fingerprint"], "firefox");
    let mut invalid = value.clone();
    invalid["outbounds"][0]["streamSettings"]["realitySettings"]["allowInsecure"] = json!(true);
    assert!(formats::document(&invalid.to_string()).is_err());
    invalid = value.clone();
    invalid["outbounds"][0]["streamSettings"]["sockopt"] = json!({"mark":1});
    assert!(formats::document(&invalid.to_string()).is_err());
    invalid = value.clone();
    invalid["outbounds"][0]["settings"]["vnext"]
        .as_array_mut()
        .unwrap()
        .push(json!({}));
    assert!(formats::document(&invalid.to_string()).is_err());
    let modern = json!({"protocol":"trojan","settings":{"address":"192.0.2.5","port":443,"password":"synthetic"},
        "streamSettings":{"network":"ws","wsSettings":{"path":"/ws","host":"cdn.example.test"},"security":"tls","tlsSettings":{"serverName":"example.test"}}});
    let p = formats::document(&modern.to_string()).unwrap();
    assert_eq!(p.nodes[0]["outbound"]["type"], "trojan");
    assert_eq!(
        p.nodes[0]["transport"]["headers"]["Host"],
        "cdn.example.test"
    );
}

#[test]
fn native_quic_tolerates_only_known_xray_preferences() {
    let mut hints = json!({"fingerprint":"firefox","finalmask":{"quicParams":{"debug":false,"congestion":"bbr"}}});
    let parse = |value: &Value| {
        share::node(&format!(
            "hysteria2://test@server.example.test:443?sni=server.example.test&alpn=h3&xray-extra-params={}",
            URL_SAFE_NO_PAD.encode(value.to_string())
        ))
    };
    let (node, _) = parse(&hints).unwrap();
    assert_eq!(node["outbound"]["type"], "hysteria2");
    assert_eq!(node["tls"]["alpn"][0], "h3");
    hints["insecure"] = json!(true);
    assert!(parse(&hints).is_err());
    assert!(parse(&json!({"finalmask":{"udp":[]}})).is_err());
}

fn wg_endpoint() -> Value {
    json!({"type":"wireguard","tag":"Test","address":"10.77.0.2/32",
    "private_key":STANDARD.encode([1;32]),"peers":[{
        "address":"192.0.2.1","port":51820,"public_key":STANDARD.encode([2;32]),
        "allowed_ips":["192.0.2.0/24"],"persistent_keepalive_interval":25
    }]})
}

#[test]
fn wireguard_json_and_yaml_preserve_route_limits_without_a_system_interface() {
    let endpoint = wg_endpoint();
    let raw = json!({"endpoints":[endpoint],"outbounds":[{"type":"direct"}]});
    let payload = formats::document(&raw.to_string()).unwrap();
    assert_eq!(payload.nodes.len(), 1);
    assert_eq!(payload.nodes[0]["allowed_ips"], json!(["192.0.2.0/24"]));
    let yaml = format!(
        "proxies:\n- name: Test\n  type: wireguard\n  ip: 10.77.0.2\n  private-key: {}\n  public-key: {}\n  server: 192.0.2.1\n  port: 51820\n  allowed-ips: [192.0.2.0/24]\n  persistent-keepalive: 25",
        STANDARD.encode([1; 32]),
        STANDARD.encode([2; 32])
    );
    let from_yaml = formats::document(&yaml).unwrap();
    assert!(from_yaml.nodes == payload.nodes);
    let editor = formats::export(&payload).unwrap();
    assert!(formats::document(&editor).unwrap().nodes == payload.nodes);
    for value in [
        json!({"system":true}),
        json!({"listen_port":51820}),
        json!({"peers":[]}),
        json!({"detour":"external"}),
    ] {
        let mut bad = endpoint.clone();
        bad.as_object_mut()
            .unwrap()
            .extend(value.as_object().unwrap().clone());
        assert!(formats::document(&bad.to_string()).is_err());
    }
}

#[test]
#[cfg(any(windows, all(target_os = "macos", target_arch = "aarch64")))]
#[ignore = "Requires the pinned desktop core in artifacts or WIREPILOT_CORE"]
fn pinned_sing_box_schema_check() {
    use sha2::{Digest, Sha256};
    #[cfg(windows)]
    use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    #[cfg(windows)]
    let (binary, expected) = (
        "core-windows-amd64/sing-box.exe",
        include_str!("../../../core/windows-amd64.sha256"),
    );
    #[cfg(target_os = "macos")]
    let (binary, expected) = (
        "core-darwin-arm64/sing-box",
        include_str!("../../../core/darwin-arm64.sha256"),
    );
    let path = std::env::var_os("WIREPILOT_CORE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../artifacts")
                .join(binary)
        });
    let mut options = fs::OpenOptions::new();
    #[cfg(windows)]
    options.share_mode(1);
    let mut file = options.read(true).open(&path).unwrap();
    let mut digest = Sha256::new();
    std::io::copy(&mut file, &mut digest).unwrap();
    assert_eq!(format!("{:x}", digest.finalize()), expected.trim());
    let mut rows = formats::document(YAML).unwrap().nodes;
    rows.extend(formats::plain_document(PLAIN_LINK).unwrap().nodes);
    rows.extend(formats::document(&wg_endpoint().to_string()).unwrap().nodes);
    rows.extend(formats::document(&outline().to_string()).unwrap().nodes);
    rows.extend(formats::document(&xray().to_string()).unwrap().nodes);
    rows.extend(
        formats::document(&compat::converted().to_string())
            .unwrap()
            .nodes,
    );
    rows.extend(
        formats::document(
            &json!({"type":"hysteria2","server":"192.0.2.3","server_port":444,
        "password":"synthetic","tls":{"enabled":true,"server_name":"example.test","alpn":"h3"}})
            .to_string(),
        )
        .unwrap()
        .nodes,
    );
    for (_, link) in shares() {
        rows.extend(Payload::parse(&link).unwrap().nodes);
    }
    for (index, node) in rows.iter().enumerate() {
        let config = render(node);
        let mut cmd = Command::new(&path);
        #[cfg(windows)]
        cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        let mut child = cmd
            .arg("check")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&config).unwrap())
            .unwrap();
        assert!(
            child.wait().unwrap().success(),
            "row {index} {}",
            formats::protocol(node)
        );
    }
    drop(file);
}
