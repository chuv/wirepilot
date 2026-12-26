//! Synthetic variants of Hiddify 4.1.1 cache entries and subscription bodies.
use super::*;

const ID: &str = "00000000-0000-4000-8000-000000000001";

pub(super) fn converted() -> Value {
    let mut grpc = cached_outbound();
    grpc["tag"] = json!("🇩🇪 Frankfurt § 0");
    grpc["transport"] = json!({"type":"grpc","service_name":"demo","idle_timeout":"15s",
        "ping_timeout":"15s","permit_without_stream":false});
    grpc["network"] = json!(["tcp"]);
    grpc["tls"]["alpn"] = json!("h2");
    let mut hidden = cached_outbound();
    hidden["tag"] = json!("internal §hide§");
    json!({"outbounds":[
        {"type":"balancer","tag":"balance","outbounds":["unused", "ignored"]},
        {"type":"selector","tag":"select","outbounds":["balance"]},
        grpc,
        {"type":"vmess","server":"vm.example.test","server_port":443,"uuid":ID,
         "security":"auto","packet_encoding":"xudp","authenticated_length":true,"global_padding":false,
         "network":["tcp","udp"],"tls":{"enabled":true,"server_name":"example.test","alpn":"http/1.1"},
         "transport":{"type":"ws","path":"/ws","headers":{"Host":["cdn.example.test"]}}},
        {"type":"trojan","server":"192.0.2.2","server_port":443,"password":"synthetic",
         "tls":{"enabled":true,"server_name":"example.test","alpn":"http/1.1"},
         "transport":{"type":"httpupgrade","path":"/demo","headers":{"Host":"cdn.example.test"}}},
        {"type":"tuic","server":"192.0.2.3","server_port":443,"uuid":ID,
         "password":"synthetic","congestion_control":"bbr","udp_relay_mode":"native",
         "heartbeat":"10s","zero_rtt_handshake":false,"udp_over_stream":false,
         "tls":{"enabled":true,"server_name":"example.test","alpn":["h3","spdy/3.1"]}},
        {"type":"hysteria2","server":"192.0.2.4","server_port":443,"password":"synthetic",
         "tls":{"enabled":true,"server_name":"example.test","alpn":"h3"}},
        {"type":"shadowsocks","server":"192.0.2.5","server_port":443,
         "password":"synthetic","method":"aes-256-gcm"},
        hidden,
        {"type":"direct"}
    ]})
}

#[test]
fn converted_cache_preserves_constraints_without_importing_group_members_as_nodes() {
    let p = formats::document(&converted().to_string()).unwrap();
    assert_eq!(p.metadata.skipped, None);
    assert_eq!(
        p.nodes.iter().map(formats::protocol).collect::<Vec<_>>(),
        [
            "VLESS + REALITY",
            "VMess",
            "Trojan",
            "TUIC",
            "Hysteria2",
            "Shadowsocks"
        ]
    );
    assert_eq!(labels::node(0, &p.tags[0]).label, "Frankfurt");
    let grpc = &render(&p.nodes[0])["outbounds"][0];
    assert_eq!(grpc["network"], "tcp");
    assert_eq!(grpc["transport"]["idle_timeout"], "15s");
    assert_eq!(grpc["transport"]["ping_timeout"], "15s");
    let vmess = &render(&p.nodes[1])["outbounds"][0];
    assert_eq!(vmess["authenticated_length"], true);
    assert_eq!(
        vmess["transport"]["headers"],
        json!({"Host":"cdn.example.test"})
    );
    assert_eq!(p.nodes[2]["transport"]["host"], "cdn.example.test");
    assert_eq!(p.nodes[3]["outbound"]["heartbeat"], "10s");
    let exported = formats::export(&p).unwrap();
    assert!(!exported.contains("domain_resolver"));
    let resumed = formats::document(&exported).unwrap();
    assert_eq!(resumed.nodes.len(), p.nodes.len());
    for (before, after) in p.nodes.iter().zip(resumed.nodes.iter()) {
        assert_eq!(render(before), render(after));
    }
}

#[test]
fn share_defaults_cover_each_uri_spelling_without_disabling_tls_checks() {
    let parse = |text: &str| Payload::parse(text).unwrap().nodes.remove(0);
    let node = parse(
        &URL.replace(":443?", "?")
            .replace("type=tcp", "NET=grpc&service_name=sample&packet_encoding="),
    );
    assert_eq!(node["server_port"], 443);
    assert_eq!(node["outbound"]["packet_encoding"], "xudp");
    assert_eq!(node["transport"]["service_name"], "sample");
    assert_eq!(node["tls"]["alpn"], json!(["h2"]));
    let ws = parse(
        "strojan://synthetic@node.example.test?type=ws&path=socket%3Fa%3D1%26ed%3D512%26b%3D2",
    );
    assert_eq!(ws["transport"]["path"], "/socket?a=1&b=2");
    assert_eq!(ws["transport"]["max_early_data"], 512);
    assert_eq!(ws["tls"]["alpn"], json!(["http/1.1"]));
    let hy2 = parse("hy2://user%3Apass@192.0.2.3?hostname=server.example.test&ech=0");
    assert_eq!(hy2["tls"]["server_name"], "server.example.test");
    assert_eq!(hy2["outbound"]["password"], "user:pass");
    let tuic = parse(&format!(
        "tuic://{ID}:pass@node.example.test?sni=example.test&udpRelayMode=native"
    ));
    assert_eq!(tuic["tls"]["alpn"], json!(["h3", "spdy/3.1"]));
    assert_eq!(tuic["outbound"]["heartbeat"], "10s");
    let json =
        json!({"v":2,"add":"node.example.test","id":ID,"net":"grpc","path":"vpn","tls":"tls"});
    let vmess = parse(&format!(
        "vmess://{}",
        URL_SAFE_NO_PAD.encode(json.to_string())
    ));
    assert_eq!(vmess["server_port"], 443);
    assert_eq!(vmess["tls"]["server_name"], "node.example.test");
    assert_eq!(vmess["outbound"]["authenticated_length"], true);
    assert_eq!(vmess["outbound"]["packet_encoding"], "xudp");
    let mut plain = cached_outbound();
    plain["packet_encoding"] = json!("");
    assert_eq!(parse(&plain.to_string())["outbound"]["packet_encoding"], "");
}

#[test]
fn malformed_options_and_unsupported_chains_are_not_silently_discarded() {
    for query in [
        "type=tcp&Type=tcp",
        "type=tcp&net=ws",
        "type=tcp&allow_insecure=1",
        "type=tcp&allowInsecure=1&allow_insecure=0",
        "type=grpc&servicename=first&service_name=second",
        "type=grpc&path=one&serviceName=two",
        "type=tcp&packetEncoding=xudp&packet_encoding=packetaddr",
        "type=tcp&domain_resolver=unexpected",
    ] {
        assert!(Payload::parse(&URL.replace("type=tcp", query)).is_err());
    }
    for url in [
        "hy2://pass@node.example.test?sni=one.test&hostname=two.test",
        "hy2://pass@node.example.test?allowinsecure=true",
        "trojan://synthetic@node.example.test?type=ws&path=ws%3Fed%3D1%26ed%3D2",
        "trojan://synthetic@node.example.test#name -> trojan://second@other.example.test",
        "trojan://synthetic@node.example.test:65536",
        "trojan://synthetic@node.example.test:not-a-port",
    ] {
        assert!(Payload::parse(url).is_err());
    }
    let rows = &mut converted()["outbounds"];
    rows[2]["transport"]["permit_without_stream"] = json!(true);
    rows[3]["transport"]["headers"]["Host"] = json!(["one.test", "two.test"]);
    rows[4]["transport"]["headers"]["Other"] = json!("value");
    rows[5]["udp_over_stream"] = json!(true);
    let payload = formats::document(&rows.to_string()).unwrap();
    assert_eq!(payload.metadata.skipped, Some(4));
    assert_eq!(payload.nodes.len(), 2);
    assert!(
        formats::document(&json!({"type":"unsupported","outbounds":[URL]}).to_string()).is_err()
    );
}

#[test]
fn comments_never_modify_strings_or_hide_duplicate_json_fields() {
    let doc = r#"// profile-title: Demo
        /* info */ { "outbounds": [
          {"type":"trojan","tag":"https://demo.test/*x*/","server":"node.example.test",
           "server_port":443,"password":"quoted\" //string /*literal*/", // comment
           "tls":{"enabled":true, /* security */ "insecure":false}}
        ]}"#;
    let payload = formats::document(doc).unwrap();
    assert_eq!(
        payload.nodes[0]["outbound"]["password"],
        "quoted\" //string /*literal*/"
    );
    assert_eq!(payload.metadata.title.as_deref(), Some("Demo"));
    assert_eq!(payload.raw.as_deref(), Some(doc));
    for invalid in [
        doc.replace(
            r#""insecure":false"#,
            r#""insecure":true,"\u0069nsecure":false"#,
        ),
        doc.replace("443", "4/**/43"),
        format!("{doc}/*"),
        format!("{doc}\n{URL}"),
    ] {
        assert!(formats::document(&invalid).is_err());
    }
}

#[test]
fn mixed_plain_and_base64_bodies_expand_offline_without_following_nested_urls() {
    let second = "hy2://test@192.0.2.5?sni=example.test#NL";
    let raw = format!("// profile-title: Unit VPN\n{URL}\n{second}");
    let encoded = STANDARD.encode(&raw);
    for text in [
        format!("{URL}\n{}", URL_SAFE_NO_PAD.encode(second)),
        format!("{}\n{}", STANDARD.encode(URL), STANDARD.encode(second)),
        format!("{}\r\n{}", &encoded[..40], &encoded[40..]),
        format!("// title\n{encoded}"),
        format!("{URL}\r{second}"),
        URL_SAFE_NO_PAD.encode(format!("{URL}\n{}", STANDARD.encode(second))),
    ] {
        let payload = Payload::parse(&text).unwrap();
        assert_eq!(payload.nodes.len(), 2);
        assert_eq!(payload.metadata.skipped, None);
        assert_eq!(payload.raw.as_deref(), Some(text.as_str()));
    }
    let source = format!("https://example.test/unused\n{URL}");
    for text in [source.clone(), STANDARD.encode(source)] {
        let p = Payload::parse(&text).unwrap();
        assert_eq!(p.kind, "config");
        assert!(p.link.is_none());
        assert_eq!(p.metadata.skipped, Some(1));
    }
    assert!(Payload::parse(&STANDARD.encode("https://example.test/unused")).is_err());
}

#[test]
fn http_metadata_wins_per_header_even_for_unlimited_quota() {
    let text = format!(
        "//profile-title: body\n//subscription-userinfo: upload=1; total=1000; expire=1800000000\n{URL}"
    );
    let mut body = Payload::parse(&STANDARD.encode(text)).unwrap();
    assert_eq!(body.metadata.total, Some(1000));
    let mut http = Metadata::default();
    http.header("Profile-title: Header VPN");
    http.header("Subscription-userinfo: download=4; total=0; expire=0");
    body.metadata.apply_headers(http);
    assert_eq!(body.metadata.title.as_deref(), Some("Header VPN"));
    assert_eq!(body.metadata.upload, None);
    assert_eq!(body.metadata.download, Some(4));
    assert_eq!(body.metadata.total, None);
    assert_eq!(body.metadata.expire, None);
    assert!(
        !serde_json::to_string(&body.describe("id".into()))
            .unwrap()
            .contains("has_usage")
    );
}

#[cfg(windows)]
#[test]
fn hiddify_unlimited_placeholders_are_not_real_quotas_or_expiry_dates() {
    let dir = temporary_dir();
    let file = dir.join("db.sqlite");
    sqlite::fixture(&file);
    sqlite::with_usage(&file);
    let row = sqlite::profiles(&file)
        .unwrap()
        .into_iter()
        .find(|r| r.id == "new")
        .unwrap();
    assert_eq!(row.metadata.upload, Some(0));
    assert_eq!(row.metadata.total, None);
    assert_eq!(row.metadata.expire, None);
    fs::remove_file(file).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn clash_aliases_and_bitrate_units_preserve_limits() {
    let body = YAML
        .replace(
            "network: ws",
            "network: ws\n    packet_encoding: packetaddr",
        )
        .replace(
            "password: synthetic,",
            "password: synthetic, up: 10 Mbps, down: 2 MBps,",
        );
    let p = formats::document(&body).unwrap();
    assert_eq!(p.nodes[0]["outbound"]["packet_encoding"], "packetaddr");
    assert_eq!(p.nodes[2]["outbound"]["up_mbps"], 10);
    assert_eq!(p.nodes[2]["outbound"]["down_mbps"], 16);
    let conflict = body
        .replace("network: ws", "network: ws\n    packet-encoding: xudp")
        .replace("2 MBps", "18446744073709551615 TBps");
    assert_eq!(formats::document(&conflict).unwrap().nodes.len(), 1);
}
