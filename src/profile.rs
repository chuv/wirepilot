use std::net::IpAddr;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, de::Error};
use serde_json::{Value, json};
use uuid::Uuid;

mod node;
mod wireguard;

const INVALID: &str = "invalid_profile";

// Neither the input nor serde's diagnostic (which can quote it) belongs in logs.
#[derive(Deserialize)]
#[serde(transparent)]
pub struct Profile(#[serde(deserialize_with = "read_protocol")] Protocol);

fn read_protocol<'de, D: Deserializer<'de>>(input: D) -> Result<Protocol, D::Error> {
    Protocol::deserialize(input).map_err(|_| D::Error::custom(INVALID))
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Protocol {
    Node(Box<node::Node>),
    Wireguard(Box<wireguard::Tunnel>),
    // Missing TLS settings on a protected profile must never select this variant.
    #[serde(rename = "vless_plain")]
    VlessPlain {
        server: String,
        server_port: u16,
        uuid: String,
    },
    Vless {
        server: String,
        server_port: u16,
        uuid: String,
        server_name: String,
        public_key: String,
        short_id: String,
        #[serde(default = "chrome")]
        fingerprint: String,
        #[serde(default)]
        flow: String,
    },
}

fn chrome() -> String {
    "chrome".into()
}

// Accept ASCII DNS names (including punycode), not URLs, host:port or numeric
// aliases for IPv4 addresses. Do not resolve provider names during validation.
fn dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.rsplit_once('.').is_some_and(|(_, last)| {
            last.starts_with(|c: char| c.is_ascii_alphabetic())
                && !last.eq_ignore_ascii_case("localhost")
        })
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn valid_server(server: &str) -> bool {
    match server.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(ip) => !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(),
        Err(_) => dns_name(server),
    }
}

fn valid_key(key: &str) -> bool {
    let mut bytes = [0; 32];
    key.len() == 43 && URL_SAFE_NO_PAD.decode_slice(key, &mut bytes) == Ok(32) && bytes != [0; 32]
}

fn vless(server: &str, port: u16, uuid: &str) -> Result<Value, &'static str> {
    if !valid_server(server)
        || port == 0
        || uuid.len() != 36
        || !Uuid::parse_str(uuid).is_ok_and(|id| !id.is_nil())
    {
        return Err(INVALID);
    }
    let mut out = json!({
        "type": "vless", "tag": "profile",
        "server": server, "server_port": port, "uuid": uuid,
        "packet_encoding": "xudp"
    });
    if !cfg!(feature = "desktop") {
        out["network"] = json!("tcp");
    }
    Ok(out)
}

impl Profile {
    /// Validate the persisted provider schemas at the same boundary as
    /// the supervisor. Test and diagnostic profiles are never imports.
    pub fn valid_provider(value: &Value) -> bool {
        // An AWG profile can carry several inline format strings. Bound it
        // below the manager's 32 KiB JSON line, including the command itself.
        let limit = match value["type"].as_str() {
            Some("wireguard") => 30 * 1024,
            Some("vless" | "vless_plain" | "node") => 7168,
            _ => return false,
        };
        value.is_object()
            && value.get("rtc_peer").is_none()
            && serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() < limit)
            && serde_json::from_value::<Self>(value.clone())
                .is_ok_and(|profile| profile.config(12334).is_ok())
    }

    fn rules(&self) -> Vec<Value> {
        let mut rules = Vec::new();
        // These guards apply to the destination as presented by the client.
        // A public-looking domain can still resolve to an internal address.
        rules.extend([
            json!({"ip_is_private": true, "action": "reject"}),
            json!({"domain_suffix": ["localhost", "local", "home.arpa"], "action": "reject"}),
        ]);
        #[cfg(feature = "desktop")]
        rules.extend([
            json!({"port":[53, 137, 138, 5353, 5355, 34010, 34011], "action":"reject"}),
            json!({"network":"udp", "action":"route","outbound":"profile"}),
        ]);
        rules.extend([
            json!({"network": "tcp", "action": "route", "outbound": "profile"}),
            json!({"action": "reject"}),
        ]);
        rules
    }

    pub fn config(&self, port: u16) -> Result<Vec<u8>, &'static str> {
        self.render(port, false)
    }

    #[cfg(feature = "desktop")]
    pub fn config_with_provider_dns(&self, port: u16) -> Result<Vec<u8>, &'static str> {
        self.render(port, true)
    }

    fn render(&self, port: u16, _provider_dns: bool) -> Result<Vec<u8>, &'static str> {
        if port < 1024 {
            return Err("invalid_port");
        }
        let outbound = match &self.0 {
            Protocol::Node(node) => node.render()?,
            Protocol::Wireguard(tunnel) => tunnel.render()?,
            Protocol::VlessPlain {
                server,
                server_port,
                uuid,
            } => vless(server, *server_port, uuid)?,
            Protocol::Vless {
                server,
                server_port,
                uuid,
                server_name,
                public_key,
                short_id,
                fingerprint,
                flow,
            } => {
                if !dns_name(server_name)
                    || !valid_key(public_key)
                    || short_id.len() > 16
                    || !short_id.len().is_multiple_of(2)
                    || !short_id.bytes().all(|c| c.is_ascii_hexdigit())
                    || !matches!(
                        fingerprint.as_str(),
                        "chrome" | "firefox" | "safari" | "ios" | "edge" | "android"
                    )
                    || !matches!(flow.as_str(), "" | "xtls-rprx-vision")
                {
                    return Err(INVALID);
                }
                let mut out = vless(server, *server_port, uuid)?;
                if !flow.is_empty() {
                    out["flow"] = json!(flow);
                }
                out["tls"] = json!({
                    "enabled": true, "server_name": server_name,
                    "utls": { "enabled": true, "fingerprint": fingerprint },
                    "reality": { "enabled": true, "public_key": public_key, "short_id": short_id }
                });
                out
            }
        };
        // Desktop workers send errors only to private, drained pipes. No
        // output path is configurable by the provider or the request.
        let log = if cfg!(feature = "desktop") {
            json!({"level":"error","timestamp":false})
        } else {
            json!({"disabled":true})
        };
        // Build every top-level section locally. Never merge provider JSON.
        let config = json!({
            "log": log,
            "inbounds": [{
                "type": "mixed", "listen": "127.0.0.1", "listen_port": port,
                "set_system_proxy": false
            }],
            "outbounds": [outbound],
            "route": { "rules": self.rules() }
        });
        #[cfg(feature = "desktop")]
        let config = Self::desktop_dns(config, _provider_dns)?;
        serde_json::to_vec(&config).map_err(|_| INVALID)
    }

    #[cfg(feature = "desktop")]
    fn desktop_dns(mut config: Value, provider_dns: bool) -> Result<Value, &'static str> {
        // Only resolve the provider itself. Application DNS on TCP/UDP 53
        // is rejected by the same port guard, without a DNS listener.
        config["route"]["default_domain_resolver"] = json!("system");
        config["dns"] = json!({
            "servers":[{"tag":"system","type":"local"}],
            "final":"system"
        });
        let server = config["outbounds"][0]["server"].as_str().ok_or(INVALID)?;
        if server.parse::<IpAddr>().is_ok() {
            return Ok(config);
        }
        if provider_dns {
            let name = server.to_ascii_lowercase();
            if [
                "local",
                "lan",
                "localhost",
                "internal",
                "home.arpa",
                "corp",
                "localdomain",
            ]
            .iter()
            .any(|zone| name == *zone || name.ends_with(&format!(".{zone}")))
            {
                return Err(INVALID);
            }
            // Only the exit's own transport hostname can use this resolver.
            // It must be reachable before a tunnel exists.
            config["dns"]["servers"]
                .as_array_mut()
                .ok_or(INVALID)?
                .push(json!({
                    "tag":"provider","type":"https","server":"1.1.1.1","server_port":443,
                    "path":"/dns-query","tls":{"enabled":true,"server_name":"cloudflare-dns.com"}
                }));
        }
        // The fork sets the 2.2 s timeout on its internal DNS client.
        config["outbounds"][0]["domain_resolver"] =
            json!({"server":if provider_dns {"provider"} else {"system"}});
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        json!({
            "type": "vless", "server": "192.0.2.1", "server_port": 443,
            "uuid": Uuid::from_u128(42).to_string(), "server_name": "example.test",
            "public_key": URL_SAFE_NO_PAD.encode([1; 32]), "short_id": ""
        })
    }

    fn plain_vless() -> Value {
        json!({
            "type": "vless_plain", "server": "192.0.2.1", "server_port": 8443,
            "uuid": Uuid::from_u128(42).to_string()
        })
    }

    #[cfg(feature = "desktop")]
    fn typed_reality() -> Value {
        let source = sample();
        json!({
            "type":"node","server":source["server"],"server_port":443,
            "outbound":{"type":"vless","uuid":source["uuid"],"packet_encoding":"xudp"},
            "tls":{"enabled":true,"server_name":"example.test","alpn":["h2"],
                "utls":{"enabled":true,"fingerprint":"chrome"},
                "reality":{"enabled":true,"public_key":source["public_key"],"short_id":"aa"}},
            "transport":{"type":"grpc","service_name":"test"},
            "network":"tcp"
        })
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn desktop_keeps_reality_with_both_resolvers() {
        let mut vision = sample();
        vision["flow"] = json!("xtls-rprx-vision");
        for mut input in [sample(), vision, typed_reality()] {
            for server in ["192.0.2.1", "node.example.test"] {
                input["server"] = json!(server);
                let p: Profile = serde_json::from_value(input.clone()).unwrap();
                for secure in [false, true] {
                    let config: Value =
                        serde_json::from_slice(&p.render(12334, secure).unwrap()).unwrap();
                    let out = &config["outbounds"][0];
                    assert_eq!(out["tls"]["reality"]["enabled"], true);
                    assert_eq!(out["packet_encoding"], "xudp");
                    if server == "node.example.test" {
                        assert_eq!(
                            out["domain_resolver"],
                            json!({"server":if secure {"provider"} else {"system"}})
                        );
                    } else {
                        assert!(out.get("domain_resolver").is_none());
                    }
                }
            }
        }
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn single_engine_accepts_other_methods_and_rejects_profile_overrides() {
        let mut input = typed_reality();
        input["tls"].as_object_mut().unwrap().remove("reality");
        for method in [
            input["outbound"].clone(),
            json!({"type":"trojan","password":"test"}),
        ] {
            input["outbound"] = method;
            let p: Profile = serde_json::from_value(input.clone()).unwrap();
            assert!(p.config(12334).is_ok());
        }
        let mut local = sample();
        local["server"] = json!("server.internal");
        let p: Profile = serde_json::from_value(local).unwrap();
        assert_eq!(p.config_with_provider_dns(12334), Err(INVALID));
        for mut input in [typed_reality(), sample()] {
            input["compat"] = json!(true);
            assert!(!Profile::valid_provider(&input));
        }
    }

    fn render(input: Value, port: u16) -> Result<Value, &'static str> {
        let profile: Profile = serde_json::from_value(input).map_err(|_| INVALID)?;
        Ok(serde_json::from_slice(&profile.config(port)?).unwrap())
    }

    #[test]
    fn desktop_only_accepts_valid_provider_profiles() {
        assert!(crate::validate_vless(sample()));
        for protocol in ["peer", "fixture"] {
            assert!(!crate::validate_vless(json!({
                "type":protocol, "server_port":18181, "uuid":sample()["uuid"]
            })));
        }
        let mut bad = sample();
        bad["flow"] = json!("invalid");
        assert!(!crate::validate_vless(bad));
    }

    #[test]
    fn explicit_plain_vless_renders_only_the_requested_endpoint() {
        let input = plain_vless();
        assert!(Profile::valid_provider(&input));
        assert!(!crate::validate_vless(input.clone()));
        let mut expected = json!({
            "type":"vless", "tag":"profile", "server":input["server"],
            "server_port":8443, "uuid":input["uuid"], "packet_encoding":"xudp"
        });
        if !cfg!(feature = "desktop") {
            expected["network"] = json!("tcp");
        }
        let config = render(input, 12334).unwrap();
        assert_eq!(config["outbounds"], json!([expected]));
    }

    #[test]
    fn plain_vless_rejects_overrides_and_never_rescues_incomplete_tls_profiles() {
        let reject = |input: Value| {
            assert!(!Profile::valid_provider(&input));
            assert_eq!(render(input, 12334), Err(INVALID));
        };
        for (field, value) in [
            ("type", json!("vless")),
            ("server", json!("127.0.0.1")),
            ("server", json!("node..test")),
            ("server_port", json!(0)),
            ("server_port", json!(65536)),
            ("uuid", json!(Uuid::nil().to_string())),
            ("uuid", json!("invalid")),
            ("tls", json!({"enabled":true})),
            ("flow", json!("xtls-rprx-vision")),
            ("transport", json!({"type":"ws"})),
            ("detour", json!("direct")),
        ] {
            let mut input = plain_vless();
            input[field] = value;
            reject(input);
        }
        let mut node = json!({
            "type":"node", "server":"192.0.2.1", "server_port":443,
            "outbound":{"type":"vless","uuid":plain_vless()["uuid"]}
        });
        reject(node.clone());
        node["tls"] = json!({"enabled":false});
        reject(node);
    }

    #[test]
    fn mixed_loopback_to_one_tcp_exit() {
        let config = render(sample(), 12334).unwrap();
        #[cfg(not(feature = "desktop"))]
        assert_eq!(config["log"], json!({ "disabled": true }));
        #[cfg(feature = "desktop")]
        assert_eq!(config["log"], json!({"level":"error","timestamp":false}));
        assert_eq!(
            config["inbounds"],
            json!([{
                "type": "mixed", "listen": "127.0.0.1", "listen_port": 12334, "set_system_proxy": false
            }])
        );
        assert_eq!(config["outbounds"].as_array().unwrap().len(), 1);
        let out = &config["outbounds"][0];
        assert_eq!(out["type"], "vless");
        #[cfg(not(feature = "desktop"))]
        assert_eq!(out["network"], "tcp");
        #[cfg(feature = "desktop")]
        assert!(out.get("network").is_none());
        assert_eq!(out["packet_encoding"], "xudp");
        assert!(out.get("flow").is_none());
        assert_eq!(out["tls"]["enabled"], true);
        assert_eq!(out["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(out["tls"]["reality"]["enabled"], true);
        #[cfg(feature = "desktop")]
        {
            let rules = &config["route"]["rules"];
            assert_eq!(rules[0]["ip_is_private"], true);
            assert_eq!(rules[0]["action"], "reject");
            assert_eq!(
                rules[2],
                json!({"port":[53,137,138,5353,5355,34010,34011],"action":"reject"})
            );
            assert_eq!(
                rules[3],
                json!({"network":"udp","action":"route","outbound":"profile"})
            );
            assert_eq!(rules[4]["network"], "tcp");
            assert_eq!(rules[5]["action"], "reject");
        }
        #[cfg(not(feature = "desktop"))]
        assert_eq!(
            config["route"]["rules"],
            json!([
                { "ip_is_private": true, "action": "reject" },
                { "domain_suffix": ["localhost", "local", "home.arpa"], "action": "reject" },
                { "network": "tcp", "action": "route", "outbound": out["tag"] },
                { "action": "reject" }
            ])
        );
    }

    #[test]
    fn desktop_only_resolves_the_provider_without_intercepting_application_dns() {
        let mut input = sample();
        input["server"] = json!("node.example.test");
        let config = render(input, 12334).unwrap();
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(config["outbounds"].as_array().unwrap().len(), 1);
        assert!(
            !config["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["action"] == "hijack-dns")
        );
        if cfg!(feature = "desktop") {
            assert_eq!(config["route"]["default_domain_resolver"], "system");
            assert_eq!(
                config["dns"],
                json!({"servers":[{"type":"local","tag":"system"}],"final":"system"})
            );
        } else {
            assert!(config.get("dns").is_none());
            assert!(config["route"].get("default_domain_resolver").is_none());
        }
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn provider_dns_is_only_for_the_tunnel_hostname() {
        let mut input = sample();
        let secure = |value: &Value| {
            let p = serde_json::from_value::<Profile>(value.clone()).unwrap();
            p.config_with_provider_dns(12334)
                .map(|config| serde_json::from_slice::<Value>(&config).unwrap())
        };
        assert_eq!(secure(&input), render(input.clone(), 12334));
        input["server"] = json!("node.example.test");
        let regular = render(input.clone(), 12334).unwrap();
        let remote = secure(&input).unwrap();
        assert_eq!(
            remote["outbounds"][0]["domain_resolver"],
            json!({"server":"provider"})
        );
        assert_eq!(
            regular["outbounds"][0]["domain_resolver"]["server"],
            "system"
        );
        assert_eq!(
            remote["outbounds"][0]["tls"],
            regular["outbounds"][0]["tls"]
        );
        assert_eq!(remote["route"], regular["route"]);
        assert_eq!(remote["dns"]["final"], "system");
        assert!(remote["dns"].get("rules").is_none());
        assert_eq!(remote["dns"]["servers"].as_array().unwrap().len(), 2);
        let resolver = &remote["dns"]["servers"][1];
        assert_eq!(resolver["tag"], "provider");
        assert_eq!(resolver["type"], "https");
        assert_eq!(resolver["tls"]["enabled"], true);
        assert!(resolver.get("detour").is_none());
        input["server"] = json!("internal.CORP");
        assert_eq!(secure(&input), Err(INVALID));
        input["secure_dns"] = json!(true);
        assert!(!Profile::valid_provider(&input));
    }

    #[cfg(all(
        feature = "desktop",
        any(windows, all(target_os = "macos", target_arch = "aarch64"))
    ))]
    #[test]
    #[ignore = "Offline schema check only, requires the pinned desktop fork in artifacts/ or WIREPILOT_CORE"]
    fn pinned_desktop_dns_schema() {
        use sha2::{Digest, Sha256};
        #[cfg(windows)]
        use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        #[cfg(windows)]
        let (path, expected) = (
            std::path::PathBuf::from("artifacts/core-windows-amd64/sing-box.exe"),
            include_str!("../desktop/core/windows-amd64.sha256"),
        );
        #[cfg(target_os = "macos")]
        let (path, expected) = (
            std::path::PathBuf::from("artifacts/core-darwin-arm64/sing-box"),
            include_str!("../desktop/core/darwin-arm64.sha256"),
        );
        let path = std::env::var_os("WIREPILOT_CORE")
            .map(std::path::PathBuf::from)
            .unwrap_or(path);
        let mut options = std::fs::OpenOptions::new();
        #[cfg(windows)]
        options.share_mode(1);
        let mut file = options.read(true).open(&path).unwrap();
        let mut digest = Sha256::new();
        std::io::copy(&mut file, &mut digest).unwrap();
        assert_eq!(format!("{:x}", digest.finalize()), expected.trim());
        let check = |config: &[u8]| {
            let mut command = Command::new(&path);
            #[cfg(windows)]
            command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
            let mut child = command
                .arg("check")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(config).unwrap();
            child.wait().unwrap().success()
        };
        assert!(!check(b"{}"));
        let id = Uuid::from_u128(42).to_string();
        let mut inputs = vec![
            sample(),
            plain_vless(),
            typed_reality(),
            wireguard::fixture(false),
            wireguard::fixture(true),
        ];
        for outbound in [
            json!({"type":"vmess","uuid":id}),
            json!({"type":"trojan","password":"synthetic"}),
            json!({"type":"shadowsocks","method":"aes-128-gcm","password":"synthetic"}),
            json!({"type":"hysteria2","password":"synthetic"}),
            json!({"type":"tuic","uuid":id,"password":"synthetic"}),
        ] {
            let mut node = json!({"type":"node","server_port":443,"outbound":outbound});
            if outbound["type"] != "shadowsocks" {
                node["tls"] = json!({"enabled":true,"server_name":"example.test"});
            }
            inputs.push(node);
        }
        for (index, mut input) in inputs.into_iter().enumerate() {
            for (server, secure) in [
                ("192.0.2.1", false),
                ("node.example.test", false),
                ("node.example.test", true),
            ] {
                input["server"] = json!(server);
                let profile: Profile = serde_json::from_value(input.clone()).unwrap();
                let config = profile.render(12334, secure).unwrap();
                assert!(
                    check(&config),
                    "fixture {index}, server {server}, secure {secure}"
                );
            }
        }
        drop(file);
    }

    #[test]
    fn vision_and_optional_flow() {
        let mut input = sample();
        input["server"] = json!("node.example.test");
        input["short_id"] = json!("abcdef0123456789");
        input["flow"] = json!("xtls-rprx-vision");
        input["fingerprint"] = json!("firefox");
        let out = &render(input.clone(), 12335).unwrap()["outbounds"][0];
        assert_eq!(out["flow"], input["flow"]);
        assert_eq!(out["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(out["tls"]["reality"]["short_id"], input["short_id"]);
        input["flow"] = json!("");
        assert_eq!(
            render(input, 12335).unwrap()["outbounds"][0].get("flow"),
            None
        );
    }

    #[test]
    fn remote_and_local_port_numbers_can_match() {
        let mut input = sample();
        input["server_port"] = json!(8443);
        assert!(render(input, 8443).is_ok());
    }

    #[test]
    fn rejects_malformed_or_unsupported_options() {
        for (field, value) in [
            ("type", json!("direct")),
            ("inbounds", json!([])),
            ("detour", json!("direct")),
            ("tls", json!({"insecure": true})),
            ("server_port", json!(0)),
            ("server_port", json!(65536)),
            ("server_name", json!("example.test:443")),
            ("uuid", json!("unknown")),
            ("uuid", json!(Uuid::nil().to_string())),
            ("public_key", json!(URL_SAFE_NO_PAD.encode([0; 32]))),
            ("public_key", json!("!".repeat(43))),
            ("short_id", json!("123")),
            ("short_id", json!("gg")),
            ("short_id", json!("aa".repeat(9))),
            ("fingerprint", json!("unknown")),
            ("flow", json!("unknown")),
            ("flow", json!(null)),
        ] {
            let mut input = sample();
            input[field] = value;
            assert_eq!(render(input, 12334), Err(INVALID), "{field}");
        }
        for port in [0, 80, 1023] {
            assert_eq!(render(sample(), port), Err("invalid_port"));
        }
    }

    #[test]
    fn no_local_or_malformed_endpoints() {
        for server in [
            "127.0.0.1",
            "127.1",
            "127.3.2.1",
            "0.0.0.0",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "localhost",
            "a.LOCALHOST",
            "localhost.",
            "https://node.test",
            "node.test:443",
            "user@node.test",
            "node..test",
            "-node.test",
            "node.test\n",
            "999.1.1.1",
        ] {
            assert!(!valid_server(server), "{server}");
        }
        assert!(valid_server("2001:db8::1"));
    }

    #[test]
    fn schema_errors_hide_supplied_data() {
        let error = serde_json::from_str::<Profile>(r#"{"type":"secret"}"#)
            .err()
            .unwrap();
        assert!(!error.to_string().contains("secret"));
    }

    #[test]
    fn rejects_peer_profiles() {
        let input = json!({"type":"peer", "uuid":sample()["uuid"]});
        assert_eq!(render(input, 12334), Err(INVALID));
    }

    #[test]
    fn rejects_peer_profiles_regardless_of_port() {
        let mut input = json!({"type":"peer", "uuid":sample()["uuid"], "server_port":18182});
        assert_eq!(render(input.clone(), 12335), Err(INVALID));
        for port in [0, 443, 18080, 18180, 18183, 65535] {
            input["server_port"] = json!(port);
            assert_eq!(render(input.clone(), 12335), Err(INVALID));
        }
        input["server_port"] = json!(18182);
        input["server"] = json!("192.0.2.21");
        assert_eq!(render(input, 12335), Err(INVALID));
    }

    #[test]
    fn rejects_diagnostic_udp_target() {
        let mut input = sample();
        input["rtc_peer"] = json!("192.0.2.9");
        // A provider cannot opt itself into the diagnostic via import.
        assert!(!crate::validate_vless(input.clone()));
        assert_eq!(render(input, 12334), Err(INVALID));
    }

    #[test]
    fn rejects_fixture_profiles() {
        let input = json!({"type":"fixture", "server_port":18181, "uuid":sample()["uuid"]});
        assert_eq!(render(input, 12334), Err(INVALID));
    }
}
