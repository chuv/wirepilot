//! Only typed connection options cross the provider → supervisor boundary.
//! Never accept raw outbounds, arbitrary dialers, files or proxy headers.
use super::{INVALID, dns_name, valid_key, valid_server};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Node {
    server: String,
    server_port: u16,
    #[serde(default)]
    network: String,
    outbound: Method,
    tls: Option<Tls>,
    transport: Option<Transport>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Method {
    Vless {
        uuid: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        flow: String,
        #[serde(default = "xudp")]
        packet_encoding: String,
    },
    Vmess {
        uuid: String,
        #[serde(default = "auto")]
        security: String,
        #[serde(default)]
        alter_id: u16,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        authenticated_length: bool,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        packet_encoding: String,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
    Hysteria2 {
        password: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs: Option<Obfs>,
        #[serde(skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
    },
    Tuic {
        uuid: String,
        password: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        congestion_control: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        udp_relay_mode: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        heartbeat: Option<String>,
    },
}

fn xudp() -> String {
    "xudp".into()
}
fn auto() -> String {
    "auto".into()
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Obfs {
    #[serde(rename = "type")]
    kind: String,
    password: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Tls {
    enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    server_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    alpn: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    utls: Option<Utls>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reality: Option<Reality>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Utls {
    enabled: bool,
    #[serde(default = "super::chrome")]
    fingerprint: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reality {
    enabled: bool,
    public_key: String,
    #[serde(default)]
    short_id: String,
}

// A single inline trust anchor for this outbound only. Never accept a path,
// a client key or a bundle here. The engine parses and validates the X.509
// certificate when constructing its private TLS client.
fn inline_certificate(pem: &str) -> bool {
    if pem.len() > 4096 {
        return false;
    }
    let mut lines = pem.trim().lines();
    let label = Some("CERTIFICATE-----");
    if lines
        .next()
        .and_then(|line| line.strip_prefix("-----BEGIN "))
        != label
        || lines
            .next_back()
            .and_then(|line| line.strip_prefix("-----END "))
            != label
    {
        return false;
    }
    STANDARD.decode(lines.collect::<String>()).is_ok_and(|der| {
        matches!(&der[..], [0x30, 0x82, hi, lo, 0x30, ..]
            if *hi != 0 && u16::from_be_bytes([*hi, *lo]) as usize == der.len() - 4)
    })
}

impl Tls {
    fn valid(&self, quic: bool, tuic: bool) -> bool {
        self.enabled
            && self
                .certificate
                .as_ref()
                .is_none_or(|pem| self.reality.is_none() && inline_certificate(pem))
            && (self.server_name.is_empty() || valid_server(&self.server_name))
            && self.alpn.len() <= 8
            && ((tuic && self.alpn == ["h3", "spdy/3.1"])
                || self
                    .alpn
                    .iter()
                    .all(|v| matches!(v.as_str(), "h2" | "h3" | "http/1.1")))
            && self.utls.as_ref().is_none_or(|u| {
                !quic
                    && u.enabled
                    && matches!(
                        u.fingerprint.as_str(),
                        "chrome" | "firefox" | "safari" | "ios" | "edge" | "android"
                    )
            })
            && self.reality.as_ref().is_none_or(|r| {
                self.utls.is_some()
                    && dns_name(&self.server_name)
                    && r.enabled
                    && valid_key(&r.public_key)
                    && r.short_id.len() <= 16
                    && r.short_id.len().is_multiple_of(2)
                    && r.short_id.bytes().all(|b| b.is_ascii_hexdigit())
            })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Host {
    #[serde(rename = "Host", alias = "host")]
    host: String,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Transport {
    Ws {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        headers: Option<Host>,
        #[serde(skip_serializing_if = "Option::is_none")]
        max_early_data: Option<u16>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        early_data_header_name: String,
    },
    Grpc {
        #[serde(default)]
        service_name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        idle_timeout: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ping_timeout: Option<String>,
    },
    HttpUpgrade {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        path: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        host: String,
    },
    Xhttp {
        mode: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        path: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        host: String,
    },
}

fn valid_path(path: &str) -> bool {
    path.is_empty()
        || (path.starts_with('/')
            && path.len() <= 2048
            && path.bytes().all(|b| b.is_ascii_graphic()))
}
fn host_header(host: &str) -> bool {
    if valid_server(host) {
        return true;
    }
    host.rsplit_once(':')
        .is_some_and(|(host, port)| valid_server(host) && port.parse::<u16>().is_ok_and(|p| p != 0))
}
impl Transport {
    fn valid(&self) -> bool {
        match self {
            Self::Ws {
                path,
                headers,
                max_early_data,
                early_data_header_name,
            } => {
                valid_path(path)
                    && headers.as_ref().is_none_or(|h| host_header(&h.host))
                    && max_early_data.is_none_or(|n| n <= 16384)
                    && matches!(
                        early_data_header_name.as_str(),
                        "" | "Sec-WebSocket-Protocol"
                    )
            }
            Self::Grpc {
                service_name,
                idle_timeout,
                ping_timeout,
            } => {
                [idle_timeout, ping_timeout]
                    .iter()
                    .all(|t| matches!(t.as_deref(), None | Some("15s")))
                    && service_name.len() <= 512
                    && service_name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.~/".contains(&b))
            }
            Self::HttpUpgrade { path, host } => {
                valid_path(path) && (host.is_empty() || host_header(host))
            }
            Self::Xhttp { mode, path, host } => {
                matches!(
                    mode.as_str(),
                    "auto" | "packet-up" | "stream-up" | "stream-one"
                ) && valid_path(path)
                    && (host.is_empty() || host_header(host))
            }
        }
    }
}

fn id(s: &str) -> bool {
    s.len() == 36 && Uuid::parse_str(s).is_ok_and(|id| !id.is_nil())
}
fn secret(s: &str) -> bool {
    (1..=1024).contains(&s.len()) && !s.chars().any(char::is_control)
}
fn ss(method: &str, password: &str) -> bool {
    let len = match method {
        "aes-128-gcm"
        | "aes-192-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "xchacha20-ietf-poly1305" => return true,
        "2022-blake3-aes-128-gcm" => 16,
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => 32,
        _ => return false,
    };
    password
        .split(':')
        .all(|key| STANDARD.decode(key).is_ok_and(|k| k.len() == len))
}
impl Node {
    fn valid(&self) -> bool {
        let quic = matches!(
            self.outbound,
            Method::Hysteria2 { .. } | Method::Tuic { .. }
        );
        let tls = self.tls.is_some();
        let reality = self.tls.as_ref().is_some_and(|t| t.reality.is_some());
        if !valid_server(&self.server)
            || self.server_port == 0
            || !matches!(self.network.as_str(), "" | "tcp")
            || self
                .tls
                .as_ref()
                .is_some_and(|t| !t.valid(quic, matches!(self.outbound, Method::Tuic { .. })))
            || self.transport.as_ref().is_some_and(|t| {
                quic || !t.valid()
                    || (reality && !matches!(t, Transport::Grpc { .. }))
                    || (matches!(t, Transport::Xhttp { .. })
                        && !matches!(self.outbound, Method::Vless { .. }))
            })
        {
            return false;
        }
        match &self.outbound {
            Method::Vless {
                uuid,
                flow,
                packet_encoding,
            } => {
                tls && id(uuid)
                    && (flow.is_empty() || (flow == "xtls-rprx-vision" && self.transport.is_none()))
                    && matches!(packet_encoding.as_str(), "" | "xudp" | "packetaddr")
            }
            Method::Vmess {
                uuid,
                security,
                alter_id,
                packet_encoding,
                ..
            } => {
                !reality
                    && id(uuid)
                    && *alter_id <= 1024
                    && matches!(
                        security.as_str(),
                        "auto" | "aes-128-gcm" | "chacha20-poly1305"
                    )
                    && matches!(packet_encoding.as_str(), "" | "xudp" | "packetaddr")
            }
            Method::Trojan { password } => tls && !reality && secret(password),
            Method::Shadowsocks { method, password } => {
                !tls && self.transport.is_none() && secret(password) && ss(method, password)
            }
            Method::Hysteria2 {
                password,
                obfs,
                up_mbps,
                down_mbps,
            } => {
                tls && secret(password)
                    && obfs
                        .as_ref()
                        .is_none_or(|o| o.kind == "salamander" && secret(&o.password))
                    && [up_mbps, down_mbps]
                        .into_iter()
                        .all(|v| v.is_none_or(|n| n <= 1_000_000))
            }
            Method::Tuic {
                uuid,
                password,
                congestion_control,
                udp_relay_mode,
                heartbeat,
            } => {
                tls && id(uuid)
                    && matches!(heartbeat.as_deref(), None | Some("10s"))
                    && secret(password)
                    && matches!(
                        congestion_control.as_str(),
                        "" | "bbr" | "cubic" | "new_reno"
                    )
                    && matches!(udp_relay_mode.as_str(), "" | "native" | "quic")
            }
        }
    }

    pub(super) fn render(&self) -> Result<Value, &'static str> {
        if !self.valid() {
            return Err(INVALID);
        }
        let mut out = serde_json::to_value(&self.outbound).map_err(|_| INVALID)?;
        out["server"] = json!(self.server);
        out["server_port"] = json!(self.server_port);
        out["tag"] = json!("profile");
        if !self.network.is_empty() || !cfg!(feature = "desktop") {
            out["network"] = json!("tcp");
        }
        if let Some(tls) = &self.tls {
            out["tls"] = json!(tls);
        }
        if let Some(transport) = &self.transport {
            out["transport"] = json!(transport);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;

    fn sample() -> Value {
        json!({
            "type":"node","server":"192.0.2.3","server_port":8443,
            "outbound":{"type":"trojan","password":"synthetic"},
            "tls":{"enabled":true,"server_name":"example.test","alpn":["http/1.1"]},
            "transport":{"type":"ws","path":"/ws","headers":{"Host":"cdn.example.test"}}
        })
    }

    fn render(value: Value) -> Value {
        let profile: Profile = serde_json::from_value(value).unwrap();
        let config: Value = serde_json::from_slice(&profile.config(2317).unwrap()).unwrap();
        assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(config["inbounds"][0]["set_system_proxy"], false);
        assert_eq!(config["outbounds"].as_array().unwrap().len(), 1);
        config["outbounds"][0].clone()
    }

    #[test]
    fn typed_hiddify_options_roundtrip_only_on_their_protocols() {
        let id = Uuid::from_u128(42).to_string();
        let mut node = sample();
        node["outbound"] =
            json!({"type":"vmess","uuid":id,"authenticated_length":true,"packet_encoding":"xudp"});
        node["transport"] =
            json!({"type":"grpc","service_name":"vpn","idle_timeout":"15s","ping_timeout":"15s"});
        let out = render(node.clone());
        assert_eq!(out["authenticated_length"], true);
        assert_eq!(out["transport"], node["transport"]);
        for field in ["idle_timeout", "ping_timeout"] {
            let mut bad = node.clone();
            bad["transport"][field] = json!("1ms");
            assert!(!Profile::valid_provider(&bad));
        }
        node.as_object_mut().unwrap().remove("transport");
        node["tls"]["alpn"] = json!(["h3", "spdy/3.1"]);
        assert!(!Profile::valid_provider(&node));
        node["outbound"] =
            json!({"type":"tuic","uuid":id,"password":"synthetic","heartbeat":"10s"});
        let out = render(node.clone());
        assert_eq!(out["heartbeat"], "10s");
        assert_eq!(out["tls"]["alpn"], node["tls"]["alpn"]);
        node["outbound"]["heartbeat"] = json!("1ms");
        assert!(!Profile::valid_provider(&node));
    }

    #[test]
    fn desktop_only_udp_and_explicit_tcp_limit() {
        let mut node = sample();
        let out = render(node.clone());
        assert_eq!(out["type"], "trojan");
        assert_eq!(out["tag"], "profile");
        assert_eq!(out["tls"], node["tls"]);
        assert_eq!(out["transport"], node["transport"]);
        if cfg!(feature = "desktop") {
            assert!(out.get("network").is_none());
        } else {
            assert_eq!(out["network"], "tcp");
        }
        node["network"] = json!("tcp");
        assert_eq!(render(node)["network"], "tcp");
    }

    #[test]
    fn supervisor_rejects_untrusted_nested_fields_even_without_desktop_import() {
        for field in ["route", "detour", "inbounds", "rtc_peer"] {
            let mut input = sample();
            input[field] = json!("unexpected");
            assert!(!Profile::valid_provider(&input));
        }
        for (group, key, value) in [
            ("outbound", "type", json!("direct")),
            ("outbound", "bind_interface", json!("private")),
            ("tls", "enabled", json!(false)),
            ("tls", "insecure", json!(true)),
            ("tls", "certificate_path", json!("local.pem")),
            ("transport", "path", json!("/ws\r\nX-Test: value")),
            (
                "transport",
                "headers",
                json!({"Host":"example.test","Cookie":"private"}),
            ),
        ] {
            let mut input = sample();
            input[group][key] = value;
            assert!(!Profile::valid_provider(&input));
        }
    }
}
