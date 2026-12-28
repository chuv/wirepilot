//! Share links are first converted to the limited sing-box dialect consumed
//! by formats::project. Never enable insecure TLS, remote includes or plugins.
use super::{INVALID, MAX_LINK, Result, UNSUPPORTED, formats, link_label};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(super) fn unescape(raw: &str) -> Result<String> {
    if raw.match_indices('%').any(|(i, _)| {
        !raw.as_bytes()
            .get(i + 1..i + 3)
            .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit))
    }) {
        return Err(INVALID);
    }
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| INVALID)
}

#[derive(Default)]
struct Params(BTreeMap<String, String>);

impl Params {
    // ray2sing's URL schema treats case and underscores as spelling variants.
    // Never let one spelling overwrite a conflicting connection constraint.
    fn insert(&mut self, key: &str, value: String) -> Result<()> {
        let key = key.to_ascii_lowercase().replace('_', "");
        if key.is_empty() || self.0.insert(key, value).is_some() {
            return Err(INVALID);
        }
        Ok(())
    }

    fn parse(raw: &str) -> Result<Self> {
        let mut p = Self::default();
        for (i, pair) in raw.split('&').enumerate().filter(|(_, v)| !v.is_empty()) {
            // A copied HTML link may use &amp; between parameters. Never
            // unescape credentials, values or a subscription URL as HTML.
            let pair = if i == 0 {
                pair
            } else {
                pair.strip_prefix("amp;").unwrap_or(pair)
            };
            let (key, value) = pair.split_once('=').ok_or(INVALID)?;
            p.insert(&unescape(key)?, unescape(value)?)?;
        }
        Ok(p)
    }
    fn take(&mut self, key: &str) -> String {
        self.0.remove(key).unwrap_or_default()
    }
    fn alias(&mut self, canonical: &str, alias: &str) -> Result<()> {
        if let Some(value) = self.0.remove(alias) {
            self.insert(canonical, value)?;
        }
        Ok(())
    }
    fn packet_encoding(&mut self) -> String {
        let encoding = self.take("packetencoding");
        if encoding.is_empty() {
            "xudp".into()
        } else {
            encoding
        }
    }
    fn optional(&mut self, key: &str, allowed: &[&str]) -> Result<()> {
        if let Some(v) = self.0.remove(key)
            && !allowed.contains(&v.as_str())
        {
            return Err(UNSUPPORTED);
        }
        Ok(())
    }
    fn tls(&mut self, out: &mut Value, default: &str) -> Result<()> {
        if self.0.get("tls").is_some_and(|v| v == "tls") {
            self.alias("security", "tls")?;
        }
        let security = self.0.remove("security").unwrap_or_else(|| default.into());
        if !matches!(security.as_str(), "tls" | "reality") {
            return Err(UNSUPPORTED);
        }
        self.optional("allowinsecure", &["0", "false"])?;
        self.optional("insecure", &["0", "false"])?;
        let mut tls = json!({"enabled":true});
        let sni = self.take("sni");
        if !sni.is_empty() {
            tls["server_name"] = json!(sni);
        }
        let alpn = self.take("alpn");
        if !alpn.is_empty() {
            tls["alpn"] = json!(alpn.split(',').map(str::trim).collect::<Vec<_>>());
        }
        let mut fp = self.take("fp");
        if security == "reality" {
            self.optional("spx", &["", "/"])
                .map_err(|_| formats::REALITY_OPTIONS)?;
            self.optional("pqv", &[""])
                .map_err(|_| formats::REALITY_OPTIONS)?;
            tls["reality"] =
                json!({"enabled":true,"public_key":self.take("pbk"),"short_id":self.take("sid")});
            if fp.is_empty() {
                fp = "chrome".into();
            }
        }
        if !fp.is_empty() {
            tls["utls"] = json!({"enabled":true,"fingerprint":fp});
        }
        out["tls"] = tls;
        Ok(())
    }

    fn web_path(&mut self) -> Result<String> {
        let mut path = self.take("path");
        if path.contains("://") || path.contains('\\') || path.chars().any(char::is_control) {
            return Err(INVALID);
        }
        if !path.is_empty() && !path.starts_with('/') {
            path.insert(0, '/');
        }
        Ok(path)
    }

    fn transport(&mut self, out: &mut Value) -> Result<()> {
        self.optional("headertype", &["", "none"])?;
        match self.take("type").as_str() {
            "" | "tcp" | "raw" => {
                self.optional("host", &[""])?;
                self.optional("path", &["", "/"])?;
            }
            "ws" => {
                let mut path = self.web_path()?;
                let mut ws = json!({"type":"ws"});
                if let Some((base, query)) = path.split_once('?') {
                    let mut remaining = Vec::new();
                    for part in query.split('&') {
                        if let Some(value) = part.strip_prefix("ed=") {
                            if ws.get("max_early_data").is_some() {
                                return Err(INVALID);
                            }
                            ws["max_early_data"] =
                                json!(value.parse::<u16>().map_err(|_| INVALID)?);
                            ws["early_data_header_name"] = json!("Sec-WebSocket-Protocol");
                        } else {
                            remaining.push(part);
                        }
                    }
                    if ws.get("max_early_data").is_some() {
                        path = if remaining.is_empty() {
                            base.into()
                        } else {
                            format!("{base}?{}", remaining.join("&"))
                        };
                    }
                }
                ws["path"] = json!(path);
                let host = self.take("host");
                if !host.is_empty() {
                    ws["headers"] = json!({"Host":host});
                }
                out["transport"] = ws;
            }
            "grpc" => {
                self.optional("mode", &["", "gun"])?;
                self.optional("authority", &[""])?;
                self.alias("servicename", "path")?;
                out["transport"] = json!({"type":"grpc","service_name":self.take("servicename"),
                    "idle_timeout":"15s","ping_timeout":"15s"});
            }
            "httpupgrade" => {
                out["transport"] =
                    json!({"type":"httpupgrade","path":self.web_path()?,"host":self.take("host")});
            }
            "xhttp" => {
                let mode = self.0.remove("mode").unwrap_or_else(|| "auto".into());
                out["transport"] = json!({"type":"xhttp","mode":mode,"path":self.web_path()?,"host":self.take("host")});
            }
            _ => return Err(UNSUPPORTED),
        }
        Ok(())
    }

    fn done(self, out: &mut Value) -> Result<()> {
        if !self.0.is_empty() {
            return Err(UNSUPPORTED);
        }
        // Apply share-link defaults only. Preserve an explicit ALPN and the
        // exact connection parameters of already converted JSON records.
        if out["tls"]["enabled"] == true && out["tls"].get("server_name").is_none() {
            // Preserve the complete HTTP Host, including an optional port.
            // Both the Host and the derived TLS name still have to pass
            // Profile::valid_provider. Never infer a name from an IP literal.
            if out["transport"]["type"] == "ws"
                && let Some(host) = out["transport"]["headers"]["Host"].as_str()
                && let Ok((name, _)) = endpoint(host)
                && name.parse::<std::net::IpAddr>().is_err()
            {
                out["tls"]["server_name"] = json!(name);
            } else if out["type"] == "vmess" {
                out["tls"]["server_name"] = out["server"].clone();
            }
        }
        if out["tls"]["enabled"] == true && out["tls"].get("alpn").is_none() {
            match out["transport"]["type"].as_str() {
                Some("ws" | "httpupgrade") => out["tls"]["alpn"] = json!(["http/1.1"]),
                Some("grpc") => out["tls"]["alpn"] = json!(["h2"]),
                _ if out["type"] == "tuic" => out["tls"]["alpn"] = json!(["h3", "spdy/3.1"]),
                _ => {}
            }
        }
        Ok(())
    }
}

fn vmess(encoded: &str) -> Result<(Value, String)> {
    let data = formats::decode(encoded).ok_or(INVALID)?;
    let v = formats::json_value(&data)?;
    let mut fields = Params::default();
    for (name, value) in v.as_object().ok_or(INVALID)? {
        let text = match value {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(v) => v.to_string(),
            _ => return Err(UNSUPPORTED),
        };
        fields.insert(name, text)?;
    }
    fields.optional("v", &["", "2"])?;
    let label = fields.take("ps");
    let port = fields
        .0
        .remove("port")
        .map(|s| s.parse::<u16>().map_err(|_| INVALID))
        .transpose()?
        .unwrap_or(443);
    let authenticated = match fields.0.remove("authenticatedlength").as_deref() {
        None | Some("true" | "1") => true,
        Some("false" | "0") => false,
        _ => return Err(INVALID),
    };
    fields.optional("globalpadding", &["false", "0"])?;
    let mut out = json!({
        "type":"vmess","uuid":fields.take("id"),"server":fields.take("add"),
        "server_port":port, "packet_encoding":fields.packet_encoding(),
        "authenticated_length":authenticated
    });
    let security = fields.take("scy");
    if !security.is_empty() {
        out["security"] = json!(security);
    }
    let aid = fields.take("aid");
    if !aid.is_empty() {
        out["alter_id"] = json!(aid.parse::<u16>().map_err(|_| INVALID)?);
    }
    let net = fields.take("net");
    let ty = fields.take("type");
    if net == "grpc" {
        if !matches!(ty.as_str(), "" | "none" | "gun") {
            return Err(UNSUPPORTED);
        }
        fields.optional("host", &[""])?;
    } else if !matches!(ty.as_str(), "" | "none") {
        return Err(UNSUPPORTED);
    }
    fields.0.insert("type".into(), net);
    fields.transport(&mut out)?;
    match fields.take("tls").as_str() {
        "tls" => fields.tls(&mut out, "tls")?,
        "" | "none" => {
            for key in ["sni", "alpn", "fp"] {
                fields.optional(key, &[""])?;
            }
        }
        _ => return Err(UNSUPPORTED),
    }
    fields.done(&mut out)?;
    Ok((formats::project(&out).ok_or(UNSUPPORTED)?, label))
}

/// Xray clients add base64-encoded implementation preferences. This exact
/// preset requires neither a different transport nor relaxed TLS. Keep the
/// original in the encrypted text and use sing-box's native QUIC handshake.
/// Reject unknown masks, overrides and certificate options as before.
fn quic_preferences(raw: &str) -> Result<()> {
    let decoded = formats::decode(raw).ok_or(INVALID)?;
    let options = formats::json_value(&decoded)?;
    let fingerprint = options["fingerprint"].as_str().ok_or(UNSUPPORTED)?;
    if matches!(fingerprint, "firefox" | "chrome" | "safari" | "random")
        && options
            == json!({"fingerprint":fingerprint,"finalmask":{"quicParams":{"debug":false,"congestion":"bbr"}}})
    {
        return Ok(());
    }
    Err(UNSUPPORTED)
}

fn split_link(link: &str) -> Result<(&str, &str)> {
    let body = link.split('#').next().unwrap_or_default();
    if link.len() > MAX_LINK
        || link.contains(" -> ")
        || link.chars().any(char::is_control)
        || body.chars().any(char::is_whitespace)
        || body.contains('\\')
    {
        return Err(INVALID);
    }
    body.split_once("://").ok_or(INVALID)
}

fn endpoint(raw: &str) -> Result<(String, Option<u16>)> {
    let endpoint = raw.strip_suffix('/').unwrap_or(raw);
    if endpoint.is_empty()
        || endpoint.contains(['/', '\\', '@', '#', '?', '%'])
        || endpoint.ends_with(':')
    {
        return Err(INVALID);
    }
    let addr = url::Url::parse(&format!("proxy://{endpoint}")).map_err(|_| INVALID)?;
    let host = match addr.host().ok_or(INVALID)? {
        url::Host::Ipv6(ip) => ip.to_string(),
        host => host.to_string(),
    };
    Ok((host, addr.port()))
}

// Restricted to the separate, explicitly authorized import path. Missing
// transport settings must never be treated as a request to disable TLS.
pub(super) fn plain_node(link: &str) -> Result<(Value, String)> {
    let link = link.trim();
    let (scheme, tail) = split_link(link)?;
    if !scheme.eq_ignore_ascii_case("vless") {
        return Err(UNSUPPORTED);
    }
    let (authority, query) = tail.split_once('?').ok_or(UNSUPPORTED)?;
    let (user, server) = authority.split_once('@').ok_or(INVALID)?;
    let (host, port) = endpoint(server)?;
    let mut params = Params::parse(query)?;
    params.optional("headertype", &["", "none"])?;
    params.optional("path", &[""])?;
    params.optional("host", &[""])?;
    if params.take("encryption") != "none"
        || params.take("security") != "none"
        || !matches!(params.take("type").as_str(), "tcp" | "raw")
        || !params.take("flow").is_empty()
        || !params.0.is_empty()
    {
        return Err(UNSUPPORTED);
    }
    let node = json!({
        "type":"vless_plain", "server":host,
        "server_port":port.ok_or(INVALID)?, "uuid":unescape(user)?
    });
    if !wirepilot::Profile::valid_provider(&node) {
        return Err(INVALID);
    }
    Ok((node, link_label(link)))
}

pub(super) fn node(link: &str) -> Result<(Value, String)> {
    let link = link.trim();
    let (scheme, tail) = split_link(link)?;
    let scheme = scheme.to_ascii_lowercase();
    let scheme = match scheme.as_str() {
        "svless" => "vless",
        "strojan" => "trojan",
        "svmess" => "vmess",
        "vless" | "vmess" | "trojan" | "tuic" | "hy2" | "hysteria2" | "ss" => scheme.as_str(),
        _ => return Err(UNSUPPORTED),
    };
    if scheme == "vmess" {
        let (node, name) = vmess(tail)?;
        return Ok((
            node,
            if name.is_empty() {
                link_label(link)
            } else {
                name
            },
        ));
    }
    let (authority, query) = tail.split_once('?').unwrap_or((tail, ""));
    let mut params = Params::parse(query)?;
    let legacy_ss;
    let (raw_user, server) = if scheme == "ss" && !authority.contains('@') {
        legacy_ss = formats::decode(authority).ok_or(INVALID)?;
        legacy_ss.rsplit_once('@').ok_or(INVALID)?
    } else {
        authority.split_once('@').ok_or(INVALID)?
    };
    let (host, port) = endpoint(server)?;
    // Hiddify defaults an omitted port to 443. A trailing colon, a
    // malformed port or zero is never interpreted as an omitted port.
    let port = port.unwrap_or(443);
    let user = if scheme == "ss" && !authority.contains('@') {
        raw_user.into()
    } else {
        unescape(raw_user)?
    };
    let mut out = json!({"type":scheme,"server":host,"server_port":port});
    match scheme {
        "vless" => {
            params.optional("encryption", &["none", ""])?;
            out["uuid"] = json!(user);
            out["flow"] = json!(params.take("flow"));
            out["packet_encoding"] = json!(params.packet_encoding());
            params.alias("type", "net")?;
            params.tls(&mut out, "")?;
            params.transport(&mut out)?;
        }
        "trojan" => {
            out["password"] = json!(user);
            params.alias("type", "net")?;
            params.tls(&mut out, "tls")?;
            params.transport(&mut out)?;
        }
        "hy2" | "hysteria2" => {
            if params.0.contains_key("mport") {
                return Err(formats::PORT_RANGE);
            }
            if let Some(extra) = params.0.remove("xray-extra-params") {
                quic_preferences(&extra)?;
            }
            out["type"] = json!("hysteria2");
            out["password"] = json!(user);
            params.alias("sni", "hostname")?;
            params.optional("ech", &["0"])?;
            params.tls(&mut out, "tls")?;
            if let Some(kind) = params.0.remove("obfs")
                && !matches!(kind.as_str(), "none" | "plain")
            {
                out["obfs"] = json!({"type":kind,"password":params.take("obfs-password")});
            }
            for (key, name) in [("up", "up_mbps"), ("down", "down_mbps")] {
                if let Some(value) = params.0.remove(key) {
                    out[name] = json!(super::clash::mbps(Value::String(value)).ok_or(INVALID)?);
                }
            }
        }
        "tuic" => {
            let (uuid, password) = user.split_once(':').ok_or(INVALID)?;
            out["uuid"] = json!(uuid);
            out["password"] = json!(password);
            out["heartbeat"] = json!("10s");
            for name in ["congestion_control", "udp_relay_mode"] {
                if let Some(v) = params.0.remove(&name.replace('_', "")) {
                    out[name] = json!(v);
                }
            }
            params.optional("disablesni", &["0", "false"])?;
            params.optional("zerortthandshake", &["0", "false"])?;
            params.optional("udpoverstream", &["0", "false"])?;
            params.optional("heartbeat", &["10s"])?;
            params.optional("ech", &["0"])?;
            params.tls(&mut out, "tls")?;
        }
        "ss" => {
            params.optional("outline", &["1"])?;
            let credentials = if user.contains(':') {
                user
            } else {
                formats::decode(&user).ok_or(INVALID)?
            };
            let (method, password) = credentials.split_once(':').ok_or(INVALID)?;
            out["type"] = json!("shadowsocks");
            out["method"] = json!(method);
            out["password"] = json!(password);
        }
        _ => return Err(UNSUPPORTED),
    }
    params.done(&mut out)?;
    Ok((formats::project(&out).ok_or(UNSUPPORTED)?, link_label(link)))
}
