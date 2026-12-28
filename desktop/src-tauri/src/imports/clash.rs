//! Parse bounded YAML events without resolving aliases or instantiating
//! tags. Only the top-level proxies array can describe usable connections.
use super::{INVALID, Result, formats};
use saphyr_parser::{Event, Parser};
use serde_json::{Map, Value, json};

fn item<'a>(
    event: Event<'a>,
    next: &mut impl FnMut() -> Result<Event<'a>>,
    depth: usize,
) -> Result<Value> {
    if depth > 24 {
        return Err(INVALID);
    }
    match event {
        Event::Scalar(s, _, 0, None) => Ok(Value::String(s.into_owned())),
        Event::MappingStart(0, None) => {
            let mut fields = Map::new();
            loop {
                let key = match next()? {
                    Event::MappingEnd => break,
                    Event::Scalar(s, _, 0, None) if !s.is_empty() && s != "<<" => s.into_owned(),
                    _ => return Err(INVALID),
                };
                if fields
                    .insert(key, item(next()?, next, depth + 1)?)
                    .is_some()
                {
                    return Err(INVALID);
                }
            }
            Ok(Value::Object(fields))
        }
        Event::SequenceStart(0, None) => {
            let mut rows = Vec::new();
            loop {
                let event = next()?;
                if matches!(event, Event::SequenceEnd) {
                    break;
                }
                rows.push(item(event, next, depth + 1)?);
            }
            Ok(Value::Array(rows))
        }
        _ => Err(INVALID),
    }
}

pub(super) fn yaml(text: &str) -> Result<Value> {
    let mut events = Parser::new_from_str(text).take(100_000);
    let mut next = || {
        events
            .next()
            .and_then(|v| v.ok())
            .map(|e| e.0)
            .ok_or(INVALID)
    };
    if !matches!(next()?, Event::StreamStart) || !matches!(next()?, Event::DocumentStart(_)) {
        return Err(INVALID);
    }
    let root = item(next()?, &mut next, 0)?;
    if !matches!(next()?, Event::DocumentEnd) || !matches!(next()?, Event::StreamEnd) {
        return Err(INVALID);
    }
    Ok(root)
}

pub(super) fn parse(text: &str) -> Result<Value> {
    let mut root = yaml(text)?;
    let fields = root.as_object_mut().ok_or(INVALID)?;
    fields.retain(|key, _| matches!(key.as_str(), "proxies" | "proxy-providers" | "proxy-groups"));
    Ok(root)
}

type Fields = Map<String, Value>;

fn flag(fields: &mut Fields, key: &str, fallback: bool) -> Option<bool> {
    match fields.remove(key) {
        None => Some(fallback),
        Some(Value::Bool(b)) => Some(b),
        Some(Value::String(s)) => s.to_ascii_lowercase().parse().ok(),
        _ => None,
    }
}
fn number(v: Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.parse().ok())
}

// Clash's Hysteria2 permits SI rates as well as a raw Mbps count.
// Retain the distinction between bits and bytes, and reject overflow.
pub(super) fn mbps(value: Value) -> Option<u64> {
    let Some(text) = value.as_str() else {
        return value.as_u64();
    };
    if let Ok(n) = text.parse::<u64>() {
        return Some(n);
    }
    let split = text.find(|c: char| !c.is_ascii_digit())?;
    let amount = text[..split].parse::<u64>().ok()?;
    let suffix = text[split..].trim_start();
    let (prefix, factor) = match suffix.strip_suffix("Bps") {
        Some(prefix) => (prefix, 8),
        None => (suffix.strip_suffix("bps")?, 1),
    };
    let bits = amount.checked_mul(factor)?;
    let rate = match prefix {
        "K" => bits / 1_000,
        "M" => bits,
        "G" => bits.checked_mul(1_000)?,
        "T" => bits.checked_mul(1_000_000)?,
        _ => return None,
    };
    Some(rate.max(1))
}

fn transport(fields: &mut Fields) -> Option<Option<Value>> {
    let network = fields.remove("network").unwrap_or(json!("tcp"));
    let value = match network.as_str()? {
        "tcp" | "raw" => return Some(None),
        "ws" => {
            let mut options = fields.remove("ws-opts").unwrap_or(json!({}));
            let options = options.as_object_mut()?;
            let mut ws = json!({"type":"ws"});
            for key in ["path", "headers"] {
                if let Some(value) = options.remove(key) {
                    ws[key] = value;
                }
            }
            if let Some(value) = options.remove("max-early-data") {
                ws["max_early_data"] = json!(number(value)?);
            }
            if let Some(value) = options.remove("early-data-header-name") {
                ws["early_data_header_name"] = value;
            }
            if !options.is_empty() {
                return None;
            }
            ws
        }
        "grpc" => {
            let mut options = fields.remove("grpc-opts")?;
            let options = options.as_object_mut()?;
            let name = options.remove("grpc-service-name")?;
            if !options.is_empty() {
                return None;
            }
            json!({"type":"grpc","service_name":name})
        }
        _ => return None,
    };
    Some(Some(value))
}

fn tls(fields: &mut Fields) -> Option<Value> {
    let mut tls = json!({"enabled":true});
    if flag(fields, "skip-cert-verify", false)? || flag(fields, "disable-sni", false)? {
        return None;
    }
    if let Some(sni) = fields.remove("servername").or_else(|| fields.remove("sni")) {
        tls["server_name"] = sni;
    }
    if let Some(alpn) = fields.remove("alpn") {
        tls["alpn"] = alpn;
    }
    if let Some(fp) = fields.remove("client-fingerprint") {
        tls["utls"] = json!({"enabled":true,"fingerprint":fp});
    }
    if let Some(mut reality) = fields.remove("reality-opts") {
        let opts = reality.as_object_mut()?;
        let key = opts.remove("public-key")?;
        let short = opts.remove("short-id").unwrap_or(json!(""));
        if !opts.is_empty() {
            return None;
        }
        tls["reality"] = json!({"enabled":true,"public_key":key,"short_id":short});
        if tls.get("utls").is_none() {
            tls["utls"] = json!({"enabled":true,"fingerprint":"chrome"});
        }
    }
    Some(tls)
}

fn wireguard(fields: &mut Fields, out: &mut Value) -> Option<()> {
    out["peer_public_key"] = fields.remove("public-key")?;
    out["private_key"] = fields.remove("private-key")?;
    if let Some(psk) = fields.remove("pre-shared-key") {
        out["pre_shared_key"] = psk;
    }
    let mut addrs = Vec::new();
    for (key, bits) in [("ip", 32), ("ipv6", 128)] {
        if let Some(v) = fields.remove(key) {
            let text = v.as_str()?;
            let address = text.split('/').next()?.parse::<std::net::IpAddr>().ok()?;
            if address.is_ipv4() != (bits == 32) {
                return None;
            }
            addrs.push(if text.contains('/') {
                text.to_owned()
            } else {
                format!("{text}/{bits}")
            });
        }
    }
    out["local_address"] = json!(addrs);
    for (src, dst) in [
        ("mtu", "mtu"),
        ("persistent-keepalive", "persistent_keepalive_interval"),
    ] {
        if let Some(v) = fields.remove(src) {
            out[dst] = json!(number(v)?);
        }
    }
    for (src, dst) in [
        ("dns", "dns"),
        ("allowed-ips", "allowed_ips"),
        ("amnezia-wg-option", "amnezia"),
    ] {
        if let Some(v) = fields.remove(src) {
            out[dst] = v;
        }
    }
    if !flag(fields, "remote-dns-resolve", true)? {
        return None;
    }
    Some(())
}

pub(super) fn project(row: &Value) -> Option<(Value, String)> {
    let mut fields = row.as_object()?.clone();
    let name = fields.remove("name")?.as_str()?.to_owned();
    let kind = fields.remove("type")?;
    let kind = kind.as_str()?;
    let mut out = json!({"type":kind,"server":fields.remove("server")?,"server_port":number(fields.remove("port")?)?});
    if !flag(&mut fields, "udp", true)? {
        out["network"] = json!("tcp");
    }
    if flag(
        &mut fields,
        "tls",
        matches!(kind, "trojan" | "hysteria2" | "tuic"),
    )? {
        out["tls"] = tls(&mut fields)?;
    }
    if matches!(kind, "vless" | "vmess" | "trojan")
        && let Some(value) = transport(&mut fields)?
    {
        out["transport"] = value;
    }
    if matches!(kind, "vless" | "vmess" | "tuic") {
        out["uuid"] = fields.remove("uuid")?;
    }
    if matches!(kind, "vless" | "vmess")
        && let Some(value) = fields
            .remove("packet-encoding")
            .or_else(|| fields.remove("packet_encoding"))
    {
        out["packet_encoding"] = value;
    }
    if matches!(kind, "trojan" | "hysteria2" | "tuic" | "ss") {
        out["password"] = fields.remove("password")?;
    }
    match kind {
        "wireguard" => wireguard(&mut fields, &mut out)?,
        "vless" => {
            if let Some(flow) = fields.remove("flow") {
                out["flow"] = flow;
            }
            if fields
                .remove("encryption")
                .is_some_and(|v| v != "none" && v != "")
            {
                return None;
            }
        }
        "vmess" => {
            if let Some(aid) = fields
                .remove("alterId")
                .or_else(|| fields.remove("alter-id"))
            {
                out["alter_id"] = json!(number(aid)?);
            }
            if let Some(cipher) = fields.remove("cipher") {
                out["security"] = cipher;
            }
        }
        "trojan" => {}
        "ss" => {
            out["type"] = json!("shadowsocks");
            out["method"] = fields.remove("cipher")?;
        }
        "hysteria2" => {
            if let Some(kind) = fields.remove("obfs") {
                out["obfs"] = json!({"type":kind,"password":fields.remove("obfs-password")?});
            }
            for (key, name) in [("up", "up_mbps"), ("down", "down_mbps")] {
                if let Some(value) = fields.remove(key) {
                    out[name] = json!(mbps(value)?);
                }
            }
        }
        "tuic" => {
            for (key, name) in [
                ("udp-relay-mode", "udp_relay_mode"),
                ("congestion-controller", "congestion_control"),
            ] {
                if let Some(value) = fields.remove(key) {
                    out[name] = value;
                }
            }
        }
        _ => return None,
    }
    if !fields.is_empty() {
        return None;
    }
    Some((formats::project(&out)?, name))
}
