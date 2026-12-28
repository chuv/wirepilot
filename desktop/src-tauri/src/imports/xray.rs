//! Single-peer Xray JSON. Preserve transport requirements or decline the
//! entire outbound. Routing, DNS, policy and the inbound side are never used.
use super::formats;
use serde_json::{Map, Value, json};

type Fields = Map<String, Value>;

fn one(value: Value) -> Option<Fields> {
    let [item] = value.as_array()?.as_slice() else {
        return None;
    };
    item.as_object().cloned()
}

fn settings(mut fields: Fields, kind: &str, out: &mut Value) -> Option<()> {
    let mut entry = if let Some(list) = fields.remove(if matches!(kind, "vless" | "vmess") {
        "vnext"
    } else {
        "servers"
    }) {
        if !fields.is_empty() {
            return None;
        }
        one(list)?
    } else {
        fields
    };
    out["server"] = entry.remove("address")?;
    out["server_port"] = entry.remove("port")?;
    if matches!(kind, "vless" | "vmess")
        && let Some(users) = entry.remove("users")
    {
        if !entry.is_empty() {
            return None;
        }
        entry = one(users)?;
    }
    if entry.remove("email").is_some_and(|s| !s.is_string())
        || entry.remove("level").is_some_and(|n| !n.is_u64())
    {
        return None;
    }
    match kind {
        "vless" => {
            out["uuid"] = entry.remove("id")?;
            // Marzban also emits the neutral VMess account defaults on VLESS.
            // Transport security is validated separately by stream().
            if entry.remove("encryption").is_some_and(|s| s != "none")
                || entry.remove("security").is_some_and(|s| s != "auto")
                || entry.remove("alterId").is_some_and(|n| n != 0)
            {
                return None;
            }
            if let Some(flow) = entry.remove("flow") {
                out["flow"] = flow;
            }
        }
        "vmess" => {
            out["uuid"] = entry.remove("id")?;
            if let Some(security) = entry.remove("security") {
                out["security"] = security;
            }
            if let Some(aid) = entry.remove("alterId") {
                out["alter_id"] = aid;
            }
        }
        "trojan" | "shadowsocks" => {
            out["password"] = entry.remove("password")?;
            if kind == "shadowsocks" {
                out["method"] = entry.remove("method")?;
            }
        }
        _ => return None,
    }
    entry.is_empty().then_some(())
}

fn tls(mut fields: Fields, reality: bool) -> Option<Value> {
    let mut tls = json!({"enabled":true});
    if fields.remove("allowInsecure").is_some_and(|v| v != false) {
        return None;
    }
    if let Some(sni) = fields.remove("serverName") {
        tls["server_name"] = sni;
    }
    if let Some(alpn) = fields.remove("alpn") {
        tls["alpn"] = alpn;
    }
    if let Some(fp) = fields.remove("fingerprint") {
        tls["utls"] = json!({"enabled":true,"fingerprint":fp});
    }
    if let Some(certs) = fields.remove("certificates") {
        let mut cert = one(certs)?;
        if reality || cert.remove("usage")? != "verify" {
            return None;
        }
        tls["certificate"] = cert.remove("certificate")?;
        if !cert.is_empty() {
            return None;
        }
    }
    if reality {
        if fields.remove("show").is_some_and(|v| v != false)
            || fields
                .remove("mldsa65Verify")
                .is_some_and(|v| !v.is_null() && v != "")
            || fields
                .remove("spiderX")
                .is_some_and(|v| v != "" && v != "/")
        {
            return None;
        }
        let key = fields
            .remove("publicKey")
            .or_else(|| fields.remove("password"))?;
        let short = fields.remove("shortId").unwrap_or(json!(""));
        tls["reality"] = json!({"enabled":true,"public_key":key,"short_id":short});
        if tls.get("utls").is_none() {
            tls["utls"] = json!({"enabled":true,"fingerprint":"chrome"});
        }
    }
    fields.is_empty().then_some(tls)
}

fn stream(mut fields: Fields, out: &mut Value) -> Option<()> {
    let security = fields.remove("security").unwrap_or(json!("none"));
    match security.as_str()? {
        "tls" | "reality" => {
            let reality = security == "reality";
            let options = fields
                .remove(if reality {
                    "realitySettings"
                } else {
                    "tlsSettings"
                })
                .unwrap_or(json!({}));
            out["tls"] = tls(options.as_object()?.clone(), reality)?;
        }
        "none" | "" => {}
        _ => return None,
    }
    let network = fields.remove("network").unwrap_or(json!("tcp"));
    let network = network.as_str()?;
    let mut options = fields
        .remove(&format!("{network}Settings"))
        .unwrap_or(json!({}));
    let options = options.as_object_mut()?;
    match network {
        "tcp" | "raw" => {
            if options
                .remove("header")
                .is_some_and(|v| v != json!({"type":"none"}))
            {
                return None;
            }
        }
        "grpc" => {
            if options.remove("multiMode").is_some_and(|v| v != false) {
                return None;
            }
            out["transport"] = json!({"type":"grpc","service_name":options.remove("serviceName").unwrap_or(json!(""))});
        }
        "ws" | "httpupgrade" | "xhttp" => {
            let mut transport = json!({"type":network});
            if network == "xhttp" {
                transport["mode"] = options.remove("mode").unwrap_or(json!("auto"));
            }
            if let Some(path) = options.remove("path") {
                transport["path"] = path;
            }
            if let Some(host) = options.remove("host") {
                if network == "ws" {
                    transport["headers"] = json!({"Host":host});
                } else {
                    transport["host"] = host;
                }
            } else if network == "ws"
                && let Some(headers) = options.remove("headers")
            {
                transport["headers"] = headers;
            }
            out["transport"] = transport;
        }
        _ => return None,
    }
    (fields.is_empty() && options.is_empty()).then_some(())
}

pub(super) fn project(row: &Value) -> Option<(Value, String)> {
    let mut fields = row.as_object()?.clone();
    let kind = fields.remove("protocol")?;
    let kind = kind.as_str()?;
    let tag = fields.remove("tag").unwrap_or(json!(""));
    let mut out = json!({"type":kind});
    settings(
        fields.remove("settings")?.as_object()?.clone(),
        kind,
        &mut out,
    )?;
    if let Some(s) = fields.remove("streamSettings") {
        stream(s.as_object()?.clone(), &mut out)?;
    }
    if let Some(mux) = fields.remove("mux")
        && mux["enabled"] != false
    {
        return None;
    }
    if !fields.is_empty() {
        return None;
    }
    Some((formats::project(&out)?, tag.as_str()?.to_owned()))
}
