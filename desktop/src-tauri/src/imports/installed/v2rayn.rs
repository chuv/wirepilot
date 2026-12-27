//! v2rayN 8.x stores SubItem and ProfileItem (ConfigVersion 4) separately.
//! Only enabled subscriptions own cached nodes. A manually added node may
//! have the same Subid but IsSub=false and must remain independent.
use super::super::{
    download, formats, labels,
    sqlite::{Database, Row},
};
use super::{FAILED, Payload, Result, Scan, interval_hours, local_path, source};
use serde_json::{Map, Value, json};
use std::path::Path;

pub(super) fn read(path: &Path) -> Result<Scan> {
    let mut scan = Scan::default();
    if !local_path(path) {
        return Err(FAILED);
    }
    if !path.try_exists().map_err(|_| FAILED)? {
        return Ok(scan);
    }
    let db = Database::read(path)?;
    let mut groups = Vec::<(String, Payload)>::new();
    let mut additional = Vec::new();
    let mut partial = false;
    db.rows(
        c"SELECT * FROM SubItem WHERE Enabled = 1 AND SubItemType = 2 LIMIT 129",
        |row| {
            let id = row.get("Id");
            if !(1..=128).contains(&id.len()) || groups.len() >= 128 {
                partial = true;
                return;
            }
            let mut payload = Payload {
                kind: "config".into(),
                ..Payload::default()
            };
            let url = row.get("Url").trim();
            if download::url(url).is_ok() {
                payload.kind = "subscription".into();
                payload.link = Some(url.into());
                payload.metadata.interval_hours = interval_hours(row.get("AutoUpdateInterval"));
            } else {
                partial = true;
            }
            // MoreUrl feeds share one cache with the primary URL, without
            // per-node provenance. Only offer that cache once and warn that
            // the remaining feeds need a separate explicit selection.
            payload.metadata.title = labels::title(row.get("Remarks"));
            partial |= !row.get("RequestHeaders").is_empty();
            let mut seen = std::collections::HashSet::from([url]);
            for (i, extra) in row.get("MoreUrl").split(',').map(str::trim).enumerate() {
                if extra.is_empty() || !seen.insert(extra) {
                    continue;
                }
                partial = true;
                if additional.len() == 128 {
                    break;
                }
                if download::url(extra).is_ok() {
                    additional.push((
                        format!("extra:{i}:{id}"),
                        Payload {
                            kind: "subscription".into(),
                            link: Some(extra.into()),
                            metadata: payload.metadata.clone(),
                            ..Payload::default()
                        },
                    ));
                }
            }
            groups.push((id.into(), payload));
        },
    )?;
    let subscriptions = groups.len();
    let mut count = 0;
    let profiles = db.rows(c"SELECT * FROM ProfileItem LIMIT 2049", |row| {
        count += 1;
        if count > 2048 {
            partial = true;
            return;
        }
        let remark = row.get("Remarks");
        let node = project(row);
        let payload = match row.get("IsSub") {
            "1" => {
                let Some((_, payload)) = groups[..subscriptions]
                    .iter_mut()
                    .find(|(id, _)| id == row.get("Subid"))
                else {
                    // Cache of a deleted or disabled subscription.
                    return;
                };
                payload
            }
            "0" => {
                let id = row.get("IndexId");
                if !(1..=128).contains(&id.len()) || groups.len() >= 128 || node.is_none() {
                    partial = true;
                    return;
                }
                let mut payload = Payload {
                    kind: "config".into(),
                    ..Payload::default()
                };
                payload.metadata.title = labels::title(remark);
                groups.push((format!("local:{id}"), payload));
                &mut groups.last_mut().unwrap().1
            }
            _ => {
                partial = true;
                return;
            }
        };
        if let Some(node) = node {
            payload.nodes.push(node);
            payload.tags.push(remark.into());
        } else {
            *payload.metadata.skipped.get_or_insert(0) += 1;
        }
    });
    if profiles.is_err() {
        // Never commit a partially read cache. A valid URL can be imported
        // independently of an unavailable or incompatible ProfileItem table.
        groups.truncate(subscriptions);
        for (_, group) in &mut groups {
            group.nodes.clear();
            group.tags.clear();
            group.metadata.skipped = None;
        }
        partial = true;
    }
    for (index, (id, payload)) in groups.into_iter().chain(additional).enumerate() {
        if payload.link.is_none() && payload.nodes.is_empty() {
            continue;
        }
        if scan.rows.len() == 128 {
            partial = true;
            break;
        }
        let id = if index < subscriptions {
            format!("sub:{id}")
        } else {
            id
        };
        scan.rows
            .push(source("v2rayN", &id, scan.rows.len() + 1, false, payload)?);
    }
    if partial {
        scan.warnings.push("v2rayn");
    }
    Ok(scan)
}

fn extra(raw: &str) -> Option<Map<String, Value>> {
    if raw.is_empty() {
        return Some(Map::new());
    }
    let Value::Object(mut map) = formats::json_value(raw).ok()? else {
        return None;
    };
    map.retain(|_, v| !v.is_null() && v != "");
    Some(map)
}

fn project(row: &Row) -> Option<Value> {
    if row.get("ConfigVersion") != "4"
        || !matches!(
            row.get("AllowInsecure").to_ascii_lowercase().as_str(),
            "" | "0" | "false"
        )
        || !matches!(row.get("SpiderX"), "" | "/")
        || [
            "Cert",
            "CertSha",
            "EchConfigList",
            "VerifyPeerCertByName",
            "Mldsa65Verify",
            "Finalmask",
        ]
        .iter()
        .any(|key| !row.get(key).is_empty())
    {
        return None;
    }
    let kind = match row.get("ConfigType") {
        "1" => "vmess",
        "3" => "shadowsocks",
        "5" => "vless",
        "6" => "trojan",
        "7" => "hysteria2",
        "8" => "tuic",
        _ => return None,
    };
    let mut out = json!({"type":kind, "server":row.get("Address"), "server_port":row.get("Port").parse::<u16>().ok()?});
    let mut proto = extra(row.get("ProtoExtra"))?;
    if proto.get("Uot") == Some(&Value::Bool(false)) {
        proto.remove("Uot");
    }
    if matches!(kind, "vmess" | "vless") {
        out["uuid"] = json!(row.get("Password"));
    } else {
        out["password"] = json!(row.get("Password"));
    }
    match kind {
        "vmess" => {
            if let Some(security) = proto.remove("VmessSecurity") {
                out["security"] = security;
            }
            if let Some(aid) = proto.remove("AlterId") {
                out["alter_id"] = json!(aid.as_u64().or_else(|| aid.as_str()?.parse().ok())?);
            }
        }
        "shadowsocks" => out["method"] = proto.remove("SsMethod")?,
        "vless" => {
            if proto.remove("VlessEncryption").is_some_and(|v| v != "none") {
                return None;
            }
            if let Some(flow) = proto.remove("Flow") {
                out["flow"] = flow;
            }
        }
        "hysteria2" => {
            if let Some(password) = proto.remove("SalamanderPass") {
                out["obfs"] = json!({"type":"salamander", "password":password});
            }
            for (key, name) in [("UpMbps", "up_mbps"), ("DownMbps", "down_mbps")] {
                if let Some(value) = proto.remove(key) {
                    out[name] = value;
                }
            }
        }
        "tuic" => {
            out["uuid"] = json!(row.get("Username"));
            if let Some(cc) = proto.remove("CongestionControl") {
                out["congestion_control"] = cc;
            }
        }
        _ => {}
    }
    if !proto.is_empty() {
        return None;
    }
    match row.get("StreamSecurity") {
        "" | "none" => {
            if ["Sni", "Fingerprint", "Alpn", "PublicKey", "ShortId"]
                .iter()
                .any(|k| !row.get(k).is_empty())
            {
                return None;
            }
        }
        security @ ("tls" | "reality") => {
            let mut tls = json!({"enabled":true, "server_name":row.get("Sni")});
            if !row.get("Alpn").is_empty() {
                tls["alpn"] = json!(
                    row.get("Alpn")
                        .split(',')
                        .map(str::trim)
                        .collect::<Vec<_>>()
                );
            }
            let mut fp = row.get("Fingerprint");
            if security == "reality" {
                tls["reality"] = json!({"enabled":true, "public_key":row.get("PublicKey"), "short_id":row.get("ShortId")});
                if fp.is_empty() {
                    fp = "chrome";
                }
            } else if !row.get("PublicKey").is_empty() || !row.get("ShortId").is_empty() {
                return None;
            }
            if !fp.is_empty() {
                tls["utls"] = json!({"enabled":true, "fingerprint":fp});
            }
            out["tls"] = tls;
        }
        _ => return None,
    }
    let mut transport = extra(row.get("TransportExtra"))?;
    if transport
        .remove("RawHeaderType")
        .is_some_and(|v| v != "none")
    {
        return None;
    }
    match row.get("Network") {
        "" | "tcp" | "raw" => {}
        network @ ("ws" | "httpupgrade" | "xhttp") => {
            let mut web = json!({"type":network});
            if network == "xhttp" {
                web["mode"] = transport.remove("XhttpMode").unwrap_or(json!("auto"));
            }
            if let Some(path) = transport.remove("Path") {
                web["path"] = path;
            }
            if let Some(host) = transport.remove("Host") {
                if network == "ws" {
                    web["headers"] = json!({"Host":host});
                } else {
                    web["host"] = host;
                }
            }
            out["transport"] = web;
        }
        "grpc" => {
            if transport.remove("GrpcMode").is_some_and(|v| v != "gun") {
                return None;
            }
            out["transport"] = json!({"type":"grpc", "service_name":transport.remove("GrpcServiceName").unwrap_or(json!(""))});
        }
        _ => return None,
    }
    if !transport.is_empty() {
        return None;
    }
    formats::project(&out)
}
