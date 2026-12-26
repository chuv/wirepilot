// Render a minimal, format-independent preview. A skipped row retains its place
// so the editor can explain why subsequent fallbacks need a manual review.
use super::{Client, Import, Result};
use quick_xml::{Reader, events::Event};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const INVALID: &str = "invalid_rules";
const MAX_ROWS: usize = 512;

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Row {
    Rule {
        apps: String,
        enabled: bool,
        tcp: bool,
        direct: bool,
    },
    Skipped {
        skip: &'static str,
        harmless: bool,
    },
}

fn skip(code: &'static str) -> Row {
    Row::Skipped {
        skip: code,
        harmless: matches!(code, "default" | "loopback"),
    }
}

fn selectors(apps: &str, enabled: bool, tcp: bool, direct: bool, xml: bool) -> Row {
    // Match the exact path/name subset handled by parseRules.ts. Never hand a
    // raw Applications value to JS, even when it contains mixed input.
    let mut paths = Vec::new();
    for token in apps.split(|c| c == ';' || (!xml && c == ',')) {
        let text = token.trim();
        if text.is_empty() {
            continue;
        }
        let path = text
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(text);
        let body = if let Some((drive, body)) = path.split_once(":\\") {
            if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() {
                return skip("wildcard");
            }
            body
        } else if path.contains('\\') {
            return skip("wildcard");
        } else {
            path
        };
        if paths.len() >= MAX_ROWS
            || path.encode_utf16().count() > 259
            || !body.to_ascii_lowercase().ends_with(".exe")
            || !body
                .chars()
                .all(|c| c.is_alphabetic() || c.is_ascii_digit() || " +()._\\-".contains(c))
            || body
                .split('\\')
                .any(|p| p.is_empty() || p.ends_with([' ', '.']))
        {
            return skip("wildcard");
        }
        paths.push(path)
    }
    if paths.is_empty() {
        return skip("wildcard");
    }
    Row::Rule {
        apps: paths.join(";"),
        enabled,
        tcp,
        direct,
    }
}

fn all(value: &str) -> bool {
    matches!(value.trim(), "" | "*")
}

fn bridge(file: &Value, row: &Value, export: bool) -> Row {
    let Some(fields) = row.as_object() else {
        return skip("invalid");
    };
    let allowed = if export {
        &[
            "processNames",
            "enabled",
            "targetHosts",
            "targetPorts",
            "protocol",
            "action",
        ][..]
    } else {
        &[
            "ProcessName",
            "IsEnabled",
            "TargetHosts",
            "TargetPorts",
            "Protocol",
            "Action",
            "TargetDomains",
            "LocalhostViaProxy",
            "ProxyConfigId",
        ][..]
    };
    if fields.keys().any(|k| !allowed.contains(&k.as_str())) {
        return skip("invalid");
    }
    let value = |idx: usize| row[allowed[idx]].as_str();
    let (Some(apps), Some(enabled)) = (value(0), row[allowed[1]].as_bool()) else {
        return skip("invalid");
    };
    if !value(2).is_some_and(all)
        || !value(3).is_some_and(all)
        || row
            .get("TargetDomains")
            .is_some_and(|v| !v.as_str().is_some_and(all))
    {
        return skip("target");
    }
    if row
        .get("LocalhostViaProxy")
        .or_else(|| file.get("LocalhostViaProxy"))
        .is_some_and(|v| v != false)
    {
        return skip("localhost");
    }
    let tcp = match value(4) {
        Some("TCP") => true,
        Some("BOTH") => false,
        _ => return skip("protocol"),
    };
    let direct = match value(5) {
        Some("DIRECT") => true,
        Some("PROXY") => false,
        _ => return skip("action"),
    };
    if !direct && (row.get("ProxyConfigId").is_some() || file.get("ProxyConfigs").is_some()) {
        let (Some(configs), Some(id)) = (
            file["ProxyConfigs"].as_array(),
            row["ProxyConfigId"].as_u64(),
        ) else {
            return skip("action");
        };
        if configs.len() > MAX_ROWS {
            return skip("action");
        }
        let mut matches = configs.iter().filter(|v| v["Id"].as_u64() == Some(id));
        if !matches
            .next()
            .and_then(|v| v["Type"].as_str())
            .is_some_and(|kind| {
                kind.eq_ignore_ascii_case("socks5") || kind.eq_ignore_ascii_case("http")
            })
            || matches.next().is_some()
        {
            return skip("action");
        }
    }
    selectors(apps, enabled, tcp, direct, false)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Text {
    #[serde(rename = "$text", default)]
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    #[serde(rename = "@type")]
    kind: String,
    #[serde(rename = "$text", default)]
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct PpxRule {
    #[serde(rename = "@enabled")]
    enabled: String,
    #[serde(default)]
    applications: Text,
    #[serde(default)]
    targets: Text,
    #[serde(default)]
    ports: Text,
    #[serde(rename = "Name")]
    _name: Option<Text>,
    action: Action,
}

fn proxifier_rule(xml: &str, last: bool) -> Row {
    let Ok(r) = quick_xml::de::from_str::<PpxRule>(xml) else {
        return skip("invalid");
    };
    let enabled = match r.enabled.as_str() {
        "true" => true,
        "false" => false,
        _ => return skip("invalid"),
    };
    let direct = match r.action.kind.as_str() {
        "Direct" if r.action.id.is_empty() => true,
        "Proxy" if !r.action.id.is_empty() && r.action.id.bytes().all(|b| b.is_ascii_digit()) => {
            false
        }
        _ => return skip("action"),
    };
    let apps = r.applications.text.trim();
    let targets = r.targets.text.trim();
    if !all(&r.ports.text) {
        return skip("target");
    }
    if apps.is_empty() {
        if all(targets) && last {
            return skip("default");
        }
        if direct
            && !targets.is_empty()
            && targets.to_ascii_lowercase().split(';').all(|s| {
                matches!(
                    s.trim(),
                    "localhost" | "127.0.0.1" | "::1" | "%computername%"
                )
            })
        {
            return skip("loopback");
        }
    }
    if !all(targets) {
        return skip("target");
    }
    selectors(apps, enabled, true, direct, true)
}

fn proxifier(text: &str) -> Result<Vec<Row>> {
    // Extract only immediate Rule children of the single Windows RuleList.
    // Unknown conditions reject that rule; nested data never becomes a rule.
    let mut reader = Reader::from_str(text);
    reader.config_mut().expand_empty_elements = true;
    let (mut depth, mut root, mut list, mut inside) = (0u32, false, false, false);
    let mut start = None;
    let mut rows = Vec::new();
    loop {
        let offset = reader.buffer_position() as usize;
        match reader.read_event().map_err(|_| INVALID)? {
            Event::Start(tag) => {
                if depth == 0 {
                    if root || tag.name().as_ref() != b"ProxifierProfile" {
                        return Err(INVALID);
                    }
                    root = true;
                    for attr in tag.attributes() {
                        let attr = attr.map_err(|_| INVALID)?;
                        if (attr.key.as_ref() == b"platform" && attr.value.as_ref() != b"Windows")
                            || attr.key.as_ref().starts_with(b"xmlns")
                        {
                            return Err(INVALID);
                        }
                    }
                } else if depth == 1 && tag.name().as_ref() == b"RuleList" {
                    if list || tag.attributes().next().is_some() {
                        return Err(INVALID);
                    }
                    list = true;
                    inside = true;
                } else if inside && depth == 2 {
                    if rows.len() >= MAX_ROWS {
                        return Err(INVALID);
                    }
                    start = (tag.name().as_ref() == b"Rule").then_some(offset);
                }
                depth += 1;
                if depth > 40 {
                    return Err(INVALID);
                }
            }
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or(INVALID)?;
                if inside && depth == 2 {
                    rows.push(
                        start
                            .take()
                            .map(|pos| &text[pos..reader.buffer_position() as usize]),
                    );
                } else if depth == 1 {
                    inside = false
                }
            }
            Event::DocType(_) | Event::PI(_) => return Err(INVALID),
            Event::Eof => break,
            _ => {}
        }
    }
    if depth != 0 || !list {
        return Err(INVALID);
    }
    let count = rows.len();
    Ok(rows
        .into_iter()
        .enumerate()
        .map(|(i, r)| {
            r.map_or_else(
                || skip("invalid"),
                |src| proxifier_rule(src, i + 1 == count),
            )
        })
        .collect())
}

pub(super) fn parse(client: Client, bytes: &[u8]) -> Result<Import> {
    let utf16;
    let text = if let Some(body) = bytes.strip_prefix(&[0xff, 0xfe]) {
        if !body.len().is_multiple_of(2) {
            return Err(INVALID);
        }
        let units: Vec<_> = body
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        utf16 = String::from_utf16(&units).map_err(|_| INVALID)?;
        utf16.as_str()
    } else {
        std::str::from_utf8(bytes)
            .map_err(|_| INVALID)?
            .trim_start_matches('\u{feff}')
    }
    .trim();
    let rows = match client {
        Client::ProxyBridge => {
            let value: Value = serde_json::from_str(text).map_err(|_| INVALID)?;
            let export = value.is_array();
            let rows = if export {
                value.as_array()
            } else {
                value["ProxyRules"].as_array()
            }
            .ok_or(INVALID)?;
            if rows.len() > MAX_ROWS {
                return Err(INVALID);
            }
            rows.iter().map(|r| bridge(&value, r, export)).collect()
        }
        Client::Proxifier => proxifier(text)?,
    };
    Ok(Import { client, rows })
}
