//! V2rayU 4.x (V2raySubscription.swift and V2rayServer.swift). Only the
//! two UserDefaults lists are authoritative. Never instantiate archived classes.
use super::{MAX_DOCUMENT, Payload, Result, Source, download, formats, installed, labels, share};
use plist::{
    Dictionary, Value,
    stream::{Event, Reader},
};
use std::{collections::HashSet, io::Cursor, path::Path};

const PREFS: &str = "Library/Preferences/net.yanue.V2rayU.plist";
const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_PROFILES: usize = 128;

pub(super) fn read(home: &Path) -> Result<Vec<(Source, Payload)>> {
    let Some(bytes) = installed::file(&home.join(PREFS), MAX_FILE)? else {
        return Ok(Vec::new());
    };
    let prefs = decode(&bytes).ok_or(installed::FAILED)?;
    scan(prefs.as_dictionary().ok_or(installed::FAILED)?)
}

// Binary property lists may refer to a single large object repeatedly.
// Bound the expanded stream as well as the bytes read from disk.
fn decode(bytes: &[u8]) -> Option<Value> {
    let mut budget = 3 * bytes.len() + 4096;
    let mut depth = 0usize;
    let stream = Reader::new(Cursor::new(bytes))
        .take(65536)
        .take_while(|item| {
            let cost = match item {
                Ok(Event::StartArray(n) | Event::StartDictionary(n)) => {
                    if n.is_some_and(|len| len > 16384) {
                        return false;
                    }
                    depth += 1;
                    1
                }
                Ok(Event::EndCollection) => {
                    depth = depth.saturating_sub(1);
                    1
                }
                Ok(Event::Data(v)) => v.len(),
                Ok(Event::String(s)) => s.len(),
                _ => 1,
            };
            if cost > budget || depth > 16 {
                return false;
            }
            budget -= cost;
            true
        });
    Value::from_events(stream).ok()
}

struct Record {
    remark: String,
    url: String,
    json: String,
    subscription: String,
}

fn record(bytes: &[u8], key: &str, class: &str) -> Option<Record> {
    if bytes.len() > MAX_DOCUMENT {
        return None;
    }
    let archive = decode(bytes)?;
    let archive = archive.as_dictionary()?;
    if archive.get("$archiver")?.as_string()? != "NSKeyedArchiver" {
        return None;
    }
    let objects = archive.get("$objects")?.as_array()?;
    let resolve = |uid: &Value| {
        let index = usize::try_from(uid.as_uid()?.get()).ok()?;
        objects.get(index).filter(|_| index != 0)
    };
    let root = resolve(archive.get("$top")?.as_dictionary()?.get("root")?)?.as_dictionary()?;
    let ty = resolve(root.get("$class")?)?
        .as_dictionary()?
        .get("$classname")?
        .as_string()?;
    let field = |name| resolve(root.get(name)?)?.as_string();
    if ty.rsplit('.').next()? != class
        || field("Name")? != key
        || !root.get("IsValid")?.as_boolean()?
    {
        return None;
    }
    Some(Record {
        remark: field("Remark")
            .filter(|s| s.len() <= 512)
            .unwrap_or_default()
            .into(),
        url: field("Url").unwrap_or_default().into(),
        json: field("Json").unwrap_or_default().into(),
        subscription: if root.contains_key("Subscribe") {
            field("Subscribe")?.into()
        } else {
            String::new()
        },
    })
}

fn list<'a>(
    prefs: &'a Dictionary,
    name: &str,
    prefix: &str,
    class: &str,
    limit: usize,
) -> impl Iterator<Item = (&'a str, Record)> {
    let mut seen = HashSet::new();
    prefs
        .get(name)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(limit)
        .filter_map(Value::as_string)
        .filter(move |key| key.len() <= 128 && key.starts_with(prefix) && seen.insert(*key))
        .filter_map(move |key| Some((key, record(prefs.get(key)?.as_data()?, key, class)?)))
}

fn cached_node(item: &Record) -> Option<(serde_json::Value, String)> {
    // The local editor can change Json without changing Url. Only project
    // one compatible outbound. Never carry the client's DNS or route settings.
    if item.json.trim_start().starts_with('{')
        && let Ok(mut parsed) = formats::document(&item.json)
        && parsed.nodes.len() == 1
        && parsed.metadata.skipped.is_none()
    {
        return Some((parsed.nodes.pop()?, parsed.tags.pop()?));
    }
    share::node(&item.url).ok()
}

fn config() -> Payload {
    Payload {
        kind: "config".into(),
        ..Payload::default()
    }
}

fn scan(prefs: &Dictionary) -> Result<Vec<(Source, Payload)>> {
    let mut groups = Vec::new();
    for (name, item) in list(
        prefs,
        "v2raySubList",
        "subscribe.",
        "V2raySubItem",
        MAX_PROFILES,
    ) {
        let mut payload = config();
        let url = item.url.trim();
        if download::url(url).is_ok() {
            payload.kind = "subscription".into();
            payload.link = Some(url.into());
        }
        payload.metadata.title = labels::title(&item.remark);
        groups.push((name, false, payload));
    }

    let subscription_count = groups.len();
    let current = prefs
        .get("v2rayCurrentServerName")
        .and_then(Value::as_string);
    for (name, item) in list(prefs, "v2rayServerList", "config.", "V2rayItem", 2048) {
        let active = current == Some(name);
        let node = cached_node(&item);
        let row = if item.subscription.is_empty() {
            if groups.len() >= MAX_PROFILES || node.is_none() {
                continue;
            }
            let mut payload = config();
            payload.metadata.title = labels::title(&item.remark);
            groups.push((name, false, payload));
            groups.last_mut().unwrap()
        } else if let Some(sub) = groups[..subscription_count]
            .iter_mut()
            .find(|(key, _, _)| *key == item.subscription)
        {
            sub
        } else {
            // Stale entry of a deleted subscription.
            continue;
        };
        let (_, selected, payload) = row;
        let Some((node, tag)) = node else {
            *payload.metadata.skipped.get_or_insert(0) += 1;
            continue;
        };
        *selected |= active;
        let index = if active { 0 } else { payload.nodes.len() };
        payload.nodes.insert(index, node);
        payload.tags.insert(
            index,
            if item.remark.is_empty() {
                tag
            } else {
                item.remark
            },
        );
    }
    groups
        .into_iter()
        .filter(|(_, _, payload)| payload.link.is_some() || !payload.nodes.is_empty())
        .enumerate()
        .map(|(i, (key, active, payload))| installed::source("V2rayU", key, i + 1, active, payload))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::{Uid, plist, plist_dict};

    const LINK: &str = "https://unit.test/private-subscription";
    const NODE: &str = "trojan://synthetic@node.example.test:443";

    fn archive(name: &str, title: &str, url: &str, json: &str, parent: &str) -> Value {
        let class = if name.starts_with("subscribe.") {
            "V2rayU.V2raySubItem"
        } else {
            "V2rayU.V2rayItem"
        };
        let uid = |index| Value::Uid(Uid::new(index));
        let value = plist!({
            "$archiver": "NSKeyedArchiver", "$version": 100000,
            "$top": {"root":uid(1)},
            "$objects": [
                "$null",
                {"$class":uid(2), "Name":uid(3), "Remark":uid(4), "Url":uid(5), "Json":uid(6),
                "Subscribe":uid(7), "IsValid":true},
                {"$classname":class, "$classes":[class, "NSObject"]},
                name, title, url, json, parent
            ]
        });
        let mut bytes = vec![];
        value.to_writer_binary(&mut bytes).unwrap();
        Value::Data(bytes)
    }

    #[test]
    fn v4_binary_preferences_group_cached_nodes_keep_selection_and_hide_secrets() {
        let prefs = plist!({
            "v2raySubList": ["subscribe.a", "subscribe.a"],
            "v2rayServerList": ["config.a", "config.b", "config.b", "config.c", "config.bad", "config.d"],
            "v2rayCurrentServerName":"config.b",
            "subscribe.a": archive("subscribe.a", "Sample VPN", LINK, "", ""),
            "config.a": archive("config.a", "Berlin", NODE, "", "subscribe.a"),
            "config.b": archive("config.b", "Paris", &NODE.replace(":443", ":8443"), "", "subscribe.a"),
            "config.c": archive("config.c", LINK, NODE, "", ""),
            "config.bad": archive("config.bad", "", "unsupported://x", "", "subscribe.a"),
            "config.d": archive("config.d", "", NODE, "", "subscribe.deleted"),
            "config.stale": archive("config.stale", "ignored", NODE, "", "")
        });
        let home = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(home.join("Library/Preferences")).unwrap();
        let home = home.canonicalize().unwrap();
        assert!(read(&home).unwrap().is_empty());
        prefs.to_file_binary(home.join(PREFS)).unwrap();
        let rows = read(&home).unwrap();
        std::fs::remove_dir_all(&home).unwrap();
        assert_eq!(rows.len(), 2);
        let (source, payload) = &rows[0];
        assert!(source.active);
        assert_eq!(payload.metadata.title.as_deref(), Some("Sample VPN"));
        assert_eq!(payload.link.as_deref(), Some(LINK));
        assert_eq!(payload.tags, ["Paris", "Berlin"]);
        assert_eq!(payload.nodes.len(), 2);
        assert_eq!(payload.metadata.skipped, Some(1));
        assert!(rows[1].1.metadata.title.is_none());
        assert_eq!(rows[1].1.kind, "config");
        assert_ne!(payload.origin, rows[1].1.origin);
        for (src, _) in &rows {
            let public = serde_json::to_string(src).unwrap();
            for secret in [
                ".test",
                "synthetic",
                "private-subscription",
                "subscribe.a",
                "config.c",
            ] {
                assert!(!public.contains(secret));
            }
        }
    }

    #[test]
    fn subscriptions_retain_only_safe_https_links_and_can_be_offline() {
        let prefs = plist_dict! {
            "v2raySubList": ["subscribe.a", "subscribe.b", "subscribe.c"],
            "subscribe.a": archive("subscribe.a", "Remote", LINK, "", ""),
            "subscribe.b": archive("subscribe.b", "Cached", "http://unit.test/a", "", ""),
            "subscribe.c": archive("subscribe.c", "Broken", "file:///missing", "", ""),
            "v2rayServerList": ["config.a"],
            "config.a": archive("config.a", "Cache", NODE, "", "subscribe.b")
        };
        let rows = scan(&prefs).unwrap();
        assert_eq!(rows.len(), 2);
        let remote = &rows[0].1;
        assert_eq!(remote.link.as_deref(), Some(LINK));
        assert!(remote.nodes.is_empty());
        assert_eq!(remote.kind, "subscription");
        let cached = &rows[1].1;
        assert!(cached.link.is_none());
        assert_eq!(cached.kind, "config");
        assert_eq!(cached.nodes.len(), 1);
    }

    #[test]
    fn manual_xray_json_projects_only_the_supported_node() {
        let json = r#"{"dns":{"servers":["ignored"]},"outbounds":[
            {"protocol":"trojan","settings":{"servers":[{"address":"example.test","password":"synthetic","port":443}]},
             "streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.test"}}},
            {"protocol":"freedom"}
        ]}"#;
        let prefs = plist_dict! {
            "v2rayServerList": ["config.a", "config.b", "config.broken"],
            "config.a": archive("config.a", "Manual", "", json, ""),
            "config.b": archive("config.wrong", "Unlisted", NODE, "", ""),
            "config.broken": Value::Data(vec![1,2,3])
        };
        let rows = scan(&prefs).unwrap();
        assert_eq!(rows.len(), 1);
        let payload = &rows[0].1;
        assert_eq!(payload.nodes.len(), 1);
        assert_eq!(formats::protocol(&payload.nodes[0]), "Trojan");
        assert!(!serde_json::to_string(payload).unwrap().contains("ignored"));
    }

    #[test]
    fn reject_excessive_nesting() {
        let mut data = plist!(true);
        for _ in 0..18 {
            data = Value::Array(vec![data]);
        }
        let mut bytes = vec![];
        data.to_writer_binary(&mut bytes).unwrap();
        assert!(decode(&bytes).is_none());
    }
}
