//! Only the profile registry is authoritative. Never run patches, import
//! policies, or treat a reference inside a profile as another subscription.
use super::super::{MAX_DOCUMENT, clash, download, labels};
use super::{
    FAILED, MAX_CACHE, Payload, Result, Scan, cache, file, interval_hours, local_path, source,
};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

fn files(dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    if !local_path(dir) {
        return Err(FAILED);
    }
    let mut files = BTreeMap::new();
    if dir.try_exists().map_err(|_| FAILED)? {
        for entry in std::fs::read_dir(dir)
            .map_err(|_| FAILED)?
            .take(4096)
            .flatten()
        {
            if entry.file_type().is_ok_and(|t| t.is_file())
                && let Some(name) = entry.file_name().to_str()
                && (name.ends_with(".yaml") || name.ends_with(".yml"))
            {
                files.insert(name.to_owned(), entry.path());
            }
        }
    }
    Ok(files)
}

pub(super) fn read(base: &Path) -> Result<Scan> {
    let mut scan = Scan::default();
    let Some(bytes) = file(&base.join("profiles.yaml"), MAX_DOCUMENT as u64)? else {
        return Ok(scan);
    };
    let index = clash::yaml(std::str::from_utf8(&bytes).map_err(|_| FAILED)?)?;
    let items = index["items"].as_array().ok_or(FAILED)?;
    let available = files(&base.join("profiles")).unwrap_or_else(|_| {
        scan.warnings.push("clash_verge");
        BTreeMap::new()
    });
    let mut seen = HashSet::new();
    let mut budget = MAX_CACHE;
    for item in items {
        let remote = match item["type"].as_str() {
            Some("remote") => true,
            Some("local") => false,
            _ => continue,
        };
        if scan.rows.len() == 128 {
            scan.warnings.push("clash_verge");
            break;
        }
        let Some(id) = item["uid"]
            .as_str()
            .filter(|s| (1..=128).contains(&s.len()) && seen.insert(*s))
        else {
            scan.warnings.push("clash_verge");
            continue;
        };
        // Match a directory entry, never join an untrusted filename to base.
        let cached = item["file"]
            .as_str()
            .and_then(|name| available.get(name))
            .map(|path| cache(path, &mut budget));
        let mut payload = match cached {
            Some(Err(super::formats::CHAIN)) => {
                scan.warnings.push(super::formats::CHAIN);
                continue;
            }
            Some(Ok(Some(payload))) => payload,
            _ => Payload {
                kind: "config".into(),
                ..Payload::default()
            },
        };
        if remote {
            let url = item["url"].as_str().unwrap_or_default().trim();
            if download::url(url).is_ok() {
                payload.kind = "subscription".into();
                payload.link = Some(url.into());
                if item["option"]["allow_auto_update"] != "false" {
                    payload.metadata.interval_hours = item["option"]["update_interval"]
                        .as_str()
                        .and_then(interval_hours)
                        .or(payload.metadata.interval_hours);
                }
            } else {
                scan.warnings.push("clash_verge");
            }
            for key in ["upload", "download", "total", "expire"] {
                if let Some(value) = item["extra"][key].as_str() {
                    payload.metadata.counter(key, value);
                }
            }
        }
        if payload.nodes.is_empty() {
            if payload.link.is_none() || item["file"].as_str().is_some_and(|s| !s.is_empty()) {
                scan.warnings.push("clash_verge");
            }
            if payload.link.is_none() {
                continue;
            }
        }
        payload.metadata.title = item["name"]
            .as_str()
            .and_then(labels::title)
            .or(payload.metadata.title);
        scan.rows.push(source(
            "Clash Verge Rev",
            id,
            scan.rows.len() + 1,
            index["current"] == id,
            payload,
        )?);
    }
    Ok(scan)
}
