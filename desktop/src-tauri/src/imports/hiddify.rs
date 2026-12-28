use super::{Metadata, Payload, Result, installed, labels, local_path, sqlite};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub(super) use installed::FAILED;

#[cfg(test)]
pub(super) fn scan(base: &Path) -> Result<Vec<(super::Source, Payload)>> {
    Ok(scan_paths(&base.join("db.sqlite"), Some(&base.join("configs")), "", 0)?.rows)
}

pub(super) fn scan_paths(
    db: &Path,
    dir: Option<&Path>,
    scope: &str,
    offset: usize,
) -> Result<installed::Scan> {
    if !local_path(db) {
        return Err(FAILED);
    }
    // The configs folder typically also contains former, generated and
    // temporary files. When a database exists it is authoritative. Never
    // offer stale profiles after a broken database read.
    let rows = db
        .try_exists()
        .map_err(|_| FAILED)?
        .then(|| sqlite::profiles(db))
        .transpose()?;
    let mut files = BTreeMap::new();
    if let Some(dir) = dir {
        if !local_path(dir) {
            return Err("hiddify_cache");
        }
        if dir.try_exists().map_err(|_| "hiddify_cache")? {
            for entry in fs::read_dir(dir)
                .map_err(|_| "hiddify_cache")?
                .take(4096)
                .flatten()
            {
                let path = entry.path();
                if path
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("json"))
                    && let Some(id) = path.file_stem().and_then(|stem| stem.to_str())
                    && !id.to_ascii_lowercase().ends_with(".tmp")
                    && rows
                        .as_ref()
                        .is_none_or(|rows| rows.iter().any(|row| row.id == id))
                    && entry.file_type().is_ok_and(|t| t.is_file())
                    && local_path(&path)
                {
                    files.insert(id.to_owned(), path);
                    if files.len() == 256 {
                        break;
                    }
                }
            }
        }
    }

    // Only match database IDs to entries already enumerated from configs.
    // Never use a value obtained from SQLite as a file path.
    let rows = rows.unwrap_or_else(|| {
        files
            .keys()
            .map(|k| sqlite::Entry {
                id: k.clone(),
                url: None,
                active: false,
                title: None,
                metadata: Metadata::default(),
            })
            .collect()
    });
    let mut result = installed::Scan::default();
    let mut budget = installed::MAX_CACHE;
    for sqlite::Entry {
        id: name,
        url: link,
        active,
        title,
        metadata,
    } in rows.into_iter().take(128)
    {
        let mut payload = link
            .and_then(|s| Payload::input(&s).ok())
            .unwrap_or(Payload {
                kind: "config".into(),
                ..Payload::default()
            });
        if let Some(path) = files.get(&name) {
            match installed::cache(path, &mut budget) {
                Err(super::formats::CHAIN) => {
                    result.warnings.push(super::formats::CHAIN);
                    continue;
                }
                _ if !payload.nodes.is_empty() => {}
                Ok(Some(local)) => {
                    payload.nodes = local.nodes;
                    payload.tags = local.tags;
                    payload.raw = local.raw;
                    payload.metadata = local.metadata;
                }
                _ => result.warnings.push("hiddify_cache"),
            }
        }
        payload.metadata.fill_from(metadata);
        if payload.link.is_none() && payload.nodes.is_empty() {
            continue;
        }
        let title = title.as_deref().and_then(labels::title);
        payload.metadata.title = title.or(payload.metadata.title);
        result.rows.push(installed::source(
            "Hiddify",
            &format!("{scope}{name}"),
            offset + result.rows.len() + 1,
            active,
            payload,
        )?);
    }
    Ok(result)
}
