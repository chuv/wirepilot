use super::{Metadata, Payload, Result, Source, formats, installed, labels, local_path, sqlite};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

pub(super) use installed::FAILED;
const MAX_FILE: u64 = 2 * 1024 * 1024;
const MAX_TOTAL: u64 = 32 * 1024 * 1024;

#[cfg(windows)]
fn directory() -> Result<PathBuf> {
    let base = PathBuf::from(std::env::var_os("APPDATA").ok_or(FAILED)?);
    Ok(base.join(r"Hiddify\hiddify"))
}

#[cfg(windows)]
pub(super) fn read() -> Result<Vec<(Source, Payload)>> {
    scan(&directory()?)
}

// Listing many providers should not parse all their cached configs on each
// tile render. A legacy subscription with no origin must match exactly once.
#[cfg(windows)]
pub(super) fn metadata(payload: &Payload) -> Option<Metadata> {
    let db = directory().ok()?.join("db.sqlite");
    if !local_path(&db) {
        return None;
    }
    let rows = sqlite::profiles(&db).ok()?;
    let mut matching = rows.into_iter().filter(|row| {
        row.url == payload.link
            && match &payload.origin {
                Some(id) => installed::origin("Hiddify", &row.id) == *id,
                None => payload.kind == "subscription" && payload.link.is_some(),
            }
    });
    let row = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    Some(Metadata {
        title: row.title.as_deref().and_then(labels::title),
        ..row.metadata
    })
}

#[cfg(any(windows, test))]
pub(super) fn scan(base: &Path) -> Result<Vec<(Source, Payload)>> {
    scan_paths(&base.join("db.sqlite"), Some(&base.join("configs")), "", 0)
}

pub(super) fn scan_paths(
    db: &Path,
    dir: Option<&Path>,
    scope: &str,
    offset: usize,
) -> Result<Vec<(Source, Payload)>> {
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
    let mut result = Vec::new();
    let mut budget = MAX_TOTAL;
    for sqlite::Entry {
        id: name,
        url: link,
        active,
        title,
        metadata,
    } in rows.into_iter().take(128)
    {
        let mut payload = link
            .and_then(|s| Payload::parse(&s).ok())
            .unwrap_or(Payload {
                kind: "config".into(),
                ..Payload::default()
            });
        if payload.nodes.is_empty()
            && let Some(local) = files
                .get(&name)
                .and_then(|path| read_nodes(path, &mut budget))
        {
            payload.nodes = local.nodes;
            payload.tags = local.tags;
            payload.raw = local.raw;
            payload.metadata = local.metadata;
        }
        payload.metadata.fill_from(metadata);
        if payload.link.is_none() && payload.nodes.is_empty() {
            continue;
        }
        let title = title.as_deref().and_then(labels::title);
        payload.metadata.title = title.or(payload.metadata.title);
        result.push(installed::source(
            "Hiddify",
            &format!("{scope}{name}"),
            offset + result.len() + 1,
            active,
            payload,
        )?);
    }
    Ok(result)
}

fn read_nodes(path: &Path, budget: &mut u64) -> Option<Payload> {
    let file = File::open(path).ok()?;
    let limit = MAX_FILE.min(*budget);
    if limit == 0 || file.metadata().ok()?.len() > limit {
        return None;
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data).ok()?;
    *budget = budget.saturating_sub(data.len() as u64);
    if data.len() as u64 > limit {
        return None;
    }
    formats::document(std::str::from_utf8(&data).ok()?).ok()
}
