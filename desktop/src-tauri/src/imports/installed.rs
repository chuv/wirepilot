//! Explicit, offline discovery only. Source handles expire on process exit
//! or content change. Only a separate save may fetch a selected URL.
use super::{Payload, Result, Source, hiddify};
use sha2::{Digest, Sha256};
#[cfg(target_os = "macos")]
use std::path::Path;
use std::sync::OnceLock;
use uuid::Uuid;

pub(super) const FAILED: &str = "source_scan_failed";
pub(super) struct Scan {
    pub rows: Vec<(Source, Payload)>,
    #[cfg(target_os = "macos")]
    pub warnings: Vec<&'static str>,
}

// Keep the pre-existing Windows Hiddify origin. The stable key is a record
// ID scoped to one application and layout, never a URL or access token.
pub(super) fn origin(app: &str, key: &str) -> String {
    let hash = Sha256::new()
        .chain_update(format!("wirepilot:{}:v1\0", app.to_ascii_lowercase()))
        .chain_update(key.as_bytes())
        .finalize();
    format!("{hash:x}")
}

pub(super) fn source(
    app: &'static str,
    key: &str,
    ordinal: usize,
    active: bool,
    mut payload: Payload,
) -> Result<(Source, Payload)> {
    static SALT: OnceLock<Uuid> = OnceLock::new();
    payload.origin = Some(origin(app, key));
    let hash = Sha256::new()
        .chain_update(SALT.get_or_init(Uuid::new_v4).as_bytes())
        .chain_update(serde_json::to_vec(&payload).map_err(|_| FAILED)?)
        .finalize();
    let descriptor = payload.describe(format!("{hash:x}"));
    Ok((
        Source {
            descriptor,
            provider: format!("{app} {ordinal}"),
            previous: None,
            active,
        },
        payload,
    ))
}

#[cfg(windows)]
pub(super) fn read() -> Result<Scan> {
    Ok(Scan {
        rows: hiddify::read().map_err(|_| FAILED)?,
    })
}

// Only known paths under the current user's home directory. Reject symlinks,
// special files and hard links, including redirected parent directories.
#[cfg(target_os = "macos")]
pub(super) fn local_path(path: &Path) -> bool {
    use std::{io::ErrorKind, os::unix::fs::MetadataExt, path::Component};
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match part.symlink_metadata() {
            Ok(m) if m.is_dir() || (part == path && m.is_file() && m.nlink() == 1) => (),
            Err(e) if e.kind() == ErrorKind::NotFound => return true,
            _ => return false,
        }
    }
    true
}

#[cfg(target_os = "macos")]
pub(super) fn file(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    use std::{
        fs::File,
        io::{ErrorKind, Read},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    if !local_path(path) {
        return Err(FAILED);
    }
    const O_NOFOLLOW: i32 = 0x100;
    let file = match File::options()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(FAILED),
    };
    let meta = file.metadata().map_err(|_| FAILED)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > limit {
        return Err(FAILED);
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FAILED)?;
    (bytes.len() as u64 <= limit)
        .then_some(Some(bytes))
        .ok_or(FAILED)
}

#[cfg(target_os = "macos")]
pub(super) fn read() -> Result<Scan> {
    let home = std::env::home_dir().ok_or(FAILED)?;
    Ok(scan(&home))
}

#[cfg(target_os = "macos")]
pub(super) fn scan(home: &Path) -> Scan {
    use super::v2rayu;
    let library = home.join("Library");
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    // The iOS app stores its Drift database in the app container and shares
    // the JSON cache with its extension. Either can require separate consent.
    for (scope, db, work) in [
        (
            "ios:",
            library.join("Containers/apple.hiddify.com/Data/Library/db.sqlite"),
            library.join("Group Containers/group.apple.hiddify.com/Library/Caches/Working"),
        ),
        (
            "mac:",
            library.join("db.sqlite"),
            library.join("Application Support/app.hiddify.com"),
        ),
    ] {
        // Never open the generic desktop ~/Library/db.sqlite in isolation.
        if scope == "mac:" && (!local_path(&work) || !work.is_dir()) {
            continue;
        }
        let configs = work.join("configs");
        let mut found = hiddify::scan_paths(&db, Some(&configs), scope, rows.len());
        if matches!(found, Err("hiddify_cache")) {
            warnings.push("hiddify_cache");
            found = hiddify::scan_paths(&db, None, scope, rows.len());
        }
        match found {
            Ok(list) => rows.extend(list),
            Err(_) => warnings.push("hiddify_db"),
        }
    }
    match v2rayu::read(home) {
        Ok(list) => rows.extend(list),
        Err(_) => warnings.push("v2rayu"),
    }
    warnings.sort_unstable();
    warnings.dedup();
    Scan { rows, warnings }
}
