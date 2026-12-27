//! Explicit, offline discovery only. Source handles expire on process exit
//! or content change. Only a separate save may fetch a selected URL.
#[cfg(windows)]
use super::local_path;
use super::{MAX_DOCUMENT, Payload, Result, Source, formats, hiddify};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path, sync::OnceLock};
use uuid::Uuid;

#[cfg(test)]
mod tests;
mod v2rayn;
mod verge;

const VERGE: &str = "io.github.clash-verge-rev.clash-verge-rev";
pub(super) const MAX_CACHE: u64 = 32 * 1024 * 1024;
pub(super) const FAILED: &str = "source_scan_failed";

fn interval_hours(minutes: &str) -> Option<u16> {
    let value = minutes.parse::<u32>().ok()?;
    if value == 0 || !value.is_multiple_of(60) {
        return None;
    }
    u16::try_from(value / 60).ok()
}

#[derive(Default)]
pub(super) struct Scan {
    pub rows: Vec<(Source, Payload)>,
    pub warnings: Vec<&'static str>,
}

impl Scan {
    fn append(&mut self, found: Result<Scan>, warning: &'static str) {
        match found {
            Ok(scan) => {
                self.rows.extend(scan.rows);
                self.warnings.extend(scan.warnings);
            }
            Err(_) => self.warnings.push(warning),
        }
    }

    fn hiddify(&mut self, db: &Path, work: &Path, scope: &str) {
        let configs = work.join("configs");
        let mut found = hiddify::scan_paths(db, Some(&configs), scope, self.rows.len());
        if matches!(found, Err("hiddify_cache")) {
            self.warnings.push("hiddify_cache");
            found = hiddify::scan_paths(db, None, scope, self.rows.len());
        }
        self.append(found, "hiddify_db");
    }

    fn finish(mut self) -> Self {
        self.warnings.sort_unstable();
        self.warnings.dedup();
        self
    }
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
    let roaming = std::env::var_os("APPDATA").ok_or(FAILED)?;
    let local = std::env::var_os("LOCALAPPDATA").ok_or(FAILED)?;
    Ok(windows(Path::new(&roaming), Path::new(&local)))
}

#[cfg(windows)]
fn windows(roaming: &Path, local: &Path) -> Scan {
    let mut scan = Scan::default();
    let work = roaming.join("Hiddify/hiddify");
    scan.hiddify(&work.join("db.sqlite"), &work, "");
    scan.append(
        v2rayn::read(&local.join("v2rayN/guiConfigs/guiNDB.db")),
        "v2rayn",
    );
    scan.append(verge::read(&roaming.join(VERGE)), "clash_verge");
    scan.finish()
}

// Probe fixed layouts only, never walk a user's entire selected directory.
// In particular, picking an "app" folder cannot grant access to sibling data.
pub(super) fn folder(base: &Path) -> Result<Scan> {
    if !local_path(base) || !base.is_dir() {
        return Err(FAILED);
    }
    let mut scan = Scan::default();
    for sub in [
        "",
        "data",
        "hiddify_portable_data",
        "Hiddify/data",
        "Hiddify/hiddify",
    ] {
        let work = base.join(sub);
        let db = work.join("db.sqlite");
        if local_path(&db) && db.is_file() {
            scan.hiddify(&db, &work, "");
            break;
        }
    }
    for sub in ["", "guiConfigs", "v2rayN/guiConfigs"] {
        let db = base.join(sub).join("guiNDB.db");
        if local_path(&db) && db.is_file() {
            scan.append(v2rayn::read(&db), "v2rayn");
            break;
        }
    }
    for dir in [
        base.to_owned(),
        base.join(VERGE),
        base.join("Clash-Verge-Rev").join(VERGE),
    ] {
        let index = dir.join("profiles.yaml");
        if local_path(&index) && index.is_file() {
            scan.append(verge::read(&dir), "clash_verge");
            break;
        }
    }
    Ok(scan.finish())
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

pub(super) fn open_file(path: &Path) -> Result<Option<File>> {
    use std::io::ErrorKind;
    if !local_path(path) {
        return Err(FAILED);
    }
    let mut options = File::options();
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.read(true).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(FAILED),
    };
    let meta = file.metadata().map_err(|_| FAILED)?;
    if !meta.is_file() {
        return Err(FAILED);
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // The borrowed handle and the writable output both outlive the call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || info.nNumberOfLinks != 1
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(FAILED);
        }
    }
    Ok(Some(file))
}

pub(super) fn file(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let Some(file) = open_file(path)? else {
        return Ok(None);
    };
    if file.metadata().map_err(|_| FAILED)?.len() > limit {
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

pub(super) fn cache(path: &Path, budget: &mut u64) -> Result<Option<Payload>> {
    let Some(bytes) = file(path, (*budget).min(MAX_DOCUMENT as u64))? else {
        return Ok(None);
    };
    *budget -= bytes.len() as u64;
    formats::document(std::str::from_utf8(&bytes).map_err(|_| FAILED)?).map(Some)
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
    let mut scan = Scan::default();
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
        scan.hiddify(&db, &work, scope);
    }
    match v2rayu::read(home) {
        Ok(list) => scan.rows.extend(list),
        Err(_) => scan.warnings.push("v2rayu"),
    }
    let support = library.join("Application Support");
    scan.append(
        v2rayn::read(&support.join("v2rayN/guiConfigs/guiNDB.db")),
        "v2rayn",
    );
    scan.append(verge::read(&support.join(VERGE)), "clash_verge");
    scan.finish()
}
