//! Read-only rule discovery. Never let a WebView pass a file path or receive
//! the original settings, server list, usernames, filters or rule names.
use crate::Result;
use serde::Serialize;

#[cfg(any(windows, target_os = "macos"))]
mod bridge;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(any(windows, target_os = "macos"))]
mod projection;
#[cfg(any(windows, target_os = "macos"))]
mod proxifier;
#[cfg(any(windows, target_os = "macos"))]
mod scan;
#[cfg(all(test, windows))]
mod tests;

#[cfg(any(windows, target_os = "macos"))]
use projection::Row;

#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
enum Client {
    ProxyBridge,
    Proxifier,
}

#[derive(Serialize)]
pub struct Source {
    id: String,
    client: Client,
    kind: &'static str,
    location: &'static str,
    title: Option<String>,
    active: bool,
    count: Option<usize>,
    modified: Option<u64>,
}

#[derive(Serialize)]
pub struct Import {
    client: Client,
    #[cfg(any(windows, target_os = "macos"))]
    rows: Vec<Row>,
}

pub fn discover() -> Result<Vec<Source>> {
    #[cfg(any(windows, target_os = "macos"))]
    return Ok(scan::locations().discover());
    #[cfg(not(any(windows, target_os = "macos")))]
    Ok(vec![])
}

pub fn read(id: &str) -> Result<Import> {
    #[cfg(any(windows, target_os = "macos"))]
    return scan::locations().read(id).map(finish);
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = id;
        Err("unsupported_platform")
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn finish(data: Import) -> Import {
    #[cfg(target_os = "macos")]
    return mac::resolve(data);
    #[cfg(windows)]
    data
}

#[cfg(any(windows, target_os = "macos"))]
pub fn from_file(path: &std::path::Path) -> Result<Import> {
    use projection::INVALID;
    use std::io::Read;

    let client = match path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json" | "pbprofile") => Client::ProxyBridge,
        Some("xml" | "ppx") => Client::Proxifier,
        _ => return Err(INVALID),
    };
    let file = crate::local::open_file(path)?.ok_or(INVALID)?;
    let mut bytes = Vec::new();
    file.take(scan::MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    if bytes.len() as u64 > scan::MAX_FILE {
        return Err(INVALID);
    }
    projection::parse(client, &bytes, cfg!(target_os = "macos")).map(finish)
}
