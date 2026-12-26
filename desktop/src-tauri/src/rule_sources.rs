//! Read-only rule discovery. Never let a WebView pass a file path or receive
//! the original settings, server list, usernames, filters or rule names.
use crate::Result;
use serde::Serialize;

#[cfg(windows)]
mod projection;
#[cfg(windows)]
mod scan;
#[cfg(all(test, windows))]
mod tests;

#[cfg(windows)]
use projection::Row;

#[cfg_attr(not(windows), allow(dead_code))]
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
    count: Option<usize>,
    modified: Option<u64>,
}

#[derive(Serialize)]
pub struct Import {
    client: Client,
    #[cfg(windows)]
    rows: Vec<Row>,
}

pub fn discover() -> Result<Vec<Source>> {
    #[cfg(windows)]
    return Ok(scan::locations().discover());
    #[cfg(not(windows))]
    Ok(vec![])
}

pub fn read(id: &str) -> Result<Import> {
    #[cfg(windows)]
    return scan::locations().read(id);
    #[cfg(not(windows))]
    {
        let _ = id;
        Err("unsupported_platform")
    }
}
