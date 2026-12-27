//! Only the explicit configuration editor receives secret text. Listing and
//! status return safe descriptions and opaque handles. Diagnostics never quote input.
use crate::Result;
use serde::Serialize;
use std::path::Path;

#[cfg(any(windows, target_os = "macos"))]
mod archive;
#[cfg(any(windows, target_os = "macos"))]
mod clash;
#[cfg(windows)]
mod clipboard;
#[cfg(target_os = "macos")]
#[path = "imports/mac_clipboard.rs"]
mod clipboard;
#[cfg(any(windows, target_os = "macos"))]
mod download;
#[cfg(any(windows, target_os = "macos"))]
mod formats;
#[cfg(any(windows, target_os = "macos"))]
mod hiddify;
#[cfg(any(windows, target_os = "macos"))]
mod input;
#[cfg(any(windows, target_os = "macos"))]
mod installed;
#[cfg(any(windows, target_os = "macos"))]
mod labels;
#[cfg(any(windows, target_os = "macos"))]
mod share;
#[cfg(any(windows, target_os = "macos"))]
mod sqlite;
#[cfg(target_os = "macos")]
mod v2rayu;
#[cfg(windows)]
pub(crate) mod vault;
#[cfg(target_os = "macos")]
#[path = "imports/keychain.rs"]
pub(crate) mod vault;
#[cfg(any(windows, target_os = "macos"))]
mod wireguard;
#[cfg(any(windows, target_os = "macos"))]
mod xray;
#[cfg(any(windows, target_os = "macos"))]
pub use vault::remove;

#[derive(Clone, Debug, Default, Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Metadata {
    // Transient header presence distinguishes an explicit unlimited quota
    // from a missing header. Never part of persisted or public metadata.
    #[serde(skip)]
    has_usage: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upload: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    download: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expire: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skipped: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interval_hours: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hide_url: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refreshed_at: Option<u64>,
}

#[derive(Serialize)]
pub struct Stored {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnel: Option<&'static str>,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    servers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    #[serde(flatten)]
    metadata: Metadata,
}

#[derive(Serialize)]
pub struct Source {
    #[serde(flatten)]
    descriptor: Stored,
    provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<String>,
    active: bool,
}

#[derive(Serialize)]
pub struct Node {
    index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    label: String,
    vision: bool,
    protocol: &'static str,
}

/// Return display metadata only. An index refers to a particular encrypted
/// record, never to the current ordering of the source application's files.
#[cfg(any(windows, target_os = "macos"))]
pub fn catalog(dir: &Path, id: &str) -> Result<Vec<Node>> {
    let payload = vault::read(dir, id)?;
    // Older single-link records kept the original fragment but no tags.
    let original = if payload.tags.is_empty() && payload.kind == "vless" {
        payload.link.as_deref().map(link_label)
    } else {
        None
    };
    Ok((0..payload.nodes.len())
        .map(|index| {
            let tag = payload.tags.get(index).or(original.as_ref());
            let node = &payload.nodes[index];
            Node {
                vision: node["flow"] == "xtls-rprx-vision"
                    || node["outbound"]["flow"] == "xtls-rprx-vision",
                protocol: formats::protocol(node),
                ..labels::node(index, tag.map(String::as_str).unwrap_or_default())
            }
        })
        .collect())
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn catalog(_: &Path, _: &str) -> Result<Vec<Node>> {
    Err("vault_failed")
}

// Labels and country flags can coincide. Match the actual endpoint inside
// Rust, including its access parameters, without returning any of it to JS.
#[cfg(any(windows, target_os = "macos"))]
pub fn match_node(
    dir: &Path,
    previous: &str,
    selected: usize,
    current: &str,
) -> Result<Option<usize>> {
    let old = vault::read(dir, previous)?;
    let new = vault::read(dir, current)?;
    let Some(node) = old.nodes.get(selected) else {
        return Ok(None);
    };
    Ok(new.nodes.iter().position(|n| n == node))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn match_node(_: &Path, _: &str, _: usize, _: &str) -> Result<Option<usize>> {
    Err("vault_failed")
}

#[derive(Serialize)]
pub struct Discovery {
    sources: Vec<Source>,
    warnings: Vec<&'static str>,
}

#[cfg(any(windows, target_os = "macos"))]
pub fn discover(dir: &Path, legacy: Vec<String>, folder: bool) -> Result<Option<Discovery>> {
    let path = if folder {
        let Some(path) = rfd::FileDialog::new()
            .set_title(crate::locale::text(
                "Папка Hiddify, v2rayN или Clash Verge Rev",
                "Choose a Hiddify, v2rayN or Clash Verge Rev folder",
            ))
            .pick_folder()
        else {
            return Ok(None);
        };
        Some(path)
    } else {
        None
    };
    scan_sources(dir, legacy, path).map(Some)
}

// Keep only the directory chosen in the native dialog for revalidation.
// Never accept a path from the webview or persist it in a provider record.
#[cfg(any(windows, target_os = "macos"))]
static FOLDER: std::sync::Mutex<Option<std::path::PathBuf>> = std::sync::Mutex::new(None);

#[cfg(any(windows, target_os = "macos"))]
fn scan_sources(
    dir: &Path,
    legacy: Vec<String>,
    path: Option<std::path::PathBuf>,
) -> Result<Discovery> {
    let scan = match &path {
        Some(path) => installed::folder(path)?,
        None => installed::read()?,
    };
    let sources = match_legacy(dir, legacy, scan.rows)?;
    *FOLDER.lock().map_err(|_| installed::FAILED)? = path;
    Ok(Discovery {
        sources,
        warnings: scan.warnings,
    })
}

#[cfg(any(windows, target_os = "macos"))]
fn match_legacy(
    dir: &Path,
    legacy: Vec<String>,
    mut rows: Vec<(Source, Payload)>,
) -> Result<Vec<Source>> {
    if legacy.len() > wirepilot::MAX_PROFILES {
        return Err(hiddify::FAILED);
    }
    // Only the explicit app scan searches for previous imports. Require
    // a one-to-one match, even if a repeated subscription has the same URL.
    let mut matched = vec![0usize; rows.len()];
    for id in legacy {
        let Ok(old) = vault::read(dir, &id) else {
            continue;
        };
        if old.origin.is_some() {
            continue;
        }
        let mut candidates = Vec::new();
        for (i, (_, current)) in rows.iter().enumerate() {
            let same = old.kind == current.kind
                && match old.kind.as_str() {
                    "subscription" => old.link.is_some() && old.link == current.link,
                    _ => !old.nodes.is_empty() && old.nodes == current.nodes,
                };
            if same {
                matched[i] += 1;
                candidates.push(i);
            }
        }
        if let [i] = candidates.as_slice() {
            rows[*i].0.previous = Some(id);
        }
    }
    for (i, (source, _)) in rows.iter_mut().enumerate() {
        if matched[i] != 1 {
            source.previous = None;
        }
    }
    Ok(rows.into_iter().map(|(source, _)| source).collect())
}

#[cfg(any(windows, target_os = "macos"))]
pub fn save(dir: &Path, source: String) -> Result<Stored> {
    let payload = if source.starts_with("preview:") {
        input::take(&source)?
    } else {
        let path = FOLDER.lock().map_err(|_| installed::FAILED)?.clone();
        let scan = match path {
            Some(path) => installed::folder(&path)?,
            None => installed::read()?,
        };
        scan.rows
            .into_iter()
            .find(|(s, _)| s.descriptor.id == source)
            .map(|(_, payload)| payload)
            .ok_or("source_missing")?
    };
    vault::write(dir, &payload.resolve()?)
}

#[cfg(any(windows, target_os = "macos"))]
pub use input::{discard, inspect, inspect_zip};

#[cfg(not(any(windows, target_os = "macos")))]
pub fn inspect(_: Option<String>, _: Option<String>) -> Result<Stored> {
    Err("unsupported_platform")
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn discard(_: &str) {}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn inspect_zip(_: String) -> Result<Stored> {
    Err("unsupported_platform")
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn discover(_: &Path, _: Vec<String>, _: bool) -> Result<Option<Discovery>> {
    Ok(None)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn save(_: &Path, _: String) -> Result<Stored> {
    Err("vault_failed")
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn remove(_: &Path, _: &str) -> Result<()> {
    Err("vault_failed")
}

#[cfg(any(windows, target_os = "macos"))]
const INVALID: &str = "invalid_link";
#[cfg(any(windows, target_os = "macos"))]
const UNSUPPORTED: &str = "unsupported_link";
#[cfg(any(windows, target_os = "macos"))]
const MAX_LINK: usize = 8192;
#[cfg(any(windows, target_os = "macos"))]
const MAX_DOCUMENT: usize = 2 * 1024 * 1024;

#[cfg(any(windows, target_os = "macos"))]
use crate::local::local_path;

#[cfg(any(windows, target_os = "macos"))]
#[derive(Default, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    kind: String,
    // Preserve the exact URL including any encoded token, query order and label.
    link: Option<String>,
    // Only validated, explicitly projected outbounds. Never a whole provider file.
    nodes: Vec<serde_json::Value>,
    // Original display tags are encrypted alongside the nodes and never
    // passed directly to the UI. Older 0.2 records did not have this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    // Stored under DPAPI or with a per-record Keychain key. Never pass
    // this body into the manager.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw: Option<String>,
    #[serde(default)]
    metadata: Metadata,
}

#[cfg(any(windows, target_os = "macos"))]
pub(crate) fn read_node(dir: &Path, id: &str, index: usize) -> Result<serde_json::Value> {
    vault::read(dir, id)?
        .nodes
        .into_iter()
        .nth(index)
        .ok_or("missing_nodes")
}

#[cfg(any(windows, target_os = "macos"))]
fn link_label(link: &str) -> String {
    link.split_once('#')
        .and_then(|(_, fragment)| {
            percent_encoding::percent_decode_str(fragment)
                .decode_utf8()
                .ok()
        })
        .map(|name| name.into_owned())
        .unwrap_or_default()
}

#[cfg(any(windows, target_os = "macos"))]
fn single_vless(text: &str) -> bool {
    !text.contains(['\n', '\r'])
        && text.split_once("://").is_some_and(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("vless") || scheme.eq_ignore_ascii_case("svless")
        })
}

#[cfg(any(windows, target_os = "macos"))]
impl Payload {
    fn checked(self) -> Result<Self> {
        if !matches!(self.kind.as_str(), "vless" | "subscription" | "config")
            || (self.kind == "vless" && self.nodes.len() != 1)
            || (!self.tags.is_empty() && self.tags.len() != self.nodes.len())
            || self
                .nodes
                .iter()
                .any(|node| !wirepilot::Profile::valid_provider(node))
        {
            return Err("vault_failed");
        }
        Ok(self)
    }

    fn describe(&self, id: String) -> Stored {
        let wg = self
            .nodes
            .iter()
            .any(|n| n["type"] == "wireguard" && n.get("amnezia").is_none());
        let awg = self
            .nodes
            .iter()
            .any(|n| n["type"] == "wireguard" && n.get("amnezia").is_some());
        Stored {
            id,
            tunnel: match (wg, awg) {
                (true, true) => Some("WireGuard / AmneziaWG"),
                (true, false) => Some("WireGuard"),
                (false, true) => Some("AmneziaWG"),
                _ => None,
            },
            kind: self.kind.clone(),
            servers: (!self.nodes.is_empty()).then_some(self.nodes.len()),
            origin: self.origin.clone(),
            metadata: self.metadata.clone(),
        }
    }

    fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_DOCUMENT || text.contains('\0') {
            return Err(INVALID);
        }
        let trimmed = formats::trim(text);
        if !trimmed.contains(['\n', '\r'])
            && trimmed
                .get(..8)
                .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        {
            download::url(trimmed)?;
            return Ok(Self {
                kind: "subscription".into(),
                link: Some(trimmed.into()),
                metadata: Metadata {
                    title: labels::title(&link_label(trimmed)),
                    ..Metadata::default()
                },
                ..Self::default()
            });
        }
        let mut payload = formats::document(text)?;
        if single_vless(trimmed) && payload.nodes.len() == 1 {
            payload.kind = "vless".into();
            payload.link = Some(trimmed.into());
        }
        Ok(payload)
    }

    fn resolve(self) -> Result<Self> {
        if self.nodes.is_empty() && self.kind == "subscription" {
            return self.fetched();
        }
        Ok(self)
    }

    fn fetched(&self) -> Result<Self> {
        if self.kind != "subscription" {
            return Err("source_missing");
        }
        let (body, headers) = download::fetch(self.link.as_deref().ok_or("source_missing")?)?;
        let mut payload = self.replaced(&body)?;
        payload.metadata.apply_headers(headers);
        payload.metadata.title = payload
            .metadata
            .title
            .or_else(|| self.metadata.title.clone());
        payload.metadata.refreshed_at =
            u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).ok();
        Ok(payload)
    }

    fn replaced(&self, text: &str) -> Result<Self> {
        let mut updated = formats::document(text)?;
        updated.origin = self.origin.clone();
        if self.kind == "subscription" {
            updated.kind = "subscription".into();
            updated.link = self.link.clone();
        } else if self.kind == "vless"
            && updated.nodes.len() == 1
            && single_vless(formats::trim(text))
        {
            updated.kind = "vless".into();
            updated.link = Some(formats::trim(text).into());
        }
        Ok(updated)
    }
}

#[cfg(any(windows, target_os = "macos"))]
pub fn metadata(dir: &Path, id: &str) -> Result<Stored> {
    let payload = vault::read(dir, id)?;
    Ok(payload.describe(id.into()))
}

#[cfg(any(windows, target_os = "macos"))]
pub fn config_text(dir: &Path, id: &str) -> Result<String> {
    let payload = vault::read(dir, id)?;
    if let Some(raw) = payload.raw {
        // Keep the original encrypted body, but let users edit the text
        // inside a Base64 subscription rather than a wall of encoded bytes.
        return Ok(formats::decoded_document(&raw).unwrap_or(raw));
    }
    if payload.kind == "vless"
        && let Some(link) = payload.link
    {
        return Ok(link);
    }
    formats::export(&payload)
}

#[cfg(any(windows, target_os = "macos"))]
pub fn edit_config(dir: &Path, id: &str, text: &str) -> Result<Stored> {
    let old = vault::read(dir, id)?;
    let mut payload = old.replaced(text)?;
    payload.metadata.fill_from(old.metadata);
    vault::write(dir, &payload)
}

#[cfg(any(windows, target_os = "macos"))]
pub fn refresh(dir: &Path, id: &str) -> Result<Stored> {
    let old = vault::read(dir, id)?;
    let payload = old.fetched()?;
    vault::write(dir, &payload)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn metadata(_: &Path, _: &str) -> Result<Stored> {
    Err("vault_failed")
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn config_text(_: &Path, _: &str) -> Result<String> {
    Err("vault_failed")
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn edit_config(_: &Path, _: &str, _: &str) -> Result<Stored> {
    Err("vault_failed")
}
#[cfg(not(any(windows, target_os = "macos")))]
pub fn refresh(_: &Path, _: &str) -> Result<Stored> {
    Err("vault_failed")
}

#[cfg(all(test, any(windows, target_os = "macos")))]
mod tests;
