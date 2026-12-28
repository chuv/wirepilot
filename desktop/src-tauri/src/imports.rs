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
mod device;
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

// Only counters cross the IPC boundary. A failed line can contain a complete
// access key or a private server response, including in its display label.
#[derive(Clone, Copy, Debug, Default, Serialize)]
struct SkipReasons {
    duplicates: usize,
    notices: usize,
    unsupported: usize,
    invalid: usize,
}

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
    // Keep the encrypted record readable by versions that only know skipped.
    // The UI stores this breakdown with the rest of the public counters.
    #[serde(skip)]
    skip_reasons: Option<SkipReasons>,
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
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    plain_vless: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    device_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tunnel: Option<&'static str>,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    servers: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skip_reasons: Option<SkipReasons>,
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
        // A manually authorized subscription isn't a legacy client clone.
        // Replacing it from a cache would silently lose its device binding.
        if old.origin.is_some() || old.device_binding.is_some() {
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
    let preview = source.starts_with("preview:");
    let payload = if preview {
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
    if payload.plain_vless() {
        return Err("plain_vless_review");
    }
    if payload.device_challenge.is_some() || payload.device_binding.is_some() {
        return Err("subscription_hwid_required");
    }
    store_import(dir, payload, preview)
}

#[cfg(any(windows, target_os = "macos"))]
fn store_import(dir: &Path, payload: Payload, preview: bool) -> Result<Stored> {
    let resolved = payload.resolve(dir, preview, download::fetch)?;
    // A server can request device registration or return unencrypted nodes.
    // Bind each decision to its own single-use preview, never both at once.
    if resolved.device_required() || resolved.plain_vless() {
        return input::preview(resolved);
    }
    vault::write(dir, &resolved)
}

#[cfg(any(windows, target_os = "macos"))]
pub fn confirm_device(dir: &Path, source: &str) -> Result<Stored> {
    let payload = input::take(source)?;
    if !payload.device_required() {
        return Err("source_missing");
    }
    store_import(dir, payload, true)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn confirm_device(_: &Path, _: &str) -> Result<Stored> {
    Err("unsupported_platform")
}

/// Consent can only consume a previously reviewed, fully resolved preview.
/// Never fetch a URL or rescan an installed client on this path.
#[cfg(any(windows, target_os = "macos"))]
pub fn confirm_plain(dir: &Path, source: &str) -> Result<Stored> {
    let payload = input::take(source)?;
    if !payload.plain_vless() {
        return Err("plain_vless_review");
    }
    vault::write(dir, &payload)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn confirm_plain(_: &Path, _: &str) -> Result<Stored> {
    Err("unsupported_platform")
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
enum DeviceChallenge {
    NewImport,
    Protected,
}

#[cfg(any(windows, target_os = "macos"))]
#[derive(Default, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    kind: String,
    // Preserve the exact URL including any encoded token, query order and label.
    link: Option<String>,
    // A challenge is transient. A successful registration pins the ID's
    // fingerprint in the encrypted record, never in the UI or a provider file.
    #[serde(skip)]
    device_challenge: Option<DeviceChallenge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_binding: Option<[u8; 32]>,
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
    fn device_required(&self) -> bool {
        self.device_challenge.is_some() && self.kind == "subscription" && self.nodes.is_empty()
    }

    fn plain_vless(&self) -> bool {
        !self.nodes.is_empty() && self.nodes.iter().all(|n| n["type"] == "vless_plain")
    }

    fn checked(self) -> Result<Self> {
        if !matches!(self.kind.as_str(), "vless" | "subscription" | "config")
            || (self.kind == "vless" && self.nodes.len() != 1)
            || self.device_challenge.is_some()
            || (self.device_binding.is_some()
                && (self.kind != "subscription" || self.nodes.is_empty()))
            || (self.nodes.iter().any(|n| n["type"] == "vless_plain") && !self.plain_vless())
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
            plain_vless: self.plain_vless(),
            device_required: self.device_required(),
            tunnel: match (wg, awg) {
                (true, true) => Some("WireGuard / AmneziaWG"),
                (true, false) => Some("WireGuard"),
                (false, true) => Some("AmneziaWG"),
                _ => None,
            },
            kind: self.kind.clone(),
            servers: (!self.nodes.is_empty()).then_some(self.nodes.len()),
            origin: self.origin.clone(),
            skip_reasons: self.metadata.skip_reasons,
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

    fn resolve(
        self,
        dir: &Path,
        preview: bool,
        fetch: impl FnOnce(&str, Option<&str>) -> Result<(String, Metadata)>,
    ) -> Result<Self> {
        if self.nodes.is_empty() && self.kind == "subscription" {
            return self.download_or_challenge(dir, preview, fetch);
        }
        Ok(self)
    }

    fn download_or_challenge(
        self,
        dir: &Path,
        preview: bool,
        fetch: impl FnOnce(&str, Option<&str>) -> Result<(String, Metadata)>,
    ) -> Result<Self> {
        match self.fetched(dir, preview, fetch) {
            Err("subscription_hwid_required") if self.device_challenge.is_none() => {
                // Pin the exact URL for the second request. Neither a refresh
                // nor a clone may turn registration into a security downgrade.
                let challenge = if preview {
                    DeviceChallenge::NewImport
                } else {
                    DeviceChallenge::Protected
                };
                Ok(Self {
                    kind: self.kind,
                    link: self.link,
                    origin: self.origin,
                    device_challenge: Some(challenge),
                    metadata: Metadata {
                        title: self.metadata.title,
                        ..Metadata::default()
                    },
                    ..Self::default()
                })
            }
            result => result,
        }
    }

    fn fetched(
        &self,
        dir: &Path,
        preview: bool,
        fetch: impl FnOnce(&str, Option<&str>) -> Result<(String, Metadata)>,
    ) -> Result<Self> {
        if self.kind != "subscription" {
            return Err("source_missing");
        }
        let link = self.link.as_deref().ok_or("source_missing")?;
        use sha2::{Digest, Sha256};
        let register = preview && self.device_required();
        let device = (register || self.device_binding.is_some())
            .then(|| device::for_subscription(dir, link, register))
            .transpose()?;
        let binding = device
            .as_ref()
            .map(|id| <[u8; 32]>::from(Sha256::digest(id.as_bytes())));
        if !register && binding != self.device_binding {
            // A replacement seed must not silently register another device.
            return Err("device_id_failed");
        }
        let (body, headers) = match fetch(link, device.as_deref()) {
            Err("subscription_hwid_required") if device.is_some() => {
                return Err("subscription_device_rejected");
            }
            result => result?,
        };
        let allow_plain_review =
            preview && !matches!(self.device_challenge, Some(DeviceChallenge::Protected));
        let mut payload = self.with_document(&body, allow_plain_review)?;
        payload.device_binding = binding;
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
        self.with_document(text, false)
    }

    fn with_document(&self, text: &str, preview: bool) -> Result<Self> {
        // Keep the normal parser first. Mixed lists retain only compatible
        // regular nodes. No refresh or edit may downgrade a secure provider.
        let mut updated = match formats::document(text) {
            Ok(payload) => payload,
            Err(error @ (UNSUPPORTED | INVALID)) => {
                let plain = formats::plain_document(text).map_err(|_| error)?;
                if !preview && !self.plain_vless() {
                    return Err("plain_vless_review");
                }
                plain
            }
            Err(error) => return Err(error),
        };
        updated.origin = self.origin.clone();
        if self.kind == "subscription" {
            updated.kind = "subscription".into();
            updated.link = self.link.clone();
            updated.device_binding = self.device_binding;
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
    let payload = old.download_or_challenge(dir, false, download::fetch)?;
    if payload.device_required() {
        return input::preview(payload);
    }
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
