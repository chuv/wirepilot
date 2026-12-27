use super::{Client, Import, Result, Source, projection};
use crate::local::{local_path, open_file, profile_title};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;
use uuid::Uuid;

pub(super) const MAX_FILE: u64 = 1024 * 1024;
const MAX_FILES: usize = 48;
const MAX_TOTAL: u64 = 16 * MAX_FILE;
const MISSING: &str = "rules_changed";

struct Candidate {
    path: PathBuf,
    client: Client,
    kind: &'static str,
    location: &'static str,
    active: bool,
}

pub(super) struct Profile {
    pub title: Option<String>,
    pub active: bool,
    pub data: Result<Import>,
}

#[derive(Default)]
pub(super) struct Files(Vec<Candidate>);

#[cfg(target_os = "macos")]
pub(super) fn locations() -> Files {
    let mut files = Files::default();
    if let Some(home) = std::env::home_dir() {
        files.collect_mac(&home, Path::new("/"));
    }
    files
}

#[cfg(windows)]
pub(super) fn locations() -> Files {
    const FOLDERS: [(&str, &str); 6] = [
        ("APPDATA", "roaming"),
        ("LOCALAPPDATA", "local"),
        ("PROGRAMDATA", "shared"),
        ("ProgramFiles", "programs"),
        ("ProgramFiles(x86)", "programs"),
        ("ProgramW6432", "programs"),
    ];
    let mut files = Files::default();
    let mut dirs = vec![];
    for (variable, name) in FOLDERS {
        if let Some(value) = std::env::var_os(variable) {
            let path = PathBuf::from(value);
            dirs.push((path.clone(), name));
            if name == "local" {
                dirs.push((path.join("Programs"), "local"));
            }
        }
    }
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    files.collect(&dirs, home.as_deref());
    files
}

impl Files {
    // Config files and the default ProxyBridge export have priority even if
    // Downloads contains more entries than the directory inspection limit.
    #[cfg(windows)]
    pub(super) fn collect(&mut self, dirs: &[(PathBuf, &'static str)], home: Option<&Path>) {
        let mut folders = Vec::new();
        for (root, location) in dirs {
            let pb = root.join("ProxyBridge");
            self.add(
                pb.join("config.json"),
                Client::ProxyBridge,
                "settings",
                location,
            );
            self.add(
                pb.join("ProxyBridge.exe"),
                Client::ProxyBridge,
                "installed",
                location,
            );
            let profiles = pb.join("profiles");
            // Only compare settings to directory entries. A value from
            // settings.json must never become part of a filesystem path.
            let active = active_profile(&pb);
            self.scan_folder(
                &profiles,
                location,
                Some(Client::ProxyBridge),
                active.as_deref(),
            );
            folders.push((pb, *location));
            for sub in ["Proxifier4", "Proxifier"] {
                let base = root.join(sub);
                self.add(
                    base.join("Default.ppx"),
                    Client::Proxifier,
                    "profile",
                    location,
                );
                self.add(
                    base.join("Proxifier.exe"),
                    Client::Proxifier,
                    "installed",
                    location,
                );
                self.scan_folder(
                    &base.join("Profiles"),
                    location,
                    Some(Client::Proxifier),
                    None,
                );
            }
        }
        if let Some(home) = home {
            for (folder, location) in [
                ("Downloads", "downloads"),
                ("Documents", "documents"),
                ("Desktop", "desktop"),
            ] {
                let base = home.join(folder);
                self.add(
                    base.join("ProxyBridge-Rules.json"),
                    Client::ProxyBridge,
                    "export",
                    location,
                );
                folders.push((base, location));
            }
        }
        for (dir, location) in folders {
            self.scan_folder(&dir, location, None, None);
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn collect_mac(&mut self, home: &Path, root: &Path) {
        let lib = home.join("Library");
        for base in [
            lib.join("Containers/com.interceptsuite.ProxyBridge/Data/Library"),
            lib.clone(),
        ] {
            self.add(
                base.join("Preferences/com.interceptsuite.ProxyBridge.plist"),
                Client::ProxyBridge,
                "settings",
                "preferences",
            );
        }
        let container = lib.join("Containers/com.initex.proxifier.v3.macos/Data");
        for dir in [
            container.join("Profiles"),
            lib.join("Application Support/Proxifier/Profiles"),
        ] {
            self.scan_folder(&dir, "local", Some(Client::Proxifier), None);
        }
        self.add(
            root.join("Library/Application Support/Proxifier/Profiles/Default.ppx"),
            Client::Proxifier,
            "profile",
            "shared",
        );
        for folder in [root.join("Applications"), home.join("Applications")] {
            for (file, client) in [
                ("ProxyBridge.app", Client::ProxyBridge),
                ("Proxifier.app", Client::Proxifier),
            ] {
                self.add(folder.join(file), client, "installed", "programs");
            }
        }
    }

    fn scan_folder(
        &mut self,
        dir: &Path,
        location: &'static str,
        only: Option<Client>,
        active: Option<&str>,
    ) {
        if !local_path(dir) {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<_> = entries.take(512).flatten().map(|e| e.path()).collect();
        let current = active.map(|a| format!("{a}.pbprofile"));
        let is_active = |path: &Path| {
            current.as_ref().is_some_and(|active| {
                path.file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case(active.as_str()))
            })
        };
        paths.sort_by(|a, b| is_active(b).cmp(&is_active(a)).then_with(|| a.cmp(b)));
        for path in paths {
            if self.0.len() >= MAX_FILES {
                return;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let name = name.to_ascii_lowercase();
            let (client, kind) = if name.ends_with(".ppx") {
                (Client::Proxifier, "profile")
            } else if name.ends_with(".pbprofile") {
                (
                    Client::ProxyBridge,
                    if only.is_some() { "profile" } else { "export" },
                )
            } else if name.starts_with("proxybridge-rules") && name.ends_with(".json") {
                (Client::ProxyBridge, "export")
            } else {
                continue;
            };
            if only.is_some_and(|filter| filter != client) {
                continue;
            }
            let current = is_active(&path);
            let before = self.0.len();
            self.add(path, client, kind, location);
            if current && self.0.len() > before {
                self.0[before].active = true;
            }
        }
    }

    fn add(&mut self, path: PathBuf, client: Client, kind: &'static str, location: &'static str) {
        if self.0.len() < MAX_FILES
            && local_path(&path)
            && (if cfg!(target_os = "macos") && kind == "installed" {
                path.is_dir()
            } else {
                path.is_file()
            })
            && !self
                .0
                .iter()
                .any(|c| c.path.as_os_str().eq_ignore_ascii_case(path.as_os_str()))
        {
            self.0.push(Candidate {
                path,
                client,
                kind,
                location,
                active: false,
            });
        }
    }

    pub(super) fn discover(&self) -> Vec<Source> {
        let mut remaining = MAX_TOTAL;
        let mut sources = Vec::new();
        for c in &self.0 {
            let placeholder = Source {
                id: c.fingerprint(),
                client: c.client,
                kind: c.kind,
                location: c.location,
                title: None,
                active: c.active,
                count: None,
                modified: None,
            };
            if c.kind == "installed" {
                // Check the executable's presence, never read it or launch it.
                if !sources.iter().any(|s: &Source| s.client == c.client)
                    && !self
                        .0
                        .iter()
                        .any(|other| other.client == c.client && other.kind != "installed")
                {
                    sources.push(placeholder);
                }
                continue;
            }
            let Some((id, data, modified)) = c.load(&mut remaining) else {
                sources.push(placeholder);
                continue;
            };
            for (index, profile) in c.profiles(&data).into_iter().enumerate() {
                sources.push(Source {
                    id: format!("{id}.{index}"),
                    client: c.client,
                    kind: c.kind,
                    location: c.location,
                    title: profile.title,
                    active: profile.active,
                    modified,
                    count: profile.data.ok().map(|data| data.rows.len()),
                });
            }
        }
        sources.sort_by_key(|s| (!s.active, s.kind == "export"));
        sources
    }

    pub(super) fn read(&self, id: &str) -> Result<Import> {
        let Some((path_id, _)) = id.split_once('.') else {
            return Err(MISSING);
        };
        let c = self
            .0
            .iter()
            .find(|c| c.kind != "installed" && c.fingerprint() == path_id)
            .ok_or(MISSING)?;
        let mut remaining = MAX_FILE;
        let (actual, data, _) = c.load(&mut remaining).ok_or(MISSING)?;
        let (base, index) = id.rsplit_once('.').ok_or(MISSING)?;
        if base != actual {
            return Err(MISSING);
        }
        let index = index.parse::<usize>().map_err(|_| MISSING)?;
        c.profiles(&data)
            .into_iter()
            .nth(index)
            .ok_or(MISSING)?
            .data
    }
}

impl Candidate {
    fn profiles(&self, data: &[u8]) -> Vec<Profile> {
        #[cfg(target_os = "macos")]
        if self.client == Client::ProxyBridge {
            return super::mac::preferences(data);
        }
        let title = if self.kind == "profile" {
            self.path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(profile_title)
        } else {
            None
        };
        vec![Profile {
            title,
            active: self.active,
            data: projection::parse(self.client, data, cfg!(target_os = "macos")),
        }]
    }

    fn hash(&self) -> Sha256 {
        static SALT: OnceLock<Uuid> = OnceLock::new();
        Sha256::new()
            .chain_update(SALT.get_or_init(Uuid::new_v4).as_bytes())
            .chain_update(self.path.as_os_str().as_encoded_bytes())
    }

    fn fingerprint(&self) -> String {
        format!("{:x}", self.hash().finalize())
    }

    fn load(&self, remaining: &mut u64) -> Option<(String, Vec<u8>, Option<u64>)> {
        let mut file = open_file(&self.path).ok()??;
        let meta = file.metadata().ok()?;
        let limit = MAX_FILE.min(*remaining);
        if !meta.is_file() || meta.len() > limit || limit == 0 {
            return None;
        }
        let mut data = Vec::new();
        let result = (&mut file).take(limit + 1).read_to_end(&mut data);
        *remaining = remaining.saturating_sub(data.len() as u64);
        if result.is_err() || data.len() as u64 > limit {
            return None;
        }
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let path_id = self.fingerprint();
        let checksum = self.hash().chain_update([0]).chain_update(&data).finalize();
        Some((format!("{path_id}.{checksum:x}"), data, modified))
    }
}

#[cfg(windows)]
fn active_profile(base: &Path) -> Option<String> {
    let settings = open_file(&base.join("settings.json")).ok()??;
    let mut data = Vec::new();
    settings.take(65537).read_to_end(&mut data).ok()?;
    if data.len() > 65536 {
        return None;
    }
    let obj: serde_json::Value =
        serde_json::from_slice(data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&data)).ok()?;
    obj["ActiveProfileName"]
        .as_str()
        .filter(|s| s.len() <= 512)
        .map(str::to_owned)
}
