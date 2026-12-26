use super::{Client, Import, Result, Source, projection};
use crate::local::local_path;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;
use uuid::Uuid;

const MAX_FILE: u64 = 1024 * 1024;
const MAX_FILES: usize = 48;
const MAX_TOTAL: u64 = 16 * MAX_FILE;
const MISSING: &str = "rules_changed";

struct Candidate {
    path: PathBuf,
    client: Client,
    kind: &'static str,
    location: &'static str,
}

#[derive(Default)]
pub(super) struct Files(Vec<Candidate>);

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
            folders.push((pb.clone(), *location));
            folders.push((pb.join("Profiles"), *location));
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
                folders.push((base.join("Profiles"), *location));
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
            if !local_path(&dir) {
                continue;
            }
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.take(512).flatten() {
                if self.0.len() >= MAX_FILES {
                    return;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.ends_with(".ppx") {
                    self.add(entry.path(), Client::Proxifier, "profile", location);
                } else if name.ends_with(".pbprofile")
                    || (name.starts_with("proxybridge-rules") && name.ends_with(".json"))
                {
                    self.add(entry.path(), Client::ProxyBridge, "export", location);
                }
            }
        }
    }

    fn add(&mut self, path: PathBuf, client: Client, kind: &'static str, location: &'static str) {
        if self.0.len() < MAX_FILES
            && local_path(&path)
            && path.is_file()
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
            });
        }
    }

    pub(super) fn discover(&self) -> Vec<Source> {
        let mut remaining = MAX_TOTAL;
        let mut sources = Vec::new();
        for c in &self.0 {
            if c.kind == "installed" {
                // Check the executable's presence, never read it or launch it.
                if sources.iter().any(|s: &Source| s.client == c.client)
                    || self
                        .0
                        .iter()
                        .any(|other| other.client == c.client && other.kind != "installed")
                {
                    continue;
                }
                sources.push(Source {
                    id: c.fingerprint(),
                    client: c.client,
                    kind: c.kind,
                    location: c.location,
                    count: None,
                    modified: None,
                });
                continue;
            }
            let mut s = Source {
                id: c.fingerprint(),
                client: c.client,
                kind: c.kind,
                location: c.location,
                count: None,
                modified: None,
            };
            if let Some((id, data, modified)) = c.load(&mut remaining) {
                s.id = id;
                s.modified = modified;
                s.count = projection::parse(c.client, &data)
                    .ok()
                    .map(|p| p.rows.len());
            }
            sources.push(s);
        }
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
        if id != actual {
            return Err(MISSING);
        }
        projection::parse(c.client, &data)
    }
}

impl Candidate {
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
        if !local_path(&self.path) {
            return None;
        }
        let mut file = File::open(&self.path).ok()?;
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
