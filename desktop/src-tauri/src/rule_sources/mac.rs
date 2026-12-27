//! Read ProxyBridge's saved UserDefaults without launching its CLI, opening
//! a network extension or accessing the Keychain. In 4.x the active profile
//! lives in the working keys. Its profile.<name> snapshot can be stale.
use super::{
    Client, Import, Result,
    projection::{self, INVALID, Row, skip},
    scan::{MAX_FILE, Profile},
};
use crate::local::{decode_plist, local_path, open_file, profile_title};
use plist::{Dictionary, Value};
use serde_json::{Value as Json, json};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

pub(super) fn preferences(bytes: &[u8]) -> Vec<Profile> {
    let Some(Value::Dictionary(prefs)) = decode_plist(bytes) else {
        return vec![Profile {
            title: None,
            active: false,
            data: Err(INVALID),
        }];
    };
    let active = prefs.get("activeProfile").and_then(Value::as_string);
    let mut list = vec![Profile {
        title: active.and_then(profile_title),
        active: active.is_some(),
        data: profile(&prefs, ""),
    }];
    let mut seen = HashSet::new();
    if let Some(names) = prefs.get("profiles").and_then(Value::as_array) {
        for name in names.iter().filter_map(Value::as_string).take(48) {
            if Some(name) == active || name.is_empty() || name.len() > 512 || !seen.insert(name) {
                continue;
            }
            list.push(Profile {
                title: profile_title(name),
                active: false,
                data: profile(&prefs, &format!("profile.{name}.")),
            });
        }
    }
    list
}

fn profile(prefs: &Dictionary, prefix: &str) -> Result<Import> {
    let field = |key| prefs.get(&format!("{prefix}{key}"));
    let mut doc = json!({});
    if let Some(rules) = field("proxyRules") {
        doc["proxyRules"] = serde_json::to_value(rules).map_err(|_| INVALID)?;
    } else {
        doc["proxyRules"] = json!([]);
    }
    if let Some(configs) = field("proxyConfigs") {
        doc["proxyConfigs"] = match configs {
            Value::Data(bytes) => serde_json::from_slice(bytes).map_err(|_| INVALID)?,
            Value::Array(_) => serde_json::to_value(configs).map_err(|_| INVALID)?,
            _ => return Err(INVALID),
        };
    }
    for key in ["defaultProxyId", "proxyType"] {
        if let Some(value) = field(key) {
            doc[key] = Json::String(value.as_string().ok_or(INVALID)?.into());
        }
    }
    projection::parse(
        Client::ProxyBridge,
        &serde_json::to_vec(&doc).map_err(|_| INVALID)?,
        true,
    )
}

// A process name or signing identifier must never imply "all helpers inside
// this bundle". Resolve it to the main executable. Only an explicit bundle
// pattern can include helpers. Do not query arbitrary locations from input.
#[derive(Default)]
struct Catalogue(HashMap<String, Option<String>>);

impl Catalogue {
    fn insert(&mut self, key: &str, path: &str) {
        self.0
            .entry(key.to_lowercase())
            .and_modify(|previous| {
                if previous.as_deref() != Some(path) {
                    *previous = None;
                }
            })
            .or_insert_with(|| Some(path.to_owned()));
    }

    fn applications(&mut self, dir: &Path) {
        if !local_path(dir) {
            return;
        }
        let Ok(entries) = dir.read_dir() else {
            return;
        };
        for entry in entries.take(1024).flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "app") {
                self.bundle(&path);
            }
        }
    }

    fn bundle(&mut self, app: &Path) -> Option<()> {
        let file = open_file(&app.join("Contents/Info.plist")).ok()??;
        if file.metadata().ok()?.len() > MAX_FILE {
            return None;
        }
        let mut bytes = vec![];
        file.take(MAX_FILE + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > MAX_FILE {
            return None;
        }
        let info = decode_plist(&bytes)?;
        let dict = info.as_dictionary()?;
        let name = dict.get("CFBundleExecutable")?.as_string()?;
        if name.contains('/') || matches!(name, "" | "." | "..") {
            return None;
        }
        let exe = app.join("Contents/MacOS").join(name);
        let path = executable(&exe)?;
        let app = app.to_str()?;
        self.insert(app, app);
        self.insert(path, path);
        self.insert(name, path);
        if let Some(id) = dict.get("CFBundleIdentifier").and_then(Value::as_string) {
            self.insert(id, path);
        }
        Some(())
    }

    fn lookup(&self, selector: &str) -> Option<String> {
        if let Some(resolved) = self.0.get(&selector.to_lowercase()) {
            return resolved.clone();
        }
        // An exact helper path is narrower than its parent bundle. Check
        // only within a recognised local app. Reject redirected components.
        let (prefix, _) = selector.split_once(".app/Contents/")?;
        let root = format!("{prefix}.app");
        if self.0.get(&root.to_lowercase())?.as_deref()? != root {
            return None;
        }
        executable(Path::new(selector)).map(str::to_owned)
    }

    fn apply(&self, data: Import) -> Import {
        let mut rows = vec![];
        for row in data.rows {
            let Row::Rule {
                apps,
                enabled,
                direct,
                protocol,
                partial,
            } = row
            else {
                rows.push(row);
                continue;
            };
            let mut found = Vec::new();
            let mut missing = false;
            for selector in apps.split(';') {
                if let Some(path) = self.lookup(selector) {
                    if !found.contains(&path) {
                        found.push(path);
                    }
                } else {
                    missing = true;
                }
            }
            // Browse in 4.3 writes both a bundle ID and /App.app/*.
            // Suppress redundant executable entries within this rule only.
            let bundles: Vec<_> = found
                .iter()
                .filter(|p| p.ends_with(".app"))
                .map(|p| format!("{p}/"))
                .collect();
            found.retain(|p| !bundles.iter().any(|bundle| p.starts_with(bundle)));
            if found.is_empty() {
                rows.push(skip("unresolved"));
            } else {
                rows.push(Row::Rule {
                    apps: found.join(";"),
                    enabled,
                    direct,
                    protocol,
                    partial: if missing { Some("unresolved") } else { partial },
                });
            }
        }
        Import {
            client: data.client,
            rows,
        }
    }
}

fn executable(path: &Path) -> Option<&str> {
    let text = path.to_str()?;
    if text.len() > 1023
        || text.contains(['*', '?', ',', ';'])
        || text.chars().any(char::is_control)
        || !local_path(path)
    {
        return None;
    }
    let meta = path.metadata().ok()?;
    (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(text)
}

pub(super) fn resolve(data: Import) -> Import {
    let names: HashSet<_> = data
        .rows
        .iter()
        .filter_map(|row| match row {
            Row::Rule { apps, .. } => Some(apps.split(';')),
            _ => None,
        })
        .flatten()
        .collect();
    let mut catalogue = Catalogue::default();
    if names
        .iter()
        .any(|name| !name.starts_with('/') || name.contains(".app"))
    {
        let mut roots = vec![
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
        ];
        if let Some(home) = std::env::home_dir() {
            roots.push(home.join("Applications"));
        }
        for root in roots {
            catalogue.applications(&root);
            catalogue.applications(&root.join("Utilities"));
        }
    }
    for name in names {
        for dir in ["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"] {
            if name.starts_with('/') && Path::new(name).parent() != Some(Path::new(dir)) {
                continue;
            }
            let path = Path::new(dir).join(name);
            if let Some(exe) = executable(&path) {
                catalogue.insert(name, exe);
            }
        }
    }
    catalogue.apply(data)
}
