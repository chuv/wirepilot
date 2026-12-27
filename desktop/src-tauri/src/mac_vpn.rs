//! macOS corporate VPN. Keep profile records, certificate selection and
//! the two-phase authentication exchange outside WebView and diagnostics.
use crate::{
    Desktop, Result, blocking, cisco, cisco::auth, diagnostics, imports::vault, mac_tunnel::Client,
    system::Cisco,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;
use tauri::{AppHandle, Manager};
use uuid::Uuid;

const STORAGE: &str = "oc_storage";
const CERT: &str = "oc_certificate";
const CONFLICT: &str = "oc_conflict";
const BUSY: &str = "oc_busy";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    host: String,
    group: String,
    identity: String,
}

fn valid_identity(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

// Only an explicit profile edit can show this native picker. Authentication
// always reopens the exact saved identity, even after a Keychain change.
fn choose_identity(
    identities: &[(String, String)],
    prompt: impl FnOnce(&[String]) -> Result<usize>,
) -> Result<String> {
    if identities.is_empty() || identities.iter().any(|(id, _)| !valid_identity(id)) {
        return Err(CERT);
    }
    // Keychain may return the same leaf several times. Only its full SHA-256
    // identifies a choice, never the subject name or the displayed prefix.
    let mut seen = HashSet::new();
    let identities: Vec<_> = identities
        .iter()
        .filter(|(id, _)| seen.insert(id.to_ascii_lowercase()))
        .collect();
    let index = if identities.len() == 1 {
        0
    } else {
        let titles: Vec<_> = identities
            .iter()
            .enumerate()
            .map(|(i, (id, label))| {
                let short: String = label.trim().chars().take(32).collect();
                let name = if short.is_empty() {
                    crate::locale::text("Без имени", "Unnamed")
                } else {
                    &short
                };
                // A unique title also prevents NSPopUpButton from coalescing
                // same-named menu items. Keep the fingerprint visible on the left.
                format!("{}. {} · {name}", i + 1, &id[..16])
            })
            .collect();
        prompt(&titles)?
    };
    Ok(identities.get(index).ok_or(CERT)?.0.to_ascii_lowercase())
}

fn check_id(value: &str) -> Result<()> {
    let id = Uuid::parse_str(value).map_err(|_| STORAGE)?;
    if id.get_version_num() == 4 && id.to_string() == value {
        Ok(())
    } else {
        Err(STORAGE)
    }
}

fn directory(app: &AppHandle) -> Result<PathBuf> {
    app.path()
        .app_local_data_dir()
        .map(|dir| dir.join("work-vpn"))
        .map_err(|_| STORAGE)
}

// Only an opaque ID goes in the selector. A passive status refresh must
// never unlock Keychain, prompt for a certificate or make a network request.
fn selected(dir: &Path) -> Result<Option<String>> {
    let path = dir.join("profile.id");
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match part.symlink_metadata() {
            Ok(m) if part == path && m.is_file() && m.nlink() == 1 && m.len() == 36 => {}
            Ok(m) if part != path && m.is_dir() => {}
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            _ => return Err(STORAGE),
        }
    }
    let mut id = String::new();
    File::open(path)
        .and_then(|f| f.take(37).read_to_string(&mut id))
        .map_err(|_| STORAGE)?;
    check_id(&id)?;
    Ok(Some(id))
}

fn store(dir: &Path, profile: &Profile) -> Result<()> {
    let previous = selected(dir)?;
    let id = vault::write_secret(dir, profile).map_err(|_| STORAGE)?;
    let temp = dir.join(format!("{}.tmp", Uuid::new_v4()));
    let publish = (|| {
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let result = file.write_all(id.as_bytes()).and_then(|_| file.sync_all());
        drop(file);
        result
            .and_then(|_| fs::rename(&temp, dir.join("profile.id")))
            .inspect_err(|_| {
                let _ = fs::remove_file(&temp);
            })
    })();
    if publish.is_err() {
        let _ = vault::remove_secret(dir, &id);
        return Err(STORAGE);
    }
    if let Some(old) = previous {
        // The atomic rename has committed the new, independently sealed
        // profile. Do not lose that profile if old-key cleanup is denied.
        let _ = vault::remove_secret(dir, &old);
    }
    Ok(())
}

fn forget(dir: &Path) -> Result<()> {
    if let Some(id) = selected(dir)? {
        vault::remove_secret(dir, &id).map_err(|_| STORAGE)?;
        fs::remove_file(dir.join("profile.id")).map_err(|_| STORAGE)?;
    }
    Ok(())
}

fn configure(host: String, group: String) -> Result<Profile> {
    if !cisco::valid_gateway(&host, &group) {
        return Err("oc_profile");
    }
    let identity = choose_identity(&auth::identities()?, auth::pick_identity)?;
    Ok(Profile {
        host,
        group,
        identity,
    })
}

// Only the saved connection settings live for this process. The vault
// key, client identity, TLS session and VPN cookie are never cached here.
#[derive(Default)]
struct ProfileCache(Option<(vault::VpnRecord, Profile)>);

impl ProfileCache {
    fn load(&mut self, dir: &Path) -> Result<&Profile> {
        self.load_with(dir, vault::VpnRecord::read)
    }

    fn load_with(
        &mut self,
        dir: &Path,
        unlock: impl FnOnce(&mut vault::VpnRecord) -> Result<Profile>,
    ) -> Result<&Profile> {
        let old = self.0.take();
        let id = selected(dir)?.ok_or("oc_missing")?;
        let mut record = vault::VpnRecord::open(dir, &id).map_err(|_| STORAGE)?;
        let profile = match old {
            Some((prior, value)) if prior == record => value,
            _ => {
                let value = unlock(&mut record).map_err(|code| match code {
                    "oc_keychain" => code,
                    _ => STORAGE,
                })?;
                if !cisco::valid_gateway(&value.host, &value.group)
                    || !valid_identity(&value.identity)
                {
                    return Err(STORAGE);
                }
                value
            }
        };
        Ok(&self.0.insert((record, profile)).1)
    }
}

#[derive(Serialize)]
pub(super) struct Status {
    #[serde(flatten)]
    adapter: Cisco,
    #[serde(rename = "ciscoError", skip_serializing_if = "Option::is_none")]
    cisco_error: Option<&'static str>,
    openconnect: Details,
}

#[derive(Serialize)]
struct Details {
    available: bool,
    configured: bool,
    importable: bool,
    running: bool,
    error: Option<&'static str>,
}

#[derive(Default)]
pub(super) struct Vpn {
    profile: ProfileCache,
    client: Option<Client>,
    error: Option<&'static str>,
}

fn require_idle_cisco(status: Result<Cisco>) -> Result<()> {
    if status?.connected {
        return Err(CONFLICT);
    }
    Ok(())
}

// Failure to read the CLI is not evidence that Cisco is disconnected.
// Keep profile editing available, with neither client offered for startup.
// If we already own a tunnel, only its Stop action remains available.
fn combine_status(
    legacy: Result<Cisco>,
    current: Option<Cisco>,
    mut openconnect: Details,
) -> Status {
    let mut adapter = Cisco {
        installed: false,
        connected: false,
        dns: false,
        routes: 0,
    };
    match legacy {
        Err(code) => {
            openconnect.available = openconnect.running;
            openconnect.error = Some(code);
        }
        Ok(cisco) if !openconnect.running => adapter = cisco,
        Ok(cisco) => {
            adapter.installed = cisco.installed;
            if cisco.connected {
                openconnect.error = Some(CONFLICT);
            } else if let Some(network) = current.filter(|s| s.connected) {
                adapter.connected = true;
                adapter.dns = network.dns;
                adapter.routes = network.routes;
            }
        }
    }
    Status {
        adapter,
        cisco_error: legacy.err(),
        openconnect,
    }
}

impl Vpn {
    fn snapshot(&mut self) -> Option<Cisco> {
        match self.client.as_mut()?.snapshot() {
            Ok(state) => {
                self.error = (!state.connected).then_some("oc_routes");
                Some(state)
            }
            Err(code) => {
                if code == "oc_stopped" {
                    self.client = None;
                }
                self.error = Some(code);
                None
            }
        }
    }

    pub fn running(&mut self) -> bool {
        let _ = self.snapshot();
        self.client.is_some()
    }

    fn status(&mut self, dir: &Path) -> Status {
        let current = self.snapshot();
        let running = self.client.is_some();
        let mut error = self.error;
        let configured = match selected(dir) {
            Ok(id) => id.is_some(),
            Err(_) => {
                error = error.or(Some(STORAGE));
                false
            }
        };
        combine_status(
            cisco::cisco(),
            current,
            Details {
                running,
                available: running || Client::available(),
                configured,
                importable: !running && cisco::preferences().is_ok(),
                error,
            },
        )
    }

    fn start(&mut self, state: &Desktop, dir: &Path) -> Result<()> {
        if self.running() {
            return self.error.map_or(Ok(()), Err);
        }
        Client::check_helper()?;
        require_idle_cisco(cisco::fresh_status())?;
        let profile = self.profile.load(dir)?;
        let (cookie, pin) = auth::authenticate(&profile.host, &profile.group, &profile.identity)?;
        // An external Cisco session can start while TLS or Keychain waits.
        state.check_active()?;
        require_idle_cisco(cisco::fresh_status())?;
        let mut client = Client::start(&profile.host, cookie, pin)?;
        state.check_active()?;
        if !client.snapshot()?.connected {
            return Err("oc_routes");
        }
        self.client = Some(client);
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        if let Some(client) = self.client.as_mut() {
            // Keep the handle on failure so a subsequent Stop can retry.
            client.stop()?;
            self.client = None;
        }
        Ok(())
    }

    pub fn shutdown(&mut self, app: &AppHandle) -> Result<()> {
        self.profile = ProfileCache::default();
        if self.client.is_none() {
            return Ok(());
        }
        let started = Instant::now();
        let result = self.stop();
        diagnostics::Entry::new("oc_disconnect", started)
            .outcome(result.err())
            .write(app);
        result
    }
}

pub(super) fn status(app: &AppHandle) -> Result<Status> {
    let state = app.state::<Desktop>();
    let mut vpn = state.vpn.try_lock().map_err(|_| BUSY)?;
    Ok(vpn.status(&directory(app)?))
}

async fn edit(
    app: AppHandle,
    prepare: impl FnOnce() -> Result<Option<Profile>> + Send + 'static,
) -> Result<Status> {
    blocking(move || {
        let dir = directory(&app)?;
        let state = app.state::<Desktop>();
        state.check_active()?;
        // All transitions use this nonblocking gate. Shutdown never takes it.
        // Release the VPN mutex before AppKit synchronizes with the main thread.
        let _transition = state.cisco_lock.try_lock().map_err(|_| BUSY)?;
        if state.vpn.try_lock().map_err(|_| BUSY)?.running() {
            return Err(BUSY);
        }
        let profile = prepare()?;
        let mut vpn = state.vpn.try_lock().map_err(|_| BUSY)?;
        state.check_active()?;
        if vpn.running() {
            return Err(BUSY);
        }
        vpn.profile = ProfileCache::default();
        match profile {
            Some(profile) => store(&dir, &profile)?,
            None => forget(&dir)?,
        }
        vpn.error = None;
        Ok(vpn.status(&dir))
    })
    .await
}

#[tauri::command]
pub(super) async fn openconnect_configure(
    app: AppHandle,
    host: String,
    group: String,
) -> Result<Status> {
    edit(app, move || configure(host, group).map(Some)).await
}

#[tauri::command]
pub(super) async fn openconnect_import(app: AppHandle) -> Result<Status> {
    edit(app, || {
        let (host, group) = cisco::preferences().map_err(|_| "oc_import")?;
        configure(host, group).map(Some)
    })
    .await
}

#[tauri::command]
pub(super) async fn openconnect_forget(app: AppHandle) -> Result<Status> {
    edit(app, || Ok(None)).await
}

#[tauri::command]
pub(super) async fn openconnect_set(app: AppHandle, enabled: bool) -> Result<Status> {
    blocking(move || {
        let started = Instant::now();
        let state = app.state::<Desktop>();
        let core = state.core.try_lock().map_err(|_| "session_busy")?;
        state.check_active()?;
        if core.intercepting() {
            return Err("bridge_active");
        }
        let _lock = state.cisco_lock.try_lock().map_err(|_| "cisco_busy")?;
        let mut vpn = state.vpn.try_lock().map_err(|_| BUSY)?;
        let dir = directory(&app)?;
        let transition = if enabled {
            vpn.start(&state, &dir)
        } else {
            vpn.stop()
        };
        vpn.error = transition.err();
        let result = transition.map(|_| vpn.status(&dir));
        diagnostics::Entry::new(
            if enabled {
                "oc_connect"
            } else {
                "oc_disconnect"
            },
            started,
        )
        .outcome(result.as_ref().err().copied())
        .write(&app);
        result
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_choice_requires_explicit_selection_only_for_multiple_candidates() {
        let items = [
            ("a".repeat(64), "Synthetic".to_owned()),
            ("b".repeat(64), "Synthetic".to_owned()),
        ];
        let no_prompt = |_: &[String]| -> Result<usize> { panic!("unexpected picker") };
        assert_eq!(choose_identity(&[], no_prompt), Err(CERT));
        assert_eq!(
            choose_identity(&items[..1], no_prompt),
            Ok(items[0].0.clone())
        );
        assert_eq!(
            choose_identity(&[("ид".into(), "".into())], no_prompt),
            Err(CERT)
        );
        let picked = choose_identity(&items, |titles| {
            assert_eq!(titles.len(), 2);
            assert_ne!(titles[0], titles[1]);
            assert!(titles[1].contains(&items[1].0[..16]));
            assert!(!titles[1].contains(&items[1].0));
            Ok(1)
        });
        assert_eq!(picked, Ok(items[1].0.clone()));
        assert_eq!(
            choose_identity(&items, |_| Err("oc_cancelled")),
            Err("oc_cancelled")
        );
        assert_eq!(choose_identity(&items, |_| Ok(2)), Err(CERT));
    }

    #[test]
    fn identity_choice_collapses_copies_only_by_full_fingerprint() {
        let id = "a".repeat(64);
        let copy = (id.clone(), "Synthetic".to_owned());
        let copies = [
            copy.clone(),
            (id.to_ascii_uppercase(), "Another label".to_owned()),
            copy.clone(),
            copy.clone(),
        ];
        assert_eq!(
            choose_identity(&copies, |_| panic!("unexpected picker")),
            Ok(id.clone())
        );
        // Distinct certificates can have the same title and prefix.
        let other = (format!("{}b", &id[..63]), copy.1.clone());
        let items = [other.clone(), copy.clone(), other.clone(), copy];
        let selected = choose_identity(&items, |titles| {
            assert_eq!(titles.len(), 2);
            assert_ne!(titles[0], titles[1]);
            Ok(1)
        });
        assert_eq!(selected, Ok(id));
        assert_eq!(choose_identity(&items, |_| Ok(0)), Ok(other.0));
        assert_eq!(choose_identity(&items, |_| Ok(2)), Err(CERT));
        assert_eq!(
            choose_identity(&items, |_| Err("oc_cancelled")),
            Err("oc_cancelled")
        );
    }

    #[test]
    fn profile_selector_requires_a_canonical_v4_id() {
        let id = Uuid::new_v4().to_string();
        assert!(check_id(&id).is_ok());
        for value in [
            "../fake",
            &id.replace('-', ""),
            &format!("{id}\n"),
            &Uuid::nil().to_string(),
        ] {
            assert_eq!(check_id(value), Err(STORAGE));
        }
    }

    #[test]
    fn unknown_cisco_keeps_profile_access_but_never_confirms_or_starts_a_tunnel() {
        let profile = |running: bool| Details {
            available: true,
            configured: true,
            importable: !running,
            running,
            error: None,
        };
        let connected = Cisco {
            installed: true,
            connected: true,
            dns: true,
            routes: 5,
        };
        for code in ["cisco_gui_active", "cisco_state_unknown", "cisco_timeout"] {
            assert_eq!(require_idle_cisco(Err(code)), Err(code));
            let idle = combine_status(Err(code), None, profile(false));
            assert!(!idle.adapter.installed && !idle.adapter.connected);
            assert!(idle.openconnect.importable && idle.openconnect.configured);
            assert!(!idle.openconnect.available && !idle.openconnect.running);
            assert_eq!(idle.openconnect.error, Some(code));
            assert_eq!(serde_json::to_value(idle).unwrap()["ciscoError"], code);

            let owned = combine_status(Err(code), Some(connected), profile(true));
            assert!(owned.openconnect.running);
            assert!(!owned.adapter.connected && !owned.adapter.dns);
            assert_eq!(owned.adapter.routes, 0);
            assert_eq!(owned.cisco_error, Some(code));
        }
        let active = combine_status(Ok(connected), None, profile(false));
        assert!(active.adapter.installed && active.adapter.connected && active.adapter.dns);
        assert_eq!(active.adapter.routes, 5);
        assert_eq!(require_idle_cisco(Ok(connected)), Err(CONFLICT));
        let conflict = combine_status(Ok(connected), Some(connected), profile(true));
        assert_eq!(conflict.openconnect.error, Some(CONFLICT));
        assert!(conflict.openconnect.running && !conflict.adapter.connected);
        assert!(
            require_idle_cisco(Ok(Cisco {
                connected: false,
                ..connected
            }))
            .is_ok()
        );
    }

    #[test]
    fn only_status_fields_leave_native_vpn() {
        let status = Status {
            cisco_error: None,
            adapter: Cisco {
                installed: true,
                connected: true,
                dns: true,
                routes: 4,
            },
            openconnect: Details {
                available: true,
                configured: true,
                importable: false,
                running: true,
                error: None,
            },
        };
        assert_eq!(
            serde_json::to_value(status).unwrap(),
            serde_json::json!({
                "installed": true, "connected": true, "dns": true, "routes": 4,
                "openconnect": {
                    "available": true, "configured": true, "importable": false, "running": true, "error": null
                }
            })
        );
    }

    #[test]
    fn mac_reconnect_reuses_only_an_unchanged_unlocked_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let id = Uuid::new_v4().to_string();
        let selector = dir.join("profile.id");
        let file = dir.join(format!("vpn-{id}.wpk"));
        let mut data = b"WPKC\x01\x02".to_vec();
        data.extend([1; 32]);
        fs::write(&selector, &id).unwrap();
        fs::write(&file, &data).unwrap();
        let mut cache = ProfileCache::default();
        let unlock = |_: &mut vault::VpnRecord| {
            Ok(Profile {
                host: "vpn.example.test".to_owned(),
                group: "synthetic".to_owned(),
                identity: "a".repeat(64),
            })
        };
        let denied = |_: &mut vault::VpnRecord| Err("oc_keychain");
        assert_eq!(cache.load_with(&dir, denied).err(), Some("oc_keychain"));
        assert!(cache.0.is_none());
        assert!(cache.load_with(&dir, unlock).is_ok());
        assert!(cache.load_with(&dir, denied).is_ok());
        assert_eq!(
            ProfileCache::default().load_with(&dir, denied).err(),
            Some("oc_keychain")
        );
        data[8] ^= 1;
        fs::write(&file, &data).unwrap();
        assert_eq!(cache.load_with(&dir, denied).err(), Some("oc_keychain"));
        assert!(cache.0.is_none());
        assert!(cache.load_with(&dir, unlock).is_ok());
        fs::remove_file(&file).unwrap();
        assert_eq!(cache.load_with(&dir, denied).err(), Some(STORAGE));
        assert!(cache.0.is_none());
        fs::write(&file, &data).unwrap();
        assert!(cache.load_with(&dir, unlock).is_ok());
        let next = Uuid::new_v4().to_string();
        fs::write(dir.join(format!("vpn-{next}.wpk")), &data).unwrap();
        fs::write(&selector, next).unwrap();
        assert_eq!(cache.load_with(&dir, denied).err(), Some("oc_keychain"));
        fs::remove_file(selector).unwrap();
        assert_eq!(cache.load_with(&dir, denied).err(), Some("oc_missing"));
        assert!(cache.0.is_none());
    }

    #[test]
    #[ignore = "Requires an isolated macOS test account with an unlocked Keychain"]
    fn profile_replacement_in_keychain() {
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("wirepilot-mac-vpn-{}", Uuid::new_v4()));
        let mut profile = Profile {
            host: "vpn.example.test".to_owned(),
            group: "synthetic".to_owned(),
            identity: "a".repeat(64),
        };
        let mut cache = ProfileCache::default();
        assert_eq!(cache.load(&dir).err(), Some("oc_missing"));
        store(&dir, &profile).unwrap();
        let first = selected(&dir).unwrap().unwrap();
        assert!(cache.load(&dir).unwrap().host == profile.host);
        assert!(
            cache
                .load_with(&dir, |_| panic!("unexpected second unlock"))
                .is_ok()
        );
        for entry in fs::read_dir(&dir).unwrap() {
            let contents = fs::read(entry.unwrap().path()).unwrap();
            let text = String::from_utf8_lossy(&contents);
            assert!(!text.contains("example.test") && !text.contains("synthetic"));
        }
        profile.identity = "b".repeat(64);
        profile.group.clear();
        store(&dir, &profile).unwrap();
        assert!(vault::read_secret::<Profile>(&dir, &first).is_err());
        assert!(cache.load(&dir).unwrap().identity == profile.identity);
        assert!(cache.load(&dir).unwrap().group.is_empty());
        forget(&dir).unwrap();
        forget(&dir).unwrap();
        assert_eq!(cache.load(&dir).err(), Some("oc_missing"));
        fs::remove_dir(dir).unwrap();
    }
}
