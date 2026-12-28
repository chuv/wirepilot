//! Corporate VPN lifetime is independent of the proxy. The controller owns
//! exactly one OpenConnect child. External Secure Client sessions stay external.
mod access;
mod network;
mod pipe;
mod process;

use crate::{Desktop, Result, blocking, diagnostics, session, system};
use network::Network;
use process::Client;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager};

const FAILED: &str = "oc_failed";
// The session outlives individual interception workers. Pin its first
// complete network until disconnect, including while interception is off.
static BINDING: Mutex<Option<(String, Network)>> = Mutex::new(None);

/// Also sampled when the independent relay and TCP journal are initialized.
pub(crate) fn luid() -> Option<u64> {
    BINDING.lock().ok()?.as_ref().map(|(_, net)| net.id)
}

pub(crate) fn bridge_binding() -> Result<Option<(u64, String)>> {
    let binding = BINDING.lock().map_err(|_| "routes_unavailable")?;
    let Some((alias, initial)) = binding.as_ref() else {
        return Ok(None);
    };
    let current = network::inspect(alias)?;
    if system::cisco()?.connected || !current.covers(initial) {
        return Err("routes_changed");
    }
    Ok(Some((
        current.id,
        wirepilot::windows::work_vpn_digest(&current.routes),
    )))
}

#[derive(Default)]
pub(super) struct Vpn {
    client: Option<Client>,
    error: Option<&'static str>,
}

#[derive(Serialize)]
pub(super) struct Status {
    #[serde(flatten)]
    adapter: system::Cisco,
    openconnect: Details,
}
#[derive(Serialize)]
struct Details {
    available: bool,
    configured: bool,
    importable: bool,
    running: bool,
    error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conflict: Option<bool>,
}

impl Vpn {
    pub fn running(&mut self) -> bool {
        if let Some(client) = &mut self.client
            && !client.alive()
        {
            self.client = None;
            BINDING.lock().unwrap_or_else(|e| e.into_inner()).take();
            self.error = Some("oc_stopped");
        }
        self.client.is_some()
    }

    fn status(&mut self, dir: &Path, interceptor: Option<bool>) -> Result<Status> {
        let running = self.running();
        let legacy = system::cisco();
        // An unavailable or ambiguous native Cisco session must never hide
        // the disconnect control for our own running child.
        let conflict = !legacy.as_ref().is_ok_and(|s| !s.connected);
        let mut adapter = match legacy {
            Ok(status) => status,
            Err(_) if running => system::Cisco {
                installed: false,
                connected: false,
                dns: false,
                routes: 0,
            },
            Err(e) => return Err(e),
        };
        let mut error = self.error;
        if let Some(client) = &self.client {
            let current = network::inspect(&client.alias).unwrap_or_default();
            let ready = !conflict
                && BINDING
                    .lock()
                    .map_err(|_| "oc_busy")?
                    .as_ref()
                    .is_some_and(|(_, initial)| current.covers(initial));
            if !ready {
                error = Some(if conflict { "oc_conflict" } else { "oc_routes" });
            }
            adapter.connected = ready;
            adapter.dns = ready && current.dns;
            adapter.routes = if ready {
                current.routes.len() as u32
            } else {
                0
            };
        }
        Ok(Status {
            adapter,
            openconnect: Details {
                available: process::available(),
                configured: access::configured(dir),
                importable: access::importable(),
                running,
                error,
                conflict: interceptor,
            },
        })
    }

    fn set(&mut self, dir: &Path, enabled: bool, detail: &mut Option<u32>) -> Result<()> {
        self.error = None;
        if self.running() == enabled {
            return Ok(());
        }
        if !enabled {
            return self.stop();
        }
        if !session::admin() {
            return Err("oc_admin");
        }
        if system::cisco()?.connected {
            return Err("oc_conflict");
        }
        let profile = access::load(dir)?;
        let mut client = Client::spawn(&profile, detail)?;
        let network = match ready(&mut client) {
            Ok(network) => network,
            Err(error) => {
                let _ = client.stop();
                self.error = Some(error);
                return Err(error);
            }
        };
        *BINDING.lock().map_err(|_| "oc_busy")? = Some((client.alias.clone(), network));
        self.client = Some(client);
        Ok(())
    }

    fn stop(&mut self) -> Result<()> {
        let old = BINDING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .map(|(_, n)| n.id);
        let Some(mut client) = self.client.take() else {
            return Ok(());
        };
        let stopped = client.stop();
        let alias = client.alias.clone();
        drop(client);
        stopped?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while old.is_some() && network::adapter(&alias)? == old {
            if Instant::now() >= deadline {
                return Err("oc_routes");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    pub fn shutdown(&mut self, app: &AppHandle) -> Result<()> {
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

fn ready(client: &mut Client) -> Result<Network> {
    let start = Instant::now();
    let mut previous = None;
    let mut seen = false;
    while start.elapsed() < Duration::from_secs(30) {
        if !client.alive() {
            return Err(FAILED);
        }
        if system::cisco()?.connected {
            return Err("oc_conflict");
        }
        let current = network::inspect(&client.alias).unwrap_or_default();
        seen |= current.id != 0;
        if current.ready() {
            if previous.as_ref() == Some(&current) && client.alive() {
                return Ok(current);
            }
            previous = Some(current);
        } else {
            previous = None
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(if seen { "oc_routes" } else { "oc_timeout" })
}

fn directory(app: &AppHandle) -> Result<PathBuf> {
    app.path()
        .app_local_data_dir()
        .map(|dir| dir.join("work-vpn"))
        .map_err(|_| "oc_storage")
}

pub(super) fn status(app: &AppHandle) -> Result<Status> {
    let state = app.state::<Desktop>();
    // The conflict check also matches our own running bridge. Do not report
    // it as an external program, or block the status poll on a busy session.
    let interceptor = state
        .core
        .try_lock()
        .ok()
        .filter(|core| !core.intercepting())
        .and_then(|_| session::try_conflict());
    let mut vpn = state.vpn.lock().map_err(|_| "oc_busy")?;
    vpn.status(&directory(app)?, interceptor)
}

async fn edit(
    app: AppHandle,
    action: impl FnOnce(&Path) -> Result<()> + Send + 'static,
) -> Result<Status> {
    blocking(move || {
        let dir = directory(&app)?;
        let state = app.state::<Desktop>();
        let mut vpn = state.vpn.try_lock().map_err(|_| "oc_busy")?;
        if vpn.running() {
            return Err("oc_busy");
        }
        action(&dir)?;
        vpn.error = None;
        vpn.status(&dir, None)
    })
    .await
}

#[tauri::command]
pub(super) async fn openconnect_configure(
    app: AppHandle,
    host: String,
    group: String,
) -> Result<Status> {
    edit(app, move |dir| access::configure(dir, host, group)).await
}
#[tauri::command]
pub(super) async fn openconnect_import(app: AppHandle) -> Result<Status> {
    edit(app, access::import).await
}
#[tauri::command]
pub(super) async fn openconnect_forget(app: AppHandle) -> Result<Status> {
    edit(app, access::forget).await
}
#[tauri::command]
pub(super) async fn openconnect_set(app: AppHandle, enabled: bool) -> Result<Status> {
    blocking(move || {
        let started = Instant::now();
        let state = app.state::<Desktop>();
        // Same lock order as cisco_set and application shutdown. Never change
        // the routing table while the interception worker owns a snapshot.
        let core = state.core.try_lock().map_err(|_| "session_busy")?;
        state.check_active()?;
        if core.intercepting() {
            return Err("bridge_active");
        }
        let dir = directory(&app)?;
        let mut vpn = state.vpn.try_lock().map_err(|_| "oc_busy")?;
        // An external redirector can affect powershell.exe during preflight.
        // Record its presence independently. It need not prevent a connection.
        let interceptor = session::try_conflict();
        if enabled && interceptor == Some(true) {
            diagnostics::Entry::new("oc_preflight", started)
                .outcome(Some("proxybridge_running"))
                .write(&app);
        }
        let mut detail = None;
        let result = vpn
            .set(&dir, enabled, &mut detail)
            .and_then(|_| vpn.status(&dir, interceptor));
        diagnostics::Entry::new(
            if enabled {
                "oc_connect"
            } else {
                "oc_disconnect"
            },
            started,
        )
        .outcome(result.as_ref().err().copied())
        .session(None, None, None, detail)
        .write(&app);
        result
    })
    .await
}
