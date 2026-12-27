//! Desktop. The WebView never receives the VLESS credentials or a
//! generic process launcher. Calls are serialized from a blocking task in Tauri.
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader};
#[cfg(windows)]
use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
#[cfg(windows)]
use std::sync::OnceLock;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
#[cfg(any(windows, test))]
use uuid::Uuid;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use wirepilot::Listener;
#[cfg(target_os = "macos")]
use wirepilot::darwin as sockets;
#[cfg(windows)]
use wirepilot::windows;
#[cfg(windows)]
use wirepilot::windows as sockets;

mod live;
#[cfg(all(test, windows))]
mod tests;
#[cfg(target_os = "macos")]
pub(crate) use live::interception_available;
pub use live::{Session, available, ping_node, probe_candidate};
#[cfg(windows)]
pub use live::{admin, conflict};

type Result<T> = std::result::Result<T, &'static str>;
fn valid_port(port: u16) -> bool {
    port >= 1024 && !matches!(port, 34010 | 34011)
}

// Decode sidecar responses into a closed set of output fields. Do not echo
// untrusted pipe text, paths, command parameters or serde diagnostics.
#[derive(Deserialize, Serialize, Default)]
struct CoreReport {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    listeners: Vec<Listener>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    engine_error: Option<EngineError>,
    // Local confirmation token. The live adapter keeps the source reference separately.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    server_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    exited: Vec<u16>,
}
#[derive(Deserialize, Serialize)]
struct EngineError {
    category: String,
    count: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    listener: Listener,
    server_port: u16,
}

impl CoreReport {
    // The supervisor can run several workers. The desktop owns just one.
    // On rollback the old configuration is running in a NEW worker.
    fn confirm(
        &mut self,
        previous: Option<Binding>,
        requested: Option<(u16, u16)>,
    ) -> Result<Option<Binding>> {
        if self.ok != self.error.is_none() {
            return Err("invalid_report");
        }
        let changed = requested.filter(|_| self.ok || self.rolled_back());
        let listener = match self.listeners.as_slice() {
            [] if changed.is_none() => return Ok(None),
            &[listener] if listener.pid != 0 => listener,
            _ => return Err("invalid_report"),
        };
        let server_port = if let Some((port, server)) = changed {
            if listener.port != port {
                return Err("invalid_report");
            }
            if self.ok {
                server
            } else {
                previous
                    .filter(|old| old.listener.port == port)
                    .ok_or("invalid_report")?
                    .server_port
            }
        } else {
            previous
                .filter(|old| {
                    old.listener == listener && self.error.as_deref() != Some("rollback_failed")
                })
                .ok_or("invalid_report")?
                .server_port
        };
        self.server_port = Some(server_port);
        Ok(Some(Binding {
            listener,
            server_port,
        }))
    }

    fn rolled_back(&self) -> bool {
        self.error.as_deref() == Some("replace_rolled_back")
    }
}

#[cfg(windows)]
#[derive(Deserialize, Serialize)]
struct ProfileStatus {
    port: u16,
    pid: u32,
    online: bool,
}

#[cfg(windows)]
#[derive(Clone, Deserialize, Serialize)]
struct RuleStatus {
    id: u32,
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_port: Option<u16>,
}

#[cfg(windows)]
#[derive(Deserialize, Serialize, Default)]
struct BridgeReport {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    profiles: Vec<ProfileStatus>,
    rules: Vec<RuleStatus>,
    worker_pid: Option<u32>,
    guarded: bool,
    blocked: u64,
    blocked_retries: u64,
    profile_blocked: u64,
    unknown_owner: u64,
    send_errors: u64,
}

#[cfg(windows)]
impl BridgeReport {
    fn confirms(&self, binding: Option<Binding>) -> bool {
        let Some(Binding { listener, .. }) = binding else {
            return false;
        };
        self.ok
            && self.error.is_none()
            && self.guarded
            && self.worker_pid.is_some_and(|pid| pid != 0)
            && matches!(self.profiles.as_slice(), [p]
                if p.online && p.port == listener.port && p.pid == listener.pid)
            && !self.rules.is_empty()
            && self
                .rules
                .iter()
                .all(|r| r.profile_port.is_none_or(|p| p == listener.port))
    }
}

#[cfg(windows)]
fn reply(report: impl Serialize) -> Result<Value> {
    let mut value = serde_json::to_value(report).map_err(|_| "invalid_report")?;
    if let Some(code) = value.get("error").and_then(Value::as_str)
        && (code.len() > 64 || !code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
    {
        value["error"] = json!("invalid_report");
    }
    Ok(value)
}

struct Owned(Child);

// One job shared by the VPN, bridge, manager and local receiver. The bridge
// and manager can nest their own jobs without losing desktop crash cleanup.
#[cfg(windows)]
pub(crate) fn contain_children() -> Result<()> {
    static JOB: OnceLock<Result<()>> = OnceLock::new();
    *JOB.get_or_init(|| windows::contain_children().map_err(|_| "job_unavailable"))
}

impl Owned {
    fn spawn(mut command: Command) -> Result<Self> {
        #[cfg(windows)]
        {
            contain_children()?;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        command
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map(Self)
            .map_err(|_| "spawn_failed")
    }

    fn stop(&mut self) -> Result<()> {
        let _ = self.0.kill();
        let start = Instant::now();
        while self.0.try_wait().map_err(|_| "stop_failed")?.is_none() {
            if start.elapsed() >= Duration::from_secs(1) {
                return Err("stop_timeout");
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        let _ = self.0.kill();
        #[cfg(target_os = "macos")]
        let _ = self.0.wait();
    }
}

struct Pipe<R> {
    commands: mpsc::SyncSender<Value>,
    responses: mpsc::Receiver<Result<R>>,
    failed: bool,
}

impl<R> Pipe<R> {
    fn exchange(&mut self, command: Value, timeout: Duration) -> Result<R> {
        if self.failed {
            return Err("session_offline");
        }
        // Keep stdin open on timeout, so a lost acknowledgement cannot
        // implicitly remove the guard. Only explicit shutdown may drop it.
        self.failed = true;
        self.commands
            .try_send(command)
            .map_err(|_| "session_offline")?;
        let report = self.responses.recv_timeout(timeout).map_err(|e| match e {
            mpsc::RecvTimeoutError::Disconnected => "session_offline",
            mpsc::RecvTimeoutError::Timeout => "session_timeout",
        })??;
        self.failed = false;
        Ok(report)
    }
}

struct Peer<R> {
    process: Owned,
    pipe: Pipe<R>,
}

impl<R: DeserializeOwned + Send + 'static> Peer<R> {
    fn open(mut command: Command) -> Result<Self> {
        command.stdout(Stdio::piped());
        let mut process = Owned::spawn(command)?;
        let mut input = process.0.stdin.take().ok_or("pipe_failed")?;
        let mut output = BufReader::new(process.0.stdout.take().ok_or("pipe_failed")?);
        let (commands, requests) = mpsc::sync_channel::<Value>(1);
        let (reports, responses) = mpsc::sync_channel(1);
        thread::Builder::new()
            .spawn(move || {
                while let Ok(request) = requests.recv() {
                    let report = wirepilot::send_reply(&mut input, &request)
                        .and_then(|_| wirepilot::read_request(&mut output, 32768))
                        .map_err(|_| "pipe_failed")
                        .and_then(|v| v.unwrap_or(Err("session_offline")));
                    if reports.send(report).is_err() {
                        break;
                    }
                }
            })
            .map_err(|_| "pipe_failed")?;
        Ok(Self {
            process,
            pipe: Pipe {
                commands,
                responses,
                failed: false,
            },
        })
    }

    fn call(&mut self, command: Value) -> Result<R> {
        // A replace may need two checks, two launches (candidate and rollback)
        // and three stops: 4 x 3s + 3 x 1s in the supervisor.
        let seconds = match command["op"].as_str() {
            Some("replace") => 17,
            // A live edit can include two bounded worker starts, including rollback.
            Some("start") if command.get("rules").is_some() => 21,
            // An edit can rebuild the relay and restore the previous rules.
            Some("move" | "toggle") => 21,
            _ => 11,
        };
        self.pipe.exchange(command, Duration::from_secs(seconds))
    }

    fn quit(&mut self) -> Result<R> {
        let report = self
            .pipe
            .exchange(json!({"op":"quit"}), Duration::from_secs(2));
        self.process.stop()?;
        report
    }
}
