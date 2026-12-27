use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use serde::{Deserialize, Serialize};
use wirepilot::{Listener, MAX_PROFILES, Profile};

#[cfg(test)]
mod tests;

const MAX_LINE: u64 = 32 * 1024;

// Only constant error codes may cross the control pipe. Both parser and
// child diagnostics can contain credentials.
pub(crate) type Result<T> = std::result::Result<T, &'static str>;

pub(crate) trait Engine {
    type Worker: Worker;
    fn check(&self, config: &[u8]) -> Result<()>;
    fn launch(&self, port: u16, config: &[u8]) -> Result<Self::Worker>;
}

pub(crate) trait Worker {
    fn pid(&self) -> u32;
    fn exited(&mut self) -> Result<bool>;
    fn stop(&mut self) -> Result<()>;
    #[cfg(feature = "desktop")]
    fn engine_error(&self) -> Option<EngineError>;
}

#[cfg(feature = "desktop")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Category {
    Tls,
    RealityVerification,
    Dns,
    DnsNxdomain,
    DnsTimeout,
    DnsNoAddress,
    Timeout,
    Reset,
    Refused,
    Unreachable,
    Eof,
    Auth,
    Other,
}

#[cfg(feature = "desktop")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct EngineError {
    pub(crate) category: Category,
    pub(crate) count: u64,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Start(Endpoint),
    Replace(Endpoint),
    Stop { port: u16 },
    Status {},
    Quit {},
}

// Resolver preferences belong to the desktop session, never to an imported URL.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    port: u16,
    profile: Profile,
    #[cfg(feature = "desktop")]
    #[serde(default)]
    secure_dns: bool,
}
impl Endpoint {
    fn config(&self) -> Result<Vec<u8>> {
        #[cfg(feature = "desktop")]
        if self.secure_dns {
            return self.profile.config_with_provider_dns(self.port);
        }
        self.profile.config(self.port)
    }
}

#[derive(Serialize)]
struct Reply {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    listeners: Vec<Listener>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exited: Vec<u16>,
    #[cfg(feature = "desktop")]
    #[serde(skip_serializing_if = "Option::is_none")]
    engine_error: Option<EngineError>,
}

struct Slot<W> {
    worker: W,
    // Keep the accepted config in memory only, for rollback on failed rebind.
    config: Vec<u8>,
}

struct Supervisor<E: Engine> {
    engine: E,
    slots: BTreeMap<u16, Slot<E::Worker>>,
}

impl<E: Engine> Supervisor<E> {
    fn launch(&mut self, port: u16, config: Vec<u8>) -> Result<()> {
        let mut worker = self.engine.launch(port, &config)?;
        // A listener can disappear between the OS snapshot and this commit.
        // Reject it while replace still has the old config for rollback.
        if worker.exited()? {
            return Err("early_exit");
        }
        self.slots.insert(port, Slot { worker, config });
        Ok(())
    }

    fn apply(&mut self, request: Request) -> Result<()> {
        match request {
            Request::Start(endpoint) => {
                let port = endpoint.port;
                if self.slots.contains_key(&port) {
                    return Err("already_running");
                }
                if self.slots.len() >= MAX_PROFILES {
                    return Err("profile_limit");
                }
                self.launch(port, endpoint.config()?)
            }
            Request::Replace(endpoint) => {
                let port = endpoint.port;
                let current = self.slots.get_mut(&port).ok_or("not_running")?;
                let config = endpoint.config()?;
                // Check the candidate before disrupting a working listener.
                // A short-lived validation process can time out or exit early.
                // Only repeat this read-only step, never a stop or a rebind.
                match self.engine.check(&config) {
                    Err("check_timeout" | "config_rejected") => self.engine.check(&config)?,
                    other => other?,
                }
                current.worker.stop()?;
                let old = self.slots.remove(&port).unwrap();
                if self.launch(port, config).is_err() {
                    return match self.launch(port, old.config) {
                        Ok(()) => Err("replace_rolled_back"),
                        Err(_) => Err("rollback_failed"),
                    };
                }
                Ok(())
            }
            Request::Stop { port } => {
                if let Some(slot) = self.slots.get_mut(&port) {
                    slot.worker.stop()?;
                    self.slots.remove(&port);
                }
                Ok(())
            }
            Request::Status {} => Ok(()),
            Request::Quit {} => {
                self.slots.retain(|_, slot| slot.worker.stop().is_err());
                if !self.slots.is_empty() {
                    return Err("stop_failed");
                }
                Ok(())
            }
        }
    }

    fn reap(&mut self, exited: &mut Vec<u16>) -> Result<()> {
        let mut status = Ok(());
        self.slots.retain(|port, slot| match slot.worker.exited() {
            Ok(true) => {
                exited.push(*port);
                false
            }
            Ok(false) => true,
            Err(error) => {
                status = Err(error);
                true
            }
        });
        status
    }

    fn respond(&mut self, request: Result<Request>) -> Reply {
        let mut exited = Vec::new();
        #[cfg(feature = "desktop")]
        let status = matches!(&request, Ok(Request::Status {}));
        let expected = match &request {
            Ok(Request::Start(endpoint) | Request::Replace(endpoint)) => Some(endpoint.port),
            _ => None,
        };
        // A dead worker must not block a new start on the same port.
        let before = self.reap(&mut exited);
        let result = request.and_then(|request| {
            if !matches!(request, Request::Stop { .. } | Request::Quit {}) {
                before?;
            }
            self.apply(request)
        });
        let mut result = result.and(self.reap(&mut exited));
        if expected.is_some_and(|port| !self.slots.contains_key(&port)) {
            result = match result {
                Ok(()) => Err("early_exit"),
                Err("replace_rolled_back") => Err("rollback_failed"),
                other => other,
            };
        }
        Reply {
            // Associate a sample unambiguously with this status reply's
            // sole live PID. A replacement gets a fresh worker and counter.
            #[cfg(feature = "desktop")]
            engine_error: if status && result.is_ok() && self.slots.len() == 1 {
                self.slots
                    .values()
                    .next()
                    .and_then(|slot| slot.worker.engine_error())
            } else {
                None
            },
            ok: result.is_ok(),
            error: result.err(),
            listeners: self
                .slots
                .iter()
                .map(|(&port, slot)| Listener {
                    port,
                    pid: slot.worker.pid(),
                })
                .collect(),
            exited,
        }
    }
}

pub(crate) fn serve(
    engine: impl Engine,
    mut input: impl BufRead,
    mut output: impl Write,
) -> io::Result<()> {
    let mut supervisor = Supervisor {
        engine,
        slots: BTreeMap::new(),
    };
    loop {
        let Some(request) = wirepilot::read_request(&mut input, MAX_LINE)? else {
            supervisor
                .apply(Request::Quit {})
                .map_err(io::Error::other)?;
            return Ok(());
        };
        let quit = matches!(request, Ok(Request::Quit {}));
        let reply = supervisor.respond(request);
        wirepilot::send_reply(&mut output, &reply)?;
        if quit {
            return Ok(());
        }
    }
}

#[cfg(test)]
#[test]
fn manager_rejects_obsolete_engine_selection() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;
    let mut request = json!({
        "op":"start","port":2318,"profile":{
            "type":"vless","server":"node.example.test","server_port":443,
            "uuid":uuid::Uuid::from_u128(42).to_string(),"server_name":"example.test",
            "public_key":URL_SAFE_NO_PAD.encode([1;32]),"short_id":""
        }
    });
    for op in ["start", "replace"] {
        request["op"] = json!(op);
        for selected in [None, Some(false), Some(true)] {
            if let Some(selected) = selected {
                request["compat"] = json!(selected);
            } else {
                request.as_object_mut().unwrap().remove("compat");
            }
            let parsed = serde_json::from_value::<Request>(request.clone());
            assert_eq!(parsed.is_ok(), selected.is_none());
        }
    }
}
