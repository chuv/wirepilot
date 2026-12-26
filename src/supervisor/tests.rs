use std::cell::Cell;
use std::rc::Rc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use uuid::Uuid;

use super::*;

#[derive(Default)]
struct Fake {
    next_pid: Cell<u32>,
    reject_check: bool,
    checks: Cell<usize>,
    slow_checks: Cell<usize>,
    failed_launches: Cell<usize>,
    exit_after: Cell<Option<usize>>,
    stops: Rc<Cell<usize>>,
}

struct Child {
    #[cfg(feature = "desktop")]
    diagnostics: Option<EngineError>,
    pid: u32,
    dead: bool,
    exit_after: Option<usize>,
    stops: Rc<Cell<usize>>,
}

impl Worker for Child {
    #[cfg(feature = "desktop")]
    fn engine_error(&self) -> Option<EngineError> {
        self.diagnostics
    }
    fn pid(&self) -> u32 {
        self.pid
    }

    fn exited(&mut self) -> Result<bool> {
        if let Some(checks) = self.exit_after {
            if checks == 0 {
                return Ok(true);
            }
            self.exit_after = Some(checks - 1);
        }
        Ok(self.dead)
    }

    fn stop(&mut self) -> Result<()> {
        self.stops.set(self.stops.get() + 1);
        self.dead = true;
        Ok(())
    }
}

impl Engine for Fake {
    type Worker = Child;

    fn check(&self, _: &[u8]) -> Result<()> {
        self.checks.set(self.checks.get() + 1);
        if self.slow_checks.get() > 0 {
            self.slow_checks.set(self.slow_checks.get() - 1);
            return Err("check_timeout");
        }
        if self.reject_check {
            Err("config_rejected")
        } else {
            Ok(())
        }
    }

    fn launch(&self, _: u16, _: &[u8]) -> Result<Child> {
        if self.failed_launches.get() > 0 {
            self.failed_launches.set(self.failed_launches.get() - 1);
            return Err("start_failed");
        }
        let pid = self.next_pid.get() + 1;
        self.next_pid.set(pid);
        Ok(Child {
            #[cfg(feature = "desktop")]
            diagnostics: None,
            pid,
            dead: false,
            exit_after: self.exit_after.take(),
            stops: self.stops.clone(),
        })
    }
}

fn message(op: &str, port: u16, server: &str) -> Value {
    json!({"op": op, "port": port, "profile": {
        "type":"vless", "server": server, "server_port": 443,
        "uuid":Uuid::from_u128(42).to_string(), "server_name":"example.test",
        "public_key":URL_SAFE_NO_PAD.encode([1;32]), "short_id":""
    }})
}

fn change() -> Request {
    serde_json::from_value(message("replace", 12334, "192.0.2.2")).unwrap()
}

fn running() -> Supervisor<Fake> {
    let mut supervisor = Supervisor {
        engine: Fake::default(),
        slots: BTreeMap::new(),
    };
    for port in [12334, 12335] {
        let start = serde_json::from_value(message("start", port, "192.0.2.1")).unwrap();
        supervisor.apply(start).unwrap();
    }
    supervisor
}

#[cfg(feature = "desktop")]
#[test]
fn only_single_live_pid_status_has_sanitized_errors_and_replace_starts_fresh() {
    let mut manager = running();
    manager.slots.get_mut(&12334).unwrap().worker.diagnostics = Some(EngineError {
        category: Category::Tls,
        count: 4,
    });
    assert!(
        manager
            .respond(Ok(Request::Status {}))
            .engine_error
            .is_none()
    );
    assert!(
        manager
            .respond(Ok(Request::Stop { port: 12335 }))
            .engine_error
            .is_none()
    );
    for _ in 0..2 {
        let status = serde_json::to_value(manager.respond(Ok(Request::Status {}))).unwrap();
        assert_eq!(
            status,
            json!({"ok":true,"listeners":[{"port":12334,"pid":1}],
            "engine_error":{"category":"tls","count":4}})
        );
    }
    assert!(manager.respond(Ok(change())).ok);
    let status = serde_json::to_value(manager.respond(Ok(Request::Status {}))).unwrap();
    assert_eq!(
        status,
        json!({"ok":true,"listeners":[{"port":12334,"pid":3}]})
    );
}

#[test]
fn rejected_change_preserves_both_processes() {
    let mut manager = running();
    manager.engine.reject_check = true;
    assert_eq!(manager.apply(change()), Err("config_rejected"));
    assert_eq!(manager.engine.checks.get(), 2);
    assert_eq!(manager.engine.stops.get(), 0);
    assert_eq!(manager.slots[&12334].worker.pid, 1);
    assert_eq!(manager.slots[&12335].worker.pid, 2);
}

#[test]
fn retry_only_before_cutover_is_bounded_and_preserves_a_live_listener() {
    let mut manager = running();
    manager.engine.slow_checks.set(3);
    assert_eq!(manager.apply(change()), Err("check_timeout"));
    assert_eq!(manager.engine.checks.get(), 2);
    assert_eq!(manager.engine.stops.get(), 0);
    assert_eq!(manager.slots[&12334].worker.pid, 1);
    manager.apply(change()).unwrap();
    assert_eq!(manager.engine.checks.get(), 4);
    assert_eq!(manager.engine.stops.get(), 1);
    assert_eq!(manager.slots[&12334].worker.pid, 3);
    assert_eq!(manager.slots[&12335].worker.pid, 2);
}

#[test]
fn failed_rebind_restores_only_previous_profile() {
    let mut manager = running();
    let original = manager.slots[&12334].config.clone();
    manager.engine.failed_launches.set(1);
    assert_eq!(manager.apply(change()), Err("replace_rolled_back"));
    assert_eq!(manager.slots[&12334].config, original);
    assert_eq!(manager.slots[&12334].worker.pid, 3);
    assert_eq!(manager.slots[&12335].worker.pid, 2);

    manager.engine.failed_launches.set(2);
    assert_eq!(manager.apply(change()), Err("rollback_failed"));
    assert!(!manager.slots.contains_key(&12334));
    assert_eq!(manager.slots[&12335].worker.pid, 2);
}

#[test]
fn early_exit_is_never_acknowledged_as_a_working_profile() {
    let mut manager = running();
    let original = manager.slots[&12334].config.clone();
    manager.engine.exit_after.set(Some(0));
    let reply = manager.respond(Ok(change()));
    assert_eq!(reply.error, Some("replace_rolled_back"));
    assert_eq!(manager.slots[&12334].config, original);
    assert_eq!(manager.slots[&12335].worker.pid, 2);

    manager.engine.exit_after.set(Some(1));
    let start = serde_json::from_value(message("start", 12336, "192.0.2.3")).unwrap();
    let reply = manager.respond(Ok(start));
    assert!(!reply.ok);
    assert_eq!(reply.error, Some("early_exit"));
    assert_eq!(reply.exited, [12336]);
    assert_eq!(reply.listeners.len(), 2);
}

#[test]
fn exited_worker_is_reported_once_and_its_port_can_be_reused() {
    let mut manager = running();
    manager.slots.get_mut(&12334).unwrap().worker.dead = true;
    let status = manager.respond(Ok(Request::Status {}));
    assert_eq!(status.exited, [12334]);
    assert_eq!(status.listeners.len(), 1);
    assert_eq!(status.listeners[0].pid, 2);
    let start = serde_json::from_value(message("start", 12334, "192.0.2.1")).unwrap();
    let restarted = manager.respond(Ok(start));
    assert!(restarted.ok);
    assert!(restarted.exited.is_empty());
    assert_eq!(restarted.listeners[0].pid, 3);
}

#[test]
fn commands_are_framed_bounded_and_do_not_echo_inputs() {
    let input = [
        "x".repeat(MAX_LINE as usize + 100),
        r#"{"op":"status","unknown":"secret"}"#.into(),
        r#"{"op":"secret"}"#.into(),
        r#"{"op":"start","port":12,"profile":{"type":"secret"}}"#.into(),
        message("start", 12334, "secret.test").to_string(),
        message("start", 12334, "secret.test").to_string(),
        r#"{"op":"status"}"#.into(),
        r#"{"op":"quit"}"#.into(),
        r#"{"op":"status"}"#.into(),
    ]
    .join("\r\n");
    let mut output = Vec::new();
    serve(Fake::default(), input.as_bytes(), &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(!text.contains("secret"));
    let replies: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), 8);
    assert_eq!(replies[0]["error"], "request_too_large");
    for reply in &replies[1..4] {
        assert_eq!(reply["error"], "invalid_request");
    }
    assert_eq!(replies[4]["listeners"], json!([{"port":12334, "pid":1}]));
    assert_eq!(replies[5]["error"], "already_running");
    assert_eq!(replies[4], replies[6]);
    assert_eq!(replies[7], json!({"ok":true,"listeners":[]}));
}

#[test]
fn end_of_input_and_stop_are_safe_to_repeat() {
    let engine = Fake::default();
    let stops = engine.stops.clone();
    let input = format!(
        "{}\n{}\n{}\n{}\n",
        message("start", 12334, "192.0.2.1"),
        message("start", 12335, "192.0.2.2"),
        json!({"op":"stop","port":12334}),
        json!({"op":"stop","port":12334}),
    );
    serve(engine, input.as_bytes(), io::sink()).unwrap();
    assert_eq!(stops.get(), 2);
}
