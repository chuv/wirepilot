//! The controller owns the egress guard across relay worker restarts.
use std::io::{self, BufReader};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use super::guard::Guard;
use super::plan::{Plan, Request};
use super::rules::{Protocol, Result, Rule, State};
use wirepilot::{Listener, windows::loopback_listeners};

#[derive(Deserialize)]
struct Report {
    ok: bool,
    error: Option<String>,
    rules: Vec<State>,
    profiles: Vec<Listener>,
}

struct Worker {
    child: Child,
    input: Option<SyncSender<Request>>,
    output: Receiver<Report>,
}

impl Worker {
    fn terminate(&mut self) -> Result<()> {
        // Even if termination times out, never reuse the channel. A late
        // response must not be mistaken for the next command's acknowledgement.
        self.input.take();
        let _ = self.child.kill();
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_millis(750) {
            if self
                .child
                .try_wait()
                .map_err(|_| "worker_status")?
                .is_some()
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Err("worker_stop_timeout")
    }

    fn launch(routes: &super::routes::Routes, retired: &super::ingress::Retired) -> Result<Self> {
        let path = std::env::current_exe().map_err(|_| "worker_path")?;
        let mut command = Command::new(path);
        if super::rules::DESKTOP {
            command.arg("--desktop");
            routes.bind_worker(&mut command);
        }
        let mut child = command
            .arg("--worker")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "worker_start")?;
        let (input, commands) = mpsc::sync_channel::<Request>(1);
        let (responses, output) = mpsc::sync_channel(1);
        let context = retired.context();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let worker = Self {
            child,
            input: Some(input),
            output,
        };
        // Bound both the write and the read, even if a native API stalls.
        std::thread::Builder::new()
            .spawn(move || {
                if super::rules::DESKTOP && wirepilot::send_reply(&mut stdin, &context).is_err() {
                    return;
                }
                while let Ok(command) = commands.recv() {
                    if wirepilot::send_reply(&mut stdin, &command).is_err() {
                        break;
                    }
                    let Ok(Some(Ok(report))) = wirepilot::read_request(&mut stdout, 32768) else {
                        break;
                    };
                    if responses.send(report).is_err() {
                        break;
                    }
                }
            })
            .map_err(|_| "worker_pipe")?;
        Ok(worker)
    }

    fn call(&self, command: Request) -> Result<Report> {
        self.call_timeout(command, Duration::from_secs(8))
    }

    fn call_timeout(&self, command: Request, timeout: Duration) -> Result<Report> {
        if timeout.is_zero() {
            return Err("worker_timeout");
        }
        self.input
            .as_ref()
            .ok_or("worker_stopping")?
            .try_send(command)
            .map_err(|_| "worker_offline")?;
        self.output.recv_timeout(timeout).map_err(|e| match e {
            mpsc::RecvTimeoutError::Disconnected => "worker_offline",
            mpsc::RecvTimeoutError::Timeout => "worker_timeout",
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

struct Controller {
    worker: Option<Worker>,
    guard: Guard,
    plan: Plan,
    retired: super::ingress::Retired,
}

// ProxyBridge keeps a SOCKS5 UDP association in the relay process. Changing
// the expected PID alone leaves that association pointing at the old server.
// Include disabled proxy rows: a datagram mapping can outlive a toggle.
fn renew_udp_on_bind(plan: &Plan, next: &Plan, command: &Request) -> bool {
    matches!(command, Request::Bind { .. })
        && plan.profiles != next.profiles
        && plan
            .rules
            .iter()
            .any(|rule| rule.protocol == Protocol::Udp && rule.profile_port.is_some())
}

fn check_replacement(
    current: &Plan,
    next: &Plan,
    command: &Request,
    online: impl Fn(&Listener) -> bool,
) -> Result<()> {
    next.require_online(command, &online)?;
    if current.require_online(command, online).is_ok() {
        return Err("profile_offline");
    }
    Ok(())
}

// Retry a fresh process only after the previous instance has definitely
// exited. A conflicting owner, bad rules and security checks are terminal.
fn retry_start(error: &str, remaining: Duration) -> bool {
    super::rules::DESKTOP
        && remaining >= Duration::from_secs(2)
        && matches!(
            error,
            "relay_tcp_not_ready"
                | "relay_udp_not_ready"
                | "relay_check_failed"
                | "bridge_start_failed"
                | "routes_changed"
        )
}

fn rollback_result(cause: &'static str, rollback: Result<()>) -> Result<()> {
    match rollback {
        Ok(()) => Err("rules_rolled_back"),
        Err(_) if !super::rules::DESKTOP => Err("rules_failed"),
        // The last failed stage explains why the previous plan is offline.
        // Never replace a concrete error with an uninformative generic one.
        Err("already_started") => Err(cause),
        Err(error) => Err(error),
    }
}

impl Controller {
    fn new(plan: Plan) -> Result<Self> {
        plan.require_online(
            &Request::Status {},
            loopback_listeners().map_err(|_| "profile_offline")?,
        )?;
        if !plan.rules.iter().all(Rule::available) {
            return Err("missing_executable");
        }
        super::ingress::vacant()?;
        let guard = Guard::start(&plan.rules)?;
        Ok(Self {
            worker: None,
            guard,
            plan,
            retired: super::ingress::Retired::default(),
        })
    }

    fn discard(&mut self) -> Result<()> {
        if let Some(worker) = &mut self.worker {
            self.guard.relay(Some(worker.child.id()), &[]);
            worker.terminate()?;
            self.retired.remember(&worker.child);
        }
        self.guard.relay(None, &[]);
        self.worker = None;
        Ok(())
    }

    fn recover(&mut self, next: Plan) -> Result<()> {
        if let Some(w) = &mut self.worker {
            if w.child.try_wait().map_err(|_| "worker_status")?.is_none() {
                return Err("already_started");
            }
            self.retired.remember(&w.child);
        }
        self.guard.relay(None, &[]);
        self.worker = None;
        // Share the original eight-second worker budget across both
        // attempts. Keep the guard and its pending policy in place until
        // one complete rule order and the exact profile PID are confirmed.
        let deadline = Instant::now() + Duration::from_secs(8);
        if let Err(cause) = self.start_worker(&next, deadline) {
            self.discard()?;
            if !retry_start(cause, deadline.saturating_duration_since(Instant::now())) {
                return Err(cause);
            }
            std::thread::sleep(Duration::from_millis(75));
            if let Err(error) = self.start_worker(&next, deadline) {
                self.discard()?;
                return Err(error);
            }
        }
        self.guard.prepare(next.rules.clone());
        self.guard.settle(true);
        self.plan = next;
        Ok(())
    }

    fn start_worker(&mut self, next: &Plan, deadline: Instant) -> Result<()> {
        if !self.guard.running() {
            return Err("guard_offline");
        }
        next.require_online(
            &Request::Status {},
            loopback_listeners().map_err(|_| "profile_offline")?,
        )?;
        let routes = self.guard.refresh_routes()?;
        let worker = self.worker.insert(Worker::launch(&routes, &self.retired)?);
        self.guard.relay(Some(worker.child.id()), &next.profiles);
        let report = worker.call_timeout(
            next.start(),
            deadline.saturating_duration_since(Instant::now()),
        )?;
        if !report.ok {
            return Err(code(&report));
        }
        if !agrees(&report, next) {
            return Err("unexpected_order");
        }
        if !self.guard.running() {
            return Err("guard_offline");
        }
        Ok(())
    }

    // Replace a set of selectors without dropping the controller, changing
    // the local proxy, or exposing a direct path while the worker is rebuilt.
    fn sync_rules(&mut self, next: Plan) -> Result<()> {
        if !super::rules::DESKTOP
            || self.plan.profiles != next.profiles
            || !self.plan.syncable()
            || !next.syncable()
            || self.worker.is_none()
        {
            return Err("invalid_start");
        }
        if !next.rules.iter().all(Rule::available) {
            return Err("missing_executable");
        }
        next.require_online(
            &Request::Status {},
            loopback_listeners().map_err(|_| "profile_offline")?,
        )?;
        self.guard.prepare(next.rules.clone());
        self.discard()?;
        if let Err(cause) = self.recover(next) {
            if self.worker.is_some() {
                return Err(cause);
            }
            return rollback_result(cause, self.recover(self.plan.clone()));
        }
        Ok(())
    }

    fn apply(&mut self, command: Request) -> Result<()> {
        if !self.guard.running() {
            self.discard()?;
            return Err("guard_offline");
        }
        if self.worker.as_ref().is_some_and(|w| w.input.is_none()) {
            self.discard()?;
        }
        if let Request::Start {
            port,
            pid,
            profiles,
            rules,
        } = command
        {
            return self.sync_rules(Plan::new(port, pid, profiles, rules)?);
        }
        let next = self.plan.next(&command)?;
        if matches!(command, Request::Recover { .. }) {
            return self.recover(next);
        }
        if super::rules::DESKTOP && matches!(command, Request::Status {}) && self.worker.is_some() {
            match self.guard.routes_changed() {
                Ok(false) => {}
                Ok(true) => {
                    self.discard()?;
                    return self.recover(next);
                }
                Err(error) => {
                    self.discard()?;
                    return Err(error);
                }
            }
        }
        let worker = self.worker.as_ref().ok_or("worker_offline")?;
        if super::rules::DESKTOP
            && let Request::Toggle { id, enabled: true } = &command
            && next.rules.iter().any(|r| r.id == *id && !r.available())
        {
            return Err("missing_executable");
        }
        if renew_udp_on_bind(&self.plan, &next, &command) {
            // A spurious bind must not interrupt a still valid listener.
            let online = loopback_listeners().map_err(|_| "profile_offline")?;
            check_replacement(&self.plan, &next, &command, online)?;
            // Bind never edits the rules. Leave the guard's current policy
            // installed throughout the gap. Recover rechecks the new PID and
            // only commits after the replacement acknowledges the full plan.
            self.discard()?;
            return self.recover(next);
        }
        // Protect the union of both first-match decisions until the worker
        // confirms its actual order. A lost acknowledgement leaves both in force.
        self.guard.prepare(next.rules.clone());
        let report = match worker.call(command) {
            Ok(r) => r,
            Err(e) => {
                self.discard()?;
                return Err(e);
            }
        };
        if !self.guard.running() {
            self.discard()?;
            return Err("guard_offline");
        }
        if !report.ok
            && matches!(
                report.error.as_deref(),
                Some("profile_offline" | "missing_executable")
            )
            && agrees(&report, &self.plan)
        {
            self.guard.settle(false);
            return Err(code(&report));
        }
        if !report.ok || !agrees(&report, &next) {
            self.discard()?;
            return Err(if report.ok {
                "state_mismatch"
            } else {
                code(&report)
            });
        }
        self.guard.relay(Some(worker.child.id()), &next.profiles);
        self.plan = next;
        self.guard.settle(true);
        Ok(())
    }

    fn stop(mut self) -> Result<()> {
        if let Some(worker) = &mut self.worker
            && worker.input.is_some()
            && matches!(worker.child.try_wait(), Ok(None))
            && !worker.call(Request::Quit {})?.ok
        {
            return Err("worker_stop");
        }
        self.discard()
    }
}

fn agrees(report: &Report, expected: &Plan) -> bool {
    report.profiles == expected.profiles
        && report.rules.len() == expected.rules.len()
        && report
            .rules
            .iter()
            .zip(&expected.rules)
            .all(|(state, rule)| *state == rule.state())
}

#[cfg(test)]
#[test]
fn udp_renewal_is_limited_to_a_changed_proxy_owner() {
    let rule = |protocol, action, enabled| {
        serde_json::from_value(serde_json::json!({
            "id":1, "exe":r"C:\Demo\test.exe", "port":0,
            "protocol":protocol, "action":action, "enabled":enabled
        }))
        .unwrap()
    };
    let rebind = Request::Bind {
        port: None,
        pid: 92,
    };
    for (row, renew) in [
        (rule("tcp", "proxy", true), false),
        (rule("udp", "direct", true), false),
        (rule("udp", "proxy", false), true),
        (rule("udp", "proxy", true), true),
    ] {
        let current = Plan::new(2316, 91, vec![], vec![row]).unwrap();
        let next = current.next(&rebind).unwrap();
        assert_eq!(renew_udp_on_bind(&current, &next, &rebind), renew);
        assert!(!renew_udp_on_bind(
            &next,
            &next.next(&rebind).unwrap(),
            &rebind
        ));
        for cmd in [
            Request::Status {},
            Request::Toggle {
                id: 1,
                enabled: !current.rules[0].enabled,
            },
            Request::Move { id: 1, position: 1 },
            Request::Recover {
                pid: Some(92),
                profiles: vec![],
            },
        ] {
            assert!(!renew_udp_on_bind(
                &current,
                &current.next(&cmd).unwrap(),
                &cmd
            ));
        }
    }
}

#[cfg(test)]
#[test]
fn udp_bind_replays_mixed_rules_and_rejects_the_stale_owner() {
    let rules = serde_json::from_value(serde_json::json!([
        {"id":5, "exe":r"C:\Demo\test.exe", "port":0,
          "protocol":"udp", "action":"proxy", "enabled":true},
        {"id":3, "exe":r"C:\Demo\test.exe", "port":443, "action":"proxy", "enabled":false}
    ]))
    .unwrap();
    let current = Plan::new(2316, 91, vec![], rules).unwrap();
    let cmd = Request::Bind {
        port: Some(2316),
        pid: 92,
    };
    let next = current.next(&cmd).unwrap();
    assert!(renew_udp_on_bind(&current, &next, &cmd));
    assert!(check_replacement(&current, &next, &cmd, |p| p.pid == 92).is_ok());
    assert!(check_replacement(&current, &next, &cmd, |p| p.pid == 91).is_err());
    assert!(check_replacement(&current, &next, &cmd, |_| false).is_err());
    assert!(check_replacement(&current, &next, &cmd, |_| true).is_err());
    let Request::Start {
        port,
        pid,
        profiles,
        rules,
    } = next.start()
    else {
        panic!()
    };
    let plan = Plan::new(port, pid, profiles, rules).unwrap();
    let mut report = Report {
        ok: true,
        error: None,
        rules: plan.rules.iter().map(Rule::state).collect(),
        profiles: current.profiles.clone(),
    };
    assert!(agrees(&report, &current));
    assert!(!agrees(&report, &next));
    report.profiles = plan.profiles;
    assert!(agrees(&report, &next));
    assert!(!agrees(&report, &current));
}

#[cfg(all(test, feature = "desktop"))]
#[test]
fn failed_recovery_preserves_explicit_stage_and_only_retries_transient_starts() {
    let remaining = Duration::from_secs(3);
    for transient in [
        "relay_tcp_not_ready",
        "relay_udp_not_ready",
        "relay_check_failed",
        "bridge_start_failed",
        "routes_changed",
    ] {
        assert!(retry_start(transient, remaining));
        assert!(!retry_start(transient, Duration::from_millis(100)));
    }
    for terminal in [
        "ingress_unavailable",
        "relay_tcp_busy",
        "relay_udp_busy",
        "relay_tcp_active",
        "rule_add_failed",
        "guard_offline",
        "unexpected_order",
        "bridge_hash_mismatch",
        "worker_timeout",
    ] {
        assert!(!retry_start(terminal, remaining));
    }
    assert_eq!(
        rollback_result("rule_add_failed", Ok(())),
        Err("rules_rolled_back")
    );
    assert_eq!(
        rollback_result("rule_add_failed", Err("relay_tcp_busy")),
        Err("relay_tcp_busy")
    );
    assert_eq!(
        rollback_result("worker_stop_timeout", Err("already_started")),
        Err("worker_stop_timeout")
    );
    let mut report = Report {
        ok: false,
        error: None,
        rules: vec![],
        profiles: vec![],
    };
    for code_name in [
        "relay_tcp_not_ready",
        "relay_udp_not_ready",
        "relay_tcp_active",
        "relay_tcp_busy",
        "relay_udp_busy",
        "rule_add_failed",
    ] {
        report.error = Some(code_name.into());
        assert_eq!(code(&report), code_name);
    }
    report.error = Some("unexpected native diagnostic".into());
    assert_eq!(code(&report), "worker_rejected");
}

#[cfg(all(test, feature = "desktop"))]
#[test]
fn full_tcp_udp_plans_survive_refresh_and_worker_pipe_roundtrip() {
    use serde_json::json;
    for selectors in [35, 36, 64] {
        let mut rules = Vec::new();
        for i in 0..selectors {
            for protocol in ["tcp", "udp"] {
                rules.push(
                    serde_json::from_value(json!({
                        "id":rules.len()+1,"exe":format!("editor{i}.exe"),"port":0,
                        "action":"proxy","enabled":true,"protocol":protocol
                    }))
                    .unwrap(),
                );
            }
        }
        let prior = Plan::new(2316, 91, vec![], rules).unwrap();
        assert!(prior.syncable());
        let cmd = Request::Bind {
            port: None,
            pid: 92,
        };
        let next = prior.next(&cmd).unwrap();
        assert!(renew_udp_on_bind(&prior, &next, &cmd));
        let mut data = Vec::new();
        wirepilot::send_reply(&mut data, &next.start()).unwrap();
        let parsed =
            wirepilot::read_request::<Request>(&mut data.as_slice(), super::rules::INPUT_LIMIT * 2)
                .unwrap()
                .unwrap()
                .unwrap();
        let Request::Start {
            port,
            pid,
            profiles,
            rules,
        } = parsed
        else {
            panic!()
        };
        let replacement = Plan::new(port, pid, profiles, rules).unwrap();
        let report = Report {
            ok: true,
            error: None,
            rules: replacement.rules.iter().map(Rule::state).collect(),
            profiles: replacement.profiles,
        };
        assert_eq!(report.rules.len(), selectors * 2);
        assert!(agrees(&report, &next));
        assert!(!agrees(&report, &prior));
    }
}

#[cfg(test)]
#[test]
fn matching_rule_ids_do_not_confirm_a_different_exit_or_owner() {
    let rule = serde_json::from_value(serde_json::json!({
        "id":1, "exe":r"C:\Demo\test.exe", "port":443, "action":"proxy", "enabled":true,
        "profile_port":12335
    }))
    .unwrap();
    let plan = Plan::new(
        12334,
        91,
        vec![Listener {
            port: 12335,
            pid: 92,
        }],
        vec![rule],
    )
    .unwrap();
    let mut report = Report {
        ok: true,
        error: None,
        rules: vec![plan.rules[0].state()],
        profiles: plan.profiles.clone(),
    };
    assert!(agrees(&report, &plan));
    report.rules[0].profile_port = Some(12334);
    assert!(!agrees(&report, &plan));
    report.rules[0] = plan.rules[0].state();
    report.profiles[1].pid = 93;
    assert!(!agrees(&report, &plan));
    report.profiles.pop();
    assert!(!agrees(&report, &plan));
}

// Only report known codes from the native process.
fn code(report: &Report) -> &'static str {
    match report.error.as_deref() {
        Some("profile_offline") => "profile_offline",
        Some("missing_executable") => "missing_executable",
        Some("routes_changed") => "routes_changed",
        Some("routes_unavailable") => "routes_unavailable",
        Some("unsupported_cisco_routes") => "unsupported_cisco_routes",
        Some("relay_port_busy") => "relay_port_busy",
        Some("relay_tcp_busy") => "relay_tcp_busy",
        Some("relay_tcp_active") => "relay_tcp_active",
        Some("relay_tcp_denied") => "relay_tcp_denied",
        Some("relay_tcp_unknown") => "relay_tcp_unknown",
        Some("relay_tcp_dead") => "relay_tcp_dead",
        Some("relay_udp_busy") => "relay_udp_busy",
        Some("relay_tcp_not_ready") => "relay_tcp_not_ready",
        Some("relay_udp_not_ready") => "relay_udp_not_ready",
        Some("relay_check_failed") => "relay_check_failed",
        Some("ingress_unavailable") => "ingress_unavailable",
        Some("relay_unavailable") => "relay_unavailable",
        Some("bridge_hash_mismatch") => "bridge_hash_mismatch",
        Some("child_policy_failed") => "child_policy_failed",
        Some("bridge_start_failed") => "bridge_start_failed",
        Some("rule_add_failed") => "rule_add_failed",
        Some("rule_toggle_failed") => "rule_toggle_failed",
        Some("rule_move_failed") => "rule_move_failed",
        Some("proxy_add_failed") => "proxy_add_failed",
        Some("unexpected_order") => "unexpected_order",
        _ => "worker_rejected",
    }
}

#[derive(Serialize)]
struct ProfileStatus {
    #[serde(flatten)]
    listener: Listener,
    online: bool,
}

#[derive(Serialize)]
struct Reply {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    rules: Vec<State>,
    profiles: Vec<ProfileStatus>,
    worker_pid: Option<u32>,
    guarded: bool,
    blocked: u64,
    blocked_retries: u64,
    profile_blocked: u64,
    unknown_owner: u64,
    send_errors: u64,
}

pub(super) fn run() -> Result<()> {
    wirepilot::windows::contain_children().map_err(|_| "worker_job")?;
    let mut session: Option<Controller> = None;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    while let Some(request) = wirepilot::read_request(&mut input, super::rules::INPUT_LIMIT)
        .map_err(|_| "input_failed")?
    {
        let quit = matches!(request, Ok(Request::Quit {}));
        let result = match request {
            Err(e) => Err(e),
            Ok(Request::Quit {}) => session.take().map_or(Ok(()), Controller::stop),
            Ok(Request::Start {
                port,
                pid,
                profiles,
                rules,
            }) if session.is_none() => Plan::new(port, pid, profiles, rules)
                .and_then(Controller::new)
                .and_then(|s| {
                    let plan = s.plan.clone();
                    session.insert(s).recover(plan)
                }),
            Ok(cmd) => session
                .as_mut()
                .ok_or("not_started")
                .and_then(|s| s.apply(cmd)),
        };
        let s = session.as_ref();
        let guarded = s.is_some_and(|s| s.guard.running());
        let [
            blocked,
            blocked_retries,
            profile_blocked,
            unknown_owner,
            send_errors,
        ] = s.map_or([0; 5], |s| s.guard.counts());
        let online = s.and_then(|_| loopback_listeners().ok());
        let reply = Reply {
            ok: result.is_ok(),
            error: result.err(),
            rules: s
                .into_iter()
                .flat_map(|s| &s.plan.rules)
                .map(Rule::state)
                .collect(),
            profiles: s
                .into_iter()
                .flat_map(|s| &s.plan.profiles)
                .map(|p| ProfileStatus {
                    listener: *p,
                    online: online.as_ref().is_some_and(|check| check(p)),
                })
                .collect(),
            worker_pid: s.and_then(|s| s.worker.as_ref()).map(|w| w.child.id()),
            guarded,
            blocked,
            blocked_retries,
            profile_blocked,
            unknown_owner,
            send_errors,
        };
        wirepilot::send_reply(&mut output, &reply).map_err(|_| "output_failed")?;
        if quit {
            break;
        }
    }
    Ok(())
}
