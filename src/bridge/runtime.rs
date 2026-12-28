use std::{collections::BTreeMap, io, process};

use serde::Serialize;
use wirepilot::Listener;
use wirepilot::windows::{
    loopback_listeners, owns_relay, owns_tcp6_relay, owns_udp4_relay, owns_udp6_relay,
};

use super::native::Bridge;
use super::plan::{Plan, Request};
use super::rules::{self, Action, Protocol, Result, Rule, State};

#[derive(Serialize)]
struct Reply<'a> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    rules: Vec<State>,
    profiles: &'a [Listener],
}

struct Session {
    bridge: Bridge,
    plan: Plan,
    native_ids: BTreeMap<u32, u32>,
    required: Listeners,
}

#[derive(Default)]
struct Listeners {
    tcp6: bool,
    udp4: bool,
    udp6: bool,
}

impl Listeners {
    fn from_rules(rules: &[Rule]) -> Self {
        let mut listeners = Self::default();
        for r in rules.iter().filter(|r| r.action == Action::Proxy) {
            match (r.protocol, r.host.is_some_and(|ip| ip.is_ipv6())) {
                (Protocol::Tcp, true) => listeners.tcp6 = true,
                (Protocol::Udp, true) => listeners.udp6 = true,
                (Protocol::Udp, false) => listeners.udp4 = true,
                _ => {}
            }
        }
        listeners
    }

    fn ready(&self) -> Result<()> {
        let pid = process::id();
        if rules::DESKTOP {
            // A successful preflight is not a reservation. Recheck all
            // owners after the native sockets open, including optional IPv6.
            return super::ingress::inspect(Some(pid))?.ready(self.tcp6, self.udp4, self.udp6);
        }
        let owned = |value: io::Result<bool>| value.map_err(|_| "relay_check_failed");
        if owned(owns_relay(pid))?
            && (!self.tcp6 || owned(owns_tcp6_relay(pid))?)
            && (!self.udp4 || owned(owns_udp4_relay(pid))?)
            && (!self.udp6 || owned(owns_udp6_relay(pid))?)
        {
            Ok(())
        } else {
            Err("relay_unavailable")
        }
    }
}

fn require_online(plan: &Plan, command: &Request) -> Result<()> {
    plan.require_online(
        command,
        loopback_listeners().map_err(|_| "profile_offline")?,
    )
}

impl Session {
    fn start(plan: Plan) -> Result<Self> {
        if !plan.rules.iter().all(Rule::available) {
            return Err("missing_executable");
        }
        super::ingress::vacant()?;
        let routes = super::routes::Routes::checked_worker()?;
        require_online(&plan, &Request::Status {})?;
        let mut bridge = Bridge::load()?;
        let required = Listeners::from_rules(&plan.rules);
        for rule in &plan.rules {
            let Some(port) = rule.profile_port else {
                continue;
            };
            // One SOCKS5 configuration can carry both transports. A TCP-only
            // plan must keep using HTTP so the DLL never opens its UDP relay.
            let transport = if rule.meter.is_some() && required.udp4 {
                Protocol::Udp
            } else {
                rule.protocol
            };
            bridge.add_proxy(port, transport, rule.meter.as_deref())?;
        }
        bridge.add_rule(&rules::system_list(&plan.rules), "*", "*", None, None, None)?;
        bridge.add_rule("*", &routes.hosts(), "*", None, None, None)?;
        if rules::DESKTOP {
            let ports = rules::RESERVED_PORTS.map(|p| p.to_string()).join(";");
            bridge.add_rule("*", "*", &ports, None, None, None)?;
        }
        let mut native_ids = BTreeMap::new();
        for rule in &plan.rules {
            let native_id = bridge.add_rule(
                &rule.process_list(),
                &rule.hosts(),
                &rule.ports(),
                rule.profile_port,
                Some(rule.protocol),
                rule.meter.as_deref(),
            )?;
            // AddRule always enables the entry. Finish the entire initial
            // policy before starting packet processing, including disabled rows.
            if !rule.enabled {
                bridge.set_enabled(native_id, false)?;
            }
            native_ids.insert(rule.id, native_id);
        }
        let mut session = Self {
            bridge,
            plan,
            native_ids,
            required,
        };
        session.verify_order()?;
        // Loading the pinned DLL and applying a large rule list takes time.
        // Refuse to start if a different process claimed a port meanwhile.
        if rules::DESKTOP {
            super::ingress::inspect(None)?;
        }
        session.bridge.start()?;
        super::ingress::wait_ready(|| session.required.ready(), true)?;
        require_online(&session.plan, &Request::Status {})?;
        Ok(session)
    }

    fn verify_order(&self) -> Result<()> {
        for (i, row) in self.plan.rules.iter().enumerate() {
            if self.bridge.position(self.native_ids[&row.id])?
                != rules::position(i + 1, self.plan.rules.len())?
            {
                return Err("unexpected_order");
            }
        }
        Ok(())
    }

    fn apply(&mut self, command: Request) -> Result<()> {
        super::ingress::wait_ready(|| self.required.ready(), false)?;
        if matches!(command, Request::Recover { .. }) {
            return Err("already_started");
        }
        let next = self.plan.next(&command)?;
        require_online(&next, &command)?;
        match command {
            Request::Toggle { id, enabled } => {
                if rules::DESKTOP
                    && enabled
                    && next.rules.iter().any(|r| r.id == id && !r.available())
                {
                    return Err("missing_executable");
                }
                self.bridge.set_enabled(self.native_ids[&id], enabled)?
            }
            Request::Move { id, position } => {
                let native_position = rules::position(position, next.rules.len())?;
                self.bridge
                    .move_rule(self.native_ids[&id], native_position)?;
            }
            Request::Status {} | Request::Bind { .. } => {}
            _ => return Err("already_started"),
        }
        self.plan = next;
        self.verify_order()
    }
}

pub(super) fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode] if mode == "--desktop" => return super::controller::run(),
        [mode, worker]
            if mode == "--desktop"
                && worker == "--worker"
                && std::env::var_os("WIREPILOT_BRIDGE_ROUTES").is_some() => {}
        _ => return Err("invalid_arguments"),
    }
    let mut session: Option<Session> = None;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    if rules::DESKTOP {
        super::ingress::worker_context(&mut input)?;
    }
    while let Some(request) =
        // The controller expands omitted defaults in the original 32 KiB request.
        wirepilot::read_request(&mut input, rules::INPUT_LIMIT * 2)
            .map_err(|_| "input_failed")?
    {
        let quit = matches!(request, Ok(Request::Quit {}));
        let result = match request {
            Err(code) => Err(code),
            Ok(Request::Quit {}) => session.take().map_or(Ok(()), |mut s| s.bridge.stop()),
            Ok(Request::Start {
                port,
                pid,
                profiles,
                rules,
            }) if session.is_none() => Plan::new(port, pid, profiles, rules)
                .and_then(Session::start)
                .map(|s| session = Some(s)),
            Ok(cmd) => session
                .as_mut()
                .ok_or("not_started")
                .and_then(|s| s.apply(cmd)),
        };
        let reply = Reply {
            ok: result.is_ok(),
            error: result.err(),
            rules: session
                .iter()
                .flat_map(|s| &s.plan.rules)
                .map(Rule::state)
                .collect(),
            profiles: session.as_ref().map_or(&[], |s| s.plan.profiles.as_slice()),
        };
        wirepilot::send_reply(&mut output, &reply).map_err(|_| "output_failed")?;
        if quit {
            break;
        }
    }
    Ok(())
}
