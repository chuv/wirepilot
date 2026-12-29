//! Session commands carry only the opaque source ID and node index.
//! Starting the proxy never starts the packet redirector.
use super::*;
use std::path::Path;
#[cfg_attr(target_os = "macos", path = "live/mac_bundle.rs")]
mod bundle;
mod datagrams;
#[cfg(windows)]
mod firewall;
#[cfg(target_os = "macos")]
mod mac_relay;
mod public;
#[cfg(target_os = "macos")]
pub(crate) use mac_relay::available as interception_available;
#[cfg(target_os = "macos")]
use mac_relay::{Input, Relay};
#[cfg(windows)]
mod rules;
#[cfg(windows)]
mod win_relay;
use bundle::Bundle;
pub use bundle::available;
#[cfg(windows)]
pub use bundle::{admin, conflict, try_conflict};
#[cfg(windows)]
use firewall::Firewall;
#[cfg(windows)]
use rules::{Input, Plan};

fn public_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            !a.is_unspecified()
                && !a.is_loopback()
                && !a.is_private()
                && !a.is_link_local()
                && !a.is_documentation()
                && !a.is_multicast()
                && a.octets()[0] != 0
                && a.octets()[0] < 224
                && !matches!(
                    a.octets(),
                    [100, 64..=127, ..] | [198, 18..=19, ..] | [192, 0, 0, _]
                )
        }
        IpAddr::V6(a) => {
            a.segments()[0] & 0xe000 == 0x2000 && !matches!(a.segments(), [0x2001, 0xdb8, ..])
        }
    }
}

// A second tunnel with the same keys can make a WireGuard server move the
// existing session to the probe's UDP port. Reserve each pair during tests
// and promotions. Never persist or log the identity.
fn wireguard_id(profile: &Value) -> Option<[u8; 32]> {
    if profile["type"] != "wireguard" {
        return None;
    }
    Some(
        Sha256::new()
            .chain_update(profile["private_key"].as_str()?.as_bytes())
            .chain_update(profile["peer_public_key"].as_str()?.as_bytes())
            .finalize()
            .into(),
    )
}

static PROBES: std::sync::Mutex<std::collections::BTreeSet<[u8; 32]>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

struct ProbeLease([u8; 32]);
impl ProbeLease {
    fn reserve(id: Option<[u8; 32]>) -> Result<Option<Self>> {
        let Some(id) = id else { return Ok(None) };
        if !PROBES.lock().map_err(|_| "probe_busy")?.insert(id) {
            return Err("probe_busy");
        }
        Ok(Some(Self(id)))
    }
}
impl Drop for ProbeLease {
    fn drop(&mut self) {
        if let Ok(mut probes) = PROBES.lock() {
            probes.remove(&self.0);
        }
    }
}

// Parallel catalog tests and live switches otherwise all see the same free
// port while their managers are starting. Hold the reservation until bind
// succeeds or the attempt fails, and never hold the mutex during IPC.
static STARTING: std::sync::Mutex<std::collections::BTreeSet<u16>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

struct StartingPort(u16);
impl StartingPort {
    fn reserve(skipped: &[u16], choose: impl FnOnce(Vec<u16>) -> Result<u16>) -> Result<Self> {
        let mut starting = STARTING.lock().map_err(|_| "probe_busy")?;
        let port = choose(skipped.iter().chain(starting.iter()).copied().collect())?;
        if !starting.insert(port) {
            return Err("probe_busy");
        }
        Ok(Self(port))
    }
}
impl Drop for StartingPort {
    fn drop(&mut self) {
        if let Ok(mut starting) = STARTING.lock() {
            starting.remove(&self.0);
        }
    }
}

// A candidate owns the actual manager and engine. Promote this exact process
// after measuring it. Never replay "start" for an already tested endpoint.
struct Route {
    wg_id: Option<[u8; 32]>,
    peer: Peer<CoreReport>,
    owner: Binding,
    errors: u64,
    fallback: bool,
    auto_name: bool,
}
impl Route {
    fn open(bundle: &Bundle, profile: &Value, secure: bool, fallback: bool) -> Result<Self> {
        let mut peer = bundle.manager()?;
        let mut skipped = vec![2316];
        for _ in 0..5 {
            let reservation =
                StartingPort::reserve(&skipped, |ports| crate::ports::choose(ports, None))?;
            let port = reservation.0;
            let mut r = peer.call(json!({
                "op":"start","profile":profile,"port":port,
                "secure_dns":secure
            }))?;
            if !r.ok {
                if r.listeners.is_empty() && r.error.as_deref() == Some("start_failed") {
                    skipped.push(port);
                    continue;
                }
                return Err(match r.error.as_deref() {
                    Some("invalid_profile") => "invalid_profile",
                    Some("config_rejected") => "config_rejected",
                    Some("check_timeout") => "check_timeout",
                    Some("start_timeout") => "start_timeout",
                    _ => "start_failed",
                });
            }
            let owner = r.confirm(None, Some((port, 1)))?.ok_or("profile_offline")?;
            return Ok(Self {
                wg_id: wireguard_id(profile),
                peer,
                owner,
                errors: 0,
                fallback,
                auto_name: false,
            });
        }
        Err("probe_busy")
    }
    fn sample(&mut self) -> Result<Option<EngineError>> {
        let mut r = self.peer.call(json!({"op":"status"}))?;
        if !r.ok || r.confirm(Some(self.owner), None)?.is_none() {
            return Err("profile_offline");
        }
        let sample = r.engine_error.filter(|s| known(s) && s.count > self.errors);
        if let Some(ref s) = sample {
            self.errors = s.count;
        }
        Ok(sample)
    }
    fn stop(mut self) -> Result<()> {
        let stopped = self.peer.quit()?;
        if !stopped.ok || !stopped.listeners.is_empty() {
            return Err("stop_failed");
        }
        Ok(())
    }
    fn measure(&self, detail: &mut Option<u32>) -> Result<u64> {
        let Listener { pid, port } = self.owner.listener;
        crate::health::measure(port, pid, detail)
    }
}

fn eligible_for_dns(profile: &Value) -> bool {
    let Some(server) = profile["server"].as_str() else {
        return false;
    };
    if server.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let name = server.to_ascii_lowercase();
    name.contains('.')
        && ![
            "local",
            "lan",
            "localhost",
            "internal",
            "home.arpa",
            "corp",
            "localdomain",
            "test",
            "invalid",
            "example",
            "arpa",
            "home",
            "intranet",
            "onion",
        ]
        .iter()
        .any(|zone| name == *zone || name.ends_with(&format!(".{zone}")))
}

#[derive(Default)]
struct Observation {
    detail: Option<u32>,
    sample: Option<EngineError>,
    fallback: bool,
    held: bool,
    retire_failed: bool,
    promoted: bool,
}
fn candidate(
    bundle: &Bundle,
    profile: &Value,
    s: &Selection,
    observation: &mut Observation,
) -> Result<(Route, u64)> {
    if s.secure_dns && s.system_dns {
        return Err("invalid_profile");
    }
    if !wirepilot::Profile::valid_provider(profile) {
        return Err("invalid_profile");
    }
    // A health check may already have confirmed that a running exit lost
    // its resolver after an adapter change. Do not retry that same lookup.
    let mut fallback = observation.fallback;
    loop {
        observation.detail = None;
        let mut route = Route::open(bundle, profile, s.secure_dns || fallback, fallback)?;
        match route.measure(&mut observation.detail) {
            Ok(ms) => {
                let l = route.owner.listener;
                if !sockets::owns_listener(l.pid, l.port).unwrap_or(false) {
                    let _ = route.stop();
                    return Err("profile_offline");
                }
                route.auto_name = s.should_retry_dns(profile, "probe_dns", fallback);
                return Ok((route, ms));
            }
            Err(e) => {
                // This exit is not exposed to application queries. An engine
                // DNS failure here can be attributed to the bootstrap lookup.
                let sample = route.sample().ok().flatten();
                let cause = probe_cause(e, sample.as_ref().map(|x| x.category.as_str()));
                observation.sample = sample;
                route.stop()?;
                if !s.should_retry_dns(profile, cause, fallback) {
                    return Err(cause);
                }
                observation.fallback = true;
                fallback = true;
            }
        }
    }
}

fn known(error: &EngineError) -> bool {
    matches!(
        error.category.as_str(),
        "tls"
            | "reality_verification"
            | "dns"
            | "dns_nxdomain"
            | "dns_timeout"
            | "dns_no_address"
            | "timeout"
            | "reset"
            | "refused"
            | "unreachable"
            | "eof"
            | "auth"
            | "other"
    )
}

fn probe_cause(error: &'static str, category: Option<&str>) -> &'static str {
    if matches!(error, "probe_failed" | "probe_timeout")
        && matches!(
            category,
            Some("dns" | "dns_nxdomain" | "dns_timeout" | "dns_no_address")
        )
    {
        "probe_dns"
    } else {
        error
    }
}

fn candidate_cause(error: &'static str, category: Option<&str>) -> &'static str {
    match probe_cause(error, category) {
        "probe_dns" => "candidate_dns",
        "probe_failed" => "candidate_failed",
        "probe_timeout" => "candidate_timeout",
        "probe_rejected" => "candidate_rejected",
        other => other,
    }
}

// Recovery needs authenticated HTTPS even for TCP providers. Do not select
// the candidate on the public proxy, suspend the current route or hold the
// session lock during a network operation. A promotion is a separate, freshly
// verified replace. Only one background candidate may own a worker at a time.
pub fn probe_candidate(
    core: &std::sync::Mutex<Session>,
    dir: &Path,
    active: Value,
    target: Value,
) -> Result<Value> {
    static RECOVERY: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let active: Selection = serde_json::from_value(active).map_err(|_| "invalid_request")?;
    let target: Selection = serde_json::from_value(target).map_err(|_| "invalid_request")?;
    if target.port != active.port
        || target.provider == 0
        || target.provider == active.provider
        || target.source == active.source
        || (target.secure_dns && target.system_dns)
    {
        return Err("invalid_request");
    }
    let _slot = RECOVERY.try_lock().map_err(|_| "probe_busy")?;
    let session = || core.try_lock().map_err(|_| "probe_busy");
    let expected = session()?.recovery_route(&active)?.owner;
    let profile = crate::imports::read_node(dir, &target.source, target.selected)?;
    let bundle = Bundle::open()?;
    let _lease = {
        let session = session()?;
        let route = session.recovery_route(&active)?;
        if route.owner != expected {
            return Err("settings_changed");
        }
        recovery_lease(route.wg_id, wireguard_id(&profile))?
    };
    let ms = private_probe(&bundle, &profile, &target, false)?;
    if session()?.recovery_route(&active)?.owner != expected {
        return Err("settings_changed");
    }
    Ok(json!({"method":"https","ms":ms}))
}

// A test never publishes or promotes its engine. Keep the bundle pinned until
// the manager has acknowledged shutdown, including when a DNS retry is needed.
fn private_probe(
    bundle: &Bundle,
    profile: &Value,
    target: &Selection,
    fallback: bool,
) -> Result<u64> {
    let mut observation = Observation {
        fallback,
        ..Observation::default()
    };
    let (trial, ms) = candidate(bundle, profile, target, &mut observation)?;
    trial.stop()?;
    Ok(ms)
}

fn recovery_lease(
    active: Option<[u8; 32]>,
    target: Option<[u8; 32]>,
) -> Result<Option<ProbeLease>> {
    if active.is_some() && active == target {
        return Err("probe_busy");
    }
    ProbeLease::reserve(target)
}

// Only catalog entries may be tested. A listening TCP port says nothing about
// credentials or forwarding, so every protocol must complete an HTTPS request.
pub fn ping_node(
    core: &std::sync::Mutex<Session>,
    dir: &Path,
    id: &str,
    index: usize,
    secure_dns: bool,
    system_dns: bool,
) -> Result<Value> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static LIVE: AtomicUsize = AtomicUsize::new(0);
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            LIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
    LIVE.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        (n < 4).then_some(n + 1)
    })
    .map_err(|_| "probe_busy")?;
    let _slot = Slot;
    let profile = crate::imports::read_node(dir, id, index)?;
    if !wirepilot::Profile::valid_provider(&profile) {
        return Err("invalid_profile");
    }
    if system_dns && secure_dns {
        return Err("invalid_profile");
    }
    let _lease = if let Some(key) = wireguard_id(&profile) {
        let session = core.try_lock().map_err(|_| "probe_busy")?;
        if let Some(route) = &session.route
            && route.wg_id == Some(key)
        {
            if !session.selection.as_ref().is_some_and(|s| {
                s.source == id
                    && s.selected == index
                    && s.system_dns == system_dns
                    && s.secure_dns == secure_dns
            }) {
                return Err("probe_busy");
            }
            let listener = route.owner.listener;
            drop(session);
            let ms = crate::health::measure(listener.port, listener.pid, &mut None)?;
            return Ok(json!({"method":"https","ms":ms}));
        }
        ProbeLease::reserve(Some(key))?
    } else {
        None
    };
    let selection = Selection {
        traffic_id: None,
        provider: 1,
        port: 0,
        source: id.to_owned(),
        selected: index,
        secure_dns,
        system_dns,
    };
    measure_saved(
        profile,
        &selection,
        |host| {
            use std::net::ToSocketAddrs;
            (host, 0)
                .to_socket_addrs()
                .map(|rows| rows.map(|a| a.ip()).collect())
        },
        |trial, fallback| private_probe(&Bundle::open()?, trial, &selection, fallback),
    )
}

// Only rewrite the transient, validated vault copy. Preserve the implicit
// names the bundled transports derive from the original endpoint. Without
// TLS, gRPC has no separate authority field and cannot be pinned faithfully.
fn pin_probe(profile: &mut Value, answers: Vec<std::net::IpAddr>) -> Result<()> {
    let address = answers
        .into_iter()
        .map(|ip| ip.to_canonical())
        .filter(|&ip| public_ip(ip))
        .min_by_key(std::net::IpAddr::is_ipv6)
        .ok_or("ping_dns")?;
    let host = profile["server"]
        .as_str()
        .ok_or("invalid_profile")?
        .to_owned();
    let port = profile["server_port"].as_u64().ok_or("invalid_profile")?;
    let tls = profile["tls"].is_object();
    if tls
        && profile["tls"]["server_name"]
            .as_str()
            .is_none_or(str::is_empty)
    {
        profile["tls"]["server_name"] = json!(host);
    }
    if let Some(transport) = profile.get_mut("transport").filter(|v| !v.is_null()) {
        match transport["type"].as_str() {
            Some("ws") if transport["headers"].is_null() => {
                transport["headers"] = json!({"Host":format!("{host}:{port}")});
            }
            Some("httpupgrade") if !tls && transport["host"].as_str().is_none_or(str::is_empty) => {
                transport["host"] = json!(format!("{host}:{port}"));
            }
            Some("ws" | "httpupgrade") => (),
            Some("grpc" | "xhttp") if tls => (),
            _ => return Err("probe_unavailable"),
        }
    }
    profile["server"] = json!(address);
    Ok(())
}

fn measure_saved(
    mut profile: Value,
    selection: &Selection,
    resolve: impl FnOnce(&str) -> io::Result<Vec<std::net::IpAddr>>,
    probe: impl FnOnce(&Value, bool) -> Result<u64>,
) -> Result<Value> {
    let host = profile["server"].as_str().ok_or("invalid_profile")?;
    // Secure DNS stays in the engine. A successful system lookup must not
    // trigger a second, unchecked lookup between validation and connection.
    let fallback = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !public_ip(ip) {
            return Err("ping_dns");
        }
        false
    } else if selection.secure_dns {
        if !eligible_for_dns(&profile) {
            return Err("ping_dns");
        }
        false
    } else {
        match resolve(host) {
            Ok(rows) => {
                pin_probe(&mut profile, rows)?;
                false
            }
            Err(_) if selection.should_retry_dns(&profile, "probe_dns", false) => true,
            Err(_) => return Err("ping_dns"),
        }
    };
    let ms = probe(&profile, fallback)?;
    Ok(json!({"method":"https","ms":ms}))
}

#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Selection {
    #[serde(default)]
    traffic_id: Option<String>,
    port: u16,
    provider: u32,
    source: String,
    selected: usize,
    #[serde(default)]
    secure_dns: bool,
    #[serde(default)]
    system_dns: bool,
}
impl Selection {
    fn should_retry_dns(&self, profile: &Value, cause: &str, already_tried: bool) -> bool {
        !already_tried
            && !self.secure_dns
            && !self.system_dns
            && cause == "probe_dns"
            && eligible_for_dns(profile)
    }
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Start(Selection),
    Replace(Selection),
    Observe(Selection),
    Probe(Selection),
    Publish { port: u16 },
    Unpublish {},
    Stop { port: u16 },
    Status {},
    Apply { rules: Vec<Input> },
    SyncRules { rules: Vec<Input> },
    Toggle { id: u32, enabled: bool },
    Move { id: u32, position: usize },
    BridgeStatus {},
    Recover {},
    Release {},
    Quit {},
}
#[cfg(windows)]
struct Relay {
    peer: Peer<BridgeReport>,
    plan: Plan,
    firewall: Firewall,
}

#[cfg(windows)]
impl Relay {
    fn error(result: &BridgeReport) -> &'static str {
        match result.error.as_deref() {
            Some("missing_executable") => "missing_executable",
            Some("guard_open_failed") => "guard_open_failed",
            Some("invalid_rule") => "invalid_rule",
            Some("profile_offline") => "profile_offline",
            Some("routing_conflict") => "routing_conflict",
            Some("rules_rolled_back") => "rules_rolled_back",
            Some("rules_failed") => "rules_failed",
            Some("routes_changed") => "routes_changed",
            Some("routes_unavailable") => "routes_unavailable",
            Some("unsupported_cisco_routes") => "unsupported_cisco_routes",
            Some("relay_port_busy") => "relay_port_busy",
            Some("relay_tcp_busy") => "relay_tcp_busy",
            Some("relay_tcp_active") => "relay_tcp_active",
            Some("relay_tcp_dead") => "relay_tcp_dead",
            Some("relay_tcp_denied") => "relay_tcp_denied",
            Some("relay_tcp_unknown") => "relay_tcp_unknown",
            Some("relay_udp_busy") => "relay_udp_busy",
            Some("relay_tcp_not_ready") => "relay_tcp_not_ready",
            Some("relay_udp_not_ready") => "relay_udp_not_ready",
            Some("relay_check_failed") => "relay_check_failed",
            Some("bridge_start_failed") => "bridge_start_failed",
            Some("rule_add_failed") => "rule_add_failed",
            Some("rule_toggle_failed") => "rule_toggle_failed",
            Some("rule_move_failed") => "rule_move_failed",
            Some("proxy_add_failed") => "proxy_add_failed",
            Some("unexpected_order") => "unexpected_order",
            Some("worker_rejected") => "worker_rejected",
            Some("worker_offline") => "worker_offline",
            Some("worker_start") => "worker_start",
            Some("worker_pipe") => "worker_pipe",
            Some("worker_status") => "worker_status",
            Some("worker_stop_timeout") => "worker_stop_timeout",
            Some("worker_timeout") => "worker_timeout",
            Some("guard_offline") => "guard_offline",
            Some("state_mismatch") => "state_mismatch",
            Some("relay_unavailable") => "relay_unavailable",
            Some("ingress_unavailable") => "ingress_unavailable",
            _ => "bridge_unavailable",
        }
    }
    fn ask(&mut self, cmd: Value, binding: Binding) -> Result<BridgeReport> {
        let result = self.peer.call(cmd)?;
        if !result.ok {
            return Err(Self::error(&result));
        }
        if !result.confirms(Some(binding)) {
            return Err("mismatch");
        }
        Ok(result)
    }
    fn checked(&mut self, cmd: Value, binding: Binding) -> Result<Value> {
        let mut report = self.ask(cmd, binding)?;
        self.plan.verify(&mut report)?;
        reply(report)
    }
    fn recover(&mut self, binding: Binding) -> Result<Value> {
        // Never start a second worker or replace a missing guard silently.
        let mut report = self.peer.call(json!({"op":"status"}))?;
        if !report.guarded {
            return Err("guard_offline");
        }
        if report.worker_pid.is_none() {
            report = self.ask(
                json!({"op":"recover","pid":binding.listener.pid,"profiles":[]}),
                binding,
            )?;
        }
        if !report.confirms(Some(binding)) {
            return Err(Self::error(&report));
        }
        self.plan.verify(&mut report)?;
        reply(report)
    }
    fn sync(&mut self, rules: Vec<Input>, binding: Binding) -> Result<Value> {
        let (next, start, udp) = Plan::build(rules, binding.listener)?;
        let previous = self.firewall.udp;
        if udp {
            self.firewall.set_udp(true)?;
        }
        let mut report = match self.ask(start, binding) {
            Ok(report) => report,
            Err(error) => {
                // Only remove a new allowance if the old worker is confirmed.
                if udp && !previous && self.checked(json!({"op":"status"}), binding).is_ok() {
                    self.firewall.set_udp(false)?;
                }
                return Err(error);
            }
        };
        next.verify(&mut report)?;
        self.plan = next;
        if !udp {
            self.firewall.set_udp(false)?;
        }
        reply(report)
    }
    fn edit(
        &mut self,
        binding: Binding,
        update: impl FnOnce(&mut Plan) -> Result<Vec<Value>>,
    ) -> Result<Value> {
        let mut next = self.plan.clone();
        let commands = update(&mut next)?;
        let mut last = None;
        for cmd in commands {
            last = Some(self.ask(cmd, binding)?);
        }
        let mut report = match last {
            Some(report) => report,
            None => self.ask(json!({"op":"status"}), binding)?,
        };
        // A partially applied edit does not become the persisted plan.
        // Status will flag a mismatch until the owner releases the relay.
        next.verify(&mut report)?;
        self.plan = next;
        reply(report)
    }
    fn release(&mut self) -> Result<()> {
        let cleaned = self.firewall.release();
        let reply = self.peer.quit();
        cleaned?;
        if !reply?.ok {
            return Err("bridge_unavailable");
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Session {
    observation: Observation,
    last_fault: Option<(&'static str, Instant)>,
    public: Option<public::Public>,
    relay: Option<Relay>,
    front: Option<public::Front>,
    route: Option<Route>,
    bundle: Option<Bundle>,
    live: Option<Binding>,
    selection: Option<Selection>,
    suspended: bool,
}

impl Session {
    pub fn intercepting(&self) -> bool {
        self.relay.is_some()
    }
    pub fn using_source(&self, id: &str) -> bool {
        self.selection.as_ref().is_some_and(|s| s.source == id)
    }
    fn recovery_route(&self, active: &Selection) -> Result<&Route> {
        if self.suspended || self.selection.as_ref() != Some(active) {
            return Err("settings_changed");
        }
        self.route.as_ref().ok_or("profile_offline")
    }
    fn current(&self) -> Result<Binding> {
        let b = self.live.ok_or("profile_offline")?;
        if self.front.as_ref().map(public::Front::listener) != Some(b.listener)
            || !sockets::owns_listener(b.listener.pid, b.listener.port).unwrap_or(false)
        {
            return Err("profile_offline");
        }
        Ok(b)
    }
    fn report(&self) -> Result<Value> {
        let Some(s) = self.selection.as_ref() else {
            return Ok(json!({"ok":true,"listeners":[]}));
        };
        let listener = self.current()?.listener;
        let mut result = json!({"ok":true,"listeners":[listener],"provider":s.provider,"source":s.source,"selected":s.selected});
        if s.secure_dns {
            result["secure_dns"] = json!(true);
        }
        if s.system_dns {
            result["system_dns"] = json!(true);
        }
        Ok(result)
    }
    fn status(&mut self) -> Result<Value> {
        let mut result = self.report()?;
        if let Some(route) = &mut self.route {
            match route.sample() {
                Ok(Some(e)) => result["engine_error"] = json!(e),
                Ok(None) => (),
                Err(_) => self.hold()?,
            }
        }
        Ok(result)
    }
    fn hold(&mut self) -> Result<()> {
        if let Some(front) = &self.front {
            front.select(None);
        }
        self.suspended = true;
        self.observation.held = true;
        if let Some(r) = self.route.take() {
            r.stop()?;
        }
        Ok(())
    }
    fn connect(&mut self, path: &Path, selection: Selection, replace: bool) -> Result<Value> {
        if !valid_port(selection.port) || selection.port < 2316 || selection.provider == 0 {
            return Err("invalid_port");
        }
        if selection.system_dns && selection.secure_dns {
            return Err("invalid_profile");
        }
        if replace {
            if self.current()?.listener.port != selection.port {
                return Err("invalid_port");
            }
            return self.promote(path, selection, true);
        }
        if self.relay.is_some() {
            return Err("bridge_active");
        }
        if self.live.is_some() {
            return Err("already_running");
        }
        let profile = crate::imports::read_node(path, &selection.source, selection.selected)
            .map_err(|_| "missing_source")?;
        if !wirepilot::Profile::valid_provider(&profile) {
            return Err("invalid_profile");
        }
        let bundle = Bundle::open()?;
        let front = match public::Front::open(selection.port) {
            Ok(f) => f,
            Err("port_in_use") => {
                return Ok(json!({"ok":false,"error":"port_in_use","listeners":[]}));
            }
            Err(e) => return Err(e),
        };
        self.live = Some(Binding {
            listener: front.listener(),
            server_port: 1,
        });
        self.front = Some(front);
        self.selection = Some(selection);
        self.bundle = Some(bundle);
        self.suspended = false;
        self.report()
    }
    fn prepare(
        &mut self,
        path: &Path,
        selection: &Selection,
        replacing: bool,
    ) -> Result<(Route, u64)> {
        let profile = crate::imports::read_node(path, &selection.source, selection.selected)
            .map_err(|_| "missing_source")?;
        let bundle = self.bundle.as_ref().ok_or("profile_offline")?;
        // A failed health check can leave the current tunnel carrying traffic.
        // Its peer must never roam to the trial worker's UDP port.
        let active = self.route.as_ref().and_then(|route| route.wg_id);
        let _lease = recovery_lease(active, wireguard_id(&profile)).map_err(|_| {
            if replacing {
                "candidate_busy"
            } else {
                "probe_busy"
            }
        })?;
        candidate(bundle, &profile, selection, &mut self.observation)
    }
    fn promote(&mut self, path: &Path, selection: Selection, replacing: bool) -> Result<Value> {
        let (next, ms) = match self.prepare(path, &selection, replacing) {
            Ok(r) => r,
            Err(error) => {
                // Initial startup and recovery from a lost worker have no
                // previous exit. A rejected DNS retry or backup can keep it.
                if !replacing && self.route.is_none() {
                    self.hold()?;
                }
                return Err(if replacing {
                    candidate_cause(error, None)
                } else {
                    error
                });
            }
        };
        // Status and edits are serialized. No relay mutation is needed and
        // no client stream can be sent to a candidate while it is unverified.
        self.current()?;
        let front = self.front.as_ref().ok_or("profile_offline")?;
        let provider =
            uuid::Uuid::parse_str(selection.traffic_id.as_ref().unwrap_or(&selection.source))
                .or_else(|_| uuid::Uuid::parse_str(&selection.source))
                .unwrap_or_default();
        front.select(Some(public::Exit {
            listener: next.owner.listener,
            provider,
        }));
        self.observation.promoted = true;
        self.selection = Some(selection);
        self.suspended = false;
        if let Some(old) = self.route.replace(next) {
            // The change is already committed. The owned job still stops
            // the old subprocess if orderly shutdown failed.
            if old.stop().is_err() {
                self.observation.retire_failed = true;
            }
        }
        let mut result = self.report()?;
        result["latency_ms"] = json!(ms);
        Ok(result)
    }
    fn failed_measurement(
        &mut self,
        error: &'static str,
        sample: Result<Option<EngineError>>,
        auto_name: bool,
    ) -> Result<Value> {
        // An unreachable website is not evidence that the worker died. Only
        // loss of its verified listener or manager invalidates live streams.
        let Ok(sample) = sample else {
            self.hold()?;
            return Err("profile_offline");
        };
        self.observation.sample = sample;
        let category = self
            .observation
            .sample
            .as_ref()
            .map(|s| s.category.as_str());
        Err(if auto_name {
            probe_cause(error, category)
        } else {
            error
        })
    }
    fn check_selection(&mut self, selection: &Selection) -> Result<()> {
        if let Err(error) = self.current() {
            if self.route.is_some() {
                self.hold()?;
            }
            return Err(error);
        }
        if self.selection.as_ref() != Some(selection) {
            return Err("settings_changed");
        }
        Ok(())
    }
    // The first automatic check has no vault access. It can neither restart
    // an idle route nor replace a live worker, even on a DNS failure.
    fn observe(&mut self, selection: &Selection) -> Result<Value> {
        self.check_selection(selection)?;
        let route = self.route.as_mut().ok_or("profile_offline")?;
        match route.measure(&mut self.observation.detail) {
            Ok(ms) => Ok(json!({"ok":true,"latency_ms":ms})),
            Err(e) => {
                let sample = if e == "profile_offline" {
                    Err(e)
                } else {
                    route.sample()
                };
                let auto_name = route.auto_name;
                self.failed_measurement(e, sample, auto_name)
            }
        }
    }
    fn probe(&mut self, path: &Path, selection: Selection) -> Result<Value> {
        if self.route.is_none() {
            self.check_selection(&selection)?;
        } else {
            // A DNS retry of the active WireGuard endpoint would run a
            // second tunnel with the same keys. Let failover try a backup.
            match self.observe(&selection) {
                Err("probe_dns")
                    if self
                        .route
                        .as_ref()
                        .is_some_and(|route| route.auto_name && route.wg_id.is_none()) =>
                {
                    self.observation.fallback = true;
                }
                result => return result,
            }
        }
        self.promote(path, selection, false)
    }

    #[cfg(windows)]
    fn apply(&mut self, rules: Vec<Input>) -> Result<Value> {
        if self.relay.is_some() {
            return Err("bridge_active");
        }
        if self.route.is_none() || self.suspended {
            return Err("profile_offline");
        }
        if !admin() {
            return Err("admin_required");
        }
        if conflict() {
            return Err("proxybridge_running");
        }
        let binding = self.current()?;
        let (plan, start, udp) = Plan::build(rules, binding.listener)?;
        let bundle = self.bundle.as_ref().ok_or("profile_offline")?;
        let firewall = Firewall::install(bundle.bridge_path(), udp)?;
        if conflict() {
            return Err("proxybridge_running");
        }
        let peer = bundle.bridge()?;
        let relay = self.relay.insert(Relay {
            peer,
            plan,
            firewall,
        });
        let mut report = relay.peer.call(start)?;
        if !report.ok && !report.guarded && report.worker_pid.is_none() {
            self.release()?;
            return reply(report);
        }
        if !report.confirms(Some(binding)) {
            return Err(Relay::error(&report));
        }
        relay.plan.verify(&mut report)?;
        reply(report)
    }

    fn release(&mut self) -> Result<Value> {
        if let Some(mut relay) = self.relay.take() {
            relay.release()?;
        }
        Ok(json!({"ok":true}))
    }

    pub fn shutdown(&mut self) -> Result<Value> {
        if let Some(front) = &self.front {
            front.select(None);
        }
        self.public = None;
        let cleanup = self.release();
        let stopped = self.route.take().map(Route::stop).transpose();
        self.front = None;
        self.live = None;
        self.selection = None;
        self.suspended = false;
        self.last_fault = None;
        self.bundle = None;
        cleanup?;
        stopped?;
        Ok(json!({"ok":true,"listeners":[]}))
    }

    pub fn request_logged(
        &mut self,
        command: Value,
        path: &Path,
        app: &tauri::AppHandle,
    ) -> Result<Value> {
        let op = match command["op"].as_str() {
            Some(
                name @ ("start" | "replace" | "status" | "observe" | "probe" | "publish"
                | "unpublish" | "stop" | "apply" | "sync_rules" | "toggle" | "move"
                | "bridge_status" | "recover" | "release" | "quit"),
            ) => name.to_owned(),
            _ => return Err("invalid_request"),
        };
        let selection = serde_json::from_value::<Request>(command.clone())
            .ok()
            .and_then(|req| match req {
                Request::Start(s)
                | Request::Replace(s)
                | Request::Observe(s)
                | Request::Probe(s) => Some((s.provider, s.selected)),
                _ => None,
            })
            .or_else(|| self.selection.as_ref().map(|s| (s.provider, s.selected)));
        let public = if op == "publish" {
            command["port"].as_u64().and_then(|n| u16::try_from(n).ok())
        } else {
            self.public.as_ref().map(|p| p.port)
        };
        let count = command["rules"].as_array().map(Vec::len);
        let start = Instant::now();
        self.observation = Observation::default();
        let result = self.request(command, path);
        let obs = &self.observation;
        let log = |name: &str, cause: Option<&str>, port: Option<u16>, errors: Option<usize>| {
            crate::diagnostics::Entry::new(name, start)
                .outcome(cause)
                .session(selection, port, errors, None)
                .write(app);
        };
        if let Some(sample) = &obs.sample {
            log(
                if op == "replace" || obs.promoted {
                    "candidate_engine"
                } else {
                    "engine"
                },
                Some(&sample.category),
                None,
                usize::try_from(sample.count).ok(),
            );
        }
        if let Some(report) = result.as_ref().ok()
            && let Some(category) = report["engine_error"]["category"].as_str()
        {
            log(
                "engine",
                Some(category),
                public,
                report["engine_error"]["count"]
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok()),
            );
        }
        if obs.fallback {
            log("dns_fallback", result.as_ref().err().copied(), None, None);
        }
        if obs.promoted {
            log("engine_ready", None, public, None);
            if op == "replace" {
                log("candidate_confirmed", None, public, None);
            }
        }
        if obs.held {
            log(
                "held",
                result.as_ref().err().copied().or(Some("profile_offline")),
                public,
                None,
            );
        }
        if obs.retire_failed {
            log("stop", Some("stop_failed"), None, None);
        }
        // Sample counters on transition/status only; no packet logs.
        if matches!(op.as_str(), "status" | "replace" | "release" | "quit") {
            let [sent, received, refused, open_failed, dropped] = datagrams::take_counts();
            if sent > 0 || received > 0 || refused > 0 || open_failed > 0 || dropped > 0 {
                let cause = if refused > 0 {
                    Some("udp_owner")
                } else if open_failed > 0 {
                    Some("udp_open")
                } else if dropped > 0 {
                    Some("udp_drop")
                } else {
                    None
                };
                crate::diagnostics::Entry::new("udp", start)
                    .outcome(cause)
                    .session(
                        None,
                        None,
                        usize::try_from(sent).ok(),
                        u32::try_from(received).ok(),
                    )
                    .write(app);
            }
        }
        let status = match &result {
            Err(error) => Some(*error),
            Ok(report) => report["error"].as_str(),
        };
        let duplicate = if op == "bridge_status" {
            let fault = result.as_ref().err().copied();
            let repeated = self.last_fault.is_some_and(|(last, at)| {
                Some(last) == fault && at.elapsed() < Duration::from_secs(90)
            });
            if !repeated {
                self.last_fault = fault.map(|code| (code, Instant::now()));
            }
            repeated
        } else {
            false
        };
        if !duplicate
            && (!matches!(op.as_str(), "status" | "bridge_status")
                || status.is_some_and(|s| s != "not_started"))
        {
            crate::diagnostics::Entry::new(&op, start)
                .outcome(status)
                .session(selection, public, count, self.observation.detail)
                .write(app);
        }
        result
    }

    fn request(&mut self, command: Value, path: &Path) -> Result<Value> {
        let op = serde_json::from_value(command).map_err(|_| "invalid_request")?;
        let mut result = self.dispatch(op, path)?;
        if let Some(public) = &self.public {
            result["public_port"] = json!(public.port);
        }
        if self.suspended {
            result["suspended"] = json!(true);
        }
        if let Some(route) = &self.route {
            if route.auto_name {
                result["auto_dns"] = json!(true);
            }
            if route.fallback {
                result["dns_fallback"] = json!(true);
            }
            result["engine_pid"] = json!(route.owner.listener.pid);
        }
        Ok(result)
    }

    fn dispatch(&mut self, op: Request, path: &Path) -> Result<Value> {
        match op {
            Request::Publish { port } => {
                self.current()?;
                if !self.public.as_ref().is_some_and(|s| s.port == port) {
                    self.public = Some(
                        self.front
                            .as_ref()
                            .ok_or("profile_offline")?
                            .publish(port)?,
                    );
                }
                Ok(json!({"ok":true}))
            }
            Request::Unpublish {} => {
                self.public = None;
                Ok(json!({"ok":true}))
            }
            Request::Start(s) => self.connect(path, s, false),
            Request::Replace(s) => self.connect(path, s, true),
            Request::Observe(s) => self.observe(&s),
            Request::Probe(s) => self.probe(path, s),
            Request::Status {} => self.status(),
            Request::Stop { port } => {
                if self.relay.is_some() {
                    return Err("bridge_active");
                }
                if self.live.is_some_and(|b| b.listener.port != port) {
                    return Err("invalid_port");
                }
                self.shutdown()
            }
            Request::Apply { rules } => self.apply(rules),
            Request::SyncRules { rules } => {
                let binding = self.current()?;
                self.relay
                    .as_mut()
                    .ok_or("bridge_offline")?
                    .sync(rules, binding)
            }
            Request::BridgeStatus {} if self.relay.is_none() => {
                Ok(json!({"ok":false,"error":"not_started"}))
            }
            Request::BridgeStatus {} => {
                let binding = self.current()?;
                self.relay
                    .as_mut()
                    .ok_or("bridge_offline")?
                    .checked(json!({"op":"status"}), binding)
            }
            Request::Recover {} => {
                let binding = self.current()?;
                self.relay
                    .as_mut()
                    .ok_or("bridge_offline")?
                    .recover(binding)
            }
            Request::Toggle { id, enabled } => {
                let binding = self.current()?;
                self.relay
                    .as_mut()
                    .ok_or("bridge_offline")?
                    .edit(binding, |p| p.toggle(id, enabled))
            }
            Request::Move { id, position } => {
                let binding = self.current()?;
                self.relay
                    .as_mut()
                    .ok_or("bridge_offline")?
                    .edit(binding, |p| p.reorder(id, position))
            }
            Request::Release {} => self.release(),
            Request::Quit {} => self.shutdown(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_trials_skip_each_others_starting_ports_until_release() {
        let next = |busy: Vec<u16>| {
            (42000..42004)
                .find(|p| !busy.contains(p))
                .ok_or("probe_busy")
        };
        let launching = StartingPort::reserve(&[2316, 42000], next).unwrap();
        let second = StartingPort::reserve(&[2316, 42000], next).unwrap();
        assert_eq!((launching.0, second.0), (42001, 42002));
        drop(launching);
        assert_eq!(
            StartingPort::reserve(&[2316, 42000], next).unwrap().0,
            42001
        );
    }

    fn manual_trial() -> (Selection, Value) {
        let selection = Selection {
            traffic_id: None,
            port: 0,
            provider: 1,
            source: "synthetic".into(),
            selected: 0,
            secure_dns: false,
            system_dns: false,
        };
        let profile = json!({
            "type":"node","server":"edge.example.org","server_port":8443,
            "outbound":{"type":"trojan","password":"synthetic"},
            "tls":{"enabled":true}, "transport":{"type":"ws"}
        });
        assert!(wirepilot::Profile::valid_provider(&profile));
        (selection, profile)
    }

    #[test]
    fn manual_tcp_tests_require_the_private_https_result() {
        let (mut selection, mut profile) = manual_trial();
        selection.secure_dns = true;
        assert_eq!(
            measure_saved(
                profile.clone(),
                &selection,
                |_| panic!(),
                |trial, fallback| {
                    assert_eq!(trial, &profile);
                    assert!(!fallback);
                    Ok(93)
                }
            ),
            Ok(json!({"method":"https","ms":93}))
        );
        for error in [
            "probe_failed",
            "probe_timeout",
            "config_rejected",
            "stop_failed",
        ] {
            assert_eq!(
                measure_saved(profile.clone(), &selection, |_| panic!(), |_, _| Err(error)),
                Err(error)
            );
        }
        for host in ["10.0.0.1", "::1", "internal.local"] {
            profile["server"] = json!(host);
            assert_eq!(
                measure_saved(profile.clone(), &selection, |_| panic!(), |_, _| panic!()),
                Err("ping_dns")
            );
        }
    }

    #[test]
    fn system_lookup_pins_one_public_ip_and_preserves_tls_and_transport_names() {
        let (mut selection, mut profile) = manual_trial();
        let v6 = "2606:4700:4700::1111".parse().unwrap();
        let v4 = "1.1.1.1".parse().unwrap();
        for system_dns in [false, true] {
            selection.system_dns = system_dns;
            measure_saved(
                profile.clone(),
                &selection,
                |host| {
                    assert_eq!(host, "edge.example.org");
                    Ok(vec![v6, v4])
                },
                |trial, fallback| {
                    assert!(!fallback);
                    assert!(wirepilot::Profile::valid_provider(trial));
                    assert_eq!(trial["server"], "1.1.1.1");
                    assert_eq!(trial["tls"]["server_name"], "edge.example.org");
                    assert_eq!(
                        trial["transport"]["headers"]["Host"],
                        "edge.example.org:8443"
                    );
                    Ok(31)
                },
            )
            .unwrap();
        }
        profile["tls"]["server_name"] = json!("origin.example.org");
        profile["transport"]["headers"] = json!({"host":"cdn.example.org"});
        pin_probe(&mut profile, vec![v6]).unwrap();
        assert!(wirepilot::Profile::valid_provider(&profile));
        assert_eq!(profile["server"], "2606:4700:4700::1111");
        assert_eq!(profile["tls"]["server_name"], "origin.example.org");
        assert_eq!(
            profile["transport"]["headers"],
            json!({"host":"cdn.example.org"})
        );
    }

    #[test]
    fn pinning_never_changes_a_plain_transport_authority() {
        let (_, mut profile) = manual_trial();
        let v4 = "1.1.1.1".parse().unwrap();
        profile["tls"] = Value::Null;
        profile["outbound"] = json!({"type":"vmess","uuid":Uuid::from_u128(42).to_string()});
        profile["transport"] = json!({"type":"grpc"});
        assert!(wirepilot::Profile::valid_provider(&profile));
        assert_eq!(pin_probe(&mut profile, vec![v4]), Err("probe_unavailable"));
        profile["transport"] = json!({"type":"httpupgrade"});
        pin_probe(&mut profile, vec![v4]).unwrap();
        assert!(wirepilot::Profile::valid_provider(&profile));
        assert_eq!(profile["transport"]["host"], "edge.example.org:8443");
        assert!(profile["tls"].is_null());
    }

    #[test]
    fn only_lookup_errors_can_trigger_automatic_secure_dns() {
        let (mut selection, profile) = manual_trial();
        let v4 = "1.1.1.1".parse().unwrap();
        let private = "::ffff:192.168.10.1".parse().unwrap();
        let mut mixed = profile.clone();
        pin_probe(&mut mixed, vec![private, v4]).unwrap();
        assert_eq!(mixed["server"], "1.1.1.1");
        for rows in [vec![], vec![private]] {
            assert_eq!(
                measure_saved(profile.clone(), &selection, |_| Ok(rows), |_, _| panic!()),
                Err("ping_dns")
            );
        }
        measure_saved(
            profile.clone(),
            &selection,
            |_| Err(io::ErrorKind::NotFound.into()),
            |trial, fallback| {
                assert!(fallback);
                assert_eq!(trial, &profile);
                Ok(31)
            },
        )
        .unwrap();
        selection.system_dns = true;
        assert_eq!(
            measure_saved(
                profile,
                &selection,
                |_| Err(io::ErrorKind::NotFound.into()),
                |_, _| panic!()
            ),
            Err("ping_dns")
        );
    }

    #[test]
    fn only_probe_errors_are_relabelled_on_replacement() {
        for code in [
            "config_rejected",
            "start_failed",
            "check_timeout",
            "probe_busy",
            "stop_failed",
        ] {
            assert_eq!(candidate_cause(code, None), code);
        }
    }

    #[test]
    fn recovery_never_reuses_a_live_wireguard_pair() {
        let current = Some([101; 32]);
        let other = Some([102; 32]);
        assert!(matches!(
            recovery_lease(current, current),
            Err("probe_busy")
        ));
        assert!(recovery_lease(current, None).unwrap().is_none());
        let lease = recovery_lease(current, other).unwrap();
        assert!(matches!(ProbeLease::reserve(other), Err("probe_busy")));
        drop(lease);
        assert!(ProbeLease::reserve(other).is_ok());
    }

    #[test]
    fn recovery_requires_different_providers_and_an_active_route_before_reading_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let active = json!({"port":3210,"provider":2,"source":"second","selected":0});
        let target = json!({"port":3210,"provider":1,"source":"first","selected":0});
        let core = std::sync::Mutex::new(Session::default());
        let probe = |value| probe_candidate(&core, dir.path(), active.clone(), value);
        for (key, value) in [
            ("provider", json!(2)),
            ("port", json!(3333)),
            ("source", json!("second")),
            ("profile", json!({})),
        ] {
            let mut invalid = target.clone();
            invalid[key] = value;
            assert_eq!(probe(invalid), Err("invalid_request"));
        }
        assert_eq!(probe(target.clone()), Err("settings_changed"));
        core.lock().unwrap().selection = Some(serde_json::from_value(active.clone()).unwrap());
        assert_eq!(probe(target.clone()), Err("profile_offline"));
        core.lock().unwrap().suspended = true;
        assert_eq!(probe(target), Err("settings_changed"));
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn tunnel_probes_are_exclusive_per_key_pair() {
        let mut row = json!({"type":"wireguard","private_key":"client","peer_public_key":"server"});
        let id = wireguard_id(&row);
        let active = ProbeLease::reserve(id).unwrap().unwrap();
        row["server"] = json!("another.test");
        assert!(ProbeLease::reserve(wireguard_id(&row)).is_err());
        row["peer_public_key"] = json!("other");
        assert!(ProbeLease::reserve(wireguard_id(&row)).is_ok());
        drop(active);
        assert!(ProbeLease::reserve(id).is_ok());
        assert!(ProbeLease::reserve(None).unwrap().is_none());
    }
    #[test]
    fn automatic_dns_retry_is_limited_to_public_names_and_one_lookup_error() {
        let mut s = Selection {
            traffic_id: None,
            port: 42000,
            provider: 1,
            source: String::new(),
            selected: 0,
            secure_dns: false,
            system_dns: false,
        };
        for server in [
            "x.home.arpa",
            "local",
            "x.test",
            "intranet",
            "access.internal",
            "node.CORP",
            "node.local",
            "127.0.0.1",
            "1.1.1.1",
            "::1",
        ] {
            assert!(!s.should_retry_dns(&json!({"server":server}), "probe_dns", false));
        }
        let public = json!({"server":"edge.example.org"});
        assert!(s.should_retry_dns(&public, "probe_dns", false));
        assert!(!s.should_retry_dns(&public, "probe_dns", true));
        for err in [
            "probe_timeout",
            "probe_failed",
            "probe_rejected",
            "tls",
            "auth",
            "profile_offline",
        ] {
            assert!(!s.should_retry_dns(&public, err, false));
        }
        s.system_dns = true;
        assert!(!s.should_retry_dns(&public, "probe_dns", false));
        s.system_dns = false;
        s.secure_dns = true;
        assert!(!s.should_retry_dns(&public, "probe_dns", false));
    }

    #[test]
    fn an_unhealthy_probe_with_a_confirmed_worker_never_suspends_delivery() {
        let mut session = Session {
            selection: Some(manual_trial().0),
            ..Session::default()
        };
        for error in [
            "probe_timeout",
            "probe_failed",
            "probe_rejected",
            "probe_dns",
            "probe_unavailable",
        ] {
            let sample = EngineError {
                category: "eof".into(),
                count: 4,
            };
            assert_eq!(
                session.failed_measurement(error, Ok(Some(sample)), false),
                Err(error)
            );
            assert_eq!(session.observation.sample.as_ref().unwrap().count, 4);
            assert!(!session.suspended && !session.observation.held);
            assert!(!session.observation.promoted && !session.observation.fallback);
            assert!(session.using_source("synthetic"));
        }
    }

    #[test]
    fn observation_reports_a_dns_error_without_requesting_a_new_worker() {
        let mut session = Session::default();
        let sample = || {
            Ok(Some(EngineError {
                category: "dns_timeout".into(),
                count: 1,
            }))
        };
        assert_eq!(
            session.failed_measurement("probe_failed", sample(), false),
            Err("probe_failed")
        );
        assert_eq!(
            session.failed_measurement("probe_rejected", sample(), true),
            Err("probe_rejected")
        );
        assert_eq!(
            session.failed_measurement("probe_timeout", sample(), true),
            Err("probe_dns")
        );
        assert!(!session.observation.fallback && !session.observation.promoted);
        assert!(!session.suspended && !session.observation.held);
    }

    #[test]
    fn observation_requires_an_existing_exit_and_rejects_inline_profiles() {
        let mut cmd =
            json!({"op":"observe","provider":1,"port":2316,"source":"synthetic","selected":0});
        let mut session = Session::default();
        assert_eq!(
            session.request(cmd.clone(), Path::new("")),
            Err("profile_offline")
        );
        assert!(!session.observation.held && !session.observation.promoted);
        cmd["profile"] = json!({});
        assert_eq!(session.request(cmd, Path::new("")), Err("invalid_request"));
    }

    #[test]
    fn losing_the_worker_holds_delivery_even_during_a_probe() {
        for failure in ["profile_offline", "pipe_failed", "invalid_report"] {
            let mut session = Session::default();
            assert_eq!(
                session.failed_measurement("probe_timeout", Err(failure), true),
                Err("profile_offline")
            );
            assert!(session.suspended && session.observation.held);
            assert!(!session.observation.fallback);
        }
    }

    #[test]
    fn startup_without_a_verified_exit_stays_held_when_preparation_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (selection, _) = manual_trial();
        let mut session = Session {
            selection: Some(selection.clone()),
            ..Session::default()
        };
        assert_eq!(
            session.promote(dir.path(), selection.clone(), false),
            Err("missing_source")
        );
        assert!(session.suspended && session.observation.held);
        assert!(session.using_source("synthetic"));
        assert_eq!(
            session.promote(dir.path(), selection, true),
            Err("missing_source")
        );
        assert!(session.suspended && session.using_source("synthetic"));
    }

    #[test]
    fn dead_exit_has_no_forwarder_but_retains_selection_until_shutdown() {
        let mut s = Session {
            selection: Some(Selection {
                traffic_id: None,
                port: 42000,
                provider: 1,
                source: "synthetic".into(),
                selected: 0,
                secure_dns: false,
                system_dns: false,
            }),
            ..Session::default()
        };
        s.hold().unwrap();
        assert!(
            s.suspended && s.observation.held && s.route.is_none() && s.using_source("synthetic")
        );
        assert!(s.shutdown().is_ok());
        assert!(!s.suspended && !s.using_source("synthetic"));
    }
    #[cfg(windows)]
    #[test]
    fn relay_and_candidate_faults_keep_their_own_causes() {
        for code in [
            "worker_offline",
            "relay_tcp_busy",
            "relay_udp_busy",
            "guard_offline",
            "rules_rolled_back",
        ] {
            let report = BridgeReport {
                error: Some(code.into()),
                ..Default::default()
            };
            assert_eq!(Relay::error(&report), code);
        }
        let report = BridgeReport {
            error: Some("untrusted string".into()),
            ..Default::default()
        };
        assert_eq!(Relay::error(&report), "bridge_unavailable");
        for code in ["dns", "dns_nxdomain", "dns_no_address", "dns_timeout"] {
            assert_eq!(candidate_cause("probe_failed", Some(code)), "candidate_dns");
            assert_eq!(probe_cause("probe_timeout", Some(code)), "probe_dns");
            assert_eq!(
                candidate_cause("profile_offline", Some(code)),
                "profile_offline"
            );
        }
        assert_eq!(candidate_cause("probe_timeout", None), "candidate_timeout");
        assert_eq!(
            candidate_cause("probe_rejected", None),
            "candidate_rejected"
        );
        assert_eq!(
            candidate_cause("probe_failed", Some("reset")),
            "candidate_failed"
        );
        assert!(!known(&EngineError {
            category: "arbitrary".into(),
            count: 1
        }));
    }

    #[test]
    fn timing_never_dials_host_or_private_addresses() {
        for ip in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "::ffff:192.168.10.1",
            "169.254.1.1",
            "100.91.1.1",
            "fe80::1",
            "224.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()));
        }
    }
    #[test]
    fn only_a_saved_node_is_a_valid_request() {
        let cmd = json!({"op":"start","provider":1,"port":2316,"source":Uuid::new_v4().to_string(),"selected":0});
        assert!(matches!(
            serde_json::from_value::<Request>(cmd.clone()),
            Ok(Request::Start(_))
        ));
        for field in ["server_port", "server", "profile", "exe", "args", "pid"] {
            let mut bad = cmd.clone();
            bad[field] = json!(1);
            assert!(serde_json::from_value::<Request>(bad).is_err())
        }
        let mut session = Session::default();
        for op in ["status", "bridge_status", "unpublish", "quit"] {
            assert!(session.request(json!({"op":op}), Path::new("")).is_ok())
        }
        for rejected in [
            json!({"op":"recover"}),
            json!({"op":"publish","port":2316}),
            json!({"op":"sync_rules","rules":[]}),
        ] {
            assert_eq!(
                session.request(rejected, Path::new("")),
                Err("profile_offline")
            );
        }
        assert_eq!(
            session.request(json!({"op":"recover","pid":77}), Path::new("")),
            Err("invalid_request")
        );
        assert!(session.current().is_err());
        assert_eq!(
            session.request(json!({"op":"apply","rules":[]}), Path::new("")),
            Err("profile_offline")
        );
    }
}
