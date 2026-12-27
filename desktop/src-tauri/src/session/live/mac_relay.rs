//! Adapter for ProxyBridge 4.3.0's signed macOS extension. Only the CLI's
//! in-memory profile is used. It has no live editing or fail-closed guard.
//! https://github.com/InterceptSuite/ProxyBridge/tree/v4.3.0_Macos/MacOS/ProxyBridge
use super::*;
use std::io::{BufRead, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::sync::LazyLock;
use tokio::sync::watch;

const APP: &str = "/Applications/ProxyBridge.app";
const CLI: &str = "/Applications/ProxyBridge.app/Contents/MacOS/ProxyBridge";
// Official 4.3.0 universal executable, signed by team L4HJT32Z59. Never
// probe --version on 4.0: that release would start the GUI instead.
const IMAGE: &str = include_str!("../../../../core/proxybridge-macos.sha256");
const UNAVAILABLE: &str = "mac_bridge_unavailable";
const ACTIVE: &str = "mac_rules_active";
const PORTS: &str = "1-52;54-136;139-852;854-5352;5354;5356-65535";

unsafe extern "C" {
    fn wp_route_exclusions(pairs: *mut u32, capacity: i32, omitted: *mut u32) -> i32;
    fn wp_default_route(address: u32) -> i32;
}

fn verified() -> Result<()> {
    let path = Path::new(CLI);
    if path.canonicalize().as_deref().ok() != Some(path) {
        return Err(UNAVAILABLE);
    }
    let mut image = File::open(path).map_err(|_| UNAVAILABLE)?;
    if !image
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= 128 * 1024 * 1024)
    {
        return Err(UNAVAILABLE);
    }
    let mut digest = Sha256::new();
    io::copy(&mut image, &mut digest).map_err(|_| UNAVAILABLE)?;
    if format!("{:x}", digest.finalize()) != IMAGE.trim()
        || !Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", "--deep", APP])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    {
        return Err(UNAVAILABLE);
    }
    Ok(())
}

pub(crate) fn available() -> bool {
    verified().is_ok()
}

fn conflict() -> bool {
    // The pinned CLI additionally checks for the GUI and takes its own
    // exclusive lock before touching the network extension.
    let Ok(pids) = sockets::user_pids() else {
        return true;
    };
    pids.into_iter().any(|pid| {
        sockets::image_path(pid).is_ok_and(|p| {
            p.file_name()
                .is_some_and(|s| s.eq_ignore_ascii_case("ProxyBridge"))
        })
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Selector {
    Exact,
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all(deserialize = "lowercase", serialize = "UPPERCASE"))]
enum Transport {
    Tcp,
    Udp,
    Both,
}
#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Target {
    Proxy,
    Direct,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Input {
    id: u32,
    path: String,
    #[serde(rename = "match")]
    _selector: Selector,
    protocol: Transport,
    target: Target,
    enabled: bool,
}

fn pattern(path: &str) -> Result<String> {
    // The extension treats ',' and ';' as separators and '*' as a glob.
    // Never use a basename or bundle ID: both can match an unrelated copy.
    if !path.starts_with('/')
        || path.len() > 1023
        || path.trim() != path
        || path.contains(['*', '?', ';', ','])
        || path.chars().any(char::is_control)
        || path[1..].split('/').any(|p| {
            p.is_empty()
                || matches!(p, "." | "..")
                || matches!(
                    p.to_ascii_lowercase().as_str(),
                    "wirepilot.app"
                        | "proxybridge.app"
                        | "cisco secure client.app"
                        | "cisco anyconnect secure mobility client.app"
                )
        })
        || matches!(
            path.rsplit('/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str(),
            "wirepilot"
                | "wirepilot-desktop"
                | "wp-manager"
                | "sing-box"
                | "proxybridge"
                | "openconnect"
                | "vpn"
                | "vpnagent"
                | "vpnagentd"
                | "vpncli"
                | "vpnui"
                | "csc_ui"
        )
    {
        return Err("mac_path");
    }
    Ok(if path.ends_with(".app") {
        format!("{path}/*")
    } else {
        path.to_owned()
    })
}

fn process_rule(input: &Input) -> Result<String> {
    let pattern = pattern(&input.path)?;
    if !input.enabled {
        return Ok(pattern);
    }
    let path = Path::new(&input.path);
    let real = path.canonicalize().map_err(|_| "missing_executable")?;
    if real != path {
        return Err("mac_path");
    }
    if input.path.ends_with(".app") {
        if !path.join("Contents/Info.plist").is_file() || !path.join("Contents/MacOS").is_dir() {
            return Err("missing_executable");
        }
    } else if !path
        .metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    {
        return Err("missing_executable");
    }
    Ok(pattern)
}

fn excluded_routes() -> Result<Vec<[u32; 2]>> {
    let mut pairs = vec![[0u32; 2]; 4096];
    let mut omitted = 0;
    // SAFETY: consecutive [u32;2] elements, exactly the capacity in pairs,
    // plus one writable scalar for the number of skipped default clones.
    let count =
        unsafe { wp_route_exclusions(pairs.as_mut_ptr().cast(), pairs.len() as i32, &mut omitted) };
    if count < 0 || count as usize > pairs.len() {
        return Err("routes_unavailable");
    }
    pairs.truncate(count as usize);
    Ok(pairs)
}

// Build an allowlist of public IPv4 ranges. No wildcard, IPv6, hostnames
// or automatic hostname forwarding. Unknown target formats stay direct.
fn destinations(mut excluded: Vec<[u32; 2]>) -> Result<String> {
    for (network, bits) in [
        ([0, 0, 0, 0], 8),
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10),
        ([127, 0, 0, 0], 8),
        ([169, 254, 0, 0], 16),
        ([172, 16, 0, 0], 12),
        ([192, 0, 0, 0], 24),
        ([192, 0, 2, 0], 24),
        ([192, 88, 99, 0], 24),
        ([192, 168, 0, 0], 16),
        ([198, 18, 0, 0], 15),
        ([198, 51, 100, 0], 24),
        ([203, 0, 113, 0], 24),
        ([224, 0, 0, 0], 3),
    ] {
        let start = u32::from_be_bytes(network);
        excluded.push([start, start | (u32::MAX >> bits)]);
    }
    excluded.sort_unstable();
    let mut ranges = Vec::new();
    let mut low = 0u32;
    for [first, last] in excluded {
        if first > last {
            return Err("routes_unavailable");
        }
        if low < first {
            ranges.push(format!(
                "{}-{}",
                Ipv4Addr::from(low),
                Ipv4Addr::from(first - 1)
            ));
        }
        low = low.max(last.saturating_add(1));
    }
    // An empty string would mean ALL in the extension.
    if ranges.is_empty() || ranges.len() > 512 {
        return Err("unsupported_cisco_routes");
    }
    Ok(ranges.join(";"))
}

fn profile(
    rules: &[Input],
    port: u16,
    hosts: &str,
    password: &str,
) -> Result<(Vec<u8>, Vec<Value>)> {
    if !(1..=64).contains(&rules.len())
        || hosts.is_empty()
        || !rules.iter().any(|r| r.enabled && r.target == Target::Proxy)
    {
        return Err("no_rules");
    }
    let mut saved = Vec::new();
    let mut applied = Vec::new();
    let mut ids = std::collections::HashSet::new();
    let mut paths = std::collections::HashSet::new();
    for input in rules {
        let path = process_rule(input)?;
        if input.id == 0 || !ids.insert(input.id) || !paths.insert(path.to_lowercase()) {
            return Err("invalid_rule");
        }
        let proxy = input.target == Target::Proxy;
        saved.push(json!({
            "processNames":path,"targetHosts":hosts,"targetPorts":PORTS,
            "protocol":input.protocol,
            "action":if proxy {"wirepilot"} else {"DIRECT"},"enabled":input.enabled,"includeLocalhost":false
        }));
        let mut row = json!({"id":input.id,"enabled":input.enabled});
        if proxy {
            row["profile_port"] = json!(port);
        }
        applied.push(row);
    }
    let body = serde_json::to_vec(&json!({
        "name":"WirePilot","dnsEnabled":false,"defaultProxyId":"wirepilot",
        "proxyConfigs":[{"id":"wirepilot","name":"WirePilot","host":"127.0.0.1",
            "port":port,"type":"socks5","sendDomain":false,"username":"wp","password":password}],
        "proxyRules":saved
    }))
    .map_err(|_| "invalid_rule")?;
    if body.len() > 512 * 1024 {
        return Err("too_many_rules");
    }
    Ok((body, applied))
}

// The extension selects a UDP rule before it knows the destination. Never
// rely on the CLI's host/port filters alone, even for a connected UDP flow.
pub(super) fn destination(frame: &[u8]) -> Option<Ipv4Addr> {
    let &[1, a, b, c, d, hi, lo, ..] = frame else {
        return None;
    };
    let ip = Ipv4Addr::new(a, b, c, d);
    let port = u16::from_be_bytes([hi, lo]);
    (public_ip(ip.into())
        && !matches!(ip.octets(), [192, 88, 99, _])
        && !matches!(port, 0 | 53 | 137 | 138 | 853 | 5353 | 5355))
    .then_some(ip)
}

pub(super) fn default_route(ip: Ipv4Addr) -> bool {
    // SAFETY: one host-order scalar. The query never mutates routes.
    matches!(unsafe { wp_default_route(u32::from(ip)) }, 1 | 2)
}

// Only the signed CLI receives this per-session marker via stdin. A watch
// change also cancels old UDP associations if the CLI exits or rules change.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Permit {
    port: u16,
    digest: [u8; 32],
    tcp: bool,
    udp: bool,
}
static PRIVATE: LazyLock<watch::Sender<Option<Permit>>> = LazyLock::new(|| watch::channel(None).0);

impl Permit {
    fn new(port: u16, password: &str, rules: &[Input]) -> Self {
        let proxy = |r: &Input| r.enabled && r.target == Target::Proxy;
        Self {
            port,
            digest: Sha256::digest(password.as_bytes()).into(),
            tcp: rules
                .iter()
                .any(|r| proxy(r) && r.protocol != Transport::Udp),
            udp: rules
                .iter()
                .any(|r| proxy(r) && r.protocol != Transport::Tcp),
        }
    }

    fn revoke(&self) {
        PRIVATE.send_if_modified(|active| {
            if *active != Some(*self) {
                return false;
            }
            *active = None;
            true
        });
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Request {
    Tcp([u8; 10]),
    Udp,
}

// The pinned extension offers both methods. Always require RFC 1929,
// including for UDP ASSOCIATE. Never pass the password on to the worker.
async fn handshake(
    client: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    permit: Permit,
) -> Option<Request> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut greeting = [0; 4];
    client.read_exact(&mut greeting).await.ok()?;
    if greeting != [5, 2, 0, 2] {
        return None;
    }
    client.write_all(&[5, 2]).await.ok()?;
    let mut auth = [0; 37];
    client.read_exact(&mut auth).await.ok()?;
    if auth[..5] != [1, 2, b'w', b'p', 32]
        || <[u8; 32]>::from(Sha256::digest(&auth[5..])) != permit.digest
    {
        return None;
    }
    client.write_all(&[1, 0]).await.ok()?;
    let mut req = [0; 10];
    client.read_exact(&mut req).await.ok()?;
    match req {
        [5, 1, 0, 1, ..] if permit.tcp => Some(Request::Tcp(req)),
        [5, 3, 0, 1, 0, 0, 0, 0, 0, 0] if permit.udp => Some(Request::Udp),
        _ => None,
    }
}

pub(super) async fn admit(
    mut client: tokio::net::TcpStream,
    target: watch::Receiver<Option<Listener>>,
) -> Option<(tokio::net::TcpStream, [u8; 10])> {
    let mut lease = PRIVATE.subscribe();
    let permit = (*lease.borrow())?;
    if client.local_addr().ok()?.port() != permit.port {
        return None;
    }
    let request = tokio::time::timeout(Duration::from_secs(2), handshake(&mut client, permit))
        .await
        .ok()??;
    match request {
        Request::Udp => {
            tokio::select! {
                biased;
                _ = lease.changed() => (),
                _ = super::datagrams::serve(client, target) => (),
            }
            None
        }
        Request::Tcp(req) => {
            let ip = destination(&req[3..])?;
            let allowed = tokio::task::spawn_blocking(move || default_route(ip))
                .await
                .ok()?;
            (allowed && !lease.has_changed().ok()?).then_some((client, req))
        }
    }
}

// Only the pinned supervisor's bounded, fixed-format messages cross
// this pipe. The PID belongs to its CLI child, not to the supervisor.
enum Notice {
    Ready(u32),
    Stopped,
    Failed(&'static str),
}
fn observe(stream: impl Read, count: usize, tx: mpsc::Sender<Notice>) {
    for line in BufReader::new(stream.take(512))
        .lines()
        .map_while(|r| r.ok())
    {
        let notice = match line.as_str() {
            "stopped" => Notice::Stopped,
            "error:mac_bridge_unavailable" => Notice::Failed(UNAVAILABLE),
            "error:mac_bridge_stop" => Notice::Failed("mac_bridge_stop"),
            "error:pb_exec"
            | "error:pb_exec_pin"
            | "error:pb_fd_address"
            | "error:pb_fd_clone"
            | "error:pb_fd_owner"
            | "error:pb_fd_type"
            | "error:pb_hash"
            | "error:pb_image"
            | "error:pb_input"
            | "error:pb_json"
            | "error:pb_mode"
            | "error:pb_path"
            | "error:pb_pin"
            | "error:pb_rule"
            | "error:pb_shape"
            | "error:pb_signature"
            | "error:pb_size" => Notice::Failed(UNAVAILABLE),
            s => match s.strip_prefix("ready:").and_then(|s| s.split_once(':')) {
                Some((pid, n)) if n.parse::<usize>().ok() == Some(count) => {
                    if let Ok(pid @ 2..=2_147_483_647) = pid.parse::<u32>() {
                        Notice::Ready(pid)
                    } else {
                        break;
                    }
                }
                _ => Notice::Failed("mac_bridge_start"),
            },
        };
        if tx.send(notice).is_err() {
            break;
        }
    }
}

pub(super) struct Relay {
    permit: Permit,
    child: Child,
    notices: mpsc::Receiver<Notice>,
    applied: Vec<Value>,
    listener: Listener,
    worker: u32,
}

impl Relay {
    fn start(
        bundle: &Bundle,
        front: &public::Front,
        binding: Binding,
        config: Vec<u8>,
        applied: Vec<Value>,
        permit: Permit,
    ) -> Result<Self> {
        verified()?;
        if conflict() {
            return Err("proxybridge_running");
        }
        let child = bundle.relay(front)?;
        let (tx, notices) = mpsc::channel();
        let count = applied.len();
        let mut relay = Self {
            permit,
            child,
            notices,
            applied,
            listener: binding.listener,
            worker: 0,
        };
        let output = relay.child.stdout.take().ok_or("pipe_failed")?;
        if !PRIVATE.send_if_modified(|active| {
            if active.is_some() {
                return false;
            }
            *active = Some(permit);
            true
        }) {
            return Err("bridge_active");
        }
        thread::Builder::new()
            .spawn(move || {
                observe(output, count, tx);
                permit.revoke();
            })
            .map_err(|_| "pipe_failed")?;
        // Keep the write half in Child. Release, shutdown, or a hard crash
        // all deliver EOF to the manager, never to the CLI directly.
        let input = relay.child.stdin.as_mut().ok_or("pipe_failed")?;
        input
            .write_all(&config)
            .and_then(|_| input.write_all(b"\n"))
            .map_err(|_| "pipe_failed")?;
        relay.worker = match relay.notices.recv_timeout(Duration::from_secs(95)) {
            Ok(Notice::Ready(pid))
                if sockets::image_path(pid).is_ok_and(|path| path == Path::new(CLI)) =>
            {
                pid
            }
            Ok(Notice::Failed(code)) => return Err(code),
            _ => return Err("mac_bridge_start"),
        };
        Ok(relay)
    }
    pub(super) fn checked(&mut self, _: Value, binding: Binding) -> Result<Value> {
        if self.listener != binding.listener
            || self.worker == 0
            || *PRIVATE.borrow() != Some(self.permit)
            || self
                .child
                .try_wait()
                .map_err(|_| "worker_status")?
                .is_some()
        {
            return Err("mac_bridge_offline");
        }
        Ok(
            json!({"ok":true,"external":true,"guarded":false,"worker_pid":self.worker,"rules":self.applied}),
        )
    }
    pub(super) fn release(&mut self) -> Result<()> {
        self.permit.revoke();
        let Some(input) = self.child.stdin.take() else {
            return Ok(());
        };
        drop(input);
        // Never SIGKILL the process that owns the port reservation. It will
        // signal and reap only its own child, even if this process exits.
        let deadline = Instant::now() + Duration::from_secs(10);
        let cleaned = matches!(
            self.notices.recv_timeout(Duration::from_secs(10)),
            Ok(Notice::Stopped)
        );
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| "mac_bridge_stop")? {
                return (cleaned && status.success())
                    .then_some(())
                    .ok_or("mac_bridge_stop");
            }
            if Instant::now() >= deadline {
                return Err("mac_bridge_stop");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    // The CLI has no protocol for updating a running profile. Restarting it
    // would silently send traffic direct until the new extension is ready.
    pub(super) fn recover(&mut self, _: Binding) -> Result<Value> {
        Err(ACTIVE)
    }
    pub(super) fn sync(&mut self, _: Vec<Input>, _: Binding) -> Result<Value> {
        Err(ACTIVE)
    }
    pub(super) fn edit(
        &mut self,
        _: Binding,
        update: impl FnOnce(&mut Self) -> Result<Value>,
    ) -> Result<Value> {
        update(self)
    }
    pub(super) fn toggle(&mut self, _: u32, _: bool) -> Result<Value> {
        Err(ACTIVE)
    }
    pub(super) fn reorder(&mut self, _: u32, _: usize) -> Result<Value> {
        Err(ACTIVE)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

impl Session {
    pub(super) fn apply(&mut self, rules: Vec<Input>) -> Result<Value> {
        if self.intercepting() {
            return Err("bridge_active");
        }
        if self.route.is_none() || self.suspended {
            return Err("profile_offline");
        }
        let binding = self.current()?;
        let hosts = destinations(excluded_routes()?)?;
        let password = uuid::Uuid::new_v4().simple().to_string();
        let permit = Permit::new(binding.listener.port, &password, &rules);
        let (config, applied) = profile(&rules, binding.listener.port, &hosts, &password)?;
        let mut relay = Relay::start(
            self.bundle.as_ref().ok_or("profile_offline")?,
            self.front.as_ref().ok_or("profile_offline")?,
            binding,
            config,
            applied,
            permit,
        )?;
        let report = relay.checked(json!({"op":"status"}), self.current()?)?;
        self.relay = Some(relay);
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_profile_matches_only_the_chosen_copy_and_transport() {
        let selected = json!({
            "id":1, "match":"exact", "path":"/usr/bin/true", "protocol":"tcp",
            "enabled":true, "target":"proxy"
        });
        for (field, value) in [
            ("match", json!("contains")),
            ("protocol", json!("all")),
            ("protocol", Value::Null),
            ("hosts", json!("*")),
            ("target", json!("DEFAULT")),
        ] {
            let mut bad = selected.clone();
            bad[field] = value;
            assert!(serde_json::from_value::<Input>(bad).is_err());
        }
        for protocol in ["tcp", "udp", "both"] {
            let mut row = selected.clone();
            row["protocol"] = json!(protocol);
            let rules: Vec<Input> = serde_json::from_value(json!([row])).unwrap();
            let (body, reported) =
                profile(&rules, 2345, &destinations(vec![]).unwrap(), "fixture-only").unwrap();
            let doc: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(doc["proxyConfigs"][0]["type"], "socks5");
            assert_eq!(
                doc["proxyRules"][0]["protocol"],
                protocol.to_ascii_uppercase()
            );
            assert_eq!(reported.len(), 1);
            let p = Permit::new(2345, "fixture-only", &rules);
            assert_eq!(p.tcp, protocol != "udp");
            assert_eq!(p.udp, protocol != "tcp");
        }
        let rules: Vec<Input> = serde_json::from_value(json!([selected, {
            "id":8, "match":"exact", "path":"/Applications/Another.app", "protocol":"tcp",
            "enabled":false, "target":"direct"
        }]))
        .unwrap();
        let hosts = destinations(vec![]).unwrap();
        let (body, reported) = profile(&rules, 2345, &hosts, "fixture-only").unwrap();
        let doc: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(doc["dnsEnabled"], false);
        assert_eq!(doc["proxyConfigs"][0]["sendDomain"], false);
        assert_eq!(doc["proxyConfigs"][0]["host"], "127.0.0.1");
        assert_eq!(doc["proxyConfigs"][0]["port"], 2345);
        assert_eq!(doc["proxyConfigs"][0]["username"], "wp");
        assert_eq!(doc["proxyConfigs"][0]["password"], "fixture-only");
        assert!(
            !serde_json::to_string(&reported)
                .unwrap()
                .contains("fixture-only")
        );
        assert_eq!(doc["proxyRules"][0]["processNames"], "/usr/bin/true");
        assert_eq!(
            doc["proxyRules"][1]["processNames"],
            "/Applications/Another.app/*"
        );
        assert_eq!(doc["proxyRules"][1]["action"], "DIRECT");
        for rule in doc["proxyRules"].as_array().unwrap() {
            assert_eq!(rule["includeLocalhost"], false);
            assert_eq!(rule["protocol"], "TCP");
            assert_eq!(rule["targetHosts"], hosts);
            assert_eq!(rule["targetPorts"], PORTS);
        }
        assert_eq!(
            reported,
            vec![
                json!({"id":1,"enabled":true,"profile_port":2345}),
                json!({"id":8,"enabled":false})
            ]
        );
    }

    #[test]
    fn mac_rules_cannot_expand_to_other_apps_or_control_processes() {
        for invalid in [
            "client",
            "/bad/../client",
            "/bad/./client",
            "/bad//client",
            "/bad/client;*",
            "/x,y",
            "/foo/*.app",
            "/Applications/ProxyBridge.app",
            "/Applications/WirePilot.app/Contents/MacOS/Other",
            "/usr/local/bin/wp-manager",
            "/opt/openconnect",
            "/bin/sing-box",
            "/tmp/test\n",
        ] {
            assert_eq!(pattern(invalid), Err("mac_path"));
        }
        assert_eq!(
            pattern("/Applications/Связь.app").unwrap(),
            "/Applications/Связь.app/*"
        );
    }

    #[test]
    fn mac_ranges_skip_local_destinations_and_explicit_public_routes() {
        let ip = |s: &str| u32::from(s.parse::<Ipv4Addr>().unwrap());
        let ranges = destinations(vec![
            [ip("20.1.0.0"), ip("20.1.255.255")],
            [ip("20.1.6.1"), ip("20.1.6.1")],
        ])
        .unwrap();
        let includes = |s: &str| {
            ranges.split(';').any(|r| {
                let (a, b) = r.split_once('-').unwrap();
                (ip(a)..=ip(b)).contains(&ip(s))
            })
        };
        for s in ["20.0.255.255", "20.2.0.0", "9.9.9.9", "223.255.255.254"] {
            assert!(includes(s))
        }
        for s in [
            "0.0.0.0",
            "127.1.2.3",
            "100.64.0.1",
            "172.16.0.1",
            "192.168.3.4",
            "20.1.0.1",
            "20.1.255.255",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!includes(s))
        }
        assert!(destinations(vec![[0, u32::MAX]]).is_err());
    }

    #[test]
    fn mac_numeric_destinations_only_for_both_transports() {
        let frame = [1, 20, 10, 0, 1, 1, 187];
        assert_eq!(destination(&frame), Some(Ipv4Addr::new(20, 10, 0, 1)));
        for ip in [
            [10, 0, 0, 1],
            [127, 0, 0, 1],
            [169, 254, 1, 1],
            [192, 88, 99, 3],
            [224, 0, 0, 1],
            [198, 18, 0, 1],
            [100, 64, 0, 1],
        ] {
            let mut bad = frame;
            bad[1..5].copy_from_slice(&ip);
            assert_eq!(destination(&bad), None);
        }
        for port in [0u16, 53, 137, 138, 853, 5353, 5355] {
            let mut bad = frame;
            bad[5..7].copy_from_slice(&port.to_be_bytes());
            assert_eq!(destination(&bad), None);
        }
        assert_eq!(destination(&frame[..6]), None);
        for kind in [0, 3, 4] {
            let mut bad = frame;
            bad[0] = kind;
            assert_eq!(destination(&bad), None);
        }
    }

    #[test]
    fn mac_private_socks_auth_and_transport_are_session_specific() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rules: Vec<Input> = serde_json::from_value(json!([{
            "id":1, "match":"exact", "path":"/usr/bin/true", "protocol":"both",
            "enabled":true, "target":"proxy"
        }]))
        .unwrap();
        let token = uuid::Uuid::new_v4().simple().to_string();
        let permit = Permit::new(2222, &token, &rules);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let tcp = [5, 1, 0, 1, 20, 10, 0, 1, 1, 187];
            let udp = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
            for (p, req, want) in [
                (permit, tcp, Some(Request::Tcp(tcp))),
                (permit, udp, Some(Request::Udp)),
                (
                    Permit {
                        udp: false,
                        ..permit
                    },
                    udp,
                    None,
                ),
                (
                    Permit {
                        tcp: false,
                        ..permit
                    },
                    tcp,
                    None,
                ),
                (permit, [5, 3, 0, 1, 10, 0, 0, 1, 1, 2], None),
                (permit, [5, 2, 0, 1, 0, 0, 0, 0, 0, 0], None),
            ] {
                let (mut client, mut bridge) = tokio::io::duplex(1);
                let ((), result) = tokio::join!(
                    async {
                        let mut reply = [0; 2];
                        bridge.write_all(&[5, 2, 0, 2]).await.unwrap();
                        bridge.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply, [5, 2]);
                        bridge.write_all(&[1, 2, b'w', b'p', 32]).await.unwrap();
                        bridge.write_all(token.as_bytes()).await.unwrap();
                        bridge.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply, [1, 0]);
                        bridge.write_all(&req).await.unwrap();
                    },
                    handshake(&mut client, p)
                );
                assert_eq!(result, want);
            }
            for bad in [
                vec![5, 1, 0, 0],
                [
                    vec![5, 2, 0, 2, 1, 2, b'w', b'p', 32],
                    vec![b'a'; 32],
                    udp.to_vec(),
                ]
                .concat(),
            ] {
                let (mut client, mut bridge) = tokio::io::duplex(64);
                bridge.write_all(&bad).await.unwrap();
                bridge.shutdown().await.unwrap();
                assert_eq!(handshake(&mut client, permit).await, None);
            }
        });
    }

    #[test]
    fn mac_manager_requires_cli_pid_and_count_acknowledgement() {
        for bad in ["ready:42:2", "ready:0:3", "ready:-1:3", "ready:42:3:4"] {
            let (tx, rx) = mpsc::channel();
            observe(bad.as_bytes(), 3, tx);
            assert!(!matches!(rx.try_recv(), Ok(Notice::Ready(_))));
        }
        let (tx, rx) = mpsc::channel();
        observe(b"ready:42:3\nstopped\n".as_slice(), 3, tx);
        assert!(matches!(rx.try_recv(), Ok(Notice::Ready(42))));
        assert!(matches!(rx.try_recv(), Ok(Notice::Stopped)));
    }
}
