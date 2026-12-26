//! Adapter for ProxyBridge 4.3.0's signed macOS extension. Only the CLI's
//! in-memory profile is used. It has no live editing or fail-closed guard.
//! https://github.com/InterceptSuite/ProxyBridge/tree/v4.3.0_Macos/MacOS/ProxyBridge
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::io::{BufRead, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt;
use std::sync::Mutex;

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
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Transport {
    Tcp,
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
    #[serde(rename = "protocol")]
    _protocol: Transport,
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
            "processNames":path,"targetHosts":hosts,"targetPorts":PORTS,"protocol":"TCP",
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
            "port":port,"type":"http","sendDomain":false,"username":"wp","password":password}],
        "proxyRules":saved
    }))
    .map_err(|_| "invalid_rule")?;
    if body.len() > 512 * 1024 {
        return Err("too_many_rules");
    }
    Ok((body, applied))
}

fn address(bytes: &[u8]) -> Option<Ipv4Addr> {
    let header = std::str::from_utf8(bytes).ok()?;
    let target: SocketAddrV4 = header
        .strip_prefix("CONNECT ")?
        .split_once(' ')?
        .0
        .parse()
        .ok()?;
    let ip = *target.ip();
    if !public_ip(ip.into())
        || matches!(ip.octets(), [192, 88, 99, _])
        || matches!(target.port(), 0 | 53 | 137 | 138 | 853 | 5353 | 5355)
        || header != format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
    {
        return None;
    }
    Some(ip)
}

// The signed extension accepts one controller per user. Only that CLI
// receives a fresh marker via stdin. The private listener must never serve
// as a second unauthenticated public port, even when interception is off.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Permit {
    port: u16,
    digest: [u8; 32],
}
static PRIVATE: Mutex<Option<Permit>> = Mutex::new(None);

impl Permit {
    fn new(port: u16, password: &str) -> Self {
        let token = STANDARD.encode(format!("wp:{password}"));
        Self {
            port,
            digest: Sha256::digest(token).into(),
        }
    }

    fn revoke(&self) {
        if let Ok(mut active) = PRIVATE.lock()
            && active.as_ref() == Some(self)
        {
            *active = None;
        }
    }

    fn strip(&self, bytes: &[u8]) -> Option<(Ipv4Addr, String)> {
        let header = std::str::from_utf8(bytes).ok()?.strip_suffix("\r\n\r\n")?;
        let (plain, token) = header.split_once("\r\nProxy-Authorization: Basic ")?;
        let digest: [u8; 32] = Sha256::digest(token).into();
        if digest != self.digest {
            return None;
        }
        let request = format!("{plain}\r\n\r\n");
        Some((address(request.as_bytes())?, request))
    }
}

// The pinned CLI waits for a successful CONNECT response before writing
// any application data. Reject oversized headers and unsolicited payloads.
async fn handshake(
    client: &mut (impl tokio::io::AsyncRead + Unpin),
    permit: Permit,
) -> Option<(Ipv4Addr, String)> {
    use tokio::io::AsyncReadExt;
    let mut head = [0; 256];
    let mut used = 0;
    while used < head.len() {
        let n = client.read(&mut head[used..]).await.ok()?;
        if n == 0 {
            return None;
        }
        used += n;
        if head[..used].windows(4).any(|s| s == b"\r\n\r\n") {
            return permit.strip(&head[..used]);
        }
    }
    None
}

pub(super) async fn admit(client: &mut tokio::net::TcpStream) -> Option<String> {
    let permit = (*PRIVATE.lock().ok()?)?;
    if client.local_addr().ok()?.port() != permit.port {
        return None;
    }
    let (ip, request) = tokio::time::timeout(Duration::from_secs(2), handshake(client, permit))
        .await
        .ok()??;
    // SAFETY: one host-order scalar. The query never mutates routes.
    let kind = tokio::task::spawn_blocking(move || unsafe { wp_default_route(u32::from(ip)) })
        .await
        .ok()?;
    if !matches!(kind, 1 | 2) || *PRIVATE.lock().ok()? != Some(permit) {
        return None;
    }
    Some(request)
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
        {
            let mut active = PRIVATE.lock().map_err(|_| UNAVAILABLE)?;
            if active.is_some() {
                return Err("bridge_active");
            }
            *active = Some(permit);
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
            || *PRIVATE.lock().map_err(|_| UNAVAILABLE)? != Some(self.permit)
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
        let permit = Permit::new(binding.listener.port, &password);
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
    fn mac_profile_only_matches_the_chosen_copy_and_tcp() {
        let selected = json!({
            "id":1, "match":"exact", "path":"/usr/bin/true", "protocol":"tcp",
            "enabled":true, "target":"proxy"
        });
        for (field, value) in [
            ("match", json!("contains")),
            ("protocol", json!("both")),
            ("protocol", json!("udp")),
            ("hosts", json!("*")),
            ("target", json!("DEFAULT")),
        ] {
            let mut bad = selected.clone();
            bad[field] = value;
            assert!(serde_json::from_value::<Input>(bad).is_err());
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
    fn mac_private_listener_accepts_only_numeric_http_tunnels() {
        let parse =
            |s: &str| address(format!("CONNECT {s} HTTP/1.1\r\nHost: {s}\r\n\r\n").as_bytes());
        assert_eq!(parse("20.10.0.1:443"), Some(Ipv4Addr::new(20, 10, 0, 1)));
        for dest in [
            "10.0.0.1:443",
            "127.0.0.1:443",
            "169.254.1.1:80",
            "host.test:80",
            "[::1]:443",
            "20.10.0.1:53",
            "20.10.0.1:853",
            "20.10.0.1:5353",
            "20.10.0.1:0",
        ] {
            assert!(parse(dest).is_none());
        }
        assert!(address(b"CONNECT 20.10.0.1:443 HTTP/1.1\r\nHost: 10.1.2.3:443\r\n\r\n").is_none());
    }

    #[test]
    fn mac_marker_is_session_specific_and_never_reaches_the_engine() {
        let permit = Permit::new(2222, "synthetic");
        let prefix = "CONNECT 20.10.0.1:443 HTTP/1.1\r\nHost: 20.10.0.1:443";
        let plain = format!("{prefix}\r\n\r\n");
        let valid = format!(
            "{prefix}\r\nProxy-Authorization: Basic {}\r\n\r\n",
            STANDARD.encode("wp:synthetic")
        );
        assert_eq!(permit.strip(valid.as_bytes()).unwrap().1, plain);
        assert!(
            Permit::new(2222, "different")
                .strip(valid.as_bytes())
                .is_none()
        );
        assert!(permit.strip(plain.as_bytes()).is_none());
        assert!(permit.strip(format!("{plain}{valid}").as_bytes()).is_none());
        assert!(
            permit
                .strip(format!("{valid}trailing").as_bytes())
                .is_none()
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            use tokio::io::AsyncWriteExt;
            let (mut client, mut bridge) = tokio::io::duplex(11);
            let (sent, received) = tokio::join!(
                bridge.write_all(valid.as_bytes()),
                handshake(&mut client, permit)
            );
            sent.unwrap();
            let (ip, request) = received.unwrap();
            assert_eq!(ip, Ipv4Addr::new(20, 10, 0, 1));
            assert_eq!(request, plain);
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
