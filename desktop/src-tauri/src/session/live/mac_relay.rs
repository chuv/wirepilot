//! Adapter for ProxyBridge 4.3.0's signed macOS extension. Only the CLI's
//! in-memory profile is used. It has no live editing or fail-closed guard.
//! https://github.com/InterceptSuite/ProxyBridge/tree/v4.3.0_Macos/MacOS/ProxyBridge
use super::*;
use std::io::{BufRead, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, LazyLock};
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
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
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

struct Profile {
    body: Vec<u8>,
    applied: Vec<Value>,
    permit: Arc<Permit>,
}

fn profile(rules: &[Input], port: u16, hosts: &str) -> Result<Profile> {
    if !(1..=64).contains(&rules.len())
        || hosts.is_empty()
        || !rules.iter().any(|r| r.enabled && r.target == Target::Proxy)
    {
        return Err("no_rules");
    }
    let mut saved = Vec::new();
    let mut applied = Vec::new();
    let mut configs = Vec::new();
    let mut apps = Vec::new();
    let mut ids = std::collections::HashSet::new();
    let mut paths = std::collections::HashSet::new();
    for input in rules {
        let path = process_rule(input)?;
        if input.id == 0 || !ids.insert(input.id) || !paths.insert(path.to_lowercase()) {
            return Err("invalid_rule");
        }
        // ProxyBridge picks a config by rule action for both TCP and UDP.
        // The socket peer is the extension, so authenticate the selected
        // rule on our shared listener before attributing any bytes.
        let mut row = json!({"id":input.id,"enabled":input.enabled});
        let action = if input.target == Target::Proxy {
            let id = format!("wirepilot-{}", configs.len() + 1);
            let password = uuid::Uuid::new_v4().simple().to_string();
            configs.push(json!({"id":id,"name":"WirePilot","host":"127.0.0.1",
                "port":port,"type":"socks5","sendDomain":false,"username":"wp","password":password}));
            if input.enabled {
                apps.push(App {
                    digest: Sha256::digest(password.as_bytes()).into(),
                    path: input.path.clone(),
                    protocol: input.protocol,
                });
            }
            row["profile_port"] = json!(port);
            id
        } else {
            "DIRECT".to_owned()
        };
        saved.push(json!({
            "processNames":path,"targetHosts":hosts,"targetPorts":PORTS,
            "protocol":input.protocol,
            "action":action,"enabled":input.enabled,"includeLocalhost":false
        }));
        applied.push(row);
    }
    let body = serde_json::to_vec(&json!({
        "name":"WirePilot","dnsEnabled":false,"defaultProxyId":"wirepilot-1",
        "proxyConfigs":configs,"proxyRules":saved
    }))
    .map_err(|_| "invalid_rule")?;
    if body.len() > 512 * 1024 {
        return Err("too_many_rules");
    }
    Ok(Profile {
        body,
        applied,
        permit: Arc::new(Permit { port, apps }),
    })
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

// Only the signed CLI receives these per-session markers via stdin. A watch
// change also cancels old UDP associations if the CLI exits or rules change.
struct App {
    digest: [u8; 32],
    path: String,
    protocol: Transport,
}
struct Permit {
    port: u16,
    apps: Vec<App>,
}
static PRIVATE: LazyLock<watch::Sender<Option<Arc<Permit>>>> =
    LazyLock::new(|| watch::channel(None).0);

impl Permit {
    fn revoke(self: &Arc<Self>) {
        PRIVATE.send_if_modified(|active| {
            if active.as_ref().is_none_or(|p| !Arc::ptr_eq(p, self)) {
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
    permit: &Permit,
) -> Option<(Request, String)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut greeting = [0; 4];
    client.read_exact(&mut greeting).await.ok()?;
    if greeting != [5, 2, 0, 2] {
        return None;
    }
    client.write_all(&[5, 2]).await.ok()?;
    let mut auth = [0; 37];
    client.read_exact(&mut auth).await.ok()?;
    if auth[..5] != [1, 2, b'w', b'p', 32] {
        return None;
    }
    let digest: [u8; 32] = Sha256::digest(&auth[5..]).into();
    let app = permit.apps.iter().find(|app| app.digest == digest)?;
    client.write_all(&[1, 0]).await.ok()?;
    let mut req = [0; 10];
    client.read_exact(&mut req).await.ok()?;
    let request = match req {
        [5, 1, 0, 1, ..] if app.protocol != Transport::Udp => Request::Tcp(req),
        [5, 3, 0, 1, 0, 0, 0, 0, 0, 0] if app.protocol != Transport::Tcp => Request::Udp,
        _ => return None,
    };
    Some((request, app.path.clone()))
}

pub(super) async fn admit(
    mut client: tokio::net::TcpStream,
    target: super::public::Target,
) -> Option<(tokio::net::TcpStream, [u8; 10], String)> {
    let mut lease = PRIVATE.subscribe();
    let permit = lease.borrow().clone()?;
    if client.local_addr().ok()?.port() != permit.port {
        return None;
    }
    let (request, path) =
        tokio::time::timeout(Duration::from_secs(2), handshake(&mut client, &permit))
            .await
            .ok()??;
    match request {
        Request::Udp => {
            tokio::select! {
                biased;
                _ = lease.changed() => (),
                _ = super::datagrams::serve(client, target, Some(path)) => (),
            }
            None
        }
        Request::Tcp(req) => {
            let ip = destination(&req[3..])?;
            let allowed = tokio::task::spawn_blocking(move || default_route(ip))
                .await
                .ok()?;
            (allowed && !lease.has_changed().ok()?).then_some((client, req, path))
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
    permit: Arc<Permit>,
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
        profile: Profile,
    ) -> Result<Self> {
        verified()?;
        if conflict() {
            return Err("proxybridge_running");
        }
        let child = bundle.relay(front)?;
        let (tx, notices) = mpsc::channel();
        let Profile {
            body,
            applied,
            permit,
        } = profile;
        let count = applied.len();
        let mut relay = Self {
            permit: permit.clone(),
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
            *active = Some(permit.clone());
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
            .write_all(&body)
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
            || PRIVATE
                .borrow()
                .as_ref()
                .is_none_or(|p| !Arc::ptr_eq(p, &self.permit))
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
        let config = profile(&rules, binding.listener.port, &hosts)?;
        let mut relay = Relay::start(
            self.bundle.as_ref().ok_or("profile_offline")?,
            self.front.as_ref().ok_or("profile_offline")?,
            binding,
            config,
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
            let profile = profile(&rules, 2345, &destinations(vec![]).unwrap()).unwrap();
            let doc: Value = serde_json::from_slice(&profile.body).unwrap();
            assert_eq!(doc["proxyConfigs"][0]["type"], "socks5");
            assert_eq!(
                doc["proxyRules"][0]["protocol"],
                protocol.to_ascii_uppercase()
            );
            assert_eq!(profile.applied.len(), 1);
            assert_eq!(profile.permit.apps.len(), 1);
            assert!(profile.permit.apps[0].protocol == rules[0].protocol);
        }
        let rules: Vec<Input> = serde_json::from_value(json!([selected, {
            "id":8, "match":"exact", "path":"/Applications/Another.app", "protocol":"tcp",
            "enabled":false, "target":"direct"
        }]))
        .unwrap();
        let hosts = destinations(vec![]).unwrap();
        let profile = profile(&rules, 2345, &hosts).unwrap();
        let doc: Value = serde_json::from_slice(&profile.body).unwrap();
        let reported = profile.applied;
        assert_eq!(doc["dnsEnabled"], false);
        assert_eq!(doc["proxyConfigs"][0]["sendDomain"], false);
        assert_eq!(doc["proxyConfigs"][0]["host"], "127.0.0.1");
        assert_eq!(doc["proxyConfigs"][0]["port"], 2345);
        assert_eq!(doc["proxyConfigs"][0]["username"], "wp");
        let password = doc["proxyConfigs"][0]["password"].as_str().unwrap();
        assert_eq!(password.len(), 32);
        assert!(!serde_json::to_string(&reported).unwrap().contains(password));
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
        }, {
            "id":2, "match":"exact", "path":"/usr/bin/false", "protocol":"udp",
            "enabled":true, "target":"proxy"
        }, {
            "id":3, "match":"exact", "path":"/usr/bin/yes", "protocol":"tcp",
            "enabled":true, "target":"proxy"
        }, {
            "id":4, "match":"exact", "path":"/Applications/Disabled.app", "protocol":"both",
            "enabled":false, "target":"proxy"
        }]))
        .unwrap();
        let hosts = destinations(vec![]).unwrap();
        let first = profile(&rules, 2222, &hosts).unwrap();
        let permit = first.permit;
        let doc: Value = serde_json::from_slice(&first.body).unwrap();
        let configs = doc["proxyConfigs"].as_array().unwrap();
        assert_eq!(configs.len(), 4);
        assert_eq!(permit.apps.len(), 3);
        for (i, config) in configs.iter().enumerate() {
            assert_eq!(doc["proxyRules"][i]["action"], config["id"]);
        }
        let token = |i: usize| configs[i]["password"].as_str().unwrap().as_bytes();
        let next = profile(&rules, 2222, &hosts).unwrap().permit;
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let tcp = [5, 1, 0, 1, 20, 10, 0, 1, 1, 187];
            let udp = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
            for (i, req, want) in [
                (0, tcp, Some(Request::Tcp(tcp))),
                (0, udp, Some(Request::Udp)),
                (1, udp, Some(Request::Udp)),
                (1, tcp, None),
                (2, tcp, Some(Request::Tcp(tcp))),
                (2, udp, None),
                (0, [5, 3, 0, 1, 10, 0, 0, 1, 1, 2], None),
                (0, [5, 2, 0, 1, 0, 0, 0, 0, 0, 0], None),
            ] {
                let (mut client, mut bridge) = tokio::io::duplex(1);
                let ((), result) = tokio::join!(
                    async {
                        let mut reply = [0; 2];
                        bridge.write_all(&[5, 2, 0, 2]).await.unwrap();
                        bridge.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply, [5, 2]);
                        bridge.write_all(&[1, 2, b'w', b'p', 32]).await.unwrap();
                        bridge.write_all(token(i)).await.unwrap();
                        bridge.read_exact(&mut reply).await.unwrap();
                        assert_eq!(reply, [1, 0]);
                        bridge.write_all(&req).await.unwrap();
                    },
                    handshake(&mut client, &permit)
                );
                assert_eq!(result, want.map(|request| (request, rules[i].path.clone())));
            }
            let frame = |password: &[u8]| {
                [&[5, 2, 0, 2, 1, 2, b'w', b'p', 32][..], password, &udp].concat()
            };
            for (p, bad) in [
                (&permit, vec![5, 1, 0, 0]),
                (&permit, frame(&[b'a'; 32])),
                (&permit, frame(token(3))),
                (&next, frame(token(0))),
            ] {
                let (mut client, mut bridge) = tokio::io::duplex(64);
                bridge.write_all(&bad).await.unwrap();
                bridge.shutdown().await.unwrap();
                assert_eq!(handshake(&mut client, p).await, None);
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
