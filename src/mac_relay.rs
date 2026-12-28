//! Child supervisor for the signed macOS ProxyBridge CLI. The desktop
//! sends a single JSON line, and retains the write end of that control pipe
//! for the lifetime of the relay. FD 2 is a duplicate of the private TCP
//! listener. It is never passed on to the CLI or used to write diagnostics.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};
use wirepilot::darwin;

const APP: &str = "/Applications/ProxyBridge.app";
const CLI: &str = "/Applications/ProxyBridge.app/Contents/MacOS/ProxyBridge";
const IMAGE: &str = include_str!("../desktop/core/proxybridge-macos.sha256");
const MAX: u64 = 512 * 1024;
const FAILED: &str = "mac_bridge_start";
const STOP: &str = "mac_bridge_stop";
type Result<T> = std::result::Result<T, &'static str>;

unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn getsockopt(fd: i32, level: i32, name: i32, value: *mut i32, len: *mut u32) -> i32;
}

fn reservation() -> Result<TcpListener> {
    let fd = io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| "pb_fd_clone")?;
    let listener = TcpListener::from(fd);
    let local = listener.local_addr().map_err(|_| "pb_fd_address")?;
    let mut kind = 0i32;
    let mut size = size_of::<i32>() as u32;
    // Darwin defines SO_ACCEPTCONN as a flag but does not support reading
    // that flag via getsockopt. Check SO_TYPE and require the kernel's
    // TSI_S_LISTEN state for this PID and loopback port through libproc.
    // SAFETY: Darwin SOL_SOCKET / SO_TYPE. Both values live through the call.
    let rc = unsafe { getsockopt(listener.as_raw_fd(), 0xffff, 0x1008, &mut kind, &mut size) };
    if rc != 0 || size != size_of::<i32>() as u32 || kind != 1 {
        return Err("pb_fd_type");
    }
    if local.ip() != Ipv4Addr::LOCALHOST || local.port() < 1024 {
        return Err("pb_fd_address");
    }
    if !darwin::owns_listener(std::process::id(), local.port()).unwrap_or(false) {
        return Err("pb_fd_owner");
    }
    Ok(listener)
}

// Keep the helper's narrow IPC independent of arbitrary saved CLI profiles.
// Validate the parsed data and reserialize so duplicate fields cannot be
// interpreted differently by Foundation. One authenticated SOCKS5 listener
// handles both transports. ProxyBridge would send UDP direct with HTTP.
fn profile(data: &[u8], port: u16) -> Result<(Vec<u8>, usize, usize)> {
    let doc: Value = serde_json::from_slice(data).map_err(|_| "pb_json")?;
    let rules = doc["proxyRules"].as_array().ok_or("pb_shape")?;
    let configs = doc["proxyConfigs"].as_array().ok_or("pb_shape")?;
    if !(1..=64).contains(&rules.len())
        || !(1..=rules.len()).contains(&configs.len())
        || doc
            != json!({
                "name":"WirePilot","dnsEnabled":false,"defaultProxyId":"wirepilot-1",
                "proxyConfigs":configs,"proxyRules":rules
            })
    {
        return Err("pb_shape");
    }
    // Exactly one distinct marker per proxy action, in rule order. Neither
    // an unreferenced config nor a missing id (direct fallback) is valid.
    let mut passwords = std::collections::HashSet::new();
    let mut enabled = false;
    for rule in rules {
        let process = rule["processNames"].as_str().ok_or("pb_rule")?;
        let path = process.strip_suffix(".app/*").unwrap_or(process);
        let hosts = rule["targetHosts"].as_str().ok_or("pb_rule")?;
        if !path.starts_with('/')
            || path.len() < 2
            || path.contains(['*', ';', ',', '?'])
            || path.chars().any(char::is_control)
            || !hosts.split(';').all(|range| {
                range.split_once('-').is_some_and(|(lo, hi)| {
                    lo.parse::<Ipv4Addr>().is_ok() && hi.parse::<Ipv4Addr>().is_ok()
                })
            })
            || !rule["enabled"].is_boolean()
            || rule["includeLocalhost"] != false
            || rule["targetPorts"] != "1-52;54-136;139-852;854-5352;5354;5356-65535"
            || !matches!(rule["protocol"].as_str(), Some("TCP" | "UDP" | "BOTH"))
            || rule.as_object().is_none_or(|m| m.len() != 7)
        {
            return Err("pb_rule");
        }
        if rule["action"] != "DIRECT" {
            let config = configs.get(passwords.len()).ok_or("pb_shape")?;
            let id = format!("wirepilot-{}", passwords.len() + 1);
            let password = config["password"].as_str().ok_or("pb_shape")?;
            if rule["action"] != id
                || password.len() != 32
                || !password.bytes().all(|b| b.is_ascii_hexdigit())
                || !passwords.insert(password)
                || *config
                    != json!({"id":id,"name":"WirePilot","host":"127.0.0.1",
                    "port":port,"type":"socks5","sendDomain":false,"username":"wp","password":password})
            {
                return Err("pb_shape");
            }
            enabled |= rule["enabled"] == true;
        }
    }
    if !enabled || passwords.len() != configs.len() {
        return Err("pb_shape");
    }
    let payload = serde_json::to_vec(&doc).map_err(|_| "pb_json")?;
    if payload.len() > MAX as usize {
        return Err("pb_size");
    }
    Ok((payload, rules.len(), configs.len()))
}

fn read_profile(port: u16) -> Result<(Vec<u8>, usize, usize)> {
    let mut line = Vec::new();
    io::stdin()
        .lock()
        .take(MAX + 2)
        .read_until(b'\n', &mut line)
        .map_err(|_| "pb_input")?;
    if line.pop() != Some(b'\n') || line.len() > MAX as usize {
        return Err("pb_size");
    }
    profile(&line, port)
}

#[derive(PartialEq, Eq)]
struct Identity(u64, u64, u64, i64, i64);

fn identity(meta: io::Result<std::fs::Metadata>) -> Result<Identity> {
    let m = meta.map_err(|_| "pb_image")?;
    if !m.is_file()
        || m.mode() & 0o6002 != 0
        || m.mode() & 0o111 == 0
        || m.len() > 128 * 1024 * 1024
    {
        return Err("pb_mode");
    }
    Ok(Identity(
        m.dev(),
        m.ino(),
        m.len(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}

fn verify() -> Result<(File, Identity)> {
    let path = Path::new(CLI);
    if path.canonicalize().as_deref().ok() != Some(path) {
        return Err("pb_path");
    }
    let mut image = OpenOptions::new()
        .read(true)
        .custom_flags(0x100 | 0x4) // Darwin O_NOFOLLOW | O_NONBLOCK.
        .open(path)
        .map_err(|_| "pb_image")?;
    let id = identity(image.metadata())?;
    let mut hash = Sha256::new();
    io::copy(&mut image, &mut hash).map_err(|_| "pb_image")?;
    if format!("{:x}", hash.finalize()) != IMAGE.trim() {
        return Err("pb_hash");
    }
    if !Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--deep", APP])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return Err("pb_signature");
    }
    if identity(path.symlink_metadata())? != id || identity(image.metadata())? != id {
        return Err("pb_pin");
    }
    Ok((image, id))
}

enum Event {
    Stop,
    Ready,
    Closed,
}

// The pinned CLI keeps stdout open throughout the tunnel, including at
// verbosity zero. EOF therefore also wakes the supervisor on a CLI crash.
fn observe(stream: impl Read, count: usize, proxies: usize, tx: Sender<Event>) -> bool {
    let expected = format!("Profile \"WirePilot\": {proxies} proxies, {count} rules applied");
    let (mut version, mut acknowledged, mut cleaned) = (false, false, false);
    for line in BufReader::new(stream.take(8192))
        .lines()
        .map_while(|r| r.ok())
    {
        match line.as_str() {
            "ProxyBridge CLI 4.3.0" => version = true,
            s if version && s == expected => acknowledged = true,
            "Redirecting traffic. Press Ctrl+C to stop." if acknowledged => {
                let _ = tx.send(Event::Ready);
            }
            "Rules cleared, tunnel stopped." => cleaned = true,
            _ => {}
        }
    }
    let _ = tx.send(Event::Closed);
    cleaned
}

fn control(events: &Receiver<Event>, pid: u32, count: usize) -> Result<()> {
    match events.recv_timeout(Duration::from_secs(90)) {
        Ok(Event::Ready) => {}
        _ => return Err(FAILED),
    }
    let mut output = io::stdout().lock();
    writeln!(output, "ready:{pid}:{count}")
        .and_then(|_| output.flush())
        .map_err(|_| STOP)?;
    drop(output);
    // No idle timer. The only possible wakeups are loss of the owner
    // pipe, loss of the CLI, or an unexpected repeated startup message.
    match events.recv() {
        Ok(Event::Stop) => Ok(()),
        _ => Err("mac_bridge_offline"),
    }
}

fn stop(child: &mut Child) -> Result<()> {
    if child.try_wait().map_err(|_| STOP)?.is_none() {
        // SAFETY: we alone own this unreaped direct child; its PID cannot
        // be reused until we reap it. Never signal an external PID.
        unsafe {
            kill(child.id() as i32, 15);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(7);
    loop {
        if let Some(status) = child.try_wait().map_err(|_| STOP)? {
            return status.success().then_some(()).ok_or(STOP);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(STOP);
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn serve() -> Result<()> {
    let held = reservation()?;
    let port = held.local_addr().map_err(|_| "pb_fd_address")?.port();
    let (payload, count, proxies) = read_profile(port)?;
    let (tx, rx) = mpsc::channel();
    let owner = tx.clone();
    thread::Builder::new()
        .spawn(move || {
            // EOF is normal shutdown, a hard desktop crash, or loss of the
            // pipe. Any extra data is equally terminal: no second command.
            let _ = io::stdin().lock().read(&mut [0u8; 1]);
            let _ = owner.send(Event::Stop);
        })
        .map_err(|_| FAILED)?;
    let (image, id) = verify()?;
    if rx.try_recv().is_ok() {
        return Err(FAILED);
    }
    let mut child = Command::new(CLI)
        .args(["--profile", "-", "--verbose", "0"])
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| FAILED)?;
    let mut observer = None;
    let active = (|| {
        let launched = darwin::image_path(child.id()).map_err(|_| "pb_exec")?;
        if launched != Path::new(CLI)
            || identity(launched.symlink_metadata())? != id
            || identity(image.metadata())? != id
        {
            return Err("pb_exec_pin");
        }
        let mut input = child.stdin.take().ok_or(FAILED)?;
        let output = child.stdout.take().ok_or(FAILED)?;
        observer = Some(
            thread::Builder::new()
                .spawn(move || observe(output, count, proxies, tx))
                .map_err(|_| FAILED)?,
        );
        thread::Builder::new()
            .spawn(move || {
                let _ = input.write_all(&payload);
            })
            .map_err(|_| FAILED)?;
        control(&rx, child.id(), count)
    })();
    // Every path after spawn, including failed verification or a broken
    // GUI pipe, reaches here with FD 2 still reserving the original port.
    let stopped = stop(&mut child);
    let cleaned = observer.is_some_and(|watch| watch.join().unwrap_or(false));
    drop(held);
    active?;
    stopped?;
    cleaned.then_some(()).ok_or(STOP)
}

pub(super) fn run() -> ExitCode {
    match serve() {
        Ok(()) => {
            let _ = writeln!(io::stdout().lock(), "stopped");
            ExitCode::SUCCESS
        }
        Err(code) => {
            let _ = writeln!(io::stdout().lock(), "error:{code}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> Value {
        json!({
            "name":"WirePilot","dnsEnabled":false,"defaultProxyId":"wirepilot-1",
            "proxyConfigs":[{"id":"wirepilot-1","name":"WirePilot","host":"127.0.0.1",
                "port":42222,"type":"socks5","sendDomain":false,"username":"wp","password":"a".repeat(32)}],
            "proxyRules":[{
                "processNames":"/Applications/Example.app/*","targetHosts":"20.0.0.1-20.0.0.255",
                "targetPorts":"1-52;54-136;139-852;854-5352;5354;5356-65535",
                "protocol":"TCP","action":"wirepilot-1","enabled":true,"includeLocalhost":false
            }]
        })
    }

    #[test]
    fn relay_preserves_one_ordered_rule_per_application_across_transports() {
        let mut doc = document();
        let mut direct = doc["proxyRules"][0].clone();
        direct["processNames"] = json!("/usr/bin/true");
        direct["protocol"] = json!("UDP");
        direct["action"] = json!("DIRECT");
        let mut both = doc["proxyRules"][0].clone();
        both["processNames"] = json!("/Applications/Another.app/*");
        both["protocol"] = json!("BOTH");
        both["action"] = json!("wirepilot-2");
        let mut second = doc["proxyConfigs"][0].clone();
        second["id"] = json!("wirepilot-2");
        second["password"] = json!("b".repeat(32));
        doc["proxyConfigs"].as_array_mut().unwrap().push(second);
        doc["proxyRules"]
            .as_array_mut()
            .unwrap()
            .extend([direct, both]);
        let (body, count, proxies) = profile(&serde_json::to_vec(&doc).unwrap(), 42222).unwrap();
        assert_eq!((count, proxies), (3, 2));
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), doc);
        for (pointer, value) in [
            ("/proxyRules/2/action", json!("wirepilot-1")),
            ("/proxyRules/2/action", json!("DIRECT")),
            ("/proxyConfigs/1/id", json!("wirepilot-1")),
            ("/proxyConfigs/1/password", json!("a".repeat(32))),
            ("/proxyConfigs/1/port", json!(42223)),
            ("/proxyConfigs/1/host", json!("192.0.2.3")),
            ("/proxyConfigs/1/type", json!("http")),
        ] {
            let mut bad = doc.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(profile(&serde_json::to_vec(&bad).unwrap(), 42222).is_err());
        }
    }

    #[test]
    fn relay_is_bound_to_the_inherited_listener_and_narrow_profile() {
        let body = serde_json::to_vec(&document()).unwrap();
        assert_eq!(profile(&body, 42222).unwrap().1, 1);
        assert!(profile(&body, 42223).is_err());
        for (pointer, value) in [
            ("/dnsEnabled", json!(true)),
            ("/proxyConfigs/0/host", json!("192.0.2.3")),
            ("/proxyConfigs/0/sendDomain", json!(true)),
            ("/proxyRules/0/processNames", json!("*")),
            ("/proxyRules/0/targetHosts", json!("*")),
            ("/proxyRules/0/protocol", json!("ALL")),
            ("/proxyRules/0/protocol", json!("udp")),
            ("/proxyRules/0/protocol", Value::Null),
            ("/proxyRules/0/includeLocalhost", json!(true)),
        ] {
            let mut bad = document();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(profile(&serde_json::to_vec(&bad).unwrap(), 42222).is_err());
        }
    }

    #[test]
    fn udp_requires_the_authenticated_private_socks_proxy_and_restricted_rules() {
        let mut doc = document();
        doc["proxyRules"][0]["protocol"] = json!("UDP");
        assert!(profile(&serde_json::to_vec(&doc).unwrap(), 42222).is_ok());
        for (pointer, value) in [
            ("/proxyConfigs/0/type", json!("http")),
            ("/proxyConfigs/0/username", json!("")),
            ("/proxyConfigs/0/password", Value::Null),
            ("/proxyConfigs/0/port", json!(42223)),
            ("/proxyRules/0/action", json!("unknown")),
            ("/proxyRules/0/processNames", json!("*")),
            ("/proxyRules/0/targetPorts", json!("*")),
            ("/proxyRules/0/targetHosts", json!("*")),
        ] {
            let mut bad = doc.clone();
            *bad.pointer_mut(pointer).unwrap() = value;
            assert!(profile(&serde_json::to_vec(&bad).unwrap(), 42222).is_err());
        }
    }

    #[test]
    fn relay_needs_exact_version_rule_acknowledgement_and_cleanup() {
        let startup = "ProxyBridge CLI 4.3.0\nProfile \"WirePilot\": 2 proxies, 3 rules applied\nRedirecting traffic. Press Ctrl+C to stop.\n";
        for bad in [
            startup.replace("4.3.0", "4.0.0"),
            startup.replace("3 rules", "2 rules"),
            startup.replace("2 proxies", "1 proxies"),
            startup.replace("WirePilot", "Other"),
        ] {
            let (tx, rx) = mpsc::channel();
            assert!(!observe(bad.as_bytes(), 3, 2, tx));
            assert!(matches!(rx.try_recv(), Ok(Event::Closed)));
        }
        let (tx, rx) = mpsc::channel();
        assert!(observe(
            format!("{startup}Rules cleared, tunnel stopped.\n").as_bytes(),
            3,
            2,
            tx
        ));
        assert!(matches!(rx.try_recv(), Ok(Event::Ready)));
        assert!(matches!(rx.try_recv(), Ok(Event::Closed)));
    }
}
