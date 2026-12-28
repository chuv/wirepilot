//! Independent, lower-priority egress filter for new TCP connections and UDP traffic.
//! The relay turns selected SYNs into inbound traffic. A remaining outbound
//! SYN matching a proxy rule is therefore a direct connection attempt.
use super::{
    native, owner,
    rules::{self, Action, Protocol, Result, Rule},
};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::ffi::{CString, c_char};
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::ptr::null_mut;
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicU64, Ordering::Relaxed},
};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
use wirepilot::Listener;

// WinDivert 2.2 x64. Preserve the address record and packet byte-for-byte.
// No payload inspection, logging, rewriting or checksum changes.
#[repr(C, align(8))]
struct Address([u8; 80]);
type Open = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> HANDLE;
type Recv = unsafe extern "C" fn(HANDLE, *mut u8, u32, *mut u32, *mut Address) -> i32;
type SendPacket = unsafe extern "C" fn(HANDLE, *const u8, u32, *mut u32, *const Address) -> i32;
type Shutdown = unsafe extern "C" fn(HANDLE, i32) -> i32;
type Close = unsafe extern "C" fn(HANDLE) -> i32;

struct Device {
    handle: usize,
    recv: Recv,
    send: SendPacket,
    shutdown: Shutdown,
    close: Close,
    _ingress: Option<super::ingress::Barrier>,
    _images: [File; 2],
}

impl Device {
    fn open(filter: &CString) -> Result<Self> {
        let (module, images) = native::guard_image()?;
        let ingress = super::ingress::Barrier::install(false)?;
        macro_rules! function {
            ($name:literal,$ty:ty) => {{
                // SAFETY: pinned module kept loaded until process exit.
                // Signatures match the x64 ABI in WinDivert 2.2 windivert.h.
                unsafe {
                    let raw = GetProcAddress(module, concat!("WinDivert", $name, "\0").as_ptr())
                        .ok_or("guard_missing_export")?;
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(raw)
                }
            }};
        }
        let open = function!("Open", Open);
        let recv = function!("Recv", Recv);
        let send = function!("Send", SendPacket);
        let shutdown = function!("Shutdown", Shutdown);
        let close = function!("Close", Close);
        // SAFETY: NETWORK=0, priority 0 < ProxyBridge 123. Only ports from
        // typed rules enter this filter. Its C string lives through the call.
        let handle = unsafe { open(filter.as_ptr(), 0, 0, 0) };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err("guard_open_failed");
        }
        Ok(Self {
            handle: handle as usize,
            recv,
            send,
            shutdown,
            close,
            _ingress: ingress,
            _images: images,
        })
    }

    fn listen(&self, shared: &Shared) {
        let mut buf = vec![0u8; 65535];
        let mut denied = Denied::default();
        loop {
            let mut addr = Address([0; 80]);
            let mut n = 0;
            // SAFETY: Arc owns the handle until both threads release it.
            // Writable packet and matching address storage stay live.
            if unsafe {
                (self.recv)(
                    self.handle as HANDLE,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut n,
                    &mut addr,
                )
            } == 0
            {
                return;
            }
            let Some(packet) = buf.get(..n as usize) else {
                shared.unknown.fetch_add(1, Relaxed);
                continue;
            };
            match endpoints(packet) {
                Some((src, dst, protocol, sequence)) => {
                    if shared.block(src, dst, protocol, sequence, &mut denied) {
                        continue;
                    }
                }
                None => {
                    shared.unknown.fetch_add(1, Relaxed);
                    if !rules::DESKTOP {
                        continue;
                    }
                }
            }
            // SAFETY: reinject only the exact packet/address pair received.
            if unsafe { (self.send)(self.handle as HANDLE, buf.as_ptr(), n, null_mut(), &addr) }
                == 0
            {
                shared.send_errors.fetch_add(1, Relaxed);
            }
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: this is the last Arc and closes the handle exactly once.
        unsafe {
            (self.close)(self.handle as HANDLE);
        }
    }
}

fn endpoints(packet: &[u8]) -> Option<(SocketAddr, SocketAddr, Protocol, u32)> {
    let (src, dst, transport, start) = match packet.first()? >> 4 {
        4 => {
            let b = packet.get(..20)?;
            let ihl = (b[0] & 15) as usize * 4;
            if ihl < 20 {
                return None;
            }
            let ipv4 = |i: usize| IpAddr::V4(Ipv4Addr::new(b[i], b[i + 1], b[i + 2], b[i + 3]));
            (ipv4(12), ipv4(16), b[9], ihl)
        }
        6 => {
            // Fixed header only on the synthetic IPv6 link. Never accept an
            // unparsed extension chain as a valid socket attribution.
            let b = packet.get(..40)?;
            let ipv6 =
                |i: usize| IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[i..i + 16]).unwrap()));
            (ipv6(8), ipv6(24), b[6], 40)
        }
        _ => return None,
    };
    let segment = packet.get(start..)?;
    let (proto, sequence) = match transport {
        6 if segment.len() >= 20 && segment[13] & 0x12 == 2 => (
            Protocol::Tcp,
            u32::from_be_bytes(segment[4..8].try_into().unwrap()),
        ),
        17 if segment.len() >= 8 => (Protocol::Udp, 0),
        _ => return None,
    };
    let addr = |ip, i: usize| SocketAddr::new(ip, u16::from_be_bytes([segment[i], segment[i + 1]]));
    Some((addr(src, 0), addr(dst, 2), proto, sequence))
}

// A pending connect() in the relay can outlive the requesting application.
// Never let a retransmission through just because the port is healthy again.
// Only loopback SYNs enter here. Keep the reason for the last failed
// attempt per source endpoint and profile port, including unknown owners.
#[derive(Default)]
struct Denied {
    local: HashMap<(SocketAddrV4, u16), (u32, Option<std::io::ErrorKind>)>,
    direct: VecDeque<(SocketAddr, SocketAddr, u32)>,
}

impl Denied {
    // SYN retries can reach the filter just as connect_timeout closes the
    // socket. Reuse only a confirmed denial of this exact connection. A
    // cache miss still requires normal attribution and can never allow it.
    fn remember(&mut self, src: SocketAddr, dst: SocketAddr, sequence: u32) {
        if self.direct.len() == 256 {
            self.direct.pop_front();
        }
        self.direct.push_back((src, dst, sequence));
    }

    fn check(
        &mut self,
        src: SocketAddrV4,
        port: u16,
        sequence: u32,
        verify: impl FnOnce() -> std::io::Result<bool>,
    ) -> std::io::Result<bool> {
        let key = (src, port);
        if let Some(&(earlier, reason)) = self.local.get(&key)
            && earlier == sequence
        {
            return reason.map_or(Ok(false), |kind| Err(kind.into()));
        }
        let allowed = verify();
        if matches!(allowed, Ok(true)) {
            self.local.remove(&key);
        } else {
            self.local
                .insert(key, (sequence, allowed.as_ref().err().map(|e| e.kind())));
        }
        allowed
    }
}

fn filter(rules: &[Rule]) -> Result<CString> {
    // Toggle and move never change this set. Only immutable, validated
    // addresses/ports enter the driver expression, never raw user strings.
    let mut targets: BTreeSet<_> = rules
        .iter()
        .filter(|r| r.action == Action::Proxy && !(rules::DESKTOP && r.port == 0))
        .map(|rule| {
            let dest = match rule.host {
                None => "ip".into(),
                Some(IpAddr::V4(ip)) => format!("ip.DstAddr == {ip}"),
                Some(IpAddr::V6(ip)) => format!("ipv6.DstAddr == {ip}"),
            };
            let term = match rule.protocol {
                Protocol::Tcp => "tcp.Syn and !tcp.Ack and tcp.DstPort",
                Protocol::Udp => "udp.DstPort",
            };
            format!("({dest} and {term} == {})", rule.port)
        })
        .collect();
    // The ordinary client may add a UDP row to a TCP-only plan and vice
    // versa. Keep the same filter during the swap. Policy::relevant only
    // consults the owner for a protocol covered by an actual proxy rule.
    if rules::DESKTOP
        && rules
            .iter()
            .any(|r| r.port == 0 && r.action == Action::Proxy)
    {
        for (term, field) in [
            ("tcp.Syn and !tcp.Ack", "tcp.DstPort"),
            ("udp", "udp.DstPort"),
        ] {
            let bypass = rules::RESERVED_PORTS
                .map(|p| format!("{field} != {p}"))
                .join(" and ");
            targets.insert(format!("(ip and {term} and {bypass})"));
        }
    }
    if targets.is_empty() {
        return CString::new("false").map_err(|_| "invalid_filter");
    }
    let remote = targets.into_iter().collect::<Vec<_>>().join(" or ");
    let ports: BTreeSet<_> = rules
        .iter()
        .filter_map(|r| r.profile_port)
        .map(|port| format!("tcp.DstPort == {port}"))
        .collect();
    let local = if ports.is_empty() {
        String::new()
    } else {
        format!(
            " or (loopback and ip.DstAddr == 127.0.0.1 and tcp.Syn and !tcp.Ack and ({}))",
            ports.into_iter().collect::<Vec<_>>().join(" or ")
        )
    };
    CString::new(format!("outbound and ((!loopback and ({remote})){local})"))
        .map_err(|_| "invalid_filter")
}

#[derive(Default)]
struct Policy {
    routes: super::routes::Routes,
    current: Vec<Rule>,
    pending: Vec<Rule>,
    relay: Option<(u32, Vec<Listener>)>,
}

impl Policy {
    fn protects(&self, exe: &str, dst: SocketAddr, protocol: Protocol) -> bool {
        rules::protects(&self.current, exe, dst, protocol)
            || rules::protects(&self.pending, exe, dst, protocol)
    }

    fn relevant(&self, dst: SocketAddr, protocol: Protocol) -> bool {
        !rules::exempt(dst.port())
            && !matches!(dst.ip(), IpAddr::V4(ip) if rules::excluded(ip) || self.routes.contains(ip))
            && self.current.iter().chain(&self.pending).any(|rule| {
                rule.action == Action::Proxy
                    && rule.targets(dst, protocol)
                    // A fragment or a filename cannot stand in for the
                    // full owner path. Check precedence after owner lookup.
                    && (!rule.exact() || self.protects(&rule.exe, dst, protocol))
            })
    }
}

#[derive(Default)]
struct Shared {
    policy: RwLock<Policy>,
    blocked_attempts: AtomicU64,
    blocked_retries: AtomicU64,
    profile_blocked: AtomicU64,
    unknown: AtomicU64,
    send_errors: AtomicU64,
}

impl Shared {
    fn block(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        protocol: Protocol,
        sequence: u32,
        denied: &mut Denied,
    ) -> bool {
        let policy = self.policy.read().unwrap_or_else(|e| e.into_inner());
        // The worker connects to a profile by port. Hold its loopback SYN
        // while checking for another owner, even between status commands.
        if let (Protocol::Tcp, SocketAddr::V4(local), SocketAddr::V4(target)) = (protocol, src, dst)
            && target.ip() == &Ipv4Addr::LOCALHOST
        {
            let Some((worker, profiles)) = &policy.relay else {
                return false;
            };
            // While terminating a failed worker no profile is confirmed.
            // PID zero cannot match a legitimate profile listener.
            let unavailable = Listener {
                port: target.port(),
                pid: 0,
            };
            let profile = profiles
                .iter()
                .find(|p| p.port == target.port())
                .unwrap_or(&unavailable);
            match denied.check(local, target.port(), sequence, || {
                owner::check_relay(local, target, *worker, profile)
            }) {
                Ok(true) => return false,
                Ok(false) => self.profile_blocked.fetch_add(1, Relaxed),
                Err(_) => self.unknown.fetch_add(1, Relaxed),
            };
            return true;
        }
        if protocol == Protocol::Tcp && denied.direct.contains(&(src, dst, sequence)) {
            self.blocked_retries.fetch_add(1, Relaxed);
            return true;
        }
        if !policy.relevant(dst, protocol) {
            return false;
        }
        let image = owner::image(src, dst, protocol).or_else(|e| {
            if rules::DESKTOP || e.kind() != std::io::ErrorKind::NotFound {
                return Err(e);
            }
            thread::sleep(Duration::from_millis(2));
            owner::image(src, dst, protocol)
        });
        match image {
            Ok(path) if !policy.protects(&path.to_string_lossy(), dst, protocol) => return false,
            Ok(_) => {
                if protocol == Protocol::Tcp {
                    denied.remember(src, dst, sequence);
                }
                self.blocked_attempts.fetch_add(1, Relaxed)
            }
            Err(_) => {
                // On an unrestricted desktop an unidentifiable flow may be
                // a system service or a shared UDP endpoint. Do not cut its
                // connectivity. This makes the guard best effort.
                self.unknown.fetch_add(1, Relaxed);
                return !rules::DESKTOP;
            }
        };
        true
    }
}

pub(super) struct Guard {
    device: Arc<Device>,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Guard {
    pub fn start(rules: &[Rule]) -> Result<Self> {
        // Keep VPN exceptions even during the first worker's startup. Its
        // refresh checks this baseline again after opening the filter.
        let routes = super::routes::Routes::snapshot()?;
        routes.check_launch()?;
        let device = Arc::new(Device::open(&filter(rules)?)?);
        let shared = Arc::new(Shared::default());
        *shared.policy.write().unwrap() = Policy {
            current: rules.to_vec(),
            routes,
            ..Default::default()
        };
        let reader = device.clone();
        let state = shared.clone();
        let thread = thread::Builder::new()
            .spawn(move || reader.listen(&state))
            .map_err(|_| "guard_thread_failed")?;
        Ok(Self {
            device,
            shared,
            thread: Some(thread),
        })
    }

    pub fn routes_changed(&self) -> Result<bool> {
        let now = super::routes::Routes::snapshot()?;
        let policy = self.shared.policy.read().unwrap_or_else(|e| e.into_inner());
        policy.routes.check_update(&now)?;
        Ok(policy.routes != now)
    }

    pub fn refresh_routes(&self) -> Result<super::routes::Routes> {
        let now = super::routes::Routes::snapshot()?;
        let mut policy = self
            .shared
            .policy
            .write()
            .unwrap_or_else(|e| e.into_inner());
        policy.routes.check_update(&now)?;
        policy.routes = now.clone();
        Ok(now)
    }

    pub fn running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    pub fn counts(&self) -> [u64; 5] {
        // Use the same sample for retries and the packet total. A concurrent
        // retry must never look like a new attempt to the controller.
        let retries = self.shared.blocked_retries.load(Relaxed);
        [
            self.shared
                .blocked_attempts
                .load(Relaxed)
                .saturating_add(retries),
            retries,
            self.shared.profile_blocked.load(Relaxed),
            self.shared.unknown.load(Relaxed),
            self.shared.send_errors.load(Relaxed),
        ]
    }

    pub fn relay(&self, worker: Option<u32>, profiles: &[Listener]) {
        self.shared
            .policy
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .relay = worker.map(|pid| (pid, profiles.to_vec()));
    }

    pub fn prepare(&self, next: Vec<Rule>) {
        self.shared
            .policy
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .pending = next;
    }

    pub fn settle(&self, commit: bool) {
        let mut p = self
            .shared
            .policy
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let next = std::mem::take(&mut p.pending);
        if commit {
            p.current = next;
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // SAFETY: shutdown RECV to wake the blocking read and drain the queue.
        if unsafe { (self.device.shutdown)(self.device.handle as HANDLE, 1) } != 0
            && let Some(reader) = self.thread.take()
        {
            let _ = reader.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_initial_tcp4_syn_and_correct_offsets() {
        let mut b = [0u8; 44];
        b[0] = 0x46;
        b[9] = 6;
        b[12..20].copy_from_slice(&[192, 0, 2, 10, 192, 0, 2, 20]);
        b[24..28].copy_from_slice(&[0x12, 0x34, 1, 187]);
        b[37] = 2;
        b[28..32].copy_from_slice(&0x12345678u32.to_be_bytes());
        let (src, dst, _, seq) = endpoints(&b).unwrap();
        assert_eq!(seq, 0x12345678);
        assert_eq!(src.to_string(), "192.0.2.10:4660");
        assert_eq!(dst.to_string(), "192.0.2.20:443");
        assert!(endpoints(&b[..43]).is_none());
        b[37] = 0x12;
        assert!(endpoints(&b).is_none());
    }

    #[test]
    fn udp6_headers_require_complete_datagram_header() {
        let mut b = [0_u8; 48];
        b[0] = 0x60;
        b[6] = 17;
        b[23] = 1;
        b[39] = 2;
        b[40..44].copy_from_slice(&[0x12, 0x34, 1, 187]);
        let (src, dst, proto, _) = endpoints(&b).unwrap();
        assert_eq!(src.to_string(), "[::1]:4660");
        assert_eq!(dst.to_string(), "[::2]:443");
        assert!(proto == Protocol::Udp);
        assert!(endpoints(&b[..47]).is_none());
        b[6] = 43;
        assert!(endpoints(&b).is_none());
    }

    #[test]
    fn rebind_does_not_resurrect_a_denied_connect() {
        let mut denied = Denied::default();
        let src = "127.0.0.1:49153".parse().unwrap();
        assert!(!denied.check(src, 12334, 41, || Ok(false)).unwrap());
        let other = "127.0.0.2:49153".parse().unwrap();
        assert!(denied.check(other, 12334, 41, || Ok(true)).unwrap());
        assert!(denied.check(src, 12335, 41, || Ok(true)).unwrap());
        assert!(!denied.check(src, 12334, 41, || Ok(true)).unwrap());
        assert!(denied.check(src, 12334, 42, || Ok(true)).unwrap());
        assert!(denied.local.is_empty());
        let missing = std::io::ErrorKind::NotFound;
        assert!(
            denied
                .check(src, 12334, 43, || Err(missing.into()))
                .is_err()
        );
        assert_eq!(
            denied
                .check(src, 12334, 43, || Ok(true))
                .unwrap_err()
                .kind(),
            missing
        );
    }

    #[test]
    fn remember_only_exact_retries_of_confirmed_direct_drops() {
        let mut denied = Denied::default();
        let shared = Shared::default();
        let src = "192.0.2.10:49000".parse().unwrap();
        let dst = "192.0.2.20:443".parse().unwrap();
        let other = "192.0.2.21:443".parse().unwrap();
        denied.remember(src, dst, 42);
        // Empty policy makes every cache miss pass without any OS calls.
        assert!(shared.block(src, dst, Protocol::Tcp, 42, &mut denied));
        assert!(!shared.block(src, other, Protocol::Tcp, 42, &mut denied));
        assert!(!shared.block(dst, src, Protocol::Tcp, 42, &mut denied));
        assert!(!shared.block(src, dst, Protocol::Tcp, 43, &mut denied));
        assert!(!shared.block(src, dst, Protocol::Udp, 42, &mut denied));
        assert_eq!(shared.blocked_retries.load(Relaxed), 1);
        assert_eq!(shared.blocked_attempts.load(Relaxed), 0);
        for i in 100..400 {
            denied.remember(src, dst, i);
        }
        assert_eq!(denied.direct.len(), 256);
        assert!(!shared.block(src, dst, Protocol::Tcp, 42, &mut denied));
    }

    #[test]
    fn udp_guard_preserves_the_exact_destination_and_program() {
        let rule = Rule {
            meter: None,
            id: 1,
            exe: r"C:\apps\voice.exe".into(),
            contains: false,
            port: 3478,
            profile_port: Some(2316),
            host: Some("198.17.255.9".parse().unwrap()),
            action: Action::Proxy,
            enabled: true,
            protocol: Protocol::Udp,
        };
        let p = Policy {
            current: vec![rule],
            ..Policy::default()
        };
        let expr = filter(&p.current).unwrap();
        assert!(
            expr.to_str()
                .unwrap()
                .contains("ip.DstAddr == 198.17.255.9 and udp.DstPort == 3478")
        );
        let dst = "198.17.255.9:3478".parse().unwrap();
        assert!(p.relevant(dst, Protocol::Udp));
        assert!(p.protects(r"C:\apps\voice.exe", dst, Protocol::Udp));
        assert!(!p.protects(r"C:\control\voice.exe", dst, Protocol::Udp));
        assert!(!p.relevant(dst, Protocol::Tcp));
        for addr in ["198.17.255.9:3479", "198.17.255.10:3478", "127.0.0.1:3478"] {
            assert!(!p.relevant(addr.parse().unwrap(), Protocol::Udp));
        }
    }

    #[test]
    fn transition_uses_either_first_match_and_includes_disabled_ports() {
        let make = |action: Action, enabled| Rule {
            meter: None,
            id: 1,
            exe: r"C:\test.exe".into(),
            contains: false,
            port: 443,
            profile_port: None,
            host: None,
            action,
            enabled,
            protocol: Protocol::Tcp,
        };
        let proxy = make(Action::Proxy, true);
        let direct = make(Action::Direct, true);
        let mut p = Policy {
            current: vec![direct.clone(), proxy.clone()],
            pending: vec![proxy.clone(), direct.clone()],
            ..Policy::default()
        };
        let dst = "198.17.255.9:443".parse().unwrap();
        assert!(p.relevant(dst, Protocol::Tcp));
        assert!(!p.relevant("192.168.1.1:443".parse().unwrap(), Protocol::Tcp));
        p.pending.clear();
        assert!(!p.relevant(dst, Protocol::Tcp));
        assert!(
            filter(&[make(Action::Proxy, false)])
                .unwrap()
                .to_str()
                .unwrap()
                .contains("tcp.DstPort == 443")
        );
    }
    #[cfg(feature = "desktop")]
    #[test]
    fn earlier_direct_basename_does_not_hide_directory_matches() {
        let current = serde_json::from_value(serde_json::json!([
            {"id":1,"exe":"demo.exe","action":"direct","enabled":true,"port":0},
            {"id":2,"exe":"demo.exe","contains":true,"action":"proxy","enabled":true,"port":0}
        ]))
        .unwrap();
        let p = Policy {
            current,
            ..Default::default()
        };
        let target = "198.17.255.9:443".parse().unwrap();
        assert!(p.relevant(target, Protocol::Tcp));
        assert!(!p.protects(r"C:\demo.exe", target, Protocol::Tcp));
        assert!(p.protects(r"C:\demo.exe\client.exe", target, Protocol::Tcp));
        assert!(!p.relevant(target, Protocol::Udp));
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn public_udp_guard_keeps_name_and_reserved_exceptions() {
        let rule = Rule {
            meter: None,
            id: 1,
            exe: "media.exe".into(),
            contains: false,
            action: Action::Proxy,
            enabled: true,
            protocol: Protocol::Udp,
            port: 0,
            host: None,
            profile_port: Some(2316),
        };
        let p = Policy {
            current: vec![rule],
            ..Default::default()
        };
        let raw = filter(&p.current).unwrap();
        let expression = raw.to_str().unwrap();
        assert!(expression.contains("ip and udp and udp.DstPort != 53"));
        assert!(!expression.contains("udp.DstPort == 0"));
        let target = "198.17.255.9:50001".parse().unwrap();
        assert!(p.relevant(target, Protocol::Udp));
        assert!(p.protects(r"C:\test\MEDIA.exe", target, Protocol::Udp));
        assert!(!p.protects(r"C:\test\my-media.exe", target, Protocol::Udp));
        for destination in [
            "10.0.0.10:443",
            "127.0.0.1:80",
            "198.17.255.9:53",
            "198.17.255.9:34011",
            "[2001:db8::1]:443",
        ] {
            assert!(!p.relevant(destination.parse().unwrap(), Protocol::Udp));
        }
    }
}
