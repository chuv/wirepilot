//! Loopback socket ownership at a point in time. Keep the manager and its
//! worker alive while consulting these snapshots.
use std::ffi::OsStr;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn wp_owns_tcp(pid: i32, port: u16, peer: u16) -> i32;
    fn wp_owns_udp(pid: i32, port: u16) -> i32;
    fn wp_extension_udp(port: u16, relay: u16) -> i32;
    fn proc_pidpath(pid: i32, buffer: *mut u8, size: u32) -> i32;
    fn wp_user_pids(pids: *mut i32, bytes: i32) -> i32;
    fn wp_user_start(pid: i32) -> u64;
    fn wp_tcp_rows(pid: i32, rows: *mut RawRow, limit: i32) -> i32;
    fn wp_socket_rows(pid: i32, rows: *mut RawRow, limit: i32) -> i32;
}

/// One bounded list for each explicit snapshot. Protected or vanished
/// processes may disappear between the inventory and the descriptor scan.
pub fn user_pids() -> io::Result<Vec<u32>> {
    let mut pids = vec![0i32; 16384];
    let bytes = size_of_val(pids.as_slice()) as i32;
    // SAFETY: wp_user_pids writes at most bytes to the supplied array.
    let size = unsafe { wp_user_pids(pids.as_mut_ptr(), bytes) };
    if size <= 0 || size > bytes || size % size_of::<i32>() as i32 != 0 {
        return Err(io::Error::last_os_error());
    }
    pids.truncate(size as usize / size_of::<i32>());
    Ok(pids
        .into_iter()
        .filter_map(|pid| u32::try_from(pid).ok())
        .filter(|&pid| pid != 0 && pid != std::process::id())
        .collect())
}

/// Read the running image path, never a command line or environment.
pub fn image_path(pid: u32) -> io::Result<PathBuf> {
    let pid = i32::try_from(pid).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut buffer = [0u8; 4096]; // PROC_PIDPATHINFO_MAXSIZE
    // SAFETY: libproc writes up to the supplied capacity to our live buffer.
    let len = unsafe { proc_pidpath(pid, buffer.as_mut_ptr(), buffer.len() as u32) };
    if len <= 0 {
        return Err(io::Error::last_os_error());
    }
    let end = buffer
        .iter()
        .position(|b| *b == 0)
        .ok_or(io::ErrorKind::InvalidData)?;
    let path = PathBuf::from(OsStr::from_bytes(&buffer[..end]));
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(path)
}

enum Socket {
    Listener,
    Connection(u16),
    Udp,
}

fn owns(pid: u32, port: u16, socket: Socket) -> io::Result<bool> {
    if pid == 0 || pid > i32::MAX as u32 || port == 0 {
        return Ok(false);
    }
    // SAFETY: the C adapters take only scalars and retain no references.
    let result = unsafe {
        match socket {
            Socket::Listener => wp_owns_tcp(pid as i32, port, 0),
            Socket::Connection(peer) => wp_owns_tcp(pid as i32, port, peer),
            Socket::Udp => wp_owns_udp(pid as i32, port),
        }
    };
    socket_match(result)
}

fn socket_match(result: i32) -> io::Result<bool> {
    match result {
        0 => Ok(false),
        1 => Ok(true),
        code => Err(io::Error::from_raw_os_error(-code)),
    }
}

/// Require a TCP listener on exactly 127.0.0.1, never a wildcard.
pub fn owns_listener(pid: u32, port: u16) -> io::Result<bool> {
    owns(pid, port, Socket::Listener)
}

/// Require an unconnected IPv4 UDP relay bound to exactly 127.0.0.1.
pub fn owns_udp(pid: u32, port: u16) -> io::Result<bool> {
    owns(pid, port, Socket::Udp)
}

/// Confirm a root-owned UDP peer on 127.0.0.1 connected to our relay.
/// This supplements the authenticated control channel. It cannot identify
/// the extension by itself.
pub fn extension_udp(port: u16, relay: u16) -> io::Result<bool> {
    if port == 0 || relay == 0 || port == relay {
        return Ok(false);
    }
    // SAFETY: the C adapter takes two host-order ports and returns a scalar.
    socket_match(unsafe { wp_extension_udp(port, relay) })
}

/// Require the accepted side of the loopback connection before sending
/// application bytes. An accept still in the kernel queue is not proof.
pub fn owns_connection(pid: u32, port: u16, peer_port: u16) -> io::Result<bool> {
    if peer_port == 0 || port == peer_port {
        return Ok(false);
    }
    owns(pid, port, Socket::Connection(peer_port))
}

// A browser can open hundreds of explicit-proxy connections. Cache only
// candidate PIDs, never an attribution by ephemeral port. Recheck the
// established reverse loopback pair and process lifetime on every hit.
#[derive(Default)]
struct Clients {
    recent: Vec<u32>,
    last_scan: Option<Instant>,
    window: Option<Instant>,
    spent: Duration,
}

fn outer_app(path: &Path) -> PathBuf {
    path.ancestors()
        .filter(|p| {
            p.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        })
        .last()
        .unwrap_or(path)
        .to_owned()
}

fn client_path(pid: u32, client: u16, server: u16) -> Option<PathBuf> {
    // SAFETY: wp_user_start checks the current UID and returns zero on error.
    let start = unsafe { wp_user_start(pid as i32) };
    if start == 0 || !owns_connection(pid, client, server).ok()? {
        return None;
    }
    let path = image_path(pid).ok()?;
    // SAFETY: repeat the same scalar query after reading the executable.
    (unsafe { wp_user_start(pid as i32) } == start).then(|| outer_app(&path))
}

impl Clients {
    fn find(&mut self, client: u16, server: u16, deadline: Instant) -> Option<PathBuf> {
        for (i, &pid) in self.recent.iter().enumerate() {
            if Instant::now() >= deadline {
                return None;
            }
            if let Some(path) = client_path(pid, client, server) {
                self.recent[..=i].rotate_right(1);
                return Some(path);
            }
        }
        if self
            .last_scan
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return None;
        }
        self.last_scan = Some(Instant::now());
        for pid in user_pids().ok()? {
            if Instant::now() >= deadline {
                break;
            }
            if !self.recent.contains(&pid)
                && let Some(path) = client_path(pid, client, server)
            {
                self.recent.insert(0, pid);
                self.recent.truncate(8);
                return Some(path);
            }
        }
        None
    }
}

/// Best-effort attribution for explicit proxy clients only. Run off the I/O
/// thread. Serialize libproc work, allow one inventory per second on misses
/// and budget even repeated hits. Unknown clients still use the same proxy.
pub fn client_image(client_port: u16, server_port: u16) -> Option<PathBuf> {
    static CLIENTS: LazyLock<Mutex<Clients>> = LazyLock::new(Mutex::default);
    const BUDGET: Duration = Duration::from_millis(60);
    if client_port == 0 || server_port == 0 || client_port == server_port {
        return None;
    }
    let deadline = Instant::now() + Duration::from_millis(35);
    let mut clients = CLIENTS.lock().ok()?;
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    if clients
        .window
        .is_none_or(|t| t.elapsed() >= Duration::from_secs(1))
    {
        clients.window = Some(now);
        clients.spent = Duration::ZERO;
    }
    let remaining = BUDGET.checked_sub(clients.spent)?;
    let path = clients.find(client_port, server_port, deadline.min(now + remaining));
    clients.spent += now.elapsed();
    path
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawRow {
    local: [u8; 16],
    remote: [u8; 16],
    local_port: u16,
    remote_port: u16,
    v6: u8,
    state: u8,
}

pub struct TcpRow {
    pub local: IpAddr,
    pub remote: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
    pub established: bool,
}

pub enum SocketRow {
    Tcp(TcpRow),
    Udp {
        local: SocketAddr,
        peer: Option<SocketAddr>,
    },
}

impl RawRow {
    fn decode(self) -> Option<SocketRow> {
        if self.local_port == 0 {
            return None;
        }
        let ip = |bytes: [u8; 16]| {
            if self.v6 != 0 {
                IpAddr::from(bytes).to_canonical()
            } else {
                IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])
            }
        };
        let local = ip(self.local);
        let remote = ip(self.remote);
        let has_peer = self.remote_port != 0 && !remote.is_unspecified();
        // The last byte of wp_tcp_row is still a boolean for wp_tcp_rows.
        // A UDP bind says nothing about a particular datagram or destination.
        match self.state {
            0 | 1 if has_peer => Some(SocketRow::Tcp(TcpRow {
                local,
                remote,
                local_port: self.local_port,
                remote_port: self.remote_port,
                established: self.state == 1,
            })),
            2 | 3 => Some(SocketRow::Udp {
                local: SocketAddr::new(local, self.local_port),
                peer: (self.state == 3 && has_peer)
                    .then_some(SocketAddr::new(remote, self.remote_port)),
            }),
            _ => None,
        }
    }
}

/// Enumerate TCP and UDP together, with one descriptor scan per process.
pub fn visit_sockets(visit: impl FnMut(u32, &Path, SocketRow) -> bool) -> io::Result<()> {
    visit_rows(wp_socket_rows, visit)
}

/// Keep TCP-only callers independent of the UDP snapshot and its row limit.
pub fn visit_tcp(mut visit: impl FnMut(u32, &Path, TcpRow) -> bool) -> io::Result<()> {
    visit_rows(wp_tcp_rows, |pid, path, row| match row {
        SocketRow::Tcp(tcp) => visit(pid, path, tcp),
        SocketRow::Udp { .. } => true,
    })
}

// Check ownership and birth time again after sampling to avoid attaching
// observations to a reused PID.
fn visit_rows(
    scan: unsafe extern "C" fn(i32, *mut RawRow, i32) -> i32,
    mut visit: impl FnMut(u32, &Path, SocketRow) -> bool,
) -> io::Result<()> {
    let mut rows = vec![RawRow::default(); 2048];
    for pid in user_pids()? {
        // SAFETY: wp_user_start accepts a positive PID and returns zero on failure.
        let started = unsafe { wp_user_start(pid as i32) };
        if started == 0 {
            continue;
        }
        // SAFETY: the C side writes at most rows.len() initialized wp_tcp_row
        // records, matching RawRow's repr(C) layout. It retains no pointers.
        let count = unsafe { scan(pid as i32, rows.as_mut_ptr(), rows.len() as i32) };
        if count <= 0 || count as usize > rows.len() {
            continue;
        }
        let Ok(path) = image_path(pid) else {
            continue;
        };
        // SAFETY: same scalar query as above.
        if unsafe { wp_user_start(pid as i32) } != started {
            continue;
        }
        for row in rows[..count as usize]
            .iter()
            .copied()
            .filter_map(RawRow::decode)
        {
            if !visit(pid, &path, row) {
                return Ok(());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_client_requires_a_pair_and_groups_nested_helpers() {
        assert!(client_image(0, 2316).is_none());
        assert!(client_image(42100, 0).is_none());
        assert!(client_image(2316, 2316).is_none());
        assert_eq!(
            outer_app(Path::new(
                "/Applications/Example.app/Contents/Frameworks/Child.app/Contents/MacOS/Child"
            )),
            Path::new("/Applications/Example.app")
        );
        assert_eq!(
            outer_app(Path::new("/usr/bin/curl")),
            Path::new("/usr/bin/curl")
        );
        let mut clients = Clients {
            last_scan: Some(Instant::now()),
            ..Default::default()
        };
        let last = clients.last_scan;
        assert!(
            clients
                .find(42100, 2316, Instant::now() + Duration::from_secs(1))
                .is_none()
        );
        assert_eq!(clients.last_scan, last);
    }

    #[test]
    #[ignore = "local timing of libproc on macOS, no sockets opened"]
    fn explicit_proxy_lookup_cost() {
        let start = Instant::now();
        let _ = client_image(1, 2);
        let cold = start.elapsed();
        let start = Instant::now();
        for _ in 0..1000 {
            let _ = client_image(1, 2);
        }
        eprintln!(
            "cold miss {cold:?}, 1000 repeat misses {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn invalid_identity_never_selects_a_listener() {
        assert!(!owns_listener(0, 12334).unwrap());
        assert!(!owns_listener(u32::MAX, 12334).unwrap());
        assert!(!owns_connection(1, 12334, 0).unwrap());
        assert!(!owns_connection(1, 12334, 12334).unwrap());
    }

    #[test]
    fn udp_requires_a_valid_pid_and_nonzero_port() {
        assert!(!owns_udp(0, 12334).unwrap());
        assert!(!owns_udp(i32::MAX as u32 + 1, 12334).unwrap());
        assert!(!owns_udp(u32::MAX, 12334).unwrap());
        assert!(!owns_udp(std::process::id(), 0).unwrap());
    }

    #[test]
    fn extension_requires_distinct_ports_and_positive_evidence() {
        assert!(!extension_udp(0, 12334).unwrap());
        assert!(!extension_udp(12334, 0).unwrap());
        assert!(!extension_udp(12334, 12334).unwrap());
        assert!(!socket_match(0).unwrap());
        assert!(socket_match(1).unwrap());
        assert_eq!(socket_match(-5).unwrap_err().raw_os_error(), Some(5));
    }

    #[test]
    fn journal_filters_incomplete_rows_and_decodes_both_families() {
        let mut row = RawRow {
            local_port: 2316,
            remote_port: 50001,
            ..Default::default()
        };
        assert!(row.decode().is_none());
        row.remote[..4].copy_from_slice(&[192, 0, 2, 1]);
        row.local[..4].copy_from_slice(&[127, 0, 0, 1]);
        let Some(SocketRow::Tcp(plain)) = row.decode() else {
            panic!("missing IPv4 TCP socket");
        };
        assert!(plain.local.is_loopback());
        assert_eq!(plain.remote.to_string(), "192.0.2.1");
        assert!(!plain.established);
        row.v6 = 1;
        row.state = 1;
        row.remote = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let Some(SocketRow::Tcp(v6)) = row.decode() else {
            panic!("missing IPv6 TCP socket");
        };
        assert_eq!(v6.remote.to_string(), "2001:db8::1");
        assert!(v6.established);
    }

    #[test]
    fn journal_udp_requires_a_port_and_reports_only_connected_peers() {
        assert_eq!(size_of::<RawRow>(), 38);
        let mut row = RawRow {
            state: 2,
            remote_port: 443,
            ..Default::default()
        };
        row.remote[..4].copy_from_slice(&[192, 0, 2, 1]);
        assert!(row.decode().is_none());
        row.local_port = 52000;
        let Some(SocketRow::Udp { local, peer }) = row.decode() else {
            panic!("missing UDP bind");
        };
        assert_eq!(local, "0.0.0.0:52000".parse().unwrap());
        assert!(peer.is_none());
        row.state = 3;
        let udp_peer = |row: RawRow| match row.decode() {
            Some(SocketRow::Udp { peer, .. }) => peer,
            _ => panic!("missing UDP socket"),
        };
        assert_eq!(udp_peer(row), Some("192.0.2.1:443".parse().unwrap()));
        row.v6 = 1;
        row.remote = "2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        assert_eq!(udp_peer(row), Some("[2001:db8::2]:443".parse().unwrap()));
        row.remote_port = 0;
        assert!(udp_peer(row).is_none());
        row.remote_port = 443;
        row.remote = [0; 16];
        assert!(udp_peer(row).is_none());
        row.state = 4;
        assert!(row.decode().is_none());
    }
}
