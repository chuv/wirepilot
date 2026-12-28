//! A short-lived supplement to the OS socket snapshot. The private relay
//! knows the matched rule and the actual UDP destination, but not the
//! original PID or local port. Never join these records by guesswork.
use super::Connection;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const LIMIT: usize = 256;
const LEASE: Duration = Duration::from_secs(5);
static JOURNAL: LazyLock<Journal> = LazyLock::new(Journal::default);

#[derive(Default)]
struct Window {
    serial: u64,
    opened: Option<Instant>,
    peers: BTreeMap<String, BTreeSet<SocketAddr>>,
    count: usize,
}

#[derive(Default)]
struct Journal {
    active: AtomicU64,
    window: Mutex<Window>,
}

impl Journal {
    fn poll(&self, restart: bool, now: Instant) -> Vec<Connection> {
        let Ok(mut window) = self.window.lock() else {
            return Vec::new();
        };
        let previous = window.opened.replace(now);
        let peers = std::mem::take(&mut window.peers);
        window.count = 0;
        window.serial = window.serial.wrapping_add(1).max(1);
        self.active.store(window.serial, Ordering::Release);
        drop(window);
        if restart || previous.is_none_or(|t| now.duration_since(t) > LEASE) {
            return Vec::new();
        }

        let mut rows = Vec::new();
        for (path, addresses) in peers {
            for addr in addresses {
                rows.push(Connection {
                    protocol: "udp",
                    path: path.clone(),
                    pid: 0,
                    local: String::new(),
                    local_port: 0,
                    remote: addr.ip().to_string(),
                    remote_port: addr.port(),
                    state: "relayed",
                    network: "unknown",
                });
            }
        }
        rows
    }

    fn stop(&self) {
        if let Ok(mut window) = self.window.lock() {
            self.active.store(0, Ordering::Release);
            window.opened = None;
            window.peers.clear();
            window.count = 0;
        }
    }

    fn record(&self, serial: u64, app: &str, peer: SocketAddr) -> bool {
        // A slow observer must never hold up a datagram.
        let Ok(mut window) = self.window.try_lock() else {
            return false;
        };
        if serial != window.serial || window.opened.is_none() {
            return false;
        }
        if window.opened.is_some_and(|t| t.elapsed() > LEASE) {
            self.active.store(0, Ordering::Release);
            window.opened = None;
            window.peers.clear();
            window.count = 0;
            return false;
        }
        if window.count < LIMIT {
            let peers = match window.peers.get_mut(app) {
                Some(peers) => peers,
                None => window.peers.entry(app.to_owned()).or_default(),
            };
            if peers.insert(peer) {
                window.count += 1;
            }
        }
        true
    }
}

pub(crate) fn poll(restart: bool) -> Vec<Connection> {
    JOURNAL.poll(restart, Instant::now())
}

pub(crate) fn stop() {
    JOURNAL.stop()
}

// Only literal-address, unfragmented SOCKS5 packets are admitted by the
// gateway. Read the header only, after the upstream send has succeeded.
fn destination(packet: &[u8]) -> Option<SocketAddr> {
    let (ip, at) = match packet {
        [0, 0, 0, 1, ..] => (
            IpAddr::from(<[u8; 4]>::try_from(packet.get(4..8)?).ok()?),
            8,
        ),
        [0, 0, 0, 4, ..] => (
            IpAddr::from(<[u8; 16]>::try_from(packet.get(4..20)?).ok()?),
            20,
        ),
        _ => return None,
    };
    let port = u16::from_be_bytes(packet.get(at..at + 2)?.try_into().ok()?);
    (port != 0 && !ip.is_unspecified()).then_some(SocketAddr::new(ip, port))
}

#[derive(Default)]
pub(crate) struct Observer {
    last: Option<(u64, SocketAddr)>,
}

impl Observer {
    pub(crate) fn sent(&mut self, app: &str, packet: &[u8]) {
        self.observe(&JOURNAL, app, packet);
    }

    fn observe(&mut self, journal: &Journal, app: &str, packet: &[u8]) {
        let serial = journal.active.load(Ordering::Acquire);
        if serial == 0 {
            return;
        }
        let Some(peer) = destination(packet) else {
            return;
        };
        // Most packets belong to a continuous stream. Visit the map only
        // once per destination change or journal refresh on this association.
        if self.last != Some((serial, peer)) && journal.record(serial, app, peer) {
            self.last = Some((serial, peer));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const PACKET: &[u8] = &[0, 0, 0, 1, 192, 0, 2, 1, 1, 187, 98, 99];

    #[test]
    fn only_observe_while_open_and_never_replay_after_pause_or_clear() {
        let journal = Journal::default();
        let mut observer = Observer::default();
        let poll = |restart| journal.poll(restart, Instant::now());
        let app = "/Applications/Sample.app";
        observer.observe(&journal, app, PACKET);
        assert!(poll(false).is_empty());
        for _ in 0..10 {
            observer.observe(&journal, app, PACKET);
        }
        let rows = poll(false);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(
            (row.path.as_str(), row.protocol, row.state),
            (app, "udp", "relayed")
        );
        assert_eq!((row.remote.as_str(), row.remote_port), ("192.0.2.1", 443));
        assert_eq!((row.pid, row.local.as_str(), row.local_port), (0, "", 0));
        observer.observe(&journal, app, PACKET);
        assert_eq!(poll(false).len(), 1);
        assert!(poll(false).is_empty());
        observer.observe(&journal, app, PACKET);
        assert!(poll(true).is_empty());
        observer.observe(&journal, app, PACKET);
        journal.stop();
        observer.observe(&journal, app, PACKET);
        assert!(poll(false).is_empty());
        let serial = journal.active.load(Ordering::Acquire);
        journal.poll(false, Instant::now() - LEASE);
        assert!(!journal.record(serial, app, destination(PACKET).unwrap()));
        observer.observe(&journal, app, PACKET);
        assert_eq!(journal.active.load(Ordering::Acquire), 0);
        assert!(poll(false).is_empty());
    }

    #[test]
    fn strict_address_parsing_and_bounded_observations() {
        let mut packet = vec![0, 0, 0, 4];
        packet.extend(
            "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        packet.extend(3478u16.to_be_bytes());
        assert_eq!(
            destination(&packet),
            Some("[2001:db8::1]:3478".parse().unwrap())
        );
        for len in 0..packet.len() {
            assert!(destination(&packet[..len]).is_none());
        }
        packet[2] = 1;
        assert!(destination(&packet).is_none());
        let journal = Journal::default();
        journal.poll(true, Instant::now());
        let mut observer = Observer::default();
        let mut packet = PACKET.to_vec();
        for port in 1..=512u16 {
            packet[8..10].copy_from_slice(&port.to_be_bytes());
            observer.observe(&journal, "Sample.exe", &packet);
        }
        let rows = journal.poll(false, Instant::now());
        assert_eq!(rows.len(), LIMIT);
        assert!(
            rows.iter()
                .all(|row| row.remote_port > 0 && row.remote_port as usize <= LIMIT)
        );
    }
}
