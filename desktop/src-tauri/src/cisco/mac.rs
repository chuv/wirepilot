//! Secure Client 5.x. State comes from Cisco's CLI. When available, count
//! IPv4 prefixes on the interface carrying that service's DNS.
//! Other utun interfaces (including OpenConnect) are never treated as Cisco.
use super::cli::*;
use crate::{Result, system::Cisco};
use std::ffi::{CString, c_char};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CLI: &str = "/opt/cisco/secureclient/bin/vpn";
const SERVICE_CLI: &str = "/opt/cisco/secureclient/bin/Cisco Secure Client - AnyConnect VPN Service.app/Contents/MacOS/vpn";
const ABSENT: Cisco = Cisco {
    installed: false,
    connected: false,
    dns: false,
    routes: 0,
};

unsafe extern "C" {
    fn wp_cisco_is_signed(path: *const c_char) -> i32;
    fn wp_cisco_gui_active() -> i32;
    fn wp_cisco_servers(output: *mut u32, capacity: usize, index: *mut u32) -> i32;
    fn wp_vpn_route_count(dns: u32, expected_index: u32) -> i32;
    fn wp_cisco_network(fingerprint: *mut u64) -> i32;
}

fn servers() -> Result<(Vec<std::net::Ipv4Addr>, u32)> {
    let mut servers = [0u32; 8];
    let mut index = 0;
    // SAFETY: Swift writes up to capacity integers and one interface index.
    let len = unsafe { wp_cisco_servers(servers.as_mut_ptr(), servers.len(), &mut index) };
    let items = servers.get(..len as usize).ok_or(UNKNOWN)?;
    Ok((
        items
            .iter()
            .copied()
            .map(std::net::Ipv4Addr::from)
            .collect(),
        index,
    ))
}

fn active_routes() -> Result<u32> {
    if let Ok((dns, index)) = servers() {
        for ip in dns {
            // SAFETY: read-only kernel lookup with scalar inputs.
            let count = unsafe { wp_vpn_route_count(ip.into(), index) };
            if count > 0 {
                return Ok(count as u32);
            }
        }
    }
    stats(CLI)
}

fn protected_parents(path: &Path) -> bool {
    path.ancestors().skip(1).all(|part| {
        part.symlink_metadata()
            .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
    })
}

fn installed() -> Result<bool> {
    let path = Path::new(CLI);
    let link = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(UNAVAILABLE),
    };
    // Secure Client 5.1 ships a root-owned link to the CLI inside the
    // service bundle. Only accept that target or a regular installed CLI.
    if link.uid() != 0 || !protected_parents(path) {
        return Err(UNAVAILABLE);
    }
    let target = if link.is_symlink() {
        let target = path.canonicalize().map_err(|_| UNAVAILABLE)?;
        if target != Path::new(SERVICE_CLI) || !protected_parents(&target) {
            return Err(UNAVAILABLE);
        }
        target
    } else {
        path.to_owned()
    };
    let image = target.symlink_metadata().map_err(|_| UNAVAILABLE)?;
    if !image.is_file()
        || image.uid() != 0
        || image.mode() & 0o022 != 0
        || image.mode() & 0o111 == 0
    {
        return Err(UNAVAILABLE);
    }
    let name = CString::new(target.as_os_str().as_encoded_bytes()).map_err(|_| UNAVAILABLE)?;
    // SAFETY: name is a NUL-terminated constant path, live until the check returns.
    if unsafe { wp_cisco_is_signed(name.as_ptr()) } != 1 {
        return Err(UNAVAILABLE);
    }
    Ok(true)
}

// Only the documented user preferences file. Never fall back to global
// pre-login policy, another user's home or a guessed gateway.
fn configured() -> Result<Preferences> {
    let home = std::env::home_dir().ok_or(UNAVAILABLE)?;
    if !home.starts_with("/Users") || home.components().count() != 3 {
        return Err(UNAVAILABLE);
    }
    let owner = home.symlink_metadata().map_err(|_| UNAVAILABLE)?;
    let dir = home.join(".vpn");
    let path = dir.join(".anyconnect");
    let parent = dir.symlink_metadata().map_err(|_| UNAVAILABLE)?;
    let entry = path.symlink_metadata().map_err(|_| UNAVAILABLE)?;
    if !owner.is_dir()
        || !parent.is_dir()
        || !entry.is_file()
        || entry.nlink() != 1
        || [&parent, &entry]
            .into_iter()
            .any(|m| (m.uid() != owner.uid() && m.uid() != 0) || m.mode() & 0o022 != 0)
    {
        return Err(UNAVAILABLE);
    }
    let file = File::open(path).map_err(|_| UNAVAILABLE)?;
    let opened = file.metadata().map_err(|_| UNAVAILABLE)?;
    if entry.ino() != opened.ino() || entry.dev() != opened.dev() {
        return Err(UNAVAILABLE);
    }
    let mut xml = Vec::new();
    file.take(65537)
        .read_to_end(&mut xml)
        .map_err(|_| UNAVAILABLE)?;
    if xml.len() > 65536 {
        return Err(UNAVAILABLE);
    }
    parse_preferences(&xml)
}

pub(crate) fn preferences() -> Result<(String, String)> {
    let p = configured()?;
    Ok((p.host, p.group))
}

pub fn ready() -> bool {
    installed() == Ok(true) && configured().is_ok()
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Network {
    fingerprint: u64,
    dns: bool,
}

impl Network {
    fn current() -> Result<Self> {
        let mut fingerprint = 0;
        // SAFETY: synchronous local snapshot into a live u64. No addresses
        // or DNS strings leave SystemConfiguration through this binding.
        let dns = match unsafe { wp_cisco_network(&mut fingerprint) } {
            0 => false,
            1 => true,
            _ => return Err(UNKNOWN),
        };
        Ok(Self { fingerprint, dns })
    }
}

struct Sample {
    at: Instant,
    network: Network,
    state: Cisco,
}

impl Sample {
    fn usable(&self, now: Instant, network: Network) -> bool {
        self.network == network && now.duration_since(self.at) < Duration::from_secs(30)
    }
}

// No background timer. Only display reads can reuse a successful sample.
// Both clients must make a fresh check before changing VPN state.
static STATUS: Mutex<Option<Sample>> = Mutex::new(None);

fn status(fresh: bool) -> Result<Cisco> {
    let mut cache = STATUS.try_lock().map_err(|_| "cisco_busy")?;
    if let Err(e) = fs::symlink_metadata(CLI) {
        *cache = None;
        return if e.kind() == ErrorKind::NotFound {
            Ok(ABSENT)
        } else {
            Err(UNAVAILABLE)
        };
    }
    let network = Network::current()?;
    if !fresh
        && let Some(sample) = cache.as_ref()
        && sample.usable(Instant::now(), network)
    {
        return Ok(sample.state);
    }
    *cache = None;
    if !installed()? {
        return Ok(ABSENT);
    }
    let connected = execute(CLI, Operation::State)?;
    let routes = if connected { active_routes()? } else { 0 };
    if network != Network::current()? || (!connected && network.dns) {
        return Err(UNKNOWN);
    }
    let state = Cisco {
        installed: true,
        connected,
        dns: network.dns,
        routes,
    };
    *cache = Some(Sample {
        at: Instant::now(),
        network,
        state,
    });
    Ok(state)
}

pub fn cisco() -> Result<Cisco> {
    status(false)
}

pub(crate) fn fresh_status() -> Result<Cisco> {
    status(true)
}

pub fn set_connected(enabled: bool) -> Result<()> {
    let mut cache = STATUS.try_lock().map_err(|_| "cisco_busy")?;
    *cache = None;
    if !installed()? {
        return Err(UNAVAILABLE);
    }
    let current = execute(CLI, Operation::State)?;
    if current == enabled {
        return Ok(());
    }
    // SAFETY: reads local application inventory only. Never quit a GUI,
    // stop an agent or answer a trust, password or MFA prompt.
    if unsafe { wp_cisco_gui_active() } != 0 {
        return Err(GUI_ACTIVE);
    }
    let changed = if enabled {
        execute(CLI, Operation::Connect(&configured()?))?
    } else {
        execute(CLI, Operation::Disconnect)?
    };
    if changed != enabled || execute(CLI, Operation::State)? != enabled {
        return Err(UNKNOWN);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changing_tunnel_or_dns_invalidates_display_before_expiry() {
        let network = Network {
            fingerprint: 42,
            dns: false,
        };
        let at = Instant::now();
        let sample = Sample {
            at,
            network,
            state: ABSENT,
        };
        assert!(sample.usable(at + Duration::from_secs(29), network));
        assert!(!sample.usable(at + Duration::from_secs(30), network));
        assert!(!sample.usable(
            at,
            Network {
                fingerprint: 43,
                ..network
            }
        ));
        assert!(!sample.usable(
            at,
            Network {
                dns: true,
                ..network
            }
        ));
    }
}
