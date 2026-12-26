//! Snapshot active TCP sockets. No interception, DNS lookups, or connection attempts.
use super::{
    Connection,
    windows::{Lookup, active_adapters},
};
use std::collections::HashMap;
use std::net::IpAddr;
use windows_sys::Win32::Foundation::{ERROR_NO_DATA, ERROR_NOT_SUPPORTED};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP6ROW_OWNER_PID,
    MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use wirepilot::windows::{tcp_rows, tcp6_rows};

const ERROR: &str = "connections_unavailable";
const MAX_ROWS: usize = 2048;

// SAFETY: address comes from a live GetAdaptersAddresses buffer.
unsafe fn unicast(address: SOCKET_ADDRESS) -> Option<IpAddr> {
    let ptr = address.lpSockaddr;
    let len = usize::try_from(address.iSockaddrLength).ok()?;
    if ptr.is_null() || len < size_of::<u16>() {
        return None;
    }
    // SAFETY: the family is the first WORD. Only read an address of the matching
    // family when the record covers the whole structure. Both IPs are in network order.
    unsafe {
        match ptr.cast::<u16>().read_unaligned() {
            AF_INET if len >= size_of::<SOCKADDR_IN>() => {
                let v4 = ptr.cast::<SOCKADDR_IN>().read_unaligned();
                Some(v4.sin_addr.S_un.S_addr.to_ne_bytes().into())
            }
            AF_INET6 if len >= size_of::<SOCKADDR_IN6>() => {
                let v6 = ptr.cast::<SOCKADDR_IN6>().read_unaligned();
                Some(v6.sin6_addr.u.Byte.into())
            }
            _ => None,
        }
    }
}

#[derive(Default)]
struct Adapters(HashMap<IpAddr, &'static str>);

fn label(luid: u64, cisco: bool, openconnect: Option<u64>) -> &'static str {
    if luid != 0 && openconnect == Some(luid) {
        "openconnect"
    } else if cisco {
        "cisco"
    } else {
        "other"
    }
}

impl Adapters {
    fn insert(&mut self, ip: IpAddr, network: &'static str) {
        self.0
            .entry(ip.to_canonical())
            .and_modify(|label| *label = "unknown")
            .or_insert(network);
    }

    fn network(&self, local: IpAddr) -> &'static str {
        let local = local.to_canonical();
        if local.is_loopback() {
            "loopback"
        } else if local.is_unspecified() {
            "unknown"
        } else {
            self.0.get(&local).copied().unwrap_or("unknown")
        }
    }

    fn snapshot() -> Self {
        let mut map = Self::default();
        let openconnect = crate::openconnect::luid();
        let result = active_adapters(AF_UNSPEC, |adapter, cisco| {
            let mut item = adapter.FirstUnicastAddress;
            // SAFETY: the LUID union, linked records and socket addresses
            // belong to the live GetAdaptersAddresses buffer during the visit.
            unsafe {
                let network = label(adapter.Luid.Value, cisco, openconnect);
                while let Some(row) = item.as_ref() {
                    if let Some(ip) = unicast(row.Address) {
                        map.insert(ip, network);
                    }
                    item = row.Next;
                }
            }
            Ok(())
        });
        if result.is_err() {
            Self::default()
        } else {
            map
        }
    }
}

fn observations(
    v4: &[MIB_TCPROW_OWNER_PID],
    v6: &[MIB_TCP6ROW_OWNER_PID],
    adapters: &Adapters,
    mut resolve: impl FnMut(u32) -> Option<String>,
) -> Vec<Connection> {
    let ipv4 = v4.iter().map(|r| {
        (
            r.dwOwningPid,
            r.dwState,
            IpAddr::from(r.dwLocalAddr.to_ne_bytes()),
            r.dwLocalPort,
            IpAddr::from(r.dwRemoteAddr.to_ne_bytes()),
            r.dwRemotePort,
        )
    });
    let ipv6 = v6.iter().map(|r| {
        (
            r.dwOwningPid,
            r.dwState,
            IpAddr::from(r.ucLocalAddr),
            r.dwLocalPort,
            IpAddr::from(r.ucRemoteAddr),
            r.dwRemotePort,
        )
    });
    let mut entries = Vec::new();
    let mut owners = HashMap::new();
    // Bound serialized data even when a long EXE path occurs in many rows.
    let mut path_bytes = 0;
    for (pid, state, local, local_port, remote, remote_port) in ipv4.chain(ipv6) {
        let state = match state as i32 {
            MIB_TCP_STATE_ESTAB => "established",
            MIB_TCP_STATE_SYN_SENT | MIB_TCP_STATE_SYN_RCVD => "connecting",
            _ => continue,
        };
        // The upper WORD of Windows' port fields is unspecified.
        let local_port = u16::from_be(local_port as u16);
        let remote_port = u16::from_be(remote_port as u16);
        if pid == 0 || local_port == 0 || remote_port == 0 || remote.is_unspecified() {
            continue;
        }
        // Cache missing, hidden and out-of-session owners too. Never share
        // PID lookups with the next snapshot, where the owner may differ.
        let Some(path) = owners.entry(pid).or_insert_with(|| resolve(pid)) else {
            continue;
        };
        path_bytes += path.len();
        if path_bytes > 2 * 1024 * 1024 {
            break;
        }
        entries.push(Connection {
            pid,
            path: path.clone(),
            local: local.to_string(),
            local_port,
            remote: remote.to_string(),
            remote_port,
            state,
            network: adapters.network(local),
        });
        if entries.len() == MAX_ROWS {
            break;
        }
    }
    entries
}

fn table<T>(rows: std::io::Result<Vec<T>>) -> Result<Vec<T>, &'static str> {
    match rows {
        Ok(rows) => Ok(rows),
        Err(error)
            if matches!(
                error.raw_os_error().map(|n| n as u32),
                Some(ERROR_NOT_SUPPORTED | ERROR_NO_DATA)
            ) =>
        {
            Ok(Vec::new())
        }
        Err(_) => Err(ERROR),
    }
}

pub fn connections() -> Result<Vec<Connection>, &'static str> {
    let mut lookup = Lookup::new().ok_or(ERROR)?;
    let v4 = table(tcp_rows(TCP_TABLE_OWNER_PID_ALL))?;
    let v6 = table(tcp6_rows())?;
    Ok(observations(&v4, &v6, &Adapters::snapshot(), |pid| {
        lookup.image(pid).map(|image| image.path)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_TIME_WAIT,
    };

    fn sample() -> MIB_TCPROW_OWNER_PID {
        MIB_TCPROW_OWNER_PID {
            dwLocalAddr: u32::from_ne_bytes([192, 0, 2, 1]),
            dwLocalPort: 0xabcd0000 | u32::from(50000u16.to_be()),
            dwRemoteAddr: u32::from_ne_bytes([192, 0, 2, 2]),
            dwRemotePort: 0xffff0000 | u32::from(443u16.to_be()),
            dwState: MIB_TCP_STATE_ESTAB as u32,
            dwOwningPid: 51,
        }
    }

    #[test]
    fn reads_only_complete_numeric_unicast_addresses() {
        let mut v4 = SOCKADDR_IN {
            sin_family: AF_INET,
            ..Default::default()
        };
        v4.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 1]);
        let mut v6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            ..Default::default()
        };
        let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        v6.sin6_addr.u.Byte = ip.octets();
        let mut address = SOCKET_ADDRESS {
            lpSockaddr: std::ptr::from_mut(&mut v4).cast(),
            iSockaddrLength: size_of::<SOCKADDR_IN>() as i32,
        };
        // SAFETY: both synthetic addresses remain live for all calls.
        unsafe {
            assert_eq!(unicast(address), Some(IpAddr::from([192, 0, 2, 1])));
            address.iSockaddrLength -= 1;
            assert!(unicast(address).is_none());
            address.lpSockaddr = std::ptr::from_mut(&mut v6).cast();
            address.iSockaddrLength = size_of::<SOCKADDR_IN6>() as i32;
            assert_eq!(unicast(address), Some(ip.into()));
            address.lpSockaddr = std::ptr::null_mut();
            assert!(unicast(address).is_none());
        }
    }

    #[test]
    fn openconnect_label_follows_only_the_owned_luid() {
        let mut map = Adapters::default();
        let ip = IpAddr::from([192, 0, 2, 1]);
        let owned = 0x2_0000_0001;
        map.insert(ip, label(owned, false, Some(owned)));
        assert_eq!(map.network(ip), "openconnect");
        assert_eq!(label(1, false, Some(owned)), "other");
        assert_eq!(label(1, true, Some(owned)), "cisco");
        assert_eq!(label(owned, false, None), "other");
        map.insert(ip, label(1, false, Some(owned)));
        assert_eq!(map.network(ip), "unknown");
    }

    #[test]
    fn address_labels_only_describe_the_local_endpoint() {
        let mut map = Adapters::default();
        let ip = IpAddr::from([192, 0, 2, 1]);
        map.insert(ip, "cisco");
        let row = sample();
        let other: Ipv6Addr = "2001:db8::1".parse().unwrap();
        map.insert(other.into(), "other");
        let ipv6 = MIB_TCP6ROW_OWNER_PID {
            ucLocalAddr: other.octets(),
            ucRemoteAddr: "2001:db8::2".parse::<Ipv6Addr>().unwrap().octets(),
            dwLocalPort: row.dwLocalPort,
            dwRemotePort: row.dwRemotePort,
            dwState: MIB_TCP_STATE_SYN_SENT as u32,
            dwOwningPid: row.dwOwningPid,
            ..Default::default()
        };
        let mut queries = 0;
        let entries = observations(&[row], &[ipv6], &map, |_| {
            queries += 1;
            Some(r"C:\Demo\app.exe".into())
        });
        assert_eq!(queries, 1);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            serde_json::to_value(&entries[0]).unwrap(),
            serde_json::json!({
                "pid": 51, "path": r"C:\Demo\app.exe", "local": "192.0.2.1",
                "localPort": 50000, "remote": "192.0.2.2", "remotePort": 443,
                "state": "established", "network": "cisco"
            })
        );
        assert_eq!(entries[1].local, "2001:db8::1");
        assert_eq!(entries[1].remote, "2001:db8::2");
        assert_eq!(entries[1].state, "connecting");
        assert_eq!(entries[1].network, "other");
        map.insert(ip, "other");
        assert_eq!(map.network(ip), "unknown");
        assert_eq!(map.network(IpAddr::from([192, 0, 2, 4])), "unknown");
        assert_eq!(map.network(IpAddr::from([127, 0, 0, 1])), "loopback");
        assert_eq!(map.network(Ipv6Addr::LOCALHOST.into()), "loopback");
    }

    #[test]
    fn skips_inactive_sockets_and_unavailable_owners_and_caps_results() {
        let row = sample();
        let rows = [
            MIB_TCPROW_OWNER_PID {
                dwState: MIB_TCP_STATE_LISTEN as u32,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwState: MIB_TCP_STATE_TIME_WAIT as u32,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwOwningPid: 0,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwRemotePort: 0,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwRemoteAddr: 0,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwOwningPid: 52,
                ..row
            },
        ];
        let entries = observations(&rows, &[], &Adapters::default(), |pid| {
            assert_eq!(pid, 52);
            None
        });
        assert!(entries.is_empty());
        let rows = vec![row; MAX_ROWS + 1];
        let entries = observations(&rows, &[], &Adapters::default(), |_| {
            Some(r"C:\Demo\app.exe".into())
        });
        assert_eq!(entries.len(), MAX_ROWS);
    }
}
