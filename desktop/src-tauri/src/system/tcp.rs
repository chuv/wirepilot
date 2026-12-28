//! Snapshot TCP connections and UDP bindings. No interception, DNS lookups, or connection attempts.
use super::{
    Connection,
    windows::{Lookup, active_adapters},
};
use std::collections::HashMap;
use std::net::IpAddr;
use windows_sys::Win32::Foundation::ERROR_NO_DATA;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP6ROW_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use wirepilot::windows::{tcp_rows, tcp6_rows, udp_rows, udp6_rows};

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

// A disabled address family or transient table error must not suppress the
// other tables. Only a genuine empty table counts as a successful read.
fn table<T>(rows: std::io::Result<Vec<T>>) -> Option<Vec<T>> {
    match rows {
        Ok(rows) => Some(rows),
        Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => Some(Vec::new()),
        Err(_) => None,
    }
}

struct Socket {
    pid: u32,
    local: IpAddr,
    local_port: u32,
    // UDP_TABLE_OWNER_PID has no remote endpoint, even for connected sockets.
    tcp: Option<(u32, IpAddr, u32)>,
}

fn observations(
    tcp4: std::io::Result<Vec<MIB_TCPROW_OWNER_PID>>,
    tcp6: std::io::Result<Vec<MIB_TCP6ROW_OWNER_PID>>,
    udp4: std::io::Result<Vec<MIB_UDPROW_OWNER_PID>>,
    udp6: std::io::Result<Vec<MIB_UDP6ROW_OWNER_PID>>,
    adapters: &Adapters,
    mut resolve: impl FnMut(u32) -> Option<String>,
) -> Result<Vec<Connection>, &'static str> {
    let (tcp4, tcp6) = (table(tcp4), table(tcp6));
    let (udp4, udp6) = (table(udp4), table(udp6));
    if tcp4.is_none() && tcp6.is_none() && udp4.is_none() && udp6.is_none() {
        return Err(ERROR);
    }
    let mut tcp4 = tcp4.unwrap_or_default().into_iter().map(|r| Socket {
        pid: r.dwOwningPid,
        local: r.dwLocalAddr.to_ne_bytes().into(),
        local_port: r.dwLocalPort,
        tcp: Some((
            r.dwState,
            r.dwRemoteAddr.to_ne_bytes().into(),
            r.dwRemotePort,
        )),
    });
    let mut tcp6 = tcp6.unwrap_or_default().into_iter().map(|r| Socket {
        pid: r.dwOwningPid,
        local: r.ucLocalAddr.into(),
        local_port: r.dwLocalPort,
        tcp: Some((r.dwState, r.ucRemoteAddr.into(), r.dwRemotePort)),
    });
    let mut udp4 = udp4.unwrap_or_default().into_iter().map(|r| Socket {
        pid: r.dwOwningPid,
        local: r.dwLocalAddr.to_ne_bytes().into(),
        local_port: r.dwLocalPort,
        tcp: None,
    });
    let mut udp6 = udp6.unwrap_or_default().into_iter().map(|r| Socket {
        pid: r.dwOwningPid,
        local: r.ucLocalAddr.into(),
        local_port: r.dwLocalPort,
        tcp: None,
    });

    let mut owners = HashMap::new();
    let mut visible = |row: Socket| {
        // The upper WORD of Windows' port fields is unspecified.
        let local_port = u16::from_be(row.local_port as u16);
        if row.pid == 0 || local_port == 0 {
            return None;
        }
        let (protocol, state, remote, remote_port) = if let Some((state, remote, port)) = row.tcp {
            let state = match state as i32 {
                MIB_TCP_STATE_ESTAB => "established",
                MIB_TCP_STATE_SYN_SENT | MIB_TCP_STATE_SYN_RCVD => "connecting",
                _ => return None,
            };
            let port = u16::from_be(port as u16);
            if port == 0 || remote.is_unspecified() {
                return None;
            }
            ("tcp", state, Some(remote), port)
        } else {
            ("udp", "bound", None, 0)
        };
        // Cache missing, hidden and out-of-session owners too. Never share
        // PID lookups with the next snapshot, where the owner may differ.
        let path = owners
            .entry(row.pid)
            .or_insert_with(|| resolve(row.pid))
            .as_ref()?;
        Some(Connection {
            pid: row.pid,
            path: path.clone(),
            protocol,
            local: row.local.to_string(),
            local_port,
            remote: remote.map(|ip| ip.to_string()).unwrap_or_default(),
            remote_port,
            state,
            network: adapters.network(row.local),
        })
    };
    // Take one visible socket per table per round. A large TCP table or a
    // prefix of hidden owners must not crowd UDP or IPv6 out of the snapshot.
    let mut tables: [&mut dyn Iterator<Item = Socket>; 4] =
        [&mut tcp4, &mut udp4, &mut tcp6, &mut udp6];
    let mut entries = Vec::new();
    let mut path_bytes = 0;
    loop {
        let before = entries.len();
        for rows in &mut tables {
            let Some(entry) = rows.find_map(&mut visible) else {
                continue;
            };
            path_bytes += entry.path.len();
            if path_bytes > 2 * 1024 * 1024 {
                return Ok(entries);
            }
            entries.push(entry);
            if entries.len() == MAX_ROWS {
                return Ok(entries);
            }
        }
        if entries.len() == before {
            return Ok(entries);
        }
    }
}

pub fn connections() -> Result<Vec<Connection>, &'static str> {
    let mut lookup = Lookup::new().ok_or(ERROR)?;
    observations(
        tcp_rows(TCP_TABLE_OWNER_PID_ALL),
        tcp6_rows(),
        udp_rows(),
        udp6_rows(),
        &Adapters::snapshot(),
        |pid| lookup.image(pid).map(|image| image.path),
    )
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

    fn udp() -> MIB_UDPROW_OWNER_PID {
        let row = sample();
        MIB_UDPROW_OWNER_PID {
            dwOwningPid: row.dwOwningPid,
            dwLocalAddr: row.dwLocalAddr,
            dwLocalPort: row.dwLocalPort,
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
        let entries = observations(
            Ok(vec![row]),
            Ok(vec![ipv6]),
            Ok(vec![]),
            Ok(vec![]),
            &map,
            |_| {
                queries += 1;
                Some(r"C:\Demo\app.exe".into())
            },
        )
        .unwrap();
        assert_eq!(queries, 1);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            serde_json::to_value(&entries[0]).unwrap(),
            serde_json::json!({
                "pid": 51, "path": r"C:\Demo\app.exe", "local": "192.0.2.1",
                "localPort": 50000, "remote": "192.0.2.2", "remotePort": 443,
                "protocol": "tcp", "state": "established", "network": "cisco"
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
        let entries = observations(
            Ok(rows.to_vec()),
            Ok(vec![]),
            Ok(vec![]),
            Ok(vec![]),
            &Adapters::default(),
            |pid| {
                assert_eq!(pid, 52);
                None
            },
        )
        .unwrap();
        assert!(entries.is_empty());
        let rows = vec![row; MAX_ROWS + 1];
        let entries = observations(
            Ok(rows),
            Ok(vec![]),
            Ok(vec![]),
            Ok(vec![]),
            &Adapters::default(),
            |_| Some(r"C:\Demo\app.exe".into()),
        )
        .unwrap();
        assert_eq!(entries.len(), MAX_ROWS);
    }

    #[test]
    fn udp_reports_only_bindings_and_shares_tcp_owner_filtering() {
        let mut map = Adapters::default();
        map.insert(IpAddr::from([192, 0, 2, 1]), "cisco");
        let bound = udp();
        let wildcard = MIB_UDPROW_OWNER_PID {
            dwLocalAddr: 0,
            ..bound
        };
        let ipv6 = MIB_UDP6ROW_OWNER_PID {
            dwOwningPid: bound.dwOwningPid,
            ucLocalAddr: Ipv6Addr::LOCALHOST.octets(),
            dwLocalPort: 0xaa000000 | u32::from(5353u16.to_be()),
            ..Default::default()
        };
        let mut queries = Vec::new();
        let entries = observations(
            Ok(vec![sample()]),
            Ok(vec![]),
            Ok(vec![
                MIB_UDPROW_OWNER_PID {
                    dwOwningPid: 0,
                    ..bound
                },
                MIB_UDPROW_OWNER_PID {
                    dwOwningPid: 53,
                    dwLocalPort: 0xbeef0000,
                    ..bound
                },
                MIB_UDPROW_OWNER_PID {
                    dwOwningPid: 52,
                    ..bound
                },
                bound,
                wildcard,
            ]),
            Ok(vec![
                MIB_UDP6ROW_OWNER_PID {
                    dwOwningPid: 52,
                    ..ipv6
                },
                ipv6,
            ]),
            &map,
            |pid| {
                queries.push(pid);
                (pid == 51).then(|| r"C:\Demo\app.exe".into())
            },
        )
        .unwrap();
        assert_eq!(queries, [51, 52]);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].protocol, "tcp");
        assert_eq!(
            serde_json::to_value(&entries[1]).unwrap(),
            serde_json::json!({
                "pid": 51, "path": r"C:\Demo\app.exe", "local": "192.0.2.1",
                "localPort": 50000, "remote": "", "remotePort": 0,
                "protocol": "udp", "state": "bound", "network": "cisco"
            })
        );
        assert_eq!(entries[2].local, "::1");
        assert_eq!(entries[2].local_port, 5353);
        assert_eq!(entries[2].network, "loopback");
        assert_eq!(entries[3].local, "0.0.0.0");
        assert_eq!(entries[3].network, "unknown");
        for entry in &entries[1..] {
            assert_eq!(entry.protocol, "udp");
            assert!(entry.remote.is_empty());
            assert_eq!(entry.remote_port, 0);
            assert_eq!(entry.state, "bound");
        }
    }

    #[test]
    fn individual_table_failures_preserve_other_protocols() {
        use std::io::{Error, ErrorKind};
        let failed = || Error::from(ErrorKind::PermissionDenied);
        let adapters = Adapters::default();
        let owner = |_| Some(r"C:\Demo\app.exe".into());
        for (tcp, udp, protocol) in [
            (Ok(vec![sample()]), Err(failed()), "tcp"),
            (Err(failed()), Ok(vec![udp()]), "udp"),
        ] {
            let entries =
                observations(tcp, Err(failed()), udp, Err(failed()), &adapters, owner).unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].protocol, protocol);
        }
        assert_eq!(
            observations(
                Err(failed()),
                Err(failed()),
                Err(failed()),
                Err(failed()),
                &adapters,
                owner
            )
            .unwrap_err(),
            ERROR,
        );
        assert!(
            observations(
                Err(failed()),
                Err(failed()),
                Err(Error::from_raw_os_error(ERROR_NO_DATA as i32)),
                Err(failed()),
                &adapters,
                owner
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn busy_tcp_and_hidden_owners_cannot_starve_udp_at_either_limit() {
        for (size, limit) in [(16, MAX_ROWS), (4096, 512)] {
            let mut rows = vec![
                MIB_UDPROW_OWNER_PID {
                    dwOwningPid: 52,
                    ..udp()
                };
                MAX_ROWS
            ];
            rows.push(udp());
            let entries = observations(
                Ok(vec![sample(); MAX_ROWS]),
                Ok(vec![]),
                Ok(rows),
                Ok(vec![]),
                &Adapters::default(),
                |pid| (pid == 51).then(|| "a".repeat(size)),
            )
            .unwrap();
            assert_eq!(entries.len(), limit);
            assert_eq!(entries[0].protocol, "tcp");
            assert_eq!(entries[1].protocol, "udp");
        }
    }
}
