use std::ffi::OsString;
use std::io;
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    MIB_TCP_STATE_SYN_SENT, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use wirepilot::{
    Listener,
    windows::{matches_profile, tcp_rows, tcp6_rows, udp_rows, udp6_rows},
};

use super::rules::Protocol;

fn unique_pid(candidates: impl Iterator<Item = u32>) -> io::Result<u32> {
    let mut pid = None;
    for candidate in candidates {
        if candidate == 0 || pid.is_some_and(|id| id != candidate) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        pid = Some(candidate);
    }
    pid.ok_or_else(|| io::ErrorKind::NotFound.into())
}

fn port(value: u32) -> u16 {
    u16::from_be(value as u16)
}

// The guard holds the outbound SYN. A listener, stale flow, or another
// connection sharing the local port cannot identify it.
fn tcp4_owner(
    rows: &[MIB_TCPROW_OWNER_PID],
    local: SocketAddrV4,
    remote: SocketAddrV4,
) -> io::Result<u32> {
    unique_pid(rows.iter().filter_map(|row| {
        (row.dwState == MIB_TCP_STATE_SYN_SENT as u32
            && row.dwLocalAddr.to_ne_bytes() == local.ip().octets()
            && row.dwRemoteAddr.to_ne_bytes() == remote.ip().octets()
            && port(row.dwLocalPort) == local.port()
            && port(row.dwRemotePort) == remote.port())
        .then_some(row.dwOwningPid)
    }))
}

// Never block an unrelated program just because it connects to a reused
// loopback port. Check listener and sender against the same table.
fn allow_loopback(
    rows: &[MIB_TCPROW_OWNER_PID],
    src: SocketAddrV4,
    dst: SocketAddrV4,
    worker: u32,
    profile: &Listener,
) -> io::Result<bool> {
    Ok(matches_profile(rows, profile) || tcp4_owner(rows, src, dst)? != worker)
}

pub(super) fn check_relay(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    worker: u32,
    profile: &Listener,
) -> io::Result<bool> {
    allow_loopback(
        &tcp_rows(TCP_TABLE_OWNER_PID_ALL)?,
        src,
        dst,
        worker,
        profile,
    )
}

fn tcp6_owner(
    rows: &[MIB_TCP6ROW_OWNER_PID],
    local: SocketAddrV6,
    remote: SocketAddrV6,
) -> io::Result<u32> {
    unique_pid(rows.iter().filter_map(|row| {
        (row.dwState == MIB_TCP_STATE_SYN_SENT as u32
            && row.ucLocalAddr == local.ip().octets()
            && row.ucRemoteAddr == remote.ip().octets()
            && u32::from_be(row.dwLocalScopeId) == local.scope_id()
            && u32::from_be(row.dwRemoteScopeId) == remote.scope_id()
            && port(row.dwLocalPort) == local.port()
            && port(row.dwRemotePort) == remote.port())
        .then_some(row.dwOwningPid)
    }))
}

// UDP tables expose only the bound endpoint. An ANY binding can send from
// this address too, so count it even if an exact binding is present.
fn udp4_owner(rows: &[MIB_UDPROW_OWNER_PID], local: SocketAddrV4) -> io::Result<u32> {
    unique_pid(rows.iter().filter_map(|row| {
        (port(row.dwLocalPort) == local.port()
            && (row.dwLocalAddr == 0 || row.dwLocalAddr.to_ne_bytes() == local.ip().octets()))
        .then_some(row.dwOwningPid)
    }))
}

fn udp6_owner(rows: &[MIB_UDP6ROW_OWNER_PID], local: SocketAddrV6) -> io::Result<u32> {
    unique_pid(rows.iter().filter_map(|row| {
        (port(row.dwLocalPort) == local.port()
            && (row.ucLocalAddr == [0; 16] || row.ucLocalAddr == local.ip().octets())
            && u32::from_be(row.dwLocalScopeId) == local.scope_id())
        .then_some(row.dwOwningPid)
    }))
}

pub(super) fn image(
    local: SocketAddr,
    remote: SocketAddr,
    protocol: Protocol,
) -> io::Result<PathBuf> {
    let pid = match (protocol, local, remote) {
        (Protocol::Tcp, SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            tcp4_owner(&tcp_rows(TCP_TABLE_OWNER_PID_ALL)?, src, dst)?
        }
        (Protocol::Tcp, SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            tcp6_owner(&tcp6_rows()?, src, dst)?
        }
        (Protocol::Udp, SocketAddr::V4(src), SocketAddr::V4(_)) => udp4_owner(&udp_rows()?, src)?,
        (Protocol::Udp, SocketAddr::V6(src), SocketAddr::V6(_)) => udp6_owner(&udp6_rows()?, src)?,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    // SAFETY: scalar PID from this snapshot, non-inheritable query-only handle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call returned a new handle owned by this scope.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut buffer = [0u16; 32768];
    let mut length = buffer.len() as u32;
    // SAFETY: the handle stays open, length counts UTF-16 units. Flag zero
    // requests a Win32 path. On success length excludes the NUL terminator.
    let ok = unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, buffer.as_mut_ptr(), &mut length)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let length = length as usize;
    if length >= buffer.len() || buffer[..length].contains(&0) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let path = PathBuf::from(OsString::from_wide(&buffer[..length]));
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const LOCAL: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 0x1234);
    const REMOTE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 20), 0x5678);
    const LOCAL6: SocketAddrV6 = SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0x50, 0, 0, 0, 0, 0x10),
        0x1234,
        0,
        0,
    );
    const REMOTE6: SocketAddrV6 = SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0x50, 0, 0, 0, 0, 0x20),
        0x5678,
        0,
        0,
    );

    fn sample() -> MIB_TCPROW_OWNER_PID {
        MIB_TCPROW_OWNER_PID {
            dwState: MIB_TCP_STATE_SYN_SENT as u32,
            dwLocalAddr: 0x0a0200c0,
            dwRemoteAddr: 0x140200c0,
            // Only the low WORD of each port matters, in network byte order.
            dwLocalPort: 0xffff3412,
            dwRemotePort: 0xaaaa7856,
            dwOwningPid: 91,
        }
    }

    #[test]
    fn requires_both_endpoints_in_the_outbound_direction() {
        let row = sample();
        assert_eq!(tcp4_owner(&[row], LOCAL, REMOTE).unwrap(), 91);
        assert!(tcp4_owner(&[row], REMOTE, LOCAL).is_err());
        for mut other in [
            MIB_TCPROW_OWNER_PID { dwState: 5, ..row },
            MIB_TCPROW_OWNER_PID {
                dwLocalAddr: 0,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwRemoteAddr: 0,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwLocalPort: 0x1234,
                ..row
            },
            MIB_TCPROW_OWNER_PID {
                dwRemotePort: 0x5678,
                ..row
            },
        ] {
            other.dwOwningPid = 92;
            assert_eq!(
                tcp4_owner(&[other], LOCAL, REMOTE).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(tcp4_owner(&[other, row], LOCAL, REMOTE).unwrap(), 91);
        }
    }

    #[test]
    fn reject_relay_to_a_reused_port_but_allow_other_clients() {
        let src = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0x1234);
        let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0x5678);
        let sender = MIB_TCPROW_OWNER_PID {
            dwLocalAddr: 0x0100007f,
            dwRemoteAddr: 0x0100007f,
            ..sample()
        };
        let mut listener = MIB_TCPROW_OWNER_PID {
            dwState: 2,
            dwOwningPid: 92,
            dwLocalAddr: 0x0100007f,
            dwLocalPort: sender.dwRemotePort,
            ..Default::default()
        };
        let profile = Listener {
            port: dst.port(),
            pid: 92,
        };
        assert!(allow_loopback(&[sender, listener], src, dst, 91, &profile).unwrap());
        listener.dwOwningPid = 93;
        assert!(!allow_loopback(&[sender, listener], src, dst, 91, &profile).unwrap());
        assert!(allow_loopback(&[sender, listener], src, dst, 94, &profile).unwrap());
        assert!(!allow_loopback(&[sender], src, dst, 91, &profile).unwrap());
        assert!(allow_loopback(&[listener], src, dst, 91, &profile).is_err());
    }

    #[test]
    fn rejects_missing_or_ambiguous_pid() {
        let row = sample();
        assert!(tcp4_owner(&[], LOCAL, REMOTE).is_err());
        assert_eq!(tcp4_owner(&[row, row], LOCAL, REMOTE).unwrap(), 91);
        for pid in [0, 92] {
            let other = MIB_TCPROW_OWNER_PID {
                dwOwningPid: pid,
                ..row
            };
            assert_eq!(
                tcp4_owner(&[row, other], LOCAL, REMOTE).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn tcp6_matches_only_the_exact_outbound_syn() {
        let row = MIB_TCP6ROW_OWNER_PID {
            dwState: MIB_TCP_STATE_SYN_SENT as u32,
            ucLocalAddr: LOCAL6.ip().octets(),
            ucRemoteAddr: REMOTE6.ip().octets(),
            dwLocalPort: 0xffff3412,
            dwRemotePort: 0xaaaa7856,
            dwOwningPid: 91,
            ..Default::default()
        };
        assert_eq!(tcp6_owner(&[row], LOCAL6, REMOTE6).unwrap(), 91);
        assert!(tcp6_owner(&[row], REMOTE6, LOCAL6).is_err());
        let mut other = row;
        other.dwOwningPid = 92;
        assert!(tcp6_owner(&[row, other], LOCAL6, REMOTE6).is_err());
        other.dwState = 5;
        assert_eq!(tcp6_owner(&[other, row], LOCAL6, REMOTE6).unwrap(), 91);
        other = row;
        other.dwRemotePort = 0x5678;
        assert!(tcp6_owner(&[other], LOCAL6, REMOTE6).is_err());
        other = row;
        other.dwLocalScopeId = 1;
        assert!(tcp6_owner(&[other], LOCAL6, REMOTE6).is_err());
    }

    #[test]
    fn udp4_counts_all_exact_and_wildcard_owners() {
        let row = MIB_UDPROW_OWNER_PID {
            dwLocalAddr: sample().dwLocalAddr,
            dwLocalPort: sample().dwLocalPort,
            dwOwningPid: 91,
        };
        let mut other = MIB_UDPROW_OWNER_PID {
            dwLocalAddr: 0,
            dwOwningPid: 92,
            ..row
        };
        assert_eq!(udp4_owner(&[other], LOCAL).unwrap(), 92);
        assert!(udp4_owner(&[row, other], LOCAL).is_err());
        other.dwLocalPort = 0x1234;
        assert_eq!(udp4_owner(&[other, row], LOCAL).unwrap(), 91);
        other = row;
        other.dwLocalAddr = sample().dwRemoteAddr;
        assert!(udp4_owner(&[other], LOCAL).is_err());
    }

    #[test]
    fn udp6_counts_all_exact_and_wildcard_owners() {
        let row = MIB_UDP6ROW_OWNER_PID {
            ucLocalAddr: LOCAL6.ip().octets(),
            dwLocalPort: sample().dwLocalPort,
            dwOwningPid: 91,
            ..Default::default()
        };
        let mut other = MIB_UDP6ROW_OWNER_PID {
            ucLocalAddr: [0; 16],
            dwOwningPid: 92,
            ..row
        };
        assert_eq!(udp6_owner(&[other], LOCAL6).unwrap(), 92);
        assert!(udp6_owner(&[other, row], LOCAL6).is_err());
        other.dwLocalPort = 0x1234;
        assert_eq!(udp6_owner(&[row, other], LOCAL6).unwrap(), 91);
        other = row;
        other.ucLocalAddr = REMOTE6.ip().octets();
        assert!(udp6_owner(&[other], LOCAL6).is_err());
    }
}
