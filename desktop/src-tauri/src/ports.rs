//! Passive loopback port selection. Only starting the listener can confirm
//! availability: another process may bind after this snapshot, and Windows
//! can exclude ranges that have no corresponding TCP table entry.

#[cfg(not(any(windows, target_os = "macos")))]
pub fn choose(_: Vec<u16>, _: Option<u16>) -> crate::Result<u16> {
    Err("ports_unavailable")
}

#[cfg(target_os = "macos")]
pub fn choose(reserved: Vec<u16>, requested: Option<u16>) -> crate::Result<u16> {
    use std::net::{Ipv4Addr, TcpListener};
    let valid = |port: u16| port >= 1024 && !matches!(port, 34010 | 34011);
    let free = |p: &u16| {
        valid(*p) && !reserved.contains(p) && TcpListener::bind((Ipv4Addr::LOCALHOST, *p)).is_ok()
    };
    match requested {
        Some(p) if !valid(p) => Err("invalid_port"),
        Some(p) if free(&p) => Ok(p),
        Some(_) => Err("port_in_use"),
        None => {
            let start = if reserved.is_empty() { 2316 } else { 42000 };
            (start..=u16::MAX).find(free).ok_or("ports_unavailable")
        }
    }
}

#[cfg(windows)]
pub use windows::choose;

#[cfg(windows)]
mod windows {
    use crate::Result;
    use std::net::{IpAddr, Ipv4Addr};
    use windows_sys::Win32::Foundation::{ERROR_NO_DATA, ERROR_NOT_SUPPORTED};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use wirepilot::windows::{tcp_rows, tcp6_rows};

    // W = 23, P = 16. The UI uses the same base in the offline demo.
    const FIRST: u16 = 2316;
    const UNAVAILABLE: &str = "ports_unavailable";
    const IN_USE: &str = "port_in_use";

    fn valid(port: u16) -> bool {
        port >= 1024 && !matches!(port, 34010 | 34011)
    }

    fn table<T>(rows: std::io::Result<Vec<T>>, ipv6: bool) -> Result<Vec<T>> {
        match rows {
            Ok(rows) => Ok(rows),
            Err(error) => match error.raw_os_error().map(|n| n as u32) {
                Some(ERROR_NO_DATA) => Ok(Vec::new()),
                Some(ERROR_NOT_SUPPORTED) if ipv6 => Ok(Vec::new()),
                _ => Err(UNAVAILABLE),
            },
        }
    }

    pub fn choose(reserved: Vec<u16>, requested: Option<u16>) -> Result<u16> {
        if requested.is_some_and(|p| !valid(p)) {
            return Err("invalid_port");
        }
        if requested.is_some_and(|p| reserved.contains(&p)) {
            return Err(IN_USE);
        }
        let v4 = table(tcp_rows(TCP_TABLE_OWNER_PID_ALL), false)?;
        let v6 = table(tcp6_rows(), true)?;
        // The reserved list contains the user's stable public port when
        // starting a private engine. Keep adjacent ports free for edits.
        if requested.is_none() && !reserved.is_empty() {
            let mut private = reserved.clone();
            private.extend(FIRST..42000);
            return select(&private, None, &v4, &v6);
        }
        select(&reserved, requested, &v4, &v6)
    }

    fn select(
        reserved: &[u16],
        requested: Option<u16>,
        v4: &[MIB_TCPROW_OWNER_PID],
        v6: &[MIB_TCP6ROW_OWNER_PID],
    ) -> Result<u16> {
        let mut busy = vec![false; usize::from(u16::MAX) + 1];
        for &port in reserved {
            busy[usize::from(port)] = true;
        }
        // Avoid local client sockets as well as listeners. The TCP table does
        // not expose IPV6_V6ONLY, so treat an IPv6 wildcard as potentially dual-stack.
        let ipv4 = v4
            .iter()
            .map(|r| (IpAddr::from(r.dwLocalAddr.to_ne_bytes()), r.dwLocalPort));
        let ipv6 = v6
            .iter()
            .map(|r| (IpAddr::from(r.ucLocalAddr), r.dwLocalPort));
        for (addr, raw_port) in ipv4.chain(ipv6) {
            let ip = addr.to_canonical();
            if ip.is_unspecified() || ip == Ipv4Addr::LOCALHOST {
                // Windows stores a network-order port in the low WORD.
                busy[usize::from(u16::from_be(raw_port as u16))] = true;
            }
        }
        let free = |p: &u16| valid(*p) && !busy[usize::from(*p)];
        match requested {
            Some(port) if free(&port) => Ok(port),
            Some(_) => Err(IN_USE),
            None => (FIRST..=u16::MAX).find(free).ok_or(UNAVAILABLE),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Error;
        use std::net::Ipv6Addr;

        fn raw(port: u16) -> u32 {
            0xbeef_0000 | u32::from(port.to_be())
        }

        fn ipv4(ip: [u8; 4], port: u16) -> MIB_TCPROW_OWNER_PID {
            MIB_TCPROW_OWNER_PID {
                dwLocalAddr: u32::from_ne_bytes(ip),
                dwLocalPort: raw(port),
                ..Default::default()
            }
        }

        fn ipv6(ip: Ipv6Addr, port: u16) -> MIB_TCP6ROW_OWNER_PID {
            MIB_TCP6ROW_OWNER_PID {
                ucLocalAddr: ip.octets(),
                dwLocalPort: raw(port),
                ..Default::default()
            }
        }

        #[test]
        fn avoids_saved_and_occupied_endpoints_in_both_tables() {
            let v4 = [ipv4([127, 0, 0, 1], FIRST + 1), ipv4([0; 4], FIRST + 2)];
            let v6 = [
                ipv6(Ipv6Addr::UNSPECIFIED, FIRST + 3),
                ipv6(Ipv4Addr::LOCALHOST.to_ipv6_mapped(), FIRST + 4),
            ];
            assert_eq!(select(&[FIRST], None, &v4, &v6), Ok(FIRST + 5));
            for port in FIRST..=FIRST + 4 {
                assert_eq!(select(&[FIRST], Some(port), &v4, &v6), Err(IN_USE));
            }
        }

        #[test]
        fn other_specific_interfaces_do_not_claim_ipv4_loopback() {
            let v4 = [ipv4([192, 0, 2, 1], FIRST)];
            let v6 = [ipv6(Ipv6Addr::LOCALHOST, FIRST)];
            assert_eq!(select(&[], Some(FIRST), &v4, &v6), Ok(FIRST));
        }

        #[test]
        fn skips_privileged_and_bridge_ports() {
            for port in [0, 1023, 34010, 34011] {
                assert!(!valid(port));
            }
            assert!(valid(1024) && valid(u16::MAX));
            let reserved: Vec<u16> = (FIRST..34010).collect();
            assert_eq!(select(&reserved, None, &[], &[]), Ok(34012));
        }

        #[test]
        fn never_falls_below_the_starting_port_or_reuses_an_occupied_port() {
            let mut reserved: Vec<u16> = (FIRST..u16::MAX).collect();
            assert_eq!(select(&reserved, None, &[], &[]), Ok(u16::MAX));
            reserved.push(u16::MAX);
            assert_eq!(select(&reserved, None, &[], &[]), Err(UNAVAILABLE));
        }

        #[test]
        fn table_errors_do_not_look_like_a_free_port() {
            let check =
                |code: u32, ipv6| table::<u16>(Err(Error::from_raw_os_error(code as i32)), ipv6);
            assert_eq!(check(ERROR_NO_DATA, false), Ok(vec![]));
            assert_eq!(check(ERROR_NOT_SUPPORTED, true), Ok(vec![]));
            assert_eq!(check(ERROR_NOT_SUPPORTED, false), Err(UNAVAILABLE));
            assert_eq!(check(5, true), Err(UNAVAILABLE));
        }
    }
}
