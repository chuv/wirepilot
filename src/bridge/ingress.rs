//! ProxyBridge's relay listens on wildcard addresses. Reject unsolicited
//! inbound connections before the relay starts, independently in the
//! controller and worker. Packets redirected by ProxyBridge at priority
//! 123 continue below that priority and never cross either barrier.
use super::rules::{DESKTOP, Result};
use std::{
    collections::{BTreeMap, VecDeque},
    ffi::c_char,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    process::Child,
    sync::OnceLock,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NO_DATA, ERROR_NOT_SUPPORTED, FILETIME,
        HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    NetworkManagement::IpHelper::{
        MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING,
        MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
        MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN,
        MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
        TCP_TABLE_OWNER_PID_ALL,
    },
    System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
    System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        WaitForSingleObject,
    },
};
use windows_sys::core::w;
use wirepilot::windows::{tcp_rows, tcp6_rows, udp_rows, udp6_rows};

fn rows<T>(result: std::io::Result<Vec<T>>, ipv6: bool) -> Result<Vec<T>> {
    match result {
        Ok(v) => Ok(v),
        Err(e) => match e.raw_os_error().map(|n| n as u32) {
            Some(ERROR_NO_DATA) => Ok(vec![]),
            Some(ERROR_NOT_SUPPORTED) if ipv6 => Ok(vec![]),
            _ => Err("relay_check_failed"),
        },
    }
}

const RETIRED_LIMIT: usize = 32;
static RETIRED: OnceLock<Vec<(u32, u64)>> = OnceLock::new();

fn created(process: &OwnedHandle) -> Option<u64> {
    let mut birth = FILETIME::default();
    // SAFETY: the handle stays open and all four outputs are valid FILETIMEs.
    let ok = unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut birth,
            &mut FILETIME::default(),
            &mut FILETIME::default(),
            &mut FILETIME::default(),
        )
    };
    let value = (u64::from(birth.dwHighDateTime) << 32) | u64::from(birth.dwLowDateTime);
    (ok != 0 && value > 0).then_some(value)
}

// Keep a bounded set of process objects for confirmed exits. A fresh worker
// must be able to independently verify the identity and signaled state.
// No address, source port, rule text or user-controlled command is passed.
#[derive(Default)]
pub(super) struct Retired(VecDeque<(u32, u64, OwnedHandle)>);

impl Retired {
    pub fn remember(&mut self, child: &Child) {
        if !DESKTOP {
            return;
        }
        let Ok(handle) = child.as_handle().try_clone_to_owned() else {
            return;
        };
        // SAFETY: zero-time query on our own still-open child handle.
        if unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } != WAIT_OBJECT_0 {
            return;
        }
        let Some(birth) = created(&handle) else {
            return;
        };
        if self.0.len() == RETIRED_LIMIT {
            self.0.pop_front();
        }
        self.0.push_back((child.id(), birth, handle));
    }

    pub fn context(&self) -> Vec<(u32, u64)> {
        self.0
            .iter()
            .map(|(pid, birth, _)| (*pid, *birth))
            .collect()
    }
}

// A single private frame from the controller precedes worker requests.
// Neither the public API nor inherited environment variables can populate
// this list. Each identity still requires an independent OS check at use.
fn read_context(input: &mut impl std::io::BufRead) -> Result<Vec<(u32, u64)>> {
    const FAILED: &str = "worker_pipe";
    let tokens = wirepilot::read_request::<Vec<(u32, u64)>>(input, 2048)
        .map_err(|_| FAILED)?
        .ok_or(FAILED)?
        .map_err(|_| FAILED)?;
    if tokens.len() > RETIRED_LIMIT || tokens.iter().any(|&(pid, birth)| pid == 0 || birth == 0) {
        return Err(FAILED);
    }
    Ok(tokens)
}

pub(super) fn worker_context(input: &mut impl std::io::BufRead) -> Result<()> {
    RETIRED.set(read_context(input)?).map_err(|_| "worker_pipe")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Live,
    Retired,
    Dead,
    Denied,
    Unknown,
}

fn classify(pid: u32, birth: Option<u64>, known: &[(u32, u64)]) -> Owner {
    if pid != 0 && birth.is_some_and(|t| t != 0 && known.contains(&(pid, t))) {
        Owner::Retired
    } else {
        Owner::Dead
    }
}

fn owner(pid: u32, known: &[(u32, u64)]) -> Owner {
    if pid == 0 {
        return Owner::Unknown;
    }
    // SAFETY: this is a read-only query on the exact PID reported by TCP.
    // A denied or failed wait is not evidence that the process exited.
    unsafe {
        let raw = OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if raw.is_null() {
            return match std::io::Error::last_os_error()
                .raw_os_error()
                .map(|n| n as u32)
            {
                Some(ERROR_INVALID_PARAMETER) => Owner::Dead,
                Some(ERROR_ACCESS_DENIED) => Owner::Denied,
                _ => Owner::Unknown,
            };
        }
        let process = OwnedHandle::from_raw_handle(raw);
        match WaitForSingleObject(process.as_raw_handle(), 0) {
            WAIT_OBJECT_0 => classify(pid, created(&process), known),
            WAIT_TIMEOUT => Owner::Live,
            _ => Owner::Unknown,
        }
    }
}

#[derive(Default)]
pub(super) struct Sockets {
    tcp4: bool,
    tcp6: bool,
    udp4: bool,
    udp6: bool,
}

impl Sockets {
    pub fn ready(&self, tcp6: bool, udp4: bool, udp6: bool) -> Result<()> {
        if !self.tcp4 || (tcp6 && !self.tcp6) {
            return Err("relay_tcp_not_ready");
        }
        if (udp4 && !self.udp4) || (udp6 && !self.udp6) {
            return Err("relay_udp_not_ready");
        }
        Ok(())
    }
}

struct Inspect<F> {
    expected: Option<u32>,
    owner: F,
    sockets: Sockets,
}

impl<F: FnMut(u32) -> Owner> Inspect<F> {
    fn tcp(
        &mut self,
        ipv6: bool,
        wildcard: bool,
        raw_port: u32,
        state: u32,
        pid: u32,
    ) -> Result<()> {
        if u16::from_be(raw_port as u16) != 34010 {
            return Ok(());
        }
        let ours = pid != 0 && self.expected == Some(pid);
        match state as i32 {
            MIB_TCP_STATE_CLOSED | MIB_TCP_STATE_TIME_WAIT => {}
            MIB_TCP_STATE_LISTEN => {
                if !ours {
                    return Err("relay_tcp_busy");
                }
                if wildcard {
                    if ipv6 {
                        self.sockets.tcp6 = true
                    } else {
                        self.sockets.tcp4 = true
                    }
                }
            }
            _ if ours => {}
            state => {
                let closing = matches!(
                    state,
                    MIB_TCP_STATE_FIN_WAIT1
                        | MIB_TCP_STATE_FIN_WAIT2
                        | MIB_TCP_STATE_CLOSING
                        | MIB_TCP_STATE_LAST_ACK
                        | MIB_TCP_STATE_DELETE_TCB
                        | MIB_TCP_STATE_CLOSE_WAIT
                );
                if pid == 0 {
                    return if closing {
                        Ok(())
                    } else {
                        Err("relay_tcp_unknown")
                    };
                }
                // SO_REUSEADDR permits the new relay while an old TCB drains.
                // For an apparently open connection, a missing process alone
                // is insufficient: require an exact verified retired instance.
                match (self.owner)(pid) {
                    Owner::Live => return Err("relay_tcp_active"),
                    Owner::Denied => return Err("relay_tcp_denied"),
                    Owner::Unknown => return Err("relay_tcp_unknown"),
                    Owner::Retired
                        if matches!(
                            state,
                            MIB_TCP_STATE_ESTAB | MIB_TCP_STATE_SYN_SENT | MIB_TCP_STATE_SYN_RCVD
                        ) => {}
                    Owner::Retired | Owner::Dead if closing => {}
                    Owner::Retired | Owner::Dead => return Err("relay_tcp_dead"),
                }
            }
        }
        Ok(())
    }

    fn udp(&mut self, ipv6: bool, wildcard: bool, raw_port: u32, pid: u32) -> Result<()> {
        if u16::from_be(raw_port as u16) != 34011 {
            return Ok(());
        }
        if pid == 0 || self.expected != Some(pid) {
            return Err("relay_udp_busy");
        }
        if wildcard {
            if ipv6 {
                self.sockets.udp6 = true
            } else {
                self.sockets.udp4 = true
            }
        }
        Ok(())
    }
}

pub(super) fn inspect(expected: Option<u32>) -> Result<Sockets> {
    // Read each table once per snapshot. Never cache an exit across snapshots.
    let mut owners = BTreeMap::new();
    let retired = RETIRED.get().map(Vec::as_slice).unwrap_or_default();
    let mut check = Inspect {
        expected,
        owner: |pid| *owners.entry(pid).or_insert_with(|| owner(pid, retired)),
        sockets: Sockets::default(),
    };
    for r in rows(tcp_rows(TCP_TABLE_OWNER_PID_ALL), false)? {
        check.tcp(
            false,
            r.dwLocalAddr == 0,
            r.dwLocalPort,
            r.dwState,
            r.dwOwningPid,
        )?;
    }
    for r in rows(tcp6_rows(), true)? {
        check.tcp(
            true,
            r.ucLocalAddr == [0; 16] && r.dwLocalScopeId == 0,
            r.dwLocalPort,
            r.dwState,
            r.dwOwningPid,
        )?;
    }
    for r in rows(udp_rows(), false)? {
        check.udp(false, r.dwLocalAddr == 0, r.dwLocalPort, r.dwOwningPid)?;
    }
    for r in rows(udp6_rows(), true)? {
        check.udp(
            true,
            r.ucLocalAddr == [0; 16] && r.dwLocalScopeId == 0,
            r.dwLocalPort,
            r.dwOwningPid,
        )?;
    }
    Ok(check.sockets)
}

// Wait only for kernel cleanup / a fresh snapshot. Never proceed past a
// conflicting binding, and never close or modify a socket owned by others.
fn retry_snapshot(
    mut inspect: impl FnMut() -> Result<()>,
    delays: &[u64],
    mut wait: impl FnMut(Duration),
    retry: fn(&str) -> bool,
) -> Result<()> {
    let mut result = inspect();
    for &delay in delays {
        if !result.is_err_and(retry) {
            break;
        }
        wait(Duration::from_millis(delay));
        result = inspect();
    }
    result
}

pub(super) fn wait_ready(inspect: impl FnMut() -> Result<()>, starting: bool) -> Result<()> {
    let delays: &[u64] = if starting { &[20; 49] } else { &[8, 16] };
    // Once native packet processing is live, a conflicting owner is a
    // hard failure. Only transient table churn and missing sockets may wait.
    retry_snapshot(inspect, delays, std::thread::sleep, |code| {
        matches!(
            code,
            "relay_check_failed"
                | "relay_tcp_not_ready"
                | "relay_udp_not_ready"
                | "relay_unavailable"
        )
    })
}

pub(super) fn vacant() -> Result<()> {
    if DESKTOP {
        retry_snapshot(
            || inspect(None).map(drop),
            &[10, 20, 40, 80, 120, 160, 200],
            std::thread::sleep,
            |_| true,
        )?;
    }
    Ok(())
}

type Open = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> HANDLE;
type Close = unsafe extern "C" fn(HANDLE) -> i32;

pub(super) struct Barrier {
    handle: usize,
    close: Close,
}

impl Barrier {
    // Requires an already pinned WinDivert.dll loaded by native.rs.
    pub fn install(worker: bool) -> Result<Option<Self>> {
        if !DESKTOP {
            return Ok(None);
        }
        const DROP: u64 = 0x0002;
        let filter=c"inbound and !loopback and ((tcp and tcp.DstPort == 34010) or (udp and udp.DstPort == 34011))";
        // SAFETY: identical pinned WinDivert 2.2 x64 ABI to guard.rs. The
        // module stays loaded for the entire process lifetime. DROP requires
        // no thread, receives no data and rejects both address families.
        unsafe {
            let module = GetModuleHandleW(w!("WinDivert.dll"));
            if module.is_null() {
                return Err("ingress_unavailable");
            }
            let open = GetProcAddress(module, c"WinDivertOpen".as_ptr().cast())
                .ok_or("ingress_unavailable")?;
            let close = GetProcAddress(module, c"WinDivertClose".as_ptr().cast())
                .ok_or("ingress_unavailable")?;
            let open = std::mem::transmute::<unsafe extern "system" fn() -> isize, Open>(open);
            let close = std::mem::transmute::<unsafe extern "system" fn() -> isize, Close>(close);
            let handle = open(filter.as_ptr(), 0, if worker { 300 } else { 301 }, DROP);
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err("ingress_unavailable");
            }
            Ok(Some(Self {
                handle: handle as usize,
                close,
            }))
        }
    }
}

impl Drop for Barrier {
    fn drop(&mut self) {
        // SAFETY: this object exclusively owns the filter handle.
        unsafe {
            (self.close)(self.handle as HANDLE);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn port(n: u16) -> u32 {
        0xffff0000 | u32::from(n.to_be())
    }
    fn snapshot(expected: Option<u32>) -> Inspect<impl FnMut(u32) -> Owner> {
        Inspect {
            expected,
            owner: |pid| match pid {
                47 => Owner::Dead,
                49 => Owner::Retired,
                50 => Owner::Denied,
                51 => Owner::Unknown,
                _ => Owner::Live,
            },
            sockets: Sockets::default(),
        }
    }

    #[test]
    fn stale_connections_from_an_exited_relay_do_not_hold_either_address_family() {
        let mut check = snapshot(None);
        for ipv6 in [false, true] {
            for state in [
                MIB_TCP_STATE_FIN_WAIT1,
                MIB_TCP_STATE_FIN_WAIT2,
                MIB_TCP_STATE_CLOSING,
                MIB_TCP_STATE_LAST_ACK,
                MIB_TCP_STATE_CLOSE_WAIT,
                MIB_TCP_STATE_DELETE_TCB,
            ] {
                for pid in [0, 47] {
                    assert_eq!(
                        check.tcp(ipv6, false, port(34010), state as u32, pid),
                        Ok(())
                    );
                }
                assert_eq!(
                    check.tcp(ipv6, false, port(34010), state as u32, 48),
                    Err("relay_tcp_active")
                );
            }
            for state in [MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_TIME_WAIT] {
                assert_eq!(
                    check.tcp(ipv6, false, port(34010), state as u32, 48),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn a_conflicting_listener_active_connection_or_udp_socket_is_never_skipped() {
        for expected in [None, Some(95)] {
            let mut check = snapshot(expected);
            for ipv6 in [false, true] {
                for wildcard in [false, true] {
                    for pid in [0, 47, 48, 49, 50, 51] {
                        assert_eq!(
                            check.tcp(
                                ipv6,
                                wildcard,
                                port(34010),
                                MIB_TCP_STATE_LISTEN as u32,
                                pid
                            ),
                            Err("relay_tcp_busy")
                        );
                        for state in [
                            MIB_TCP_STATE_ESTAB,
                            MIB_TCP_STATE_SYN_SENT,
                            MIB_TCP_STATE_SYN_RCVD,
                        ] {
                            let expected = match pid {
                                47 => Err("relay_tcp_dead"),
                                48 => Err("relay_tcp_active"),
                                49 => Ok(()),
                                50 => Err("relay_tcp_denied"),
                                _ => Err("relay_tcp_unknown"),
                            };
                            assert_eq!(
                                check.tcp(ipv6, wildcard, port(34010), state as u32, pid),
                                expected
                            );
                        }
                        assert_eq!(
                            check.udp(ipv6, wildcard, port(34011), pid),
                            Err("relay_udp_busy")
                        );
                        assert!(
                            check
                                .tcp(
                                    ipv6,
                                    wildcard,
                                    port(34011),
                                    MIB_TCP_STATE_LISTEN as u32,
                                    pid
                                )
                                .is_ok()
                        );
                        assert!(check.udp(ipv6, wildcard, port(34010), pid).is_ok());
                    }
                }
            }
        }
    }

    #[test]
    fn only_a_matching_creation_time_of_a_confirmed_exit_can_be_retired() {
        let prior = [(47, 200), (49, 300)];
        assert_eq!(classify(47, Some(200), &prior), Owner::Retired);
        assert_eq!(classify(47, Some(300), &prior), Owner::Dead);
        assert_eq!(classify(47, None, &prior), Owner::Dead);
        assert_eq!(classify(0, Some(200), &prior), Owner::Dead);
        assert_eq!(classify(47, Some(200), &[]), Owner::Dead);
        let mut bytes = Vec::new();
        wirepilot::send_reply(&mut bytes, &prior).unwrap();
        assert_eq!(read_context(&mut bytes.as_slice()).unwrap(), prior);
        for invalid in [
            b"[[0,5]]".as_slice(),
            b"[[5,0]]",
            br#"{"op":"status"}"#,
            b"",
        ] {
            assert!(read_context(&mut &invalid[..]).is_err());
        }
        let bytes = serde_json::to_vec(&vec![(1, 1); RETIRED_LIMIT + 1]).unwrap();
        assert!(read_context(&mut bytes.as_slice()).is_err());
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn terminated_test_harness_can_be_verified_after_dropping_the_original_handle() {
        use std::{
            os::windows::process::CommandExt,
            process::{Command, Stdio},
        };
        // A child copy of the Rust test harness in list-only mode. No
        // bridge entry point, packet drivers, sockets or OS network reads.
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--list", "--exact", "no_test_selected"])
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        assert!(child.wait().unwrap().success());
        let mut retired = Retired::default();
        retired.remember(&child);
        drop(child);
        let context = retired.context();
        assert_eq!(context.len(), 1);
        assert_eq!(owner(child_pid, &context), Owner::Retired);
        assert_eq!(owner(child_pid, &[]), Owner::Dead);
        assert_eq!(owner(std::process::id(), &context), Owner::Live);
        assert_eq!(owner(0, &context), Owner::Unknown);
    }

    #[test]
    fn only_required_wildcards_owned_by_the_new_worker_confirm_readiness() {
        let mut check = snapshot(Some(95));
        for _ in 0..4096 {
            check
                .tcp(
                    false,
                    false,
                    port(34010),
                    MIB_TCP_STATE_FIN_WAIT2 as u32,
                    47,
                )
                .unwrap();
        }
        let listen = MIB_TCP_STATE_LISTEN as u32;
        check.tcp(false, false, port(34010), listen, 95).unwrap();
        assert_eq!(
            check.sockets.ready(false, false, false),
            Err("relay_tcp_not_ready")
        );
        check.tcp(false, true, port(34010), listen, 95).unwrap();
        assert!(check.sockets.ready(false, false, false).is_ok());
        assert_eq!(
            check.sockets.ready(true, false, false),
            Err("relay_tcp_not_ready")
        );
        check.tcp(true, true, port(34010), listen, 95).unwrap();
        check
            .tcp(false, false, port(34010), MIB_TCP_STATE_ESTAB as u32, 95)
            .unwrap();
        check.udp(false, false, port(34011), 95).unwrap();
        assert_eq!(
            check.sockets.ready(true, true, false),
            Err("relay_udp_not_ready")
        );
        check.udp(false, true, port(34011), 95).unwrap();
        assert_eq!(
            check.sockets.ready(true, true, true),
            Err("relay_udp_not_ready")
        );
        check.udp(true, true, port(34011), 95).unwrap();
        assert!(check.sockets.ready(true, true, true).is_ok());
        assert_eq!(
            check.tcp(true, true, port(34010), listen, 96),
            Err("relay_tcp_busy")
        );
        assert_eq!(
            check.udp(false, true, port(34011), 96),
            Err("relay_udp_busy")
        );
    }

    #[test]
    fn cleanup_retries_are_bounded_and_running_relay_conflicts_fail_immediately() {
        let mut attempts = 0;
        let mut elapsed = Duration::ZERO;
        retry_snapshot(
            || {
                attempts += 1;
                match attempts {
                    1 => Err("relay_tcp_busy"),
                    2 => Err("relay_tcp_active"),
                    3 => Err("relay_udp_busy"),
                    4 => Err("relay_check_failed"),
                    _ => Ok(()),
                }
            },
            &[10, 20, 40, 80, 120],
            |t| elapsed += t,
            |_| true,
        )
        .unwrap();
        assert_eq!(attempts, 5);
        assert_eq!(elapsed, Duration::from_millis(150));
        let mut attempts = 0;
        assert_eq!(
            retry_snapshot(
                || {
                    attempts += 1;
                    Err("relay_udp_busy")
                },
                &[1, 2],
                |_| {},
                |_| true
            ),
            Err("relay_udp_busy")
        );
        assert_eq!(attempts, 3);
        let mut attempts = 0;
        assert_eq!(
            wait_ready(
                || {
                    attempts += 1;
                    Err("relay_tcp_busy")
                },
                true
            ),
            Err("relay_tcp_busy")
        );
        assert_eq!(attempts, 1);
    }
}
