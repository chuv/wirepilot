use std::io;
use std::mem::{align_of, offset_of, size_of, size_of_val};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{from_ref, null};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_LISTEN, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    TCP_TABLE_CLASS, TCP_TABLE_OWNER_PID_ALL, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// Reserved names identify possible conflicts. Only a pinned LUID can
/// authorize route exclusions for a session.
pub fn work_vpn_alias(alias: &str) -> bool {
    let lower = alias.to_ascii_lowercase();
    lower == "wirepilot-vpn"
        || lower
            .strip_prefix("wirepilot-vpn-")
            .is_some_and(|id| id.len() == 16 && id.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// Compare the controller's snapshot with the new guard before it can
/// redirect anything. Do not send corporate addresses over the launch IPC.
pub fn work_vpn_digest(routes: &std::collections::BTreeSet<(std::net::Ipv4Addr, u8)>) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for (ip, bits) in routes {
        digest.update(ip.octets());
        digest.update([*bits]);
    }
    format!("{:x}", digest.finalize())
}

// Process-local and non-inheritable. Windows closes the handle when its
// owner exits (including a crash). Serialize first assignment with setup
// launch so a concurrently starting proxy cannot capture the installer.
static CHILD_JOB: Mutex<Option<OwnedHandle>> = Mutex::new(None);

fn set_limits(job: &OwnedHandle, extra: u32) -> io::Result<()> {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | extra;
    // SAFETY: the live job and the supplied structure match the information class.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            from_ref(&limits).cast(),
            size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Join before spawning workers so membership is atomic with creation.
pub fn contain_children() -> io::Result<()> {
    let mut slot = CHILD_JOB.lock().map_err(|_| io::ErrorKind::Other)?;
    if slot.is_some() {
        return Ok(());
    }
    // SAFETY: null attributes and name create a private, non-inheritable handle.
    let raw = unsafe { CreateJobObjectW(null(), null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call returned a new handle owned by this process.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    set_limits(&job, 0)?;
    // SAFETY: the job is live and GetCurrentProcess returns a borrowed pseudo-handle.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), GetCurrentProcess()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    *slot = Some(job);
    Ok(())
}

#[cfg(feature = "desktop")]
fn spawn_setup(
    job: Option<&OwnedHandle>,
    mut setup: std::process::Command,
) -> io::Result<std::process::Child> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::{
        JobObjects::{IsProcessInJob, JOB_OBJECT_LIMIT_BREAKAWAY_OK},
        Threading::CREATE_BREAKAWAY_FROM_JOB,
    };

    let Some(job) = job else {
        return setup.spawn();
    };
    // Setup must survive the desktop's exit. Keep kill-on-close in force
    // and allow only an explicit breakaway during this one CreateProcess.
    setup.creation_flags(CREATE_BREAKAWAY_FROM_JOB);
    set_limits(job, JOB_OBJECT_LIMIT_BREAKAWAY_OK)?;
    let spawned = setup.spawn();
    let reset = set_limits(job, 0);
    let mut child = spawned?;
    let mut member = 0;
    // SAFETY: both handles remain open and member points to a writable BOOL.
    let checked =
        unsafe { IsProcessInJob(child.as_raw_handle(), job.as_raw_handle(), &mut member) };
    if checked == 0 || member != 0 || reset.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(io::ErrorKind::Other.into());
    }
    Ok(child)
}

/// For the already elevated desktop only. The caller must pin the verified
/// installer image until this function returns. No shell or caller arguments.
#[cfg(feature = "desktop")]
pub fn launch_verified_update(path: &std::path::Path) -> io::Result<()> {
    use std::process::{Command, Stdio};
    let mut setup = Command::new(path);
    setup
        .arg("/UPDATE")
        .current_dir(path.parent().ok_or(io::ErrorKind::InvalidInput)?)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let slot = CHILD_JOB.lock().map_err(|_| io::ErrorKind::Other)?;
    let mut child = spawn_setup(slot.as_ref(), setup)?;
    if child.try_wait()?.is_some() {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(())
}

/// Snapshot only. Never connect to a port that another process might own.
pub fn owns_listener(pid: u32, port: u16) -> io::Result<bool> {
    let rows = tcp_rows(TCP_TABLE_OWNER_PID_LISTENER)?;
    Ok(matches_profile(&rows, &crate::Listener { pid, port }))
}

/// An exact owner must be present. Reject competing loopback and wildcard
/// bindings, even if a row for the requested PID is also in the snapshot.
pub fn matches_profile(rows: &[MIB_TCPROW_OWNER_PID], profile: &crate::Listener) -> bool {
    let mut found = false;
    for row in rows {
        if row.dwState != MIB_TCP_STATE_LISTEN as u32
            || u16::from_be(row.dwLocalPort as u16) != profile.port
        {
            continue;
        }
        match row.dwLocalAddr.to_ne_bytes() {
            [127, 0, 0, 1] if row.dwOwningPid == profile.pid && profile.pid != 0 => found = true,
            [127, 0, 0, 1] | [0, 0, 0, 0] => return false,
            _ => {}
        }
    }
    found
}

/// Compare all profiles in a command against the same snapshot.
#[cfg(feature = "bridge")]
pub fn loopback_listeners() -> io::Result<impl Fn(&crate::Listener) -> bool> {
    let rows = tcp_rows(TCP_TABLE_OWNER_PID_LISTENER)?;
    Ok(move |p: &crate::Listener| matches_profile(&rows, p))
}

#[cfg(feature = "bridge")]
pub fn owns_relay(pid: u32) -> io::Result<bool> {
    owns_ipv4(pid, 34010, [0; 4])
}

// ProxyBridge binds separate IPv4 and IPv6 sockets. A successful IPv4
// startup does not imply that the IPv6 listener was created.
#[cfg(feature = "bridge")]
pub fn owns_tcp6_relay(pid: u32) -> io::Result<bool> {
    Ok(matches_tcp6_relay(&tcp6_rows()?, pid))
}

#[cfg(feature = "bridge")]
pub fn owns_udp4_relay(pid: u32) -> io::Result<bool> {
    Ok(matches_udp4_relay(&udp_rows()?, pid))
}

#[cfg(feature = "bridge")]
pub fn owns_udp6_relay(pid: u32) -> io::Result<bool> {
    Ok(matches_udp6_relay(&udp6_rows()?, pid))
}

#[cfg(feature = "bridge")]
fn owns_ipv4(pid: u32, port: u16, address: [u8; 4]) -> io::Result<bool> {
    let rows = tcp_rows(TCP_TABLE_OWNER_PID_LISTENER)?;
    Ok(matches_listener(&rows, pid, port, address))
}

pub fn tcp_rows(class: TCP_TABLE_CLASS) -> io::Result<Vec<MIB_TCPROW_OWNER_PID>> {
    if !matches!(
        class,
        TCP_TABLE_OWNER_PID_LISTENER | TCP_TABLE_OWNER_PID_ALL
    ) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: all supported owner rows have only integer fields. Table
    // functions, family, class and layout are paired here, never by callers.
    unsafe { query::<MIB_TCPROW_OWNER_PID>(GetExtendedTcpTable, AF_INET, class) }
}

pub fn tcp6_rows() -> io::Result<Vec<MIB_TCP6ROW_OWNER_PID>> {
    // SAFETY: IPv6 TCP with owning PID, as above.
    unsafe { query(GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL) }
}
pub fn udp_rows() -> io::Result<Vec<MIB_UDPROW_OWNER_PID>> {
    // SAFETY: IPv4 UDP with owning PID.
    unsafe { query(GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID) }
}
pub fn udp6_rows() -> io::Result<Vec<MIB_UDP6ROW_OWNER_PID>> {
    // SAFETY: IPv6 UDP with owning PID.
    unsafe { query(GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID) }
}

type TableFn =
    unsafe extern "system" fn(*mut std::ffi::c_void, *mut u32, i32, u32, i32, u32) -> u32;

// SAFETY: T must be the DWORD-aligned integer-only record returned by this API.
unsafe fn query<T: Copy>(fetch: TableFn, family: u16, class: i32) -> io::Result<Vec<T>> {
    let mut table = vec![0_u32; 1024];
    // The row count may change between calls. Bound retries and memory.
    for _ in 0..4 {
        let mut bytes = size_of_val(table.as_slice()) as u32;
        // SAFETY: writable DWORD-aligned buffer of exactly the supplied size.
        // GetExtendedTcpTable returns its own Win32 status, not GetLastError.
        let status = unsafe {
            fetch(
                table.as_mut_ptr().cast(),
                &mut bytes,
                0,
                family.into(),
                class,
                0,
            )
        };
        match status {
            NO_ERROR => {
                let words = bytes as usize / size_of::<u32>();
                let data = table.get(..words).ok_or(io::ErrorKind::InvalidData)?;
                // SAFETY: caller paired the Win32 query and its row type.
                return Ok(unsafe { cast_rows::<T>(data)? }.to_vec());
            }
            ERROR_INSUFFICIENT_BUFFER if bytes <= 16 * 1024 * 1024 => {
                table.resize((bytes as usize).div_ceil(size_of::<u32>()), 0);
            }
            _ => return Err(io::Error::from_raw_os_error(status as i32)),
        }
    }
    Err(io::Error::from_raw_os_error(
        ERROR_INSUFFICIENT_BUFFER as i32,
    ))
}

unsafe fn cast_rows<T>(table: &[u32]) -> io::Result<&[T]> {
    const {
        assert!(offset_of!(MIB_TCPTABLE_OWNER_PID, table) == size_of::<u32>());
        assert!(offset_of!(MIB_TCP6TABLE_OWNER_PID, table) == size_of::<u32>());
        assert!(offset_of!(MIB_UDPTABLE_OWNER_PID, table) == size_of::<u32>());
        assert!(offset_of!(MIB_UDP6TABLE_OWNER_PID, table) == size_of::<u32>());
        assert!(align_of::<T>() == align_of::<u32>());
    }
    let (&count, data) = table.split_first().ok_or(io::ErrorKind::InvalidData)?;
    if count as usize > size_of_val(data) / size_of::<T>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the checked prefix fits the aligned slice. Each row is a repr(C)
    // structure of DWORDs, so every bit pattern in the input is valid.
    let rows = unsafe { std::slice::from_raw_parts(data.as_ptr().cast::<T>(), count as usize) };
    Ok(rows)
}

#[cfg(any(feature = "bridge", test))]
fn matches_listener(rows: &[MIB_TCPROW_OWNER_PID], pid: u32, port: u16, address: [u8; 4]) -> bool {
    rows.iter().any(|row| {
        row.dwState == MIB_TCP_STATE_LISTEN as u32
            && row.dwOwningPid == pid
            && row.dwLocalAddr.to_ne_bytes() == address
            && u16::from_be(row.dwLocalPort as u16) == port
    })
}

#[cfg(feature = "bridge")]
fn matches_tcp6_relay(rows: &[MIB_TCP6ROW_OWNER_PID], pid: u32) -> bool {
    rows.iter().any(|row| {
        row.dwState == MIB_TCP_STATE_LISTEN as u32
            && row.dwOwningPid == pid
            && row.ucLocalAddr == [0; 16]
            && row.dwLocalScopeId == 0
            && u16::from_be(row.dwLocalPort as u16) == 34010
    })
}

#[cfg(feature = "bridge")]
fn matches_udp4_relay(rows: &[MIB_UDPROW_OWNER_PID], pid: u32) -> bool {
    rows.iter().any(|row| {
        row.dwOwningPid == pid
            && row.dwLocalAddr == 0
            && u16::from_be(row.dwLocalPort as u16) == 34011
    })
}

#[cfg(feature = "bridge")]
fn matches_udp6_relay(rows: &[MIB_UDP6ROW_OWNER_PID], pid: u32) -> bool {
    rows.iter().any(|row| {
        row.dwOwningPid == pid
            && row.ucLocalAddr == [0; 16]
            && row.dwLocalScopeId == 0
            && u16::from_be(row.dwLocalPort as u16) == 34011
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "desktop")]
    #[test]
    fn failed_setup_restores_strict_worker_limits() {
        use windows_sys::Win32::System::JobObjects::QueryInformationJobObject;

        // Use an empty, unassigned job. The test runner never joins it.
        // SAFETY: null name and attributes request a private job.
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        assert!(!raw.is_null());
        // SAFETY: this test is the sole owner of the returned handle.
        let job = unsafe { OwnedHandle::from_raw_handle(raw) };
        set_limits(&job, 0).unwrap();
        let invalid = std::process::Command::new("invalid\0installer");
        assert!(spawn_setup(Some(&job), invalid).is_err());
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        // SAFETY: limits is a writable buffer of exactly the requested type.
        let ok = unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw mut limits).cast(),
                size_of_val(&limits) as u32,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0);
        assert_eq!(
            limits.BasicLimitInformation.LimitFlags,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        );
    }

    fn parse_rows(table: &[u32]) -> io::Result<&[MIB_TCPROW_OWNER_PID]> {
        // SAFETY: a synthetic table of TCPv4 owner records.
        unsafe { cast_rows(table) }
    }

    fn contains_listener(table: &[u32], pid: u32, port: u16) -> io::Result<bool> {
        Ok(matches_profile(
            parse_rows(table)?,
            &crate::Listener { pid, port },
        ))
    }

    #[test]
    fn conflicting_loopback_and_wildcard_owners_are_not_ready() {
        let mut table = [
            2, 2, 0x0100007f, 0x3412, 0, 0, 91, 2, 0x0100007f, 0x3412, 0, 0, 92,
        ];
        assert!(!contains_listener(&table, 91, 0x1234).unwrap());
        table[8] = 0;
        assert!(!contains_listener(&table, 91, 0x1234).unwrap());
        table[8] = 0x0200007f;
        assert!(contains_listener(&table, 91, 0x1234).unwrap());
    }

    #[test]
    fn wildcard_relay_is_distinct_from_a_loopback_proxy() {
        let rows = [1, 2, 0, 34010u16.to_be() as u32, 0, 0, 91];
        assert!(matches_listener(
            parse_rows(&rows).unwrap(),
            91,
            34010,
            [0; 4]
        ));
        assert!(!contains_listener(&rows, 91, 34010).unwrap());
    }

    #[cfg(feature = "bridge")]
    #[test]
    fn tcp6_relay_requires_wildcard_listener_on_its_own_port() {
        let mut row = MIB_TCP6ROW_OWNER_PID {
            dwOwningPid: 91,
            dwState: MIB_TCP_STATE_LISTEN as u32,
            dwLocalPort: 0xffff0000 | u32::from(34010u16.to_be()),
            ..Default::default()
        };
        assert!(matches_tcp6_relay(&[row], 91));
        assert!(!matches_tcp6_relay(&[row], 92));
        row.ucLocalAddr[15] = 1;
        assert!(!matches_tcp6_relay(&[row], 91));
        row.ucLocalAddr[15] = 0;
        row.dwState = 5;
        assert!(!matches_tcp6_relay(&[row], 91));
        row.dwState = MIB_TCP_STATE_LISTEN as u32;
        row.dwLocalPort = u32::from(34011u16.to_be());
        assert!(!matches_tcp6_relay(&[row], 91));
    }

    #[cfg(feature = "bridge")]
    #[test]
    fn udp_relays_require_matching_pid_wildcard_address_and_port() {
        let mut v4 = MIB_UDPROW_OWNER_PID {
            dwOwningPid: 91,
            dwLocalPort: 0xffff0000 | u32::from(34011u16.to_be()),
            ..Default::default()
        };
        let mut v6 = MIB_UDP6ROW_OWNER_PID {
            dwOwningPid: 91,
            dwLocalPort: v4.dwLocalPort,
            ..Default::default()
        };
        assert!(matches_udp4_relay(&[v4], 91));
        assert!(matches_udp6_relay(&[v6], 91));
        assert!(!matches_udp4_relay(&[v4], 92));
        assert!(!matches_udp6_relay(&[v6], 92));
        v4.dwLocalAddr = 0x0100007f;
        v6.ucLocalAddr[15] = 1;
        assert!(!matches_udp4_relay(&[v4], 91));
        assert!(!matches_udp6_relay(&[v6], 91));
        v4.dwLocalAddr = 0;
        v6.ucLocalAddr[15] = 0;
        v4.dwLocalPort = u32::from(34010u16.to_be());
        v6.dwLocalPort = v4.dwLocalPort;
        assert!(!matches_udp4_relay(&[v4], 91));
        assert!(!matches_udp6_relay(&[v6], 91));
    }

    #[test]
    fn requires_exact_listener_owner_address_and_port() {
        // Network-order address and port; only the low WORD of dwLocalPort counts.
        let mut table = [1, 2, 0x0100007f, 0xffff3412, 0, 0, 91];
        assert!(contains_listener(&table, 91, 0x1234).unwrap());
        assert!(!contains_listener(&table, 92, 0x1234).unwrap());
        assert!(!contains_listener(&table, 91, 0x3412).unwrap());
        table[1] = 5;
        assert!(!contains_listener(&table, 91, 0x1234).unwrap());
        table[1] = 2;
        for address in [0, 0x0200007f, 0x7f000001] {
            table[2] = address;
            assert!(!contains_listener(&table, 91, 0x1234).unwrap());
        }
    }

    #[test]
    fn honors_row_count_and_rejects_truncation() {
        let mut table = [2, 2, 0, 0, 0, 0, 42, 2, 0x0100007f, 0x3412, 0, 0, 91];
        assert!(contains_listener(&table, 91, 0x1234).unwrap());
        assert!(contains_listener(&table[..12], 91, 0x1234).is_err());
        table[0] = 1;
        assert!(!contains_listener(&table, 91, 0x1234).unwrap());
        assert!(!contains_listener(&[0], 91, 0x1234).unwrap());
        assert!(contains_listener(&[], 91, 0x1234).is_err());
        assert!(contains_listener(&[u32::MAX], 91, 0x1234).is_err());
    }
}
