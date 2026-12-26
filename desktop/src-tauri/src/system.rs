//! Read-only desktop inventory. Never run a shell, a VPN client or a network probe.
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Application {
    pub name: String,
    pub path: String,
    pub instances: u32,
    pub parents: Vec<String>,
}

/// One TCP observation. The local adapter is not proof of the route or exit.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub pid: u32,
    pub path: String,
    pub local: String,
    pub local_port: u16,
    pub remote: String,
    pub remote_port: u16,
    pub state: &'static str,
    pub network: &'static str,
}

/// Adapter state only. It does not imply that a work site is reachable.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Cisco {
    pub installed: bool,
    pub connected: bool,
    pub dns: bool,
    pub routes: u32,
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn applications() -> Result<Vec<Application>, &'static str> {
    Err("unsupported_platform")
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn connections() -> Result<Vec<Connection>, &'static str> {
    Err("unsupported_platform")
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn cisco() -> Result<Cisco, &'static str> {
    Err("unsupported_platform")
}

#[cfg(windows)]
pub(crate) use windows::active_adapters;
#[cfg(windows)]
pub use windows::{applications, cisco};

#[cfg(target_os = "macos")]
mod mac_tcp;
#[cfg(target_os = "macos")]
pub use crate::cisco::cisco;
#[cfg(target_os = "macos")]
pub use mac_tcp::{applications, connections};

#[cfg(windows)]
mod discord;
#[cfg(windows)]
mod tcp;
#[cfg(windows)]
pub use tcp::connections;

#[cfg(windows)]
mod windows {
    use super::{Application, Cisco};
    use std::collections::BTreeMap;
    use std::mem::align_of;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{addr_of, null, null_mut};
    use windows_sys::Win32::Foundation::{
        ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_NO_MORE_FILES,
        ERROR_PATH_NOT_FOUND, FILETIME, GetLastError, INVALID_HANDLE_VALUE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, GetIpForwardTable2, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows_sys::core::w;

    fn session(pid: u32) -> Option<u32> {
        let mut id = 0;
        // SAFETY: the OS writes one DWORD to a live local.
        (unsafe { ProcessIdToSessionId(pid, &mut id) } != 0).then_some(id)
    }

    fn ticks(time: FILETIME) -> u64 {
        (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
    }

    pub(super) struct Image {
        pub path: String,
        started: u64,
    }

    impl Image {
        fn visible(path: String, started: u64) -> Option<Self> {
            let (_, name) = path.rsplit_once('\\')?;
            let key = name.to_lowercase();
            if !std::path::Path::new(&path).is_absolute()
                || !key.ends_with(".exe")
                || key.len() <= 4
                || matches!(
                    key.as_str(),
                    "wirepilot.exe"
                        | "wirepilot-bridge.exe"
                        | "wirepilot-desktop.exe"
                        | "wp-manager.exe"
                        | "sing-box.exe"
                        | "msedgewebview2.exe"
                        | "vpnagent.exe"
                        | "openconnect.exe"
                        | "csc_ui.exe"
                        | "vpncli.exe"
                        | "vpnui.exe"
                        | "csrss.exe"
                        | "winlogon.exe"
                        | "wininit.exe"
                        | "lsass.exe"
                        | "services.exe"
                        | "svchost.exe"
                        | "dwm.exe"
                        | "sihost.exe"
                        | "conhost.exe"
                        | "taskhostw.exe"
                        | "ctfmon.exe"
                        | "dllhost.exe"
                        | "runtimebroker.exe"
                        | "backgroundtaskhost.exe"
                        | "shellexperiencehost.exe"
                        | "startmenuexperiencehost.exe"
                        | "searchhost.exe"
                        | "smartscreen.exe"
                )
            {
                return None;
            }
            Some(Self { path, started })
        }
    }

    /// Construct before taking a process or TCP snapshot. Ignore owners born
    /// since that point, e.g. if the original exited and its PID was reused.
    pub(super) struct Lookup {
        current: u32,
        before: u64,
        buffer: Vec<u16>,
    }

    impl Lookup {
        pub fn new() -> Option<Self> {
            let current = session(std::process::id())?;
            let mut now = FILETIME::default();
            // SAFETY: the OS writes one FILETIME to a live local.
            unsafe { GetSystemTimePreciseAsFileTime(&mut now) };
            Some(Self {
                current,
                before: ticks(now),
                buffer: vec![0; 32768],
            })
        }

        pub fn image(&mut self, pid: u32) -> Option<Image> {
            if pid == 0 || pid == std::process::id() {
                return None;
            }
            // SAFETY: query only, not inheritable. Protected processes may be unavailable.
            let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if raw.is_null() {
                return None;
            }
            // SAFETY: this successful OpenProcess returned an owned handle.
            // Keep it through the session, creation time and path queries.
            let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
            if session(pid)? != self.current {
                return None;
            }
            let [mut start, mut end, mut kernel, mut user] = [FILETIME::default(); 4];
            // SAFETY: four distinct, writable FILETIMEs and a live query handle.
            if unsafe {
                GetProcessTimes(
                    handle.as_raw_handle(),
                    &mut start,
                    &mut end,
                    &mut kernel,
                    &mut user,
                )
            } == 0
                || ticks(start) == 0
                || ticks(start) >= self.before
            {
                return None;
            }
            let mut len = self.buffer.len() as u32;
            // SAFETY: len is the capacity in UTF-16 units. Flag zero requests a Win32 path.
            if unsafe {
                QueryFullProcessImageNameW(
                    handle.as_raw_handle(),
                    0,
                    self.buffer.as_mut_ptr(),
                    &mut len,
                )
            } == 0
            {
                return None;
            }
            // Do not turn malformed UTF-16 into a different rule target.
            let path = String::from_utf16(self.buffer.get(..len as usize)?).ok()?;
            Image::visible(path, ticks(start))
        }
    }

    fn group(processes: &BTreeMap<u32, (u32, Image)>) -> Vec<Application> {
        let mut apps = BTreeMap::new();
        for (parent_pid, child) in processes.values() {
            let path = &child.path;
            let name = path.rsplit('\\').next().unwrap_or(path);
            let key = path.to_lowercase();
            // Keep the original spelling, grouping instances by full path.
            let app = apps
                .entry((name.to_lowercase(), key.clone()))
                .or_insert_with(|| Application {
                    name: name.to_owned(),
                    path: path.clone(),
                    instances: 0,
                    parents: Vec::new(),
                });
            app.instances += 1;
            // The PID of an exited parent may now identify an unrelated process.
            if let Some((_, parent)) = processes.get(parent_pid)
                && parent.started < child.started
            {
                let parent_key = parent.path.to_lowercase();
                if parent_key != key && !app.parents.iter().any(|p| p.to_lowercase() == parent_key)
                {
                    app.parents.push(parent.path.clone());
                }
            }
        }
        apps.into_values().collect()
    }

    pub fn applications() -> Result<Vec<Application>, &'static str> {
        const ERROR: &str = "process_list_unavailable";
        let mut lookup = Lookup::new().ok_or(ERROR)?;
        // SAFETY: process IDs and parent IDs only, no module or heap access.
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if raw == INVALID_HANDLE_VALUE {
            return Err(ERROR);
        }
        // SAFETY: a successful snapshot returns an owned handle closed by CloseHandle.
        let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut row = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut processes = BTreeMap::new();
        // SAFETY: initialized entry of the specified size, owned snapshot remains live.
        let mut ok = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut row) };
        while ok != 0 {
            if let Some(image) = lookup.image(row.th32ProcessID) {
                processes.insert(row.th32ProcessID, (row.th32ParentProcessID, image));
            }
            // SAFETY: same buffer, enumerating the same snapshot.
            ok = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut row) };
        }
        // SAFETY: inspect the failed enumeration call before any other OS calls.
        if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
            return Err(ERROR);
        }
        let mut apps = group(&processes);
        super::discord::include(&mut apps);
        Ok(apps)
    }

    fn installed() -> Result<bool, &'static str> {
        // A registered VPN service distinguishes an installed client from a
        // disconnected or stale virtual adapter. Do not fetch its command line.
        for key in [
            w!("SYSTEM\\CurrentControlSet\\Services\\csc_vpnagent"),
            w!("SYSTEM\\CurrentControlSet\\Services\\vpnagent"),
        ] {
            let mut size = 0;
            // SAFETY: constant NUL-terminated strings. A null output requests the size only.
            match unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    key,
                    w!("ImagePath"),
                    RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                    null_mut(),
                    null_mut(),
                    &mut size,
                )
            } {
                NO_ERROR if size > 2 => return Ok(true),
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {}
                _ => return Err("cisco_unavailable"),
            }
        }
        Ok(false)
    }

    // SAFETY: description is null or a NUL-terminated UTF-16 string from the live OS snapshot.
    unsafe fn is_cisco(description: *const u16) -> bool {
        !description.is_null()
            && ["Cisco Secure Client", "Cisco AnyConnect"]
                .iter()
                .any(|prefix| {
                    prefix.bytes().enumerate().all(|(index, ch)| {
                        // SAFETY: all earlier units matched nonzero ASCII. Stop on the first mismatch.
                        let unit = unsafe { *description.add(index) };
                        unit <= 127 && ch.eq_ignore_ascii_case(&(unit as u8))
                    })
                })
    }

    pub(crate) fn active_adapters(
        family: u16,
        mut visit: impl FnMut(&IP_ADAPTER_ADDRESSES_LH, bool) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        const {
            assert!(align_of::<IP_ADAPTER_ADDRESSES_LH>() <= align_of::<u64>());
        }
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let mut bytes = 15 * 1024u32;
        for _ in 0..4 {
            let mut buf = vec![0u64; (bytes as usize).div_ceil(size_of::<u64>())];
            let mut item = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: aligned, zeroed memory covering the specified byte count.
            match unsafe { GetAdaptersAddresses(family.into(), flags, null(), item, &mut bytes) } {
                ERROR_BUFFER_OVERFLOW if bytes <= 16 * 1024 * 1024 => continue,
                ERROR_NO_DATA => return Ok(()),
                NO_ERROR => {}
                _ => return Err("cisco_unavailable"),
            }
            // SAFETY: a successful call supplies the linked records and descriptions.
            // Keep the buffer alive until the visitor has copied the data it needs.
            unsafe {
                while !item.is_null() {
                    let row = &*item;
                    if row.OperStatus == IfOperStatusUp {
                        visit(row, is_cisco(row.Description))?;
                    }
                    item = row.Next;
                }
            }
            return Ok(());
        }
        Err("cisco_unavailable")
    }

    fn adapter() -> Result<Option<(u64, bool)>, &'static str> {
        let mut active = None;
        active_adapters(AF_INET, |row, cisco| {
            if cisco {
                // SAFETY: the live OS snapshot supplies this LUID union.
                let luid = unsafe { row.Luid.Value };
                if active.is_some() || luid == 0 {
                    return Err("cisco_unavailable");
                }
                active = Some((luid, !row.FirstDnsServerAddress.is_null()));
            }
            Ok(())
        })?;
        Ok(active)
    }

    fn routes(luid: u64) -> Result<u32, &'static str> {
        let mut table = null_mut();
        // SAFETY: table receives an OS-owned allocation on success. Its flexible
        // array contains NumEntries rows. Count by LUID, then free exactly once.
        unsafe {
            if GetIpForwardTable2(AF_INET, &mut table) != NO_ERROR || table.is_null() {
                return Err("cisco_unavailable");
            }
            let first = addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>();
            let rows = std::slice::from_raw_parts(first, (*table).NumEntries as usize);
            let count = rows
                .iter()
                .filter(|row| row.InterfaceLuid.Value == luid)
                .count();
            FreeMibTable(table.cast());
            Ok(count as u32)
        }
    }

    pub fn cisco() -> Result<Cisco, &'static str> {
        let installed = installed()?;
        let active = adapter()?;
        let (dns, routes) = match active {
            Some((luid, dns)) if installed => (dns, routes(luid)?),
            Some(_) => return Err("cisco_unavailable"),
            None => (false, 0),
        };
        Ok(Cisco {
            installed,
            connected: active.is_some(),
            dns,
            routes,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn process_picker_counts_full_paths_and_preserves_unicode() {
            let rows = [
                r"C:\Программы\Редактор.exe",
                r"c:\программы\редактор.EXE",
                r"D:\Tools\app.exe",
                r"C:\Tools\App.exe",
                r"C:\Tools\wirepilot-bridge.exe",
                r"C:\Tools\OpenConnect.EXE",
                r"C:\Windows\System32\svchost.exe",
                r"tmp\missing.exe",
                r"C:\Tools\readme.txt",
            ]
            .into_iter()
            .enumerate()
            .filter_map(|(i, path)| Some((i as u32 + 1, (0, Image::visible(path.into(), 1)?))))
            .collect();
            let entries = group(&rows);
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0].path, r"C:\Tools\App.exe");
            assert_eq!(entries[1].path, r"D:\Tools\app.exe");
            assert_eq!(entries[2].name, "Редактор.exe");
            assert_eq!(entries[2].instances, 2);
        }

        #[test]
        fn parents_are_visible_distinct_older_and_immediate() {
            const HELPER: &str = r"C:\Demo\helper.exe";
            let rows = [
                (1, 0, 1, r"C:\Demo\launcher.exe"),
                (2, 1, 2, r"C:\Demo\App.exe"),
                (3, 1, 2, r"C:\Demo\Other.exe"),
                (4, 1, 9, r"C:\Demo\ReusedPID.exe"),
                (5, 2, 3, HELPER),
                (6, 2, 4, HELPER),
                (7, 3, 4, HELPER),
                (8, 4, 5, HELPER),
                (9, 5, 6, r"C:\Demo\HELPER.EXE"),
                (10, 99, 7, HELPER),
            ]
            .into_iter()
            .map(|(pid, parent, start, path)| {
                (pid, (parent, Image::visible(path.into(), start).unwrap()))
            })
            .collect();
            let entries = group(&rows);
            let helper = entries.iter().find(|app| app.path == HELPER).unwrap();
            assert_eq!(helper.instances, 6);
            assert_eq!(helper.parents, [r"C:\Demo\App.exe", r"C:\Demo\Other.exe"]);
        }

        #[test]
        fn adapter_matching_uses_description_prefix() {
            // SAFETY: test strings are NUL terminated or null.
            unsafe {
                assert!(is_cisco(w!("Cisco Secure Client Virtual Miniport Adapter")));
                assert!(is_cisco(w!("CISCO AnyConnect Secure Mobility Client")));
                assert!(!is_cisco(w!("Other Cisco Secure Client")));
                assert!(!is_cisco(w!("Cisco")));
                assert!(!is_cisco(null()));
            }
        }
    }
}
