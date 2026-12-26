//! Control of the installed Secure Client. No startup transitions.
//! Neither the gateway nor any CLI output crosses the desktop command boundary.

#[cfg(any(target_os = "macos", all(test, windows)))]
pub(crate) mod auth;
#[cfg(any(windows, target_os = "macos"))]
mod cli;
#[cfg(any(windows, target_os = "macos"))]
pub(crate) use cli::valid_gateway;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(windows)]
pub(crate) use client::preferences_xml;
#[cfg(windows)]
pub use client::{ready, set_connected};
#[cfg(target_os = "macos")]
pub use mac::{cisco, ready, set_connected};
#[cfg(target_os = "macos")]
pub(crate) use mac::{fresh_status, preferences};

#[cfg(not(any(windows, target_os = "macos")))]
pub fn ready() -> bool {
    false
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn set_connected(_: bool) -> Result<(), &'static str> {
    Err("cisco_unavailable")
}

#[cfg(windows)]
mod client {
    use super::cli::*;
    use crate::{local::local_path, system};
    use sha2::{Digest, Sha256};
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read};
    use std::os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    type Result<T> = std::result::Result<T, &'static str>;
    const CLI: &str = r"C:\Program Files (x86)\Cisco\Cisco Secure Client\vpncli.exe";
    const HASH: &str = "3782803acbfb5eaa1a7491f9278d7275571bb47c14fe5b175e87179791b48c62";
    fn is_gui(name: &str) -> bool {
        name.eq_ignore_ascii_case("csc_ui.exe") || name.eq_ignore_ascii_case("vpnui.exe")
    }

    // The tray process can own Cisco's UI session with no visible window.
    // Snapshot names only, without opening processes or touching the service.
    fn gui_running() -> Result<bool> {
        // SAFETY: the snapshot is owned until enumeration returns. Both calls
        // receive the same initialized PROCESSENTRY32W with matching size.
        unsafe {
            let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if raw == INVALID_HANDLE_VALUE {
                return Err(UNKNOWN);
            }
            let snapshot = OwnedHandle::from_raw_handle(raw);
            let mut entry = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut ok = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
            while ok != 0 {
                let name = &entry.szExeFile;
                let end = name.iter().position(|&x| x == 0).unwrap_or(name.len());
                if is_gui(&String::from_utf16_lossy(&name[..end])) {
                    return Ok(true);
                }
                ok = Process32NextW(snapshot.as_raw_handle(), &mut entry);
            }
            if GetLastError() != ERROR_NO_MORE_FILES {
                return Err(UNKNOWN);
            }
        }
        Ok(false)
    }

    fn needs_cli(request: bool, connected: bool, gui: bool) -> Result<bool> {
        if !gui {
            // Confirm the adapter observation with the CLI when available.
            Ok(true)
        } else if request == connected {
            Ok(false)
        } else {
            Err(GUI_ACTIVE)
        }
    }

    fn open() -> Result<(File, Preferences)> {
        if !local_path(Path::new(CLI)) {
            return Err(UNAVAILABLE);
        }
        // FILE_SHARE_READ pins the verified image until the operation completes.
        let mut cli = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(CLI)
            .map_err(|_| UNAVAILABLE)?;
        let mut hash = Sha256::new();
        io::copy(&mut cli, &mut hash).map_err(|_| UNAVAILABLE)?;
        if format!("{:x}", hash.finalize()) != HASH {
            return Err(UNAVAILABLE);
        }
        Ok((cli, parse_preferences(&preferences_xml()?)?))
    }

    pub(crate) fn preferences_xml() -> Result<Vec<u8>> {
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").ok_or(UNAVAILABLE)?);
        if !base.is_absolute() || !base.starts_with(r"C:\Users") {
            return Err(UNAVAILABLE);
        }
        let path = base.join(r"Cisco\Cisco Secure Client\VPN\preferences.xml");
        if !local_path(&path) {
            return Err(UNAVAILABLE);
        }
        let mut xml = Vec::new();
        File::open(path)
            .and_then(|f| f.take(65537).read_to_end(&mut xml))
            .map_err(|_| UNAVAILABLE)?;
        if xml.len() > 65536 {
            return Err(UNAVAILABLE);
        }
        Ok(xml)
    }

    pub fn ready() -> bool {
        open().is_ok()
    }

    pub fn set_connected(enabled: bool) -> Result<()> {
        let (_pin, preferences) = open()?;
        let connected = system::cisco().map_err(|_| UNKNOWN)?.connected;
        if !needs_cli(enabled, connected, gui_running()?)? {
            return Ok(());
        }
        let current = execute(CLI, Operation::State)?;
        if system::cisco().map_err(|_| UNKNOWN)?.connected != current {
            return Err(UNKNOWN);
        }
        if current == enabled {
            return Ok(());
        }
        // The user may have opened Cisco during the state query.
        if gui_running()? {
            return Err(GUI_ACTIVE);
        }
        let changed = execute(
            CLI,
            if enabled {
                Operation::Connect(&preferences)
            } else {
                Operation::Disconnect
            },
        )?;
        if changed != enabled {
            return Err(FAILED);
        }
        // The adapter can lag the CLI event. Only poll the OS, never retry
        // the connection or silently issue a second disconnect.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if system::cisco().map_err(|_| UNKNOWN)?.connected == enabled {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(100));
        }
        Err(UNKNOWN)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_tray_client_blocks_transitions_but_leaves_an_existing_session_alone() {
            assert!(is_gui("csc_ui.exe"));
            assert!(is_gui("VpnUI.EXE"));
            for other in [
                "vpnagent.exe",
                "csc_vpnagent.exe",
                "vpncli.exe",
                "old-vpnui.exe",
            ] {
                assert!(!is_gui(other));
            }
            for connected in [true, false] {
                assert_eq!(needs_cli(connected, connected, true), Ok(false));
                assert_eq!(needs_cli(!connected, connected, true), Err(GUI_ACTIVE));
                assert_eq!(needs_cli(!connected, connected, false), Ok(true));
            }
        }
    }
}
