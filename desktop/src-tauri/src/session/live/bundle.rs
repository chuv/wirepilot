//! Only start the tools shipped with this build, from the application folder.
//! Pin every image read-only for the lifetime of the process that uses it.
use super::*;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

const BAD: &str = "bundle_invalid";
const MANAGER: &str = "wp-manager.exe";
const RELAY: &str = "wirepilot-bridge.exe";

fn pin(path: &Path, hash: Option<&str>) -> Result<File> {
    if !crate::local::local_path(path) || !path.is_file() {
        return Err(BAD);
    }
    let mut image = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(path)
        .map_err(|_| BAD)?;
    let mut digest = Sha256::new();
    io::copy(&mut image, &mut digest).map_err(|_| BAD)?;
    if !format!("{:x}", digest.finalize()).eq_ignore_ascii_case(hash.ok_or(BAD)?) {
        return Err(BAD);
    }
    Ok(image)
}

pub(super) struct Bundle {
    path: PathBuf,
    _pinned: Vec<File>,
}
impl Bundle {
    pub(super) fn open() -> Result<Self> {
        let exe = std::env::current_exe().map_err(|_| BAD)?;
        let path = exe.parent().ok_or(BAD)?.join("bin");
        let files = [
            (MANAGER, option_env!("WIREPILOT_MANAGER_SHA256")),
            (
                "sing-box.exe",
                Some(include_str!("../../../../core/windows-amd64.sha256").trim()),
            ),
            (RELAY, option_env!("WIREPILOT_BRIDGE_SHA256")),
        ];
        let mut pins: Vec<_> = files
            .into_iter()
            .map(|(name, hash)| pin(&path.join(name), hash))
            .collect::<Result<_>>()?;
        let mut lines = include_str!("../../../../bridge-windows.sha256").lines();
        for expected in ["ProxyBridgeCore.dll", "WinDivert.dll", "WinDivert64.sys"] {
            let (hash, name) = lines
                .next()
                .and_then(|line| line.split_once("  "))
                .ok_or(BAD)?;
            if name != expected {
                return Err(BAD);
            }
            pins.push(pin(&path.join(name), Some(hash))?);
        }
        if lines.next().is_some() {
            return Err(BAD);
        }
        Ok(Self {
            path,
            _pinned: pins,
        })
    }
    pub(super) fn manager(&self) -> Result<Peer<CoreReport>> {
        // Do not pass an executable path or an inherited search path. The
        // manager resolves each pinned image relative to its own location.
        let mut buf = [0u16; 32768];
        // SAFETY: this is a writable UTF-16 buffer of the supplied capacity.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 || len >= buf.len() {
            return Err(BAD);
        }
        let system = PathBuf::from(OsString::from_wide(&buf[..len]));
        let windows = system.parent().ok_or(BAD)?;
        let mut cmd = Command::new(self.path.join(MANAGER));
        cmd.current_dir(&system)
            .env_clear()
            .env("SystemRoot", windows)
            .env("WINDIR", windows)
            .env("PATH", &system)
            .arg("--desktop");
        Peer::open(cmd)
    }
    pub(super) fn bridge_path(&self) -> PathBuf {
        self.path.join(RELAY)
    }
    pub(super) fn bridge(&self) -> Result<Peer<BridgeReport>> {
        let mut cmd = Command::new(self.bridge_path());
        cmd.current_dir(&self.path).arg("--desktop");
        // The VPN owner is the only source of this binding. An inherited
        // value cannot turn another adapter into a trusted VPN.
        const LUID: &str = "WIREPILOT_OPENCONNECT_LUID";
        cmd.env_remove(LUID).env_remove("WIREPILOT_VPN_ROUTES");
        if let Some((luid, digest)) = crate::openconnect::bridge_binding()? {
            cmd.env(LUID, luid.to_string());
            cmd.env("WIREPILOT_VPN_ROUTES", digest);
        }
        Peer::open(cmd)
    }
}

pub fn available() -> bool {
    Bundle::open().is_ok()
}

pub fn admin() -> bool {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn IsUserAnAdmin() -> i32;
    }
    // SAFETY: this wrapper checks the calling thread's effective token.
    unsafe { IsUserAnAdmin() != 0 }
}

// Inspect image names only. A second packet redirector can invalidate both
// decisions even when it uses other relay ports. Never stop that process.
pub fn conflict() -> bool {
    // Applying rules requires a known clear snapshot. VPN diagnostics must
    // not claim to have seen another interceptor if the snapshot failed.
    try_conflict().unwrap_or(true)
}

pub fn try_conflict() -> Option<bool> {
    // SAFETY: Toolhelp returns a snapshot handle that OwnedHandle closes;
    // Process32NextW reuses the fully initialized record.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let snapshot = OwnedHandle::from_raw_handle(h);
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut valid = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
        while valid != 0 {
            let end = entry
                .szExeFile
                .iter()
                .position(|&x| x == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            if matches!(
                name.to_ascii_lowercase().as_str(),
                "proxybridge.exe"
                    | "proxybridge_cli.exe"
                    | "proxifier.exe"
                    | "wirepilot-bridge.exe"
            ) {
                return Some(true);
            }
            valid = Process32NextW(snapshot.as_raw_handle(), &mut entry);
        }
        (GetLastError() == ERROR_NO_MORE_FILES).then_some(false)
    }
}
