use super::{FAILED, Result, access::Profile, pipe::Pipe};
use crate::{health, local, session};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::{Console::*, Threading::CREATE_NO_WINDOW};

const BAD: &str = "oc_unavailable";
const IMAGES: &str = include_str!("../../../openconnect/windows-amd64.sha256");
const SCRIPT: &[u8] = include_bytes!("../../../openconnect/vpnc-script-win.js");

fn directory() -> Result<PathBuf> {
    Ok(std::env::current_exe()
        .map_err(|_| BAD)?
        .parent()
        .ok_or(BAD)?
        .join(r"bin\openconnect"))
}

pub(super) fn available() -> bool {
    directory().is_ok_and(|dir| local::local_path(&dir) && dir.join("openconnect.exe").is_file())
}

fn pin(dir: &Path) -> Result<Vec<File>> {
    if !local::local_path(dir) {
        return Err(BAD);
    }
    let mut files = Vec::new();
    let script_hash = format!("{:x}", Sha256::digest(SCRIPT));
    for (hash, name) in IMAGES
        .lines()
        .filter_map(|line| line.split_once("  "))
        .chain([(script_hash.as_str(), "vpnc-script-win.js")])
    {
        let path = dir.join(name);
        if !local::local_path(&path) || !path.is_file() {
            return Err(BAD);
        }
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(path)
            .map_err(|_| BAD)?;
        let mut digest = Sha256::new();
        io::copy(&mut file, &mut digest).map_err(|_| BAD)?;
        if format!("{:x}", digest.finalize()) != hash {
            return Err(BAD);
        }
        files.push(file);
    }
    // Reject extra DLLs and executables next to the client, including tools
    // shadowing cscript.exe. Keep all verified inputs pinned until exit.
    if files.len() != 17 || std::fs::read_dir(dir).map_err(|_| BAD)?.count() != files.len() {
        return Err(BAD);
    }
    Ok(files)
}

fn command(path: &Path, system: &Path) -> Result<Command> {
    let win = system.parent().ok_or(BAD)?;
    let mut cmd = Command::new(path);
    cmd.current_dir(system)
        .env_clear()
        .env("SystemRoot", win)
        .env("WINDIR", win)
        .env("PATH", system)
        .env("ComSpec", system.join("cmd.exe"))
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for name in [
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "TEMP",
        "TMP",
        "ProgramData",
        "ProgramFiles",
    ] {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    Ok(cmd)
}

// trust.ps1 uses small private exit codes for policy flags and generic
// failures. Only actual Winsock codes and HRESULTs go into diagnostic detail.
fn probe_result(exit: Option<i32>, detail: &mut Option<u32>) -> Result<()> {
    use windows_sys::Win32::{Foundation::*, Networking::WinSock::*};

    *detail = exit
        .filter(|&n| (10000..12000).contains(&n) || (n as u32 >> 28) == 8)
        .map(|n| n as u32);
    let error = match exit {
        Some(0) => return Ok(()),
        Some(WSAHOST_NOT_FOUND | WSATRY_AGAIN | WSANO_RECOVERY | WSANO_DATA) => "oc_dns",
        Some(4 | WSAETIMEDOUT) => "oc_gateway_timeout",
        Some(5 | WSAECONNABORTED | WSAECONNRESET | WSAENETRESET) => "oc_reset",
        Some(2 | 10000..=11999) => "oc_tcp",
        Some(10 | CERT_E_REVOKED | CRYPT_E_REVOKED) => "oc_cert_revoked",
        Some(11 | CERT_E_CN_NO_MATCH | SEC_E_WRONG_PRINCIPAL) => "oc_cert_name",
        Some(12 | CERT_E_EXPIRED | SEC_E_CERT_EXPIRED) => "oc_cert_time",
        Some(13 | CERT_E_UNTRUSTEDROOT | CERT_E_CHAINING | SEC_E_UNTRUSTED_ROOT) => "oc_cert_chain",
        Some(
            14
            | CERT_E_REVOCATION_FAILURE
            | CRYPT_E_NO_REVOCATION_CHECK
            | CRYPT_E_REVOCATION_OFFLINE
            | SEC_E_REVOCATION_OFFLINE_C,
        ) => "oc_cert_revocation",
        Some(15 | SEC_E_CERT_UNKNOWN) => "oc_trust",
        Some(3) => "oc_tls",
        _ if detail.is_some() => "oc_tls",
        _ => FAILED,
    };
    Err(error)
}

fn preflight(system: &Path, host: &str, detail: &mut Option<u32>) -> Result<()> {
    let exe = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
    let mut probe = command(&exe, system)?
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("trust.ps1"),
        ])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|_| BAD)?;
    let sent = probe
        .stdin
        .take()
        .is_some_and(|mut input| writeln!(input, "{host}").is_ok());
    let start = Instant::now();
    while sent && start.elapsed() < Duration::from_secs(15) {
        match probe.try_wait() {
            Ok(Some(exit)) => return probe_result(exit.code(), detail),
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break,
        }
    }
    let _ = probe.kill();
    let _ = probe.wait();
    Err(if sent && start.elapsed() >= Duration::from_secs(15) {
        "oc_gateway_timeout"
    } else {
        FAILED
    })
}

pub(super) struct Client {
    child: Child,
    pub alias: String,
    _pinned: Vec<File>,
}
impl Client {
    pub fn spawn(profile: &Profile, detail: &mut Option<u32>) -> Result<Self> {
        let dir = directory()?;
        let files = pin(&dir)?;
        let system = health::system_dir().map_err(|_| BAD)?;
        session::contain_children()?;
        preflight(&system, &profile.host, detail)?;
        // After a crash Windows can still resolve the old alias even though
        // the adapter has disappeared. Never reopen or remove that adapter.
        let alias = format!(
            "WirePilot-VPN-{:016x}",
            uuid::Uuid::new_v4().as_u64_pair().1
        );
        if super::network::adapter(&alias)?.is_some() || crate::system::cisco()?.connected {
            return Err("oc_conflict");
        }
        let pipe = Pipe::new()?;
        let child = command(&dir.join("openconnect.exe"), &system)?
            .args([
                "--protocol=anyconnect",
                "--no-proxy",
                "--non-inter",
                &format!("--interface={alias}"),
                "--reconnect-timeout=0",
                "--config",
                &pipe.name,
            ])
            .spawn()
            .map_err(|_| BAD)?;
        let mut client = Self {
            child,
            alias,
            _pinned: files,
        };
        pipe.deliver(&mut client.child, profile)?;
        Ok(client)
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn stop(&mut self) -> Result<()> {
        if !self.alive() {
            return Ok(());
        }
        // OpenConnect handles CTRL_C as CANCEL (logout, script, tunnel close).
        // CTRL_BREAK would instead detach the session. Never broadcast on an
        // inherited console or to unrelated processes.
        if cancel(self.child.id()) {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(8) {
                if let Ok(Some(exit)) = self.child.try_wait() {
                    return if exit.success() {
                        Ok(())
                    } else {
                        Err("oc_stopped")
                    };
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let _ = self.child.kill();
        Err("oc_stopped")
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        if self.alive() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

fn cancel(pid: u32) -> bool {
    // SAFETY: this GUI process is normally detached. AttachConsole refuses to
    // replace a console we already own. Detach exactly the one we attached.
    unsafe {
        if AttachConsole(pid) == 0 {
            return false;
        }
        let mut ids = [0u32; 3];
        let ok = GetConsoleProcessList(ids.as_mut_ptr(), 3) == 2
            && ids.contains(&pid)
            && ids.contains(&std::process::id())
            && SetConsoleCtrlHandler(None, 1) != 0
            && GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) != 0;
        FreeConsole();
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_failures_preserve_only_native_error_numbers() {
        let mut detail = None;
        for (code, token) in [
            (10054, "oc_reset"),
            (10060, "oc_gateway_timeout"),
            (10061, "oc_tcp"),
            (11001, "oc_dns"),
            (0x80090326u32 as i32, "oc_tls"),
            (0x80090325u32 as i32, "oc_cert_chain"),
            (0x800B010Fu32 as i32, "oc_cert_name"),
            (0x80092013u32 as i32, "oc_cert_revocation"),
        ] {
            assert_eq!(probe_result(Some(code), &mut detail), Err(token));
            assert_eq!(detail, Some(code as u32));
        }
        for (code, token) in [
            (1, FAILED),
            (2, "oc_tcp"),
            (3, "oc_tls"),
            (4, "oc_gateway_timeout"),
            (5, "oc_reset"),
            (10, "oc_cert_revoked"),
            (11, "oc_cert_name"),
            (12, "oc_cert_time"),
            (13, "oc_cert_chain"),
            (14, "oc_cert_revocation"),
            (15, "oc_trust"),
            (99, FAILED),
        ] {
            assert_eq!(probe_result(Some(code), &mut detail), Err(token));
            assert_eq!(detail, None);
        }
        assert_eq!(probe_result(None, &mut detail), Err(FAILED));
        assert!(probe_result(Some(0), &mut detail).is_ok());
        assert_eq!(detail, None);
    }

    #[test]
    fn windows_power_shell_rejects_bad_policy_and_classifies_synthetic_failures() {
        // Run only the classifier and the synchronous delegate. Never build
        // a chain, read a real certificate, resolve a name or open a socket.
        let (prefix, _) = include_str!("trust.ps1").split_once("$server =").unwrap();
        let checks = r#"
if (-not $validate.Invoke($null, $null, $null, 0)) { exit 21 }
foreach ($errorFlags in 1..7) {
    if ($validate.Invoke($null, $null, $null, $errorFlags)) { exit 22 }
}
$fault = [Exception]::new()
if ((Get-ProbeFailure $fault $true) -ne 11) { exit 23 }
$trust.policy = 4
foreach ($test in @(
    @('Revoked, OfflineRevocation', 10),
    @('NotTimeValid', 12),
    @('PartialChain, RevocationStatusUnknown', 13),
    @('UntrustedRoot', 13),
    @('OfflineRevocation, RevocationStatusUnknown', 14)
)) {
    $trust.flags = [int]([Security.Cryptography.X509Certificates.X509ChainStatusFlags]$test[0])
    if ((Get-ProbeFailure $fault $true) -ne $test[1]) { exit 24 }
}
$trust.policy = 0
if ((Get-ProbeFailure ([TimeoutException]::new()) $false) -ne 4) { exit 25 }
if ((Get-ProbeFailure ([IO.EndOfStreamException]::new()) $true) -ne 5) { exit 26 }
if ((Get-ProbeFailure ([Net.Sockets.SocketException]::new(11001)) $false) -ne 11001) { exit 27 }
$fault = [IO.IOException]::new('synthetic', [Net.Sockets.SocketException]::new(10054))
exit (Get-ProbeFailure $fault $true)
"#;
        let system = health::system_dir().unwrap();
        let exe = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
        let exit = command(&exe, &system)
            .unwrap()
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!("{prefix}\n{checks}"))
            .status()
            .unwrap();
        assert_eq!(exit.code(), Some(10054));
    }

    #[test]
    fn package_has_only_the_required_images() {
        let mut names = std::collections::BTreeSet::new();
        for line in IMAGES.lines() {
            let (digest, name) = line.split_once("  ").unwrap();
            assert!(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(name.ends_with(".dll") || name == "openconnect.exe");
            assert!(names.insert(name));
        }
        assert_eq!(names.len(), 16);
        for name in [
            "openconnect.exe",
            "libgnutls-30.dll",
            "libopenconnect-5.dll",
            "wintun.dll",
        ] {
            assert!(names.contains(name));
        }
    }
}
