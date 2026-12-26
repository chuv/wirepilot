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

fn preflight(system: &Path, host: &str) -> Result<()> {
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
            Ok(Some(exit)) => {
                return match exit.code() {
                    Some(0) => Ok(()),
                    Some(2) => Err("oc_trust"),
                    _ => Err(FAILED),
                };
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break,
        }
    }
    let _ = probe.kill();
    let _ = probe.wait();
    Err("oc_timeout")
}

pub(super) struct Client {
    child: Child,
    pub alias: String,
    _pinned: Vec<File>,
}
impl Client {
    pub fn spawn(profile: &Profile) -> Result<Self> {
        let dir = directory()?;
        let files = pin(&dir)?;
        let system = health::system_dir().map_err(|_| BAD)?;
        session::contain_children()?;
        preflight(&system, &profile.host)?;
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
