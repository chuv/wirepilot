//! Task Scheduler is local to this machine and interactive user. Never run
//! the task here. Only the authenticated settings action may register it.
use crate::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::ffi::OsString;
use std::io::Write;
use std::os::windows::{ffi::OsStringExt, process::CommandExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use windows_sys::Win32::System::{
    SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
};

const SCRIPT: &str = include_str!("task.ps1");
const ERROR: &str = "startup_task_unavailable";
const ADMIN: &str = "startup_admin";
const CONFLICT: &str = "startup_task_conflict";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Registration {
    Missing,
    Current,
    Other,
}

fn outcome(code: Option<i32>) -> Result<Registration> {
    match code {
        Some(10) => Ok(Registration::Missing),
        Some(11) => Ok(Registration::Current),
        Some(12) => Ok(Registration::Other),
        Some(20) => Err(CONFLICT),
        Some(21) => Err(ADMIN),
        // A PowerShell error or an unexpected early exit is not "missing".
        _ => Err(ERROR),
    }
}

fn request(action: &str, target: &Path) -> Result<String> {
    let path = target.to_str().ok_or(ERROR)?;
    if !matches!(action, "query" | "register" | "remove")
        || !target.is_absolute()
        || target
            .file_name()
            .is_none_or(|name| name != "WirePilot.exe")
        || path.chars().any(char::is_control)
        || path.len() > 2048
    {
        return Err(ERROR);
    }
    // Keep the command constant even with spaces or non-ASCII in Program Files.
    Ok(format!("{action}\n{}\n", STANDARD.encode(path.as_bytes())))
}

fn invoke(action: &str, target: &Path) -> Result<Registration> {
    if action != "query" && !crate::session::admin() {
        return Err(ADMIN);
    }
    let input = request(action, target)?;
    let mut buf = [0u16; 32768];
    // SAFETY: the OS receives a writable buffer and its length in UTF-16 units.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(ERROR);
    }
    let system = std::path::PathBuf::from(OsString::from_wide(&buf[..len]));
    let windows = system.parent().ok_or(ERROR)?;
    let shell = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
    if !crate::local::local_path(&shell) || !shell.is_file() {
        return Err(ERROR);
    }
    let mut child = Command::new(&shell)
        .current_dir(&system)
        .env_clear()
        .env("SystemRoot", windows)
        .env("WINDIR", windows)
        .env("PATH", &system)
        .env("PSModulePath", shell.parent().ok_or(ERROR)?.join("Modules"))
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            SCRIPT,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ERROR)?;
    let sent = child
        .stdin
        .take()
        .is_some_and(|mut pipe| pipe.write_all(input.as_bytes()).is_ok());
    let start = Instant::now();
    while sent && start.elapsed() < Duration::from_secs(15) {
        match child.try_wait() {
            Ok(Some(exit)) => return outcome(exit.code()),
            Ok(None) => std::thread::sleep(Duration::from_millis(40)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(ERROR)
}

pub(super) fn query(target: &Path) -> Result<Registration> {
    invoke("query", target)
}

/// Caller has just installed and verified the protected package at target.
pub(super) fn register(target: &Path) -> Result<()> {
    match invoke("register", target)? {
        Registration::Current => Ok(()),
        _ => Err(ERROR),
    }
}

pub(super) fn remove(target: &Path) -> Result<()> {
    match invoke("remove", target)? {
        Registration::Missing => Ok(()),
        _ => Err(CONFLICT),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduler_results_are_closed_and_never_treat_failure_as_absence() {
        assert_eq!(outcome(Some(10)), Ok(Registration::Missing));
        assert_eq!(outcome(Some(11)), Ok(Registration::Current));
        assert_eq!(outcome(Some(12)), Ok(Registration::Other));
        assert_eq!(outcome(Some(20)), Err(CONFLICT));
        assert_eq!(outcome(Some(21)), Err(ADMIN));
        for code in [None, Some(0), Some(1), Some(22), Some(100)] {
            assert_eq!(outcome(code), Err(ERROR));
        }
    }

    #[test]
    fn only_a_fixed_operation_and_encoded_path_go_to_stdin() {
        let path = format!(
            r"C:\Программы (тест)\WirePilot\0.7.1-{}\WirePilot.exe",
            "a".repeat(64)
        );
        let target = Path::new(&path);
        for action in ["query", "register", "remove"] {
            let input = request(action, target).unwrap();
            let lines = input.lines().collect::<Vec<_>>();
            assert_eq!(lines.len(), 2);
            assert_eq!(lines[0], action);
            assert_eq!(STANDARD.decode(lines[1]).unwrap(), path.as_bytes());
        }
        assert_eq!(request("run", target), Err(ERROR));
        assert_eq!(request("query", Path::new("WirePilot.exe")), Err(ERROR));
        assert_eq!(request("remove", Path::new(r"C:\Other.exe")), Err(ERROR));
    }
}
