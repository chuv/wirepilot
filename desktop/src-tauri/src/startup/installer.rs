//! Fixed commands run by the interactive installer before WebView startup.
//! Never accept a path, SID, registration string or executable from the caller.
use super::{install, task::Registration, windows};
use crate::Result;
use std::ffi::OsStr;
use std::os::windows::{
    ffi::OsStrExt,
    io::{AsRawHandle, FromRawHandle, OwnedHandle},
};
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{HANDLE, HWND},
    Security::{
        DuplicateTokenEx, EqualSid, GetTokenInformation, SecurityImpersonation,
        TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
        TokenElevation, TokenPrimary, TokenUser,
    },
    System::Threading::{
        CreateProcessWithTokenW, GetCurrentProcess, OpenProcess, OpenProcessToken,
        PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
    },
};

const FAILED: &str = "installer_unavailable";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    Keep,
    MoveRun,
    MoveTask,
    RemoveRun,
    RemoveTask,
}

// A user may already have registered a portable version or a protected copy.
// Never create a registration on a clean machine or resolve a conflict by
// silently preferring one mechanism over the other.
fn plan(remove: bool, run: bool, previous: bool, task: Registration) -> Result<Action> {
    use Registration::*;
    match (remove, run, previous, task) {
        (_, true, true, _) | (_, true, _, Current | Other) | (_, _, true, Current | Other) => {
            Err(FAILED)
        }
        (false, false, true, Missing) => Ok(Action::MoveRun),
        (false, false, false, Other) => Ok(Action::MoveTask),
        (true, true, false, Missing) => Ok(Action::RemoveRun),
        (true, false, false, Current) => Ok(Action::RemoveTask),
        _ => Ok(Action::Keep),
    }
}

fn migrate(remove: bool) -> Result<()> {
    let run = windows::options()?;
    if let Some(error) = run.login_error {
        return Err(error);
    }
    let (_, task) = windows::query()?;
    match plan(remove, run.login, run.other_copy, task)? {
        Action::Keep => return Ok(()),
        Action::MoveRun => windows::update(Some(true), None, None)?,
        Action::MoveTask => windows::update(Some(true), None, Some(true))?,
        Action::RemoveRun => windows::update(Some(false), None, None)?,
        Action::RemoveTask => windows::update(Some(false), None, Some(true))?,
    };
    Ok(())
}

#[link(name = "user32")]
unsafe extern "system" {
    fn GetShellWindow() -> HWND;
    fn GetWindowThreadProcessId(window: HWND, pid: *mut u32) -> u32;
}

fn token(process: HANDLE, access: u32) -> Result<OwnedHandle> {
    let mut handle = null_mut();
    // SAFETY: the caller keeps the process handle alive. The returned token
    // handle is owned by this process and closed once.
    unsafe {
        if OpenProcessToken(process, access, &mut handle) == 0 {
            return Err(FAILED);
        }
        Ok(OwnedHandle::from_raw_handle(handle))
    }
}

// TOKEN_USER contains a pointer into this same buffer. Keep it stationary
// until both SIDs have been compared.
fn user(token: &OwnedHandle, storage: &mut [usize; 64]) -> Result<*mut std::ffi::c_void> {
    let mut bytes = 0;
    // SAFETY: the buffer is pointer-aligned and its size is in bytes.
    unsafe {
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            size_of_val(storage) as u32,
            &mut bytes,
        ) == 0
        {
            return Err(FAILED);
        }
        Ok((*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

fn shell_token(restart: bool) -> Result<OwnedHandle> {
    let mut pid = 0;
    // SAFETY: the OS supplies the shell window for this session. Open its
    // process for inspection only. No user-supplied PID or process name.
    let shell = unsafe {
        let window = GetShellWindow();
        if window.is_null() || GetWindowThreadProcessId(window, &mut pid) == 0 {
            return Err(FAILED);
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(FAILED);
        }
        OwnedHandle::from_raw_handle(process)
    };
    let access = if restart {
        TOKEN_QUERY | TOKEN_DUPLICATE
    } else {
        TOKEN_QUERY
    };
    let desktop = token(shell.as_raw_handle(), access)?;
    // SAFETY: this pseudo-handle is always valid and never closed.
    let installer = token(unsafe { GetCurrentProcess() }, TOKEN_QUERY)?;
    let (mut a, mut b) = ([0usize; 64], [0usize; 64]);
    let first = user(&desktop, &mut a)?;
    let second = user(&installer, &mut b)?;
    // SAFETY: SIDs returned by GetTokenInformation remain live in a and b.
    if unsafe { EqualSid(first, second) } == 0 {
        return Err(FAILED); // UAC used another user's credentials
    }
    Ok(desktop)
}

fn restart(path: &Path, shell: &OwnedHandle) -> Result<()> {
    let mut info = TOKEN_ELEVATION::default();
    let mut bytes = 0;
    let mut handle = null_mut();
    // SAFETY: use an unelevated primary token from the same interactive user.
    // The restarted app can ask for its usual elevation on its own.
    let primary = unsafe {
        if GetTokenInformation(
            shell.as_raw_handle(),
            TokenElevation,
            (&raw mut info).cast(),
            size_of_val(&info) as u32,
            &mut bytes,
        ) == 0
            || info.TokenIsElevated != 0
            || DuplicateTokenEx(
                shell.as_raw_handle(),
                TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_DUPLICATE,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut handle,
            ) == 0
        {
            return Err(FAILED);
        }
        OwnedHandle::from_raw_handle(handle)
    };
    let wide = |s: &OsStr| s.encode_wide().chain([0]).collect::<Vec<_>>();
    let exe = wide(path.as_os_str());
    let cwd = wide(path.parent().ok_or(FAILED)?.as_os_str());
    let start = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: explicit local app path and working directory are fixed, live
    // UTF-16 buffers. No command line, inherited environment or shell parser.
    unsafe {
        if CreateProcessWithTokenW(
            primary.as_raw_handle(),
            0,
            exe.as_ptr(),
            null_mut(),
            0,
            null(),
            cwd.as_ptr(),
            &start,
            &mut process,
        ) == 0
        {
            return Err(FAILED);
        }
        drop(OwnedHandle::from_raw_handle(process.hProcess));
        drop(OwnedHandle::from_raw_handle(process.hThread));
    }
    Ok(())
}

fn execute(command: &OsStr) -> Result<()> {
    if !crate::session::admin() {
        return Err(FAILED);
    }
    let exe = install::installed_image()?;
    let shell = shell_token(command == "--installer-restart")?;
    if command == "--installer-restart" {
        restart(&exe, &shell)
    } else {
        migrate(command == "--installer-remove")
    }
}

pub(crate) fn installer_command() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next()?;
    if !matches!(
        command.to_str(),
        Some("--installer-migrate" | "--installer-remove" | "--installer-restart")
    ) {
        return None;
    }
    Some(if args.next().is_none() && execute(&command).is_ok() {
        0
    } else {
        1
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Registration::*;

    #[test]
    fn only_move_a_recognized_registration_and_preserve_its_kind() {
        assert_eq!(plan(false, false, false, Missing), Ok(Action::Keep));
        assert_eq!(plan(false, true, false, Missing), Ok(Action::Keep));
        assert_eq!(plan(false, false, false, Current), Ok(Action::Keep));
        assert_eq!(plan(false, false, true, Missing), Ok(Action::MoveRun));
        assert_eq!(plan(false, false, false, Other), Ok(Action::MoveTask));
    }

    #[test]
    fn removal_never_touches_another_copy_and_conflicts_are_not_resolved() {
        assert_eq!(plan(true, true, false, Missing), Ok(Action::RemoveRun));
        assert_eq!(plan(true, false, false, Current), Ok(Action::RemoveTask));
        assert_eq!(plan(true, false, true, Missing), Ok(Action::Keep));
        assert_eq!(plan(true, false, false, Other), Ok(Action::Keep));
        for removing in [false, true] {
            assert!(plan(removing, true, false, Other).is_err());
            assert!(plan(removing, false, true, Current).is_err());
            assert!(plan(removing, true, true, Missing).is_err());
        }
    }
}
