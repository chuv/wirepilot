//! Ordinary launches never write startup settings. Only an explicit Settings
//! action or the interactive installer can migrate an existing registration.
use crate::Result;

#[cfg(windows)]
mod install;
#[cfg(windows)]
mod task;

#[cfg(windows)]
mod installer;

#[cfg(windows)]
pub(crate) use installer::installer_command;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Options {
    login: bool,
    ask_admin: bool,
    other_copy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    login_error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scheduled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    task_error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    other_task: Option<bool>,
}

/// Run before Tauri acquires its single-instance mutex. Exit the original
/// process only if the shell accepted the explicit elevation request.
pub(crate) fn relaunch() -> bool {
    #[cfg(all(windows, not(test), not(debug_assertions)))]
    return windows::relaunch();
    #[cfg(not(all(windows, not(test), not(debug_assertions))))]
    false
}

#[tauri::command]
pub(crate) async fn startup_options() -> Result<Options> {
    #[cfg(target_os = "macos")]
    return crate::blocking(|| mac_login(None)).await;
    #[cfg(windows)]
    return crate::blocking(|| windows::update(None, None, None)).await;
    #[cfg(not(any(windows, target_os = "macos")))]
    Err("startup_unavailable")
}

/// Passive readiness hint during logon. No DNS, TCP, or provider traffic.
/// A default route can persist briefly on a disconnected DHCP interface.
#[cfg(windows)]
#[tauri::command]
pub(crate) async fn startup_network_ready() -> Result<bool> {
    use windows_sys::Win32::{
        Foundation::NO_ERROR,
        NetworkManagement::IpHelper::{FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2},
        Networking::WinSock::AF_UNSPEC,
    };
    crate::blocking(|| {
        let mut table = std::ptr::null_mut();
        // SAFETY: IP Helper supplies one table of NumEntries records. Copy
        // interface IDs before freeing it and walking a separate snapshot.
        let defaults: Vec<u64> = unsafe {
            if GetIpForwardTable2(AF_UNSPEC, &mut table) != NO_ERROR || table.is_null() {
                return Err("routes_unavailable");
            }
            let rows = std::slice::from_raw_parts(
                std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*table).NumEntries as usize,
            );
            let ids = rows
                .iter()
                .filter(|row| row.DestinationPrefix.PrefixLength == 0)
                .map(|row| row.InterfaceLuid.Value)
                .collect();
            FreeMibTable(table.cast());
            ids
        };
        let mut ready = false;
        crate::system::active_adapters(AF_UNSPEC, |adapter, _| {
            // SAFETY: the OS snapshot initializes the LUID union.
            ready |= !adapter.FirstUnicastAddress.is_null()
                && defaults.contains(&unsafe { adapter.Luid.Value });
            Ok(())
        })?;
        Ok(ready)
    })
    .await
}

#[tauri::command]
pub(crate) async fn set_startup_options(
    login: Option<bool>,
    ask_admin: Option<bool>,
    scheduled: Option<bool>,
) -> Result<Options> {
    #[cfg(target_os = "macos")]
    return crate::blocking(move || {
        if ask_admin.is_some() || scheduled.is_some() || login.is_none() {
            return Err("startup_unavailable");
        }
        mac_login(login)
    })
    .await;
    #[cfg(windows)]
    return crate::blocking(move || {
        if login.is_none() && ask_admin.is_none() {
            return Err("startup_unavailable");
        }
        windows::update(login, ask_admin, scheduled)
    })
    .await;
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (login, ask_admin, scheduled);
        Err("startup_unavailable")
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::local::local_path;
    use std::path::{Path, PathBuf};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        ERROR_UNSUPPORTED_TYPE,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_DWORD, REG_SZ, RRF_NOEXPAND, RRF_RT_REG_DWORD,
        RRF_RT_REG_SZ, RegCloseKey, RegDeleteKeyValueW, RegGetValueW, RegOpenKeyExW,
        RegSetKeyValueW,
    };
    use windows_sys::core::{PCWSTR, w};

    const RUN: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Run");
    const ENTRY: PCWSTR = w!("WirePilot");
    const SETTINGS: PCWSTR = w!(r"Software\WirePilot");
    const ASK_ADMIN: PCWSTR = w!("AskAdmin");
    const ERROR: &str = "startup_unavailable";
    const CONFLICT: &str = "startup_conflict";
    const LIMIT: usize = 260;

    fn is_package(path: &Path) -> bool {
        path.is_absolute()
            && path
                .file_name()
                .is_some_and(|s| s.eq_ignore_ascii_case("WirePilot.exe"))
    }

    fn executable() -> Result<PathBuf> {
        let path = std::env::current_exe().map_err(|_| ERROR)?;
        if !is_package(&path) || !local_path(&path) {
            return Err(ERROR);
        }
        Ok(path)
    }

    fn login_command(exe: &Path) -> Result<String> {
        let path = exe.to_str().ok_or("startup_path")?;
        // Validate old entries lexically. A moved package need not exist,
        // and reading Run must never dereference a stored network path.
        if !is_package(exe)
            || !path.as_bytes()[0].is_ascii_alphabetic()
            || !path[1..].starts_with(":\\")
            || path[3..].contains([':', '/', '"', '%', '<', '>', '|', '?', '*'])
            || path[3..]
                .split('\\')
                .any(|p| p.is_empty() || p.ends_with(['.', ' ']))
            || path.chars().any(char::is_control)
        {
            return Err("startup_path");
        }
        let command = format!("\"{path}\"");
        if command.encode_utf16().count() > LIMIT {
            return Err("startup_path");
        }
        Ok(command)
    }

    fn registration(current: &Path, command: Option<&str>) -> Result<(bool, bool)> {
        let Some(command) = command else {
            return Ok((false, false));
        };
        // Never execute the stored string. Even when replacing an older
        // version, only accept one fully quoted WirePilot path without args.
        let file = command
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or(CONFLICT)?;
        let path = Path::new(file);
        if login_command(path).as_deref() != Ok(command) {
            return Err(CONFLICT);
        }
        let same = current.as_os_str().eq_ignore_ascii_case(path.as_os_str());
        Ok((same, !same))
    }

    fn ask() -> Result<bool> {
        let mut flag = 0u32;
        let mut size = size_of_val(&flag) as u32;
        // SAFETY: both key names are nul-terminated, and the buffer is the
        // indicated byte size. The type filter allows only a DWORD.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                SETTINGS,
                ASK_ADMIN,
                RRF_RT_REG_DWORD,
                null_mut(),
                (&raw mut flag).cast(),
                &mut size,
            )
        };
        match status {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(true),
            ERROR_SUCCESS if size == 4 && flag <= 1 => Ok(flag == 1),
            _ => Err(ERROR),
        }
    }

    fn read_registration(current: &Path) -> Result<(bool, bool)> {
        login_command(current)?;
        let mut buffer = [0u16; LIMIT + 1];
        let mut bytes = size_of_val(&buffer) as u32;
        // SAFETY: a fixed UTF-16 buffer, with one extra code unit for NUL.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                RUN,
                ENTRY,
                RRF_RT_REG_SZ | RRF_NOEXPAND,
                null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        let value = match status {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => None,
            ERROR_SUCCESS if bytes >= 2 && bytes.is_multiple_of(2) => {
                let data = &buffer[..bytes as usize / 2];
                Some(
                    String::from_utf16(data.strip_suffix(&[0]).ok_or(CONFLICT)?)
                        .map_err(|_| CONFLICT)?,
                )
            }
            ERROR_SUCCESS | ERROR_MORE_DATA | ERROR_UNSUPPORTED_TYPE => return Err(CONFLICT),
            _ => return Err(ERROR),
        };
        registration(current, value.as_deref())
    }

    fn writable() -> bool {
        let mut key = null_mut();
        // SAFETY: opening an existing key with KEY_SET_VALUE tests access
        // without creating the key or writing anything on startup.
        match unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, RUN, 0, KEY_SET_VALUE, &mut key) } {
            ERROR_SUCCESS => {
                // SAFETY: only this function owns the newly opened handle.
                unsafe { RegCloseKey(key) };
                true
            }
            // RegSetKeyValueW can create an absent subkey on explicit enable.
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => true,
            _ => false,
        }
    }

    fn settings(ask_admin: bool, run: Result<(bool, bool)>, writable: bool) -> Options {
        let (login, other_copy) = run.unwrap_or_default();
        Options {
            login,
            ask_admin,
            other_copy,
            login_error: run.err().or((!writable).then_some(ERROR)),
            scheduled: None,
            task_error: None,
            other_task: None,
        }
    }

    pub(super) fn options() -> Result<Options> {
        let ask_admin = ask()?;
        let run = executable().and_then(|current| read_registration(&current));
        Ok(settings(ask_admin, run, writable()))
    }

    #[derive(Debug, PartialEq)]
    enum Change {
        Register,
        Unregister,
        Unchanged,
        Ask(bool),
    }

    fn change(current: &Options, login: Option<bool>, ask_admin: Option<bool>) -> Result<Change> {
        match (login, ask_admin) {
            (None, Some(enabled)) => Ok(Change::Ask(enabled)),
            (Some(enabled), None) => {
                if let Some(error) = current.login_error {
                    return Err(error);
                }
                // Disabling this copy must never unregister a different one.
                Ok(match (enabled, current.login) {
                    (true, false) => Change::Register,
                    (false, true) => Change::Unregister,
                    _ => Change::Unchanged,
                })
            }
            _ => Err(ERROR),
        }
    }

    pub(super) fn set(login: Option<bool>, ask_admin: Option<bool>) -> Result<Options> {
        // Never trust the UI's last observation of Run when deciding to write.
        let current = options()?;
        // SAFETY: writes use fixed names and exact byte counts (including
        // the trailing NUL for REG_SZ), and touch only this user's settings.
        let status = unsafe {
            match change(&current, login, ask_admin)? {
                Change::Register => {
                    let value: Vec<u16> = login_command(&executable()?)?
                        .encode_utf16()
                        .chain([0])
                        .collect();
                    RegSetKeyValueW(
                        HKEY_CURRENT_USER,
                        RUN,
                        ENTRY,
                        REG_SZ,
                        value.as_ptr().cast(),
                        size_of_val(value.as_slice()) as u32,
                    )
                }
                Change::Unregister => RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, ENTRY),
                Change::Unchanged => return Ok(current),
                Change::Ask(enabled) => {
                    let value = u32::from(enabled);
                    RegSetKeyValueW(
                        HKEY_CURRENT_USER,
                        SETTINGS,
                        ASK_ADMIN,
                        REG_DWORD,
                        (&raw const value).cast(),
                        size_of_val(&value) as u32,
                    )
                }
            }
        };
        if status != ERROR_SUCCESS {
            return Err(ERROR);
        }
        let saved = options()?;
        if login.is_some()
            && let Some(error) = saved.login_error
        {
            return Err(error);
        }
        if login.is_some_and(|wanted| wanted != saved.login)
            || ask_admin.is_some_and(|wanted| wanted != saved.ask_admin)
        {
            return Err(ERROR);
        }
        Ok(saved)
    }

    pub(super) fn query() -> Result<(PathBuf, task::Registration)> {
        let path = install::target()?;
        let registration = task::query(&path)?;
        Ok((path, registration))
    }

    fn combined(mut state: Options) -> Options {
        use task::Registration::*;
        match query() {
            Ok((_, registration)) => {
                state.scheduled = Some(registration == Current);
                state.other_task = Some(registration == Other);
                state.login |= registration == Current;
                state.other_copy |= registration == Other;
            }
            Err(error) => state.task_error = Some(error),
        }
        state
    }

    // Both mechanisms share one user-facing switch. Serialize the read,
    // ownership check and update across all windows, including settings reload.
    pub(super) fn update(
        login: Option<bool>,
        ask_admin: Option<bool>,
        scheduled: Option<bool>,
    ) -> Result<Options> {
        use task::Registration::*;
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _lock = LOCK.lock().map_err(|_| ERROR)?;
        match (login, ask_admin, scheduled) {
            (None, None, None) => return options().map(combined),
            (None, Some(_), None) => return set(None, ask_admin).map(combined),
            (Some(enabled), None, Some(true)) => {
                if !crate::session::admin() {
                    return Err("startup_admin");
                }
                let (target, registration) = query()?;
                let run = options()?;
                if enabled {
                    if let Some(error) = run.login_error {
                        return Err(error);
                    }
                    install::ensure(&target)?;
                    task::register(&target)?;
                    // Retire only a recognized WirePilot entry. Register first
                    // so a failed installation preserves the old login action.
                    if (run.login || run.other_copy)
                        && let Err(error) = clear_run()
                    {
                        if registration == Missing {
                            let _ = task::remove(&target);
                        }
                        return Err(error);
                    }
                } else {
                    if registration != Current {
                        return Err("startup_task_conflict");
                    }
                    task::remove(&target)?;
                    if run.login {
                        set(Some(false), None)?;
                    }
                }
            }
            (Some(enabled), None, None) => {
                if enabled && query()?.1 != Missing {
                    return Err("startup_task_conflict");
                }
                set(login, None)?;
            }
            _ => return Err(ERROR),
        }
        let current = combined(options()?);
        if let Some(true) = scheduled
            && current.scheduled != login
        {
            return Err(current.task_error.unwrap_or("startup_task_unavailable"));
        }
        Ok(current)
    }

    fn clear_run() -> Result<()> {
        let (here, old) = read_registration(&executable()?)?;
        if !here && !old {
            return Ok(());
        }
        // SAFETY: fixed, terminated names under HKCU. Only the exact Run
        // value recognized above is being replaced by the scheduled task.
        match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, RUN, ENTRY) } {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            _ => Err(ERROR),
        }
    }

    #[cfg(any(test, not(debug_assertions)))]
    fn should_prompt(admin: bool, ask_admin: bool, has_arguments: bool) -> bool {
        !admin && ask_admin && !has_arguments
    }

    #[cfg(all(not(test), not(debug_assertions)))]
    pub(super) fn relaunch() -> bool {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null;
        use windows_sys::Win32::Foundation::{HINSTANCE, HWND};

        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(
                parent: HWND,
                verb: PCWSTR,
                file: PCWSTR,
                args: PCWSTR,
                directory: PCWSTR,
                show: i32,
            ) -> HINSTANCE;
        }
        #[link(name = "ole32")]
        unsafe extern "system" {
            fn CoInitializeEx(reserved: *const c_void, flags: u32) -> i32;
            fn CoUninitialize();
        }

        // Only a plain launch may ask for elevation. --no-elevation also
        // guards against a loop if runas returns a restricted token.
        if !should_prompt(
            crate::session::admin(),
            ask().unwrap_or(false),
            std::env::args_os().nth(1).is_some(),
        ) {
            return false;
        }
        let Ok(path) = executable() else { return false };
        if !crate::session::available() {
            return false;
        }
        let file: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: initialize STA only for the shell call. No registry-provided
        // command, user arguments, shell interpreter or stored credentials.
        unsafe {
            if CoInitializeEx(null(), 0x2 | 0x4) < 0 {
                return false;
            }
            let result = ShellExecuteW(
                null_mut(),
                w!("runas"),
                file.as_ptr(),
                w!("--no-elevation"),
                null(),
                1,
            );
            CoUninitialize();
            // Cancel/error: continue here with the original permissions.
            result as isize > 32
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn prompt_only_on_plain_launch_without_admin_rights() {
            assert!(should_prompt(false, true, false));
            assert!(!should_prompt(true, true, false));
            assert!(!should_prompt(false, false, false));
            assert!(!should_prompt(false, true, true));
        }

        #[test]
        fn quote_the_exact_package_location_and_detect_older_copies() {
            let exe = Path::new(r"C:\Тест папка\WirePilot.exe");
            let line = login_command(exe).unwrap();
            assert_eq!(line, r#""C:\Тест папка\WirePilot.exe""#);
            assert_eq!(registration(exe, None), Ok((false, false)));
            assert_eq!(registration(exe, Some(&line)), Ok((true, false)));
            let older = r#""D:\Old\WirePilot.exe""#;
            assert_eq!(registration(exe, Some(older)), Ok((false, true)));
            for other in [
                r#""C:\Other.exe""#,
                r#""C:\WirePilot.exe" -arg"#,
                r#""WirePilot.exe""#,
                r#""\\host.test\share\WirePilot.exe""#,
                r#""C:\App\..\WirePilot.exe""#,
                r#""C:\App\WirePilot.exe\""#,
                r#""C:\App\WirePilot.exe" "C:\WirePilot.exe""#,
            ] {
                assert_eq!(registration(exe, Some(other)), Err(CONFLICT));
            }
        }

        #[test]
        fn login_errors_leave_uac_readable_and_independently_editable() {
            for error in [CONFLICT, "startup_path", ERROR] {
                let state = settings(false, Err(error), false);
                assert_eq!(
                    serde_json::to_value(&state).unwrap(),
                    serde_json::json!({
                        "login": false, "otherCopy": false, "askAdmin": false, "loginError": error
                    })
                );
                assert_eq!(change(&state, None, Some(true)), Ok(Change::Ask(true)));
                for enabled in [false, true] {
                    assert_eq!(change(&state, Some(enabled), None), Err(error));
                    assert_eq!(change(&state, Some(enabled), Some(true)), Err(ERROR));
                }
            }
            let readonly = settings(true, Ok((true, false)), false);
            assert!(readonly.login && readonly.ask_admin);
            assert_eq!(readonly.login_error, Some(ERROR));
            assert_eq!(change(&readonly, Some(false), None), Err(ERROR));
            assert_eq!(change(&readonly, None, Some(false)), Ok(Change::Ask(false)));
        }

        #[test]
        fn only_explicit_enable_can_replace_a_previous_copy() {
            let exe = Path::new(r"C:\New\WirePilot.exe");
            let state = |line| settings(true, registration(exe, line), true);
            let older = state(Some(r#""D:\Old\WirePilot.exe""#));
            assert!(!older.login && older.other_copy);
            assert!(
                serde_json::to_value(&older)
                    .unwrap()
                    .get("loginError")
                    .is_none()
            );
            assert_eq!(change(&older, None, Some(false)), Ok(Change::Ask(false)));
            assert_eq!(change(&older, Some(false), None), Ok(Change::Unchanged));
            assert_eq!(change(&older, Some(true), None), Ok(Change::Register));
            let current = state(Some(r#""C:\New\WirePilot.exe""#));
            assert_eq!(change(&current, Some(false), None), Ok(Change::Unregister));
            assert_eq!(change(&current, Some(true), None), Ok(Change::Unchanged));
            assert_eq!(
                change(&state(None), Some(false), None),
                Ok(Change::Unchanged)
            );
            assert_eq!(change(&state(None), Some(true), None), Ok(Change::Register));
            assert_eq!(change(&state(None), None, None), Err(ERROR));
        }

        #[test]
        fn enforce_the_registry_command_limit_in_utf16() {
            let base = r"C:\\WirePilot.exe";
            let length = LIMIT - 2 - base.len();
            let path = |n| PathBuf::from(format!("C:\\{}\\WirePilot.exe", "ж".repeat(n)));
            assert_eq!(
                login_command(&path(length)).unwrap().encode_utf16().count(),
                LIMIT
            );
            assert!(login_command(&path(length + 1)).is_err());
            assert!(login_command(Path::new(r"C:\%HOME%\WirePilot.exe")).is_err());
        }
    }
}

#[cfg(target_os = "macos")]
fn mac_login(change: Option<bool>) -> Result<Options> {
    let code = crate::mac_system::login(change);
    if code < 0 {
        return Err("startup_unavailable");
    }
    Ok(Options {
        login: code == 1,
        ask_admin: false,
        other_copy: false,
        login_error: (code == 2).then_some("startup_approval"),
        scheduled: None,
        task_error: None,
        other_task: None,
    })
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub(crate) async fn startup_network_ready() -> Result<bool> {
    crate::blocking(|| Ok(crate::mac_system::network_ready())).await
}
