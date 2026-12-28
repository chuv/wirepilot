//! The WebView can select a SmartProxy page, never supply a URL or command.
use crate::Result;
use std::{collections::HashMap, process::Command};

const FAILED: &str = "smartproxy_open_failed";

fn url(page: &str) -> Result<&'static str> {
    // The offline preview links to the same pages. Never read a runtime file.
    let pages: HashMap<&str, &str> =
        serde_json::from_str(include_str!("../smartproxy.json")).map_err(|_| FAILED)?;
    pages.get(page).copied().ok_or(FAILED)
}

#[tauri::command]
pub(crate) async fn open_smartproxy(page: String) -> Result<()> {
    let target = url(&page)?;
    crate::blocking(move || open(target)).await
}

#[cfg(windows)]
fn open(target: &'static str) -> Result<()> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
    use windows_sys::Win32::{
        System::SystemInformation::GetSystemWindowsDirectoryW,
        UI::WindowsAndMessaging::GetShellWindow,
    };

    // Let the interactive shell handle HTTPS. Starting the registered browser
    // directly could give it WirePilot's elevation and kill-on-close job.
    let mut buf = [0u16; 32768];
    // SAFETY: the OS owns the borrowed window and the buffer length is in WCHARs.
    let len = unsafe {
        if GetShellWindow().is_null() {
            return Err(FAILED);
        }
        GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) as usize
    };
    if len == 0 || len >= buf.len() {
        return Err(FAILED);
    }
    let dir = PathBuf::from(OsString::from_wide(&buf[..len]));
    // Explorer's exit code does not report whether the page was opened.
    Command::new(dir.join("explorer.exe"))
        .current_dir(dir)
        .arg(target)
        .spawn()
        .map(|_| ())
        .map_err(|_| FAILED)
}

#[cfg(target_os = "macos")]
fn open(target: &'static str) -> Result<()> {
    if Command::new("/usr/bin/open")
        .arg(target)
        .status()
        .is_ok_and(|status| status.success())
    {
        Ok(())
    } else {
        Err(FAILED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_smartproxy_pages() {
        for (page, host) in [
            ("home", "github.com"),
            ("chrome", "chromewebstore.google.com"),
            ("firefox", "addons.mozilla.org"),
            ("edge", "microsoftedge.microsoft.com"),
        ] {
            let target = url::Url::parse(url(page).unwrap()).unwrap();
            assert_eq!(target.scheme(), "https");
            assert_eq!(target.host_str(), Some(host));
        }
        for page in [
            "",
            "chrome ",
            "edge/extra",
            "https://example.test",
            "file:///",
        ] {
            assert_eq!(url(page), Err(FAILED));
        }
    }
}
