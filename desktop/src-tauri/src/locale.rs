//! Native labels share the WebView's language. Only the WebView persists the
//! choice. Every new process starts with the user's current OS display language.
use crate::Result;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, State, menu::MenuItem};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Language {
    En,
    Ru,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn wp_prefers_russian() -> i32;
    fn wp_notify_route_change(message: *const u8, size: usize);
}

impl Language {
    pub(crate) fn system() -> Self {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
            // SAFETY: no parameters or retained resources. PRIMARYLANGID is
            // the low ten bits of a LANGID, 0x19 is LANG_RUSSIAN.
            if unsafe { GetUserDefaultUILanguage() } & 0x03ff == 0x19 {
                return Self::Ru;
            }
        }
        #[cfg(target_os = "macos")]
        // SAFETY: Swift returns a scalar and retains no references.
        if unsafe { wp_prefers_russian() } == 1 {
            return Self::Ru;
        }
        Self::En
    }

    pub(crate) fn select(self) {
        RUSSIAN.store(self == Self::Ru, Ordering::Relaxed);
    }

    fn text(self, ru: &'static str, en: &'static str) -> &'static str {
        match self {
            Self::Ru => ru,
            Self::En => en,
        }
    }

    pub(crate) fn open(self) -> &'static str {
        self.text("Открыть WirePilot", "Open WirePilot")
    }

    pub(crate) fn quit(self) -> &'static str {
        self.text("Завершить WirePilot", "Quit WirePilot")
    }

    fn change(self, recovered: bool) -> &'static str {
        if recovered {
            self.text(
                "Снова подключён провайдер с более высоким приоритетом.",
                "Switched back to a higher-priority provider.",
            )
        } else {
            self.text(
                "Соединение восстановлено через резервного провайдера.",
                "Reconnected through a backup provider.",
            )
        }
    }
}

// Setup initializes this before creating the first menu or serving commands.
static RUSSIAN: AtomicBool = AtomicBool::new(true);

pub(crate) fn current() -> Language {
    if RUSSIAN.load(Ordering::Relaxed) {
        Language::Ru
    } else {
        Language::En
    }
}

pub(crate) fn text(ru: &'static str, en: &'static str) -> &'static str {
    current().text(ru, en)
}

pub(crate) struct TrayLabels {
    pub open: MenuItem<tauri::Wry>,
    pub quit: MenuItem<tauri::Wry>,
}

#[tauri::command]
pub(crate) fn set_language(language: Language, menu: State<'_, TrayLabels>) -> Result<()> {
    language.select();
    menu.open
        .set_text(language.open())
        .map_err(|_| "tray_unavailable")?;
    menu.quit
        .set_text(language.quit())
        .map_err(|_| "tray_unavailable")
}

// Only a fixed, localized message may appear on the lock screen. Never
// accept arbitrary text, paths, provider names or addresses from the WebView.
#[tauri::command]
pub(crate) fn notify_route_change(app: AppHandle, recovered: bool) -> Result<()> {
    let message = current().change(recovered);
    #[cfg(windows)]
    {
        app.tray_by_id("wirepilot")
            .ok_or("tray_unavailable")?
            .with_inner_tray_icon(move |tray| windows::notify(tray.window_handle(), message))
            .map_err(|_| "tray_unavailable")?
    }
    #[cfg(target_os = "macos")]
    {
        let _ = app;
        // SAFETY: Swift copies this static UTF-8 string before dispatching.
        unsafe { wp_notify_route_change(message.as_ptr(), message.len()) };
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (app, message);
        Err("unsupported_platform")
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use windows_sys::Win32::{
        Foundation::HWND,
        UI::Shell::{
            NIF_INFO, NIF_REALTIME, NIIF_INFO, NIIF_RESPECT_QUIET_TIME, NIM_MODIFY,
            NOTIFYICONDATAW, Shell_NotifyIconW,
        },
    };

    // Use the existing notification-area icon even when WirePilot is elevated.
    // tray-icon 0.24 exposes its dedicated HWND but keeps the sequential
    // Win32 ID private. Try its first few IDs only on that HWND. Querying
    // icon geometry first would miss icons hidden in the overflow area.
    pub(super) fn notify(hwnd: HWND, message: &str) -> Result<()> {
        let mut data = notification(hwnd, message);
        for id in 1..=4 {
            data.uID = id;
            // SAFETY: Tauri keeps its tray HWND alive throughout this callback.
            // The structure and NUL-terminated strings outlive the call.
            // NIM_MODIFY cannot add any new icons.
            if unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) } != 0 {
                return Ok(());
            }
        }
        Err("tray_unavailable")
    }

    fn notification(hwnd: HWND, message: &str) -> NOTIFYICONDATAW {
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uFlags: NIF_INFO | NIF_REALTIME,
            dwInfoFlags: NIIF_INFO | NIIF_RESPECT_QUIET_TIME,
            ..Default::default()
        };
        for (dest, ch) in data.szInfoTitle.iter_mut().zip("WirePilot".encode_utf16()) {
            *dest = ch;
        }
        for (dest, ch) in data.szInfo.iter_mut().take(255).zip(message.encode_utf16()) {
            *dest = ch;
        }
        data
    }

    #[test]
    fn shell_payload_contains_only_the_fixed_event_and_respects_quiet_time() {
        let body = Language::Ru.change(true);
        let data = notification(std::ptr::null_mut(), body);
        assert_eq!(data.uFlags, NIF_INFO | NIF_REALTIME);
        assert_eq!(data.dwInfoFlags, NIIF_INFO | NIIF_RESPECT_QUIET_TIME);
        assert_eq!(
            String::from_utf16_lossy(&data.szInfo).trim_end_matches('\0'),
            body
        );
        assert_eq!(
            String::from_utf16_lossy(&data.szInfoTitle).trim_end_matches('\0'),
            "WirePilot"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_languages_and_tray_commands_are_explicit() {
        for (code, language) in [("ru", Language::Ru), ("en", Language::En)] {
            let json = serde_json::json!(code);
            assert_eq!(serde_json::to_value(language).unwrap(), json);
            assert!(serde_json::from_value::<Language>(json).unwrap() == language);
        }
        for code in ["", "de", "ru_RU", "EN"] {
            assert!(serde_json::from_value::<Language>(serde_json::json!(code)).is_err());
        }
        assert_eq!(Language::En.open(), "Open WirePilot");
        assert_eq!(Language::Ru.quit(), "Завершить WirePilot");
    }

    #[test]
    fn notifications_fit_the_system_buffer_and_distinguish_recovery() {
        for language in [Language::En, Language::Ru] {
            assert_ne!(language.change(true), language.change(false));
            for recovered in [false, true] {
                let message = language.change(recovered);
                assert!(!message.contains('\0') && message.encode_utf16().count() < 256);
                assert_eq!(message.is_ascii(), language == Language::En);
            }
        }
    }
}
