//! Text-only, bounded read for the explicit import action. No history or polling.
use super::{INVALID, MAX_DOCUMENT, Result};
use windows_sys::Win32::{
    Foundation::HGLOBAL,
    System::{
        DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard},
        Memory::{GlobalLock, GlobalSize, GlobalUnlock},
        Ole::CF_UNICODETEXT,
    },
};

struct Clipboard;
impl Drop for Clipboard {
    fn drop(&mut self) {
        // SAFETY: constructed only after opening on this thread.
        unsafe { CloseClipboard() };
    }
}

struct Lock(HGLOBAL);
impl Drop for Lock {
    fn drop(&mut self) {
        // SAFETY: one successful GlobalLock, released before CloseClipboard.
        unsafe { GlobalUnlock(self.0) };
    }
}

pub(super) fn one_link() -> Result<String> {
    const BUSY: &str = "clipboard_unavailable";
    // SAFETY: no window ownership or modification is requested. The clipboard
    // owns the returned HGLOBAL. Keep it open and locked only for the copy.
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err(BUSY);
        }
        let _clipboard = Clipboard;
        let handle = GetClipboardData(CF_UNICODETEXT.into());
        if handle.is_null() {
            return Err(BUSY);
        }
        let count = GlobalSize(handle) / size_of::<u16>();
        let text = GlobalLock(handle).cast::<u16>();
        if text.is_null() {
            return Err(BUSY);
        }
        let _lock = Lock(handle);
        // UTF-16 ends at the first zero. Do not copy any padding past it.
        for n in 0..count.min(MAX_DOCUMENT + 1) {
            if text.add(n).read() == 0 {
                let units = std::slice::from_raw_parts(text, n);
                return String::from_utf16(units).map_err(|_| INVALID);
            }
        }
        Err(INVALID)
    }
}
