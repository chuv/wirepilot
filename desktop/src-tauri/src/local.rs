//! Only inspect directories on local volumes, including any parent components.
use std::{fs::File, path::Path};

#[cfg(windows)]
fn local_device(name: &str) -> bool {
    name.strip_prefix(r"\Device\HarddiskVolume")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(windows)]
// Skip network shares, mapped drives and directory junctions.
pub(crate) fn local_path(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
        FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT, QueryDosDeviceW,
    };
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return false;
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return false;
    };
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    // Resolve only the drive letter in the local DOS namespace. Do not query
    // the filesystem on a redirector, SUBST drive or an unfamiliar mapping.
    let drive = [u16::from(letter), b':' as u16, 0];
    let mut device = [0u16; 512];
    // NUL-terminated drive name and UTF-16 output buffer.
    let size = unsafe { QueryDosDeviceW(drive.as_ptr(), device.as_mut_ptr(), device.len() as u32) };
    if size == 0 {
        return false;
    }
    let end = device.iter().position(|&n| n == 0).unwrap_or(device.len());
    if !local_device(&String::from_utf16_lossy(&device[..end])) {
        return false;
    }
    const SKIP: u32 = FILE_ATTRIBUTE_REPARSE_POINT
        | FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        | FILE_ATTRIBUTE_RECALL_ON_OPEN;
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match part.symlink_metadata() {
            Ok(m) if m.file_attributes() & SKIP != 0 || (part != path && !m.is_dir()) => {
                return false;
            }
            Ok(_) => {}
            Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
        }
    }
    true
}
// Only known paths under the current user's home directory. Reject symlinks,
// special files and hard links, including redirected parent directories.
#[cfg(target_os = "macos")]
pub(crate) fn local_path(path: &Path) -> bool {
    use std::{io::ErrorKind, os::unix::fs::MetadataExt, path::Component};
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        match part.symlink_metadata() {
            Ok(m) if m.is_dir() || (part == path && m.is_file() && m.nlink() == 1) => (),
            Err(e) if e.kind() == ErrorKind::NotFound => return true,
            _ => return false,
        }
    }
    true
}

pub(crate) fn open_file(path: &Path) -> crate::Result<Option<File>> {
    open_local(path, false)
}

pub(crate) fn open_local(path: &Path, append: bool) -> crate::Result<Option<File>> {
    use std::io::ErrorKind;
    const FAILED: &str = "source_scan_failed";
    if !local_path(path) {
        return Err(FAILED);
    }
    let mut options = File::options();
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.read(true).append(append).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(FAILED),
    };
    let meta = file.metadata().map_err(|_| FAILED)?;
    if !meta.is_file() {
        return Err(FAILED);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(FAILED);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // The borrowed handle and the writable output both outlive the call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || info.nNumberOfLinks != 1
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(FAILED);
        }
    }
    Ok(Some(file))
}

// Binary property lists may refer to a single large object repeatedly.
// Bound the expanded stream as well as the bytes read from disk.
#[cfg(target_os = "macos")]
pub(crate) fn decode_plist(bytes: &[u8]) -> Option<plist::Value> {
    use plist::{
        Value,
        stream::{Event, Reader},
    };
    use std::io::Cursor;
    let mut budget = 3 * bytes.len() + 4096;
    let mut depth = 0usize;
    let stream = Reader::new(Cursor::new(bytes))
        .take(65536)
        .take_while(|item| {
            let cost = match item {
                Ok(Event::StartArray(n) | Event::StartDictionary(n)) => {
                    if n.is_some_and(|len| len > 16384) {
                        return false;
                    }
                    depth += 1;
                    1
                }
                Ok(Event::EndCollection) => {
                    depth = depth.saturating_sub(1);
                    1
                }
                Ok(Event::Data(v)) => v.len(),
                Ok(Event::String(s)) => s.len(),
                _ => 1,
            };
            if cost > budget || depth > 16 {
                return false;
            }
            budget -= cost;
            true
        });
    Value::from_events(stream).ok()
}

pub(crate) fn profile_title(raw: &str) -> Option<String> {
    // Hiddify may use a URL, a domain or a share code as a profile's name.
    // Accept short human names and avoid partially redacting a secret.
    let clean = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = clean
        .trim_matches(|c: char| !c.is_alphanumeric() && !c.is_ascii())
        .trim();
    if text.is_empty()
        || text.chars().count() > 42
        || !text.chars().any(char::is_alphabetic)
        || !text
            .chars()
            .all(|c| c.is_alphabetic() || c.is_ascii_digit() || " -()•".contains(c))
        || text.split([' ', '-', '(', ')', '•']).any(|s| {
            let digits = s.chars().filter(char::is_ascii_digit).count();
            s.chars().count() > 18
                || digits > 3
                || (digits > 0 && !s.chars().all(|c| c.is_ascii_digit()))
                || matches!(
                    s.to_lowercase().as_str(),
                    "token"
                        | "key"
                        | "secret"
                        | "password"
                        | "uuid"
                        | "auth"
                        | "api"
                        | "пароль"
                        | "ключ"
                )
        })
    {
        return None;
    }
    Some(text.to_owned())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn mapped_or_ambiguous_drives_are_rejected_before_io() {
        assert!(local_device(r"\Device\HarddiskVolume17"));
        for device in [
            r"\Device\Mup\demo\share",
            r"\Device\LanmanRedirector\demo",
            r"\??\C:\Demo",
            r"\Device\HarddiskVolume",
            r"\Device\HarddiskVolume17\Other",
        ] {
            assert!(!local_device(device));
        }
    }
}
