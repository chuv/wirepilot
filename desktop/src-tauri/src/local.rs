//! Only inspect directories on local volumes, including any parent components.
use std::path::Path;
fn local_device(name: &str) -> bool {
    name.strip_prefix(r"\Device\HarddiskVolume")
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
}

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
#[cfg(test)]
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
