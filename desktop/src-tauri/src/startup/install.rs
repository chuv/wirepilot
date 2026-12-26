//! Optional elevated login uses a complete immutable release under Program
//! Files. No directory, filename, digest or command is supplied by the UI.
use crate::{Result, local::local_path};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek};
use std::os::windows::{
    ffi::{OsStrExt, OsStringExt},
    fs::{MetadataExt, OpenOptionsExt},
    io::{AsRawHandle, FromRawHandle},
};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use uuid::Uuid;
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{
        LibraryLoader::GetModuleHandleW,
        ProcessStatus::K32GetMappedFileNameW,
        Registry::{
            HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY, RegGetValueW,
        },
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, FILE_PERSISTENT_ACLS},
        Threading::GetCurrentProcess,
    },
};
use windows_sys::core::{PCWSTR, w};

const BAD: &str = "startup_install";
const EXE: &str = "WirePilot.exe";
const VPN: &str = r"bin\openconnect";
const BRIDGE: &str = include_str!("../../../bridge-windows.sha256");
const OPENCONNECT: &str = include_str!("../../../openconnect/windows-amd64.sha256");
const SCRIPT: &[u8] = include_bytes!("../../../openconnect/vpnc-script-win.js");
const POLICY: PCWSTR = w!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)");
const INSTALLER: PCWSTR = w!("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

type Manifest = BTreeMap<PathBuf, String>;

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn program_files() -> Result<PathBuf> {
    let mut buffer = [0u16; 260];
    let mut bytes = size_of_val(&buffer) as u32;
    // SAFETY: HKLM 64-bit machine value only, no environment expansion.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion"),
            w!("ProgramFilesDir"),
            RRF_RT_REG_SZ | RRF_NOEXPAND | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS || !bytes.is_multiple_of(2) {
        return Err(BAD);
    }
    let raw = buffer[..bytes as usize / 2].strip_suffix(&[0]).ok_or(BAD)?;
    let dir = PathBuf::from(String::from_utf16(raw).map_err(|_| BAD)?);
    let path = dir.to_str().ok_or(BAD)?;
    if !dir.is_absolute()
        || !path.as_bytes()[0].is_ascii_alphabetic()
        || !path[1..].starts_with(":\\")
        || path[3..].contains([':', '/', '"', '%', '<', '>', '|', '?', '*'])
        || path[3..]
            .split('\\')
            .any(|p| p.is_empty() || p.ends_with(['.', ' ']))
        || path.chars().any(char::is_control)
        || !local_path(&dir)
        || !dir.is_dir()
    {
        return Err(BAD);
    }
    Ok(dir)
}

fn checked_root() -> Result<PathBuf> {
    let root = program_files()?;
    check_ancestors(&root)?;
    Ok(root)
}

pub(super) fn installed_image() -> Result<PathBuf> {
    let expected = checked_root()?.join("WirePilot Desktop").join(EXE);
    let (path, image, _) = current()?;
    if !path.as_os_str().eq_ignore_ascii_case(expected.as_os_str()) {
        return Err(BAD);
    }
    protected(&open(path.parent().ok_or(BAD)?, true)?, false)?;
    protected(&image, false)?;
    Ok(path)
}

fn digest(file: &mut File) -> Result<String> {
    let mut hash = Sha256::new();
    io::copy(file, &mut hash).map_err(|_| BAD)?;
    file.rewind().map_err(|_| BAD)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn open(path: &Path, directory: bool) -> Result<File> {
    if !local_path(path) {
        return Err(BAD);
    }
    let mut opts = OpenOptions::new();
    opts.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    if directory {
        opts.access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    } else {
        opts.share_mode(FILE_SHARE_READ);
    }
    let file = opts.open(path).map_err(|_| BAD)?;
    let meta = file.metadata().map_err(|_| BAD)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || meta.is_dir() != directory {
        return Err(BAD);
    }
    if !directory {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the live file handle supplies exactly one information record.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || info.nNumberOfLinks != 1
        {
            return Err(BAD);
        }
    }
    Ok(file)
}

fn current() -> Result<(PathBuf, File, String)> {
    let exe = std::env::current_exe().map_err(|_| BAD)?;
    if !exe
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(EXE))
    {
        return Err(BAD);
    }
    let mut file = open(&exe, false)?;
    // Bind the open file to the path of the running image in the NT device
    // namespace. Reject a renamed parent or redirected path before copying.
    let mut mapped = vec![0u16; 32768];
    let mut actual = vec![0u16; 32768];
    // SAFETY: the module and pseudo-handle are borrowed. Lengths are WCHARs.
    let (a, b) = unsafe {
        let base = GetModuleHandleW(null());
        if base.is_null() {
            return Err(BAD);
        }
        (
            K32GetMappedFileNameW(
                GetCurrentProcess(),
                base,
                mapped.as_mut_ptr(),
                mapped.len() as u32,
            ) as usize,
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                actual.as_mut_ptr(),
                actual.len() as u32,
                VOLUME_NAME_NT,
            ) as usize,
        )
    };
    if a == 0
        || b == 0
        || a >= mapped.len()
        || b >= actual.len()
        || !OsString::from_wide(&mapped[..a])
            .eq_ignore_ascii_case(OsString::from_wide(&actual[..b]))
    {
        return Err(BAD);
    }
    let sha = digest(&mut file)?;
    Ok((exe, file, sha))
}

fn destination(root: &Path, sha: &str) -> PathBuf {
    root.join("WirePilot")
        .join(format!("{}-{sha}", env!("CARGO_PKG_VERSION")))
        .join(EXE)
}

pub(super) fn target() -> Result<PathBuf> {
    let (_, _, sha) = current()?;
    Ok(destination(&program_files()?, &sha))
}

fn manifest(sha: &str, manager: Option<&str>, bridge: Option<&str>) -> Result<Manifest> {
    let mut files = Manifest::new();
    let mut add = |path: PathBuf, hash: &str| {
        if hash.len() != 64
            || !hash.bytes().all(|c| c.is_ascii_hexdigit())
            || files.insert(path, hash.to_ascii_lowercase()).is_some()
        {
            return Err(BAD);
        }
        Ok(())
    };
    add(EXE.into(), sha)?;
    add(r"bin\wp-manager.exe".into(), manager.ok_or(BAD)?)?;
    add(r"bin\wirepilot-bridge.exe".into(), bridge.ok_or(BAD)?)?;
    add(
        r"bin\sing-box.exe".into(),
        include_str!("../../../core/windows-amd64.sha256").trim(),
    )?;
    for (folder, list, expected) in [("bin", BRIDGE, 3), (VPN, OPENCONNECT, 16)] {
        if list.lines().count() != expected {
            return Err(BAD);
        }
        for line in list.lines() {
            let (hash, name) = line.split_once("  ").ok_or(BAD)?;
            if !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                || !matches!(name.rsplit_once('.'), Some((_, "exe" | "dll" | "sys")))
            {
                return Err(BAD);
            }
            add(Path::new(folder).join(name), hash)?;
        }
    }
    add(
        Path::new(VPN).join("vpnc-script-win.js"),
        &format!("{:x}", Sha256::digest(SCRIPT)),
    )?;
    Ok(files)
}

// Both security APIs allocate with LocalAlloc.
struct Local(PSECURITY_DESCRIPTOR);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: this wrapper is the sole owner.
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn descriptor(text: PCWSTR) -> Result<Local> {
    let mut sd = null_mut();
    // SAFETY: the caller passes a static nul-terminated SDDL literal.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text,
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(BAD);
    }
    Ok(Local(sd))
}

fn trusted(sid: PSID) -> bool {
    // SAFETY: callers supply valid SIDs in a live, validated descriptor.
    // The Windows servicing account (TrustedInstaller) normally owns Program Files.
    unsafe {
        if sid.is_null() || IsValidSid(sid) == 0 {
            return false;
        }
        if IsWellKnownSid(sid, WinLocalSystemSid) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        {
            return true;
        }
        let mut service = null_mut();
        if ConvertStringSidToSidW(INSTALLER, &mut service) == 0 {
            return false;
        }
        EqualSid(sid, Local(service).0) != 0
    }
}

fn check_acl(sd: &Local, volume_root: bool) -> Result<()> {
    // On the drive root, users may create *other* directories but must not be
    // able to replace Program Files. Below it, also forbid creation and writes.
    let mut modify =
        GENERIC_WRITE | GENERIC_ALL | DELETE | WRITE_OWNER | WRITE_DAC | FILE_DELETE_CHILD;
    if !volume_root {
        modify |= FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;
    }
    let mut owner = null_mut();
    let mut acl = null_mut();
    let (mut present, mut defaulted) = (0, 0);
    // SAFETY: GetSecurityInfo or the SDDL parser supplied this descriptor.
    // Both it and the checked DACL remain valid throughout ACE traversal.
    unsafe {
        if GetSecurityDescriptorOwner(sd.0, &mut owner, &mut defaulted) == 0
            || !trusted(owner)
            || GetSecurityDescriptorDacl(sd.0, &mut present, &mut acl, &mut defaulted) == 0
            || present == 0
            || acl.is_null()
            || IsValidAcl(acl) == 0
        {
            return Err(BAD);
        }
        for i in 0..u32::from((*acl).AceCount) {
            let mut raw = null_mut();
            if GetAce(acl, i, &mut raw) == 0 || raw.is_null() {
                return Err(BAD);
            }
            let head = &*raw.cast::<ACE_HEADER>();
            if u32::from(head.AceFlags) & INHERIT_ONLY_ACE != 0
                || u32::from(head.AceType) == ACCESS_DENIED_ACE_TYPE
            {
                continue;
            }
            if u32::from(head.AceType) != ACCESS_ALLOWED_ACE_TYPE
                || usize::from(head.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            {
                return Err(BAD);
            }
            let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
            if (*ace).Mask & modify != 0 && !trusted((&raw mut (*ace).SidStart).cast()) {
                return Err(BAD);
            }
        }
    }
    Ok(())
}

fn protected(file: &File, volume_root: bool) -> Result<()> {
    let mut sd = null_mut();
    // SAFETY: read owner and ACL from the opened object, not a second lookup.
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS || sd.is_null() {
        return Err(BAD);
    }
    check_acl(&Local(sd), volume_root)
}

fn check_ancestors(root: &Path) -> Result<()> {
    for path in root.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let volume_root = path.parent().is_none();
        if volume_root {
            let mut flags = 0;
            // SAFETY: the root is a terminated local drive name. Other outputs are optional.
            if unsafe {
                GetVolumeInformationW(
                    wide(path).as_ptr(),
                    null_mut(),
                    0,
                    null_mut(),
                    null_mut(),
                    &mut flags,
                    null_mut(),
                    0,
                )
            } == 0
                || flags & FILE_PERSISTENT_ACLS == 0
            {
                return Err(BAD);
            }
        }
        protected(&open(path, true)?, volume_root)?;
    }
    Ok(())
}

// Set owner and protected DACL at creation, never repair or take ownership
// of an existing path. Only SYSTEM and Administrators may modify this tree.
fn create_dir(path: &Path, attrs: &SECURITY_ATTRIBUTES) -> Result<()> {
    // SAFETY: the terminated path and the descriptor live through this call.
    if unsafe { CreateDirectoryW(wide(path).as_ptr(), attrs) } == 0 {
        return Err(BAD);
    }
    protected(&open(path, true)?, false)
}

fn copy(from: &mut File, to: &Path, attrs: &SECURITY_ATTRIBUTES) -> Result<()> {
    // CREATE_NEW cannot overwrite an existing file or follow a destination link.
    // SAFETY: the handle returned on success is transferred once to File.
    let mut out = unsafe {
        let h = CreateFileW(
            wide(to).as_ptr(),
            GENERIC_WRITE | READ_CONTROL,
            0,
            attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(BAD);
        }
        File::from_raw_handle(h)
    };
    protected(&out, false)?;
    // Copy the verified unnamed stream only, never portable ACLs or ADS.
    io::copy(from, &mut out).map_err(|_| BAD)?;
    out.sync_all().map_err(|_| BAD)
}

fn check_tree(path: &Path, files: &Manifest) -> Result<()> {
    for folder in ["", "bin", VPN] {
        let dir = if folder.is_empty() {
            path.to_owned()
        } else {
            path.join(folder)
        };
        protected(&open(&dir, true)?, false)?;
        // Every expected file and folder is opened below. An exact count
        // also rules out extra DLLs or scripts beside the verified images.
        let mut count = 0;
        for entry in fs::read_dir(&dir).map_err(|_| BAD)? {
            let name = entry.map_err(|_| BAD)?.file_name();
            let rel = Path::new(folder).join(name);
            if rel != Path::new("bin") && rel != Path::new(VPN) && !files.contains_key(&rel) {
                return Err(BAD);
            }
            count += 1;
        }
        if count
            != match folder {
                "" => 2,
                "bin" => 7,
                _ => 17,
            }
        {
            return Err(BAD);
        }
    }
    for (name, expected) in files {
        let mut file = open(&path.join(name), false)?;
        protected(&file, false)?;
        if digest(&mut file)? != *expected {
            return Err(BAD);
        }
    }
    Ok(())
}

pub(super) fn ensure(requested: &Path) -> Result<()> {
    if !crate::session::admin() {
        return Err("startup_admin");
    }
    let (source, mut image, sha) = current()?;
    let root = program_files()?;
    let dest = destination(&root, &sha);
    if requested.as_os_str() != dest.as_os_str() || !local_path(&dest) {
        return Err(BAD);
    }
    let files = manifest(
        &sha,
        option_env!("WIREPILOT_MANAGER_SHA256"),
        option_env!("WIREPILOT_BRIDGE_SHA256"),
    )?;
    let version = dest.parent().ok_or(BAD)?;
    let base = version.parent().ok_or(BAD)?;
    check_ancestors(&root)?;
    let sd = descriptor(POLICY)?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    if base.try_exists().map_err(|_| BAD)? {
        protected(&open(base, true)?, false)?;
    } else {
        create_dir(base, &attrs)?;
    }
    if version.try_exists().map_err(|_| BAD)? {
        return check_tree(version, &files);
    }

    // Publish a complete, verified directory without replacing any version.
    let src = source.parent().ok_or(BAD)?;
    let stage = base.join(format!(".install-{}", Uuid::new_v4()));
    create_dir(&stage, &attrs)?;
    let result = (|| {
        create_dir(&stage.join("bin"), &attrs)?;
        create_dir(&stage.join(VPN), &attrs)?;
        copy(&mut image, &stage.join(EXE), &attrs)?;
        for (name, expected) in &files {
            if name == Path::new(EXE) {
                continue;
            }
            let mut input = open(&src.join(name), false)?;
            if digest(&mut input)? != *expected {
                return Err(BAD);
            }
            copy(&mut input, &stage.join(name), &attrs)?;
        }
        check_tree(&stage, &files)?;
        // SAFETY: two local paths under the same protected directory. No
        // MOVEFILE_REPLACE_EXISTING and no cross-volume fallback.
        if unsafe {
            MoveFileExW(
                wide(&stage).as_ptr(),
                wide(version).as_ptr(),
                MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(BAD);
        }
        Ok(())
    })();
    if result.is_err() {
        // Only this attempt's staging directory, never a pre-existing tree.
        for name in files.keys() {
            let _ = fs::remove_file(stage.join(name));
        }
        let _ = fs::remove_dir(stage.join(VPN));
        let _ = fs::remove_dir(stage.join("bin"));
        let _ = fs::remove_dir(stage);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_release_only() {
        let hash = "a".repeat(64);
        let files = manifest(&hash, Some(&hash), Some(&hash)).unwrap();
        assert_eq!(files.len(), 24);
        assert_eq!(files.keys().filter(|n| n.starts_with("bin")).count(), 23);
        for name in [
            EXE,
            r"bin\ProxyBridgeCore.dll",
            r"bin\openconnect\openconnect.exe",
            r"bin\openconnect\vpnc-script-win.js",
        ] {
            assert!(files.contains_key(Path::new(name)));
        }
        assert!(manifest(&hash, None, Some(&hash)).is_err());
        assert!(manifest(&hash, Some(&hash), Some("bad")).is_err());
        let installed = destination(Path::new(r"X:\Program Files"), &hash);
        assert_eq!(
            installed,
            PathBuf::from(format!(
                r"X:\Program Files\WirePilot\{}-{hash}\WirePilot.exe",
                env!("CARGO_PKG_VERSION")
            ))
        );
    }

    // Parse synthetic descriptors in memory only. Do not query or change any
    // real ACL, Program Files tree, scheduler task or autostart registration.
    #[test]
    fn reject_untrusted_owners_and_mutable_ancestors() {
        assert!(check_acl(&descriptor(POLICY).unwrap(), false).is_ok());
        let drive = descriptor(w!("O:SYD:(A;;FA;;;SY)(A;;0x4;;;AU)")).unwrap();
        assert!(check_acl(&drive, true).is_ok());
        assert!(check_acl(&drive, false).is_err());
        let protected =
            descriptor(w!("O:BAD:(A;;FA;;;SY)(A;OICIIO;FA;;;CO)(A;;FRFX;;;BU)")).unwrap();
        assert!(check_acl(&protected, false).is_ok());
        for bad in [
            w!("O:BUD:(A;;FRFX;;;BU)"),
            w!("O:SYD:(A;;GA;;;WD)"),
            w!("O:BAD:(A;;WD;;;BU)"),
            w!("O:BAD:(A;;0x40;;;AU)"),
        ] {
            let sd = descriptor(bad).unwrap();
            assert!(check_acl(&sd, false).is_err());
            assert!(check_acl(&sd, true).is_err());
        }
    }
}
