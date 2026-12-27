//! Stable releases only. The WebView can request a version but never supplies
//! a path, URL, signature, signing key, installer argument or executable.
use crate::{Desktop, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use tauri::{AppHandle, Manager};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(test)]
mod tests;

const REPO: &str = "https://github.com/chuv/wirepilot/releases";
const PIN: &str = include_str!("../../update-signing.sha256");
const INVALID: &str = "update_invalid";
const STALE: &str = "update_stale";
const OFFLINE: &str = "update_offline";
const STORAGE: &str = "update_storage";
const INSTALL: &str = "update_install";
const CANCELLED: &str = "update_cancelled";
const MANIFEST_LIMIT: u64 = 8192;
const INSTALLER_LIMIT: u64 = 128 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u8,
    product: String,
    version: String,
    windows: Artifact,
    macos: Artifact,
}

#[derive(Clone, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Artifact {
    sha256: String,
    size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Release {
    version: String,
    artifact: Artifact,
}

#[derive(Serialize)]
pub(crate) struct Offer {
    version: String,
    size: u64,
}

fn version_parts(version: &str) -> Result<[u32; 3]> {
    let mut fields = version.split('.');
    let mut parts = [0; 3];
    for part in &mut parts {
        let field = fields.next().ok_or(INVALID)?;
        *part = field.parse().map_err(|_| INVALID)?;
        if field != part.to_string() {
            return Err(INVALID);
        }
    }
    if fields.next().is_some() {
        return Err(INVALID);
    }
    Ok(parts)
}

fn digest_ok(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn configured() -> bool {
    digest_ok(PIN.trim())
        && cfg!(any(
            all(windows, target_arch = "x86_64"),
            all(target_os = "macos", target_arch = "aarch64")
        ))
}

fn verify_manifest(bytes: &[u8], pin: &str, current: &str) -> Result<Option<Release>> {
    if bytes.len() as u64 > MANIFEST_LIMIT {
        return Err(INVALID);
    }
    let signed: Envelope = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let key: [u8; 32] = STANDARD
        .decode(signed.public_key)
        .map_err(|_| INVALID)?
        .try_into()
        .map_err(|_| INVALID)?;
    if format!("{:x}", Sha256::digest(key)) != pin {
        return Err(INVALID);
    }
    let payload = STANDARD.decode(signed.payload).map_err(|_| INVALID)?;
    let signature = Signature::from_slice(&STANDARD.decode(signed.signature).map_err(|_| INVALID)?)
        .map_err(|_| INVALID)?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| INVALID)?
        .verify_strict(&payload, &signature)
        .map_err(|_| INVALID)?;

    let doc: Manifest = serde_json::from_slice(&payload).map_err(|_| INVALID)?;
    if doc.schema != 1 || doc.product != "dev.wirepilot.desktop" {
        return Err(INVALID);
    }
    for file in [&doc.windows, &doc.macos] {
        if !(1..=INSTALLER_LIMIT).contains(&file.size) || !digest_ok(&file.sha256) {
            return Err(INVALID);
        }
    }
    if version_parts(&doc.version)? <= version_parts(current)? {
        return Ok(None);
    }
    let artifact = if cfg!(windows) {
        doc.windows
    } else {
        doc.macos
    };
    Ok(Some(Release {
        version: doc.version,
        artifact,
    }))
}

impl Release {
    fn filename(&self) -> String {
        let suffix = if cfg!(windows) {
            "windows-x64.exe"
        } else {
            "macos-arm64.pkg"
        };
        format!("WirePilot-{}-{suffix}", self.version)
    }
    fn url(&self) -> String {
        format!("{REPO}/download/v{}/{}", self.version, self.filename())
    }
    fn verify(&self, mut input: impl Read) -> Result<()> {
        let mut digest = Sha256::new();
        let size = io::copy(
            &mut input.by_ref().take(self.artifact.size + 1),
            &mut digest,
        )
        .map_err(|_| STORAGE)?;
        if size != self.artifact.size || format!("{:x}", digest.finalize()) != self.artifact.sha256
        {
            return Err(INVALID);
        }
        Ok(())
    }
}

// System curl uses the platform trust store. Disable user config, proxies,
// protocol changes and credential forwarding. GitHub redirects asset downloads.
fn fetch(url: &str, limit: u64, out: &mut impl Write) -> Result<()> {
    let system = crate::health::system_dir().map_err(|_| OFFLINE)?;
    let mut cmd = Command::new(system.join(if cfg!(windows) { "curl.exe" } else { "curl" }));
    cmd.current_dir(&system).env_clear();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.env("SystemRoot", system.parent().ok_or(OFFLINE)?)
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    let mut child = cmd
        .args([
            "-q",
            "--silent",
            "--fail",
            "--write-out",
            "%{stderr}%{http_code}",
            "--globoff",
            "--location",
            "--max-redirs",
            "4",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--noproxy",
            "*",
            "--connect-timeout",
            "8",
            "--max-time",
            if limit == MANIFEST_LIMIT { "20" } else { "240" },
            "--max-filesize",
            &limit.to_string(),
            "--url",
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| OFFLINE)?;
    let result = io::copy(
        &mut child.stdout.take().expect("piped stdout").take(limit + 1),
        out,
    );
    if !matches!(&result, Ok(n) if *n <= limit) {
        let _ = child.kill();
    }
    let response = child.wait_with_output().map_err(|_| OFFLINE)?;
    let status = response.status;
    if result.map_err(|_| STORAGE)? > limit || status.code() == Some(63) {
        return Err(INVALID);
    }
    if status.code() == Some(22) && response.stderr == b"404" {
        return Err("update_not_found");
    }
    if !status.success() || response.stderr != b"200" {
        return Err(OFFLINE);
    }
    Ok(())
}

#[derive(Default)]
struct State {
    release: Option<Release>,
    ready: Option<tempfile::TempDir>,
}

#[derive(Default)]
pub(crate) struct Updater(Mutex<State>);

impl State {
    fn select(&mut self, next: Option<Release>) -> Result<Option<Offer>> {
        // Never reuse a previous download if a tag has been replaced.
        if self.release != next {
            let replaced = self
                .release
                .as_ref()
                .zip(next.as_ref())
                .is_some_and(|(old, new)| old.version == new.version);
            self.ready = None;
            self.release = next;
            if replaced {
                self.release = None;
                return Err(INVALID);
            }
        }
        Ok(self.release.as_ref().map(|r| Offer {
            version: r.version.clone(),
            size: r.artifact.size,
        }))
    }

    fn require(&self, version: &str) -> Result<&Release> {
        self.release
            .as_ref()
            .filter(|r| r.version == version)
            .ok_or(STALE)
    }

    fn checked_file(&mut self, version: &str) -> Result<(std::path::PathBuf, File)> {
        let release = self.require(version)?;
        let path = self
            .ready
            .as_ref()
            .ok_or(STALE)?
            .path()
            .join(release.filename());
        let checked = open_installer(&path).and_then(|file| {
            release.verify(&file)?;
            Ok((path, file))
        });
        if checked.is_err() {
            self.ready = None;
        }
        checked.map_err(|_| INVALID)
    }

    fn download(&mut self, version: &str) -> Result<()> {
        if self.ready.is_some() && self.checked_file(version).is_ok() {
            return Ok(());
        }
        let release = self.require(version)?;
        let dir = staging_dir()?;
        let path = dir.path().join(release.filename());
        let mut output = File::create_new(&path).map_err(|_| STORAGE)?;
        fetch(&release.url(), release.artifact.size, &mut output).map_err(|err| {
            if err == "update_not_found" {
                STALE
            } else {
                err
            }
        })?;
        output.sync_all().map_err(|_| STORAGE)?;
        drop(output);
        release.verify(open_installer(&path)?)?;
        self.ready = Some(dir);
        Ok(())
    }

    fn install(&mut self, version: &str, app: &AppHandle) -> Result<()> {
        self.require(version)?;
        if self.ready.is_none() {
            return Err(STALE);
        }
        let description = match crate::locale::current() {
            crate::locale::Language::Ru => format!(
                "Установить WirePilot {version}?\n\nWirePilot закроется и остановит прокси, перехват и встроенный VPN. Соединения могут прерваться. Заверши установку в системном мастере."
            ),
            crate::locale::Language::En => format!(
                "Install WirePilot {version}?\n\nWirePilot will quit and stop the proxy, interception and built-in VPN. This may interrupt connections. Follow the prompts in the system installer."
            ),
        };
        let confirmed = rfd::MessageDialog::new()
            .set_title(crate::locale::text(
                "Обновление WirePilot",
                "WirePilot update",
            ))
            .set_description(description)
            .set_buttons(rfd::MessageButtons::OkCancel)
            .show();
        if confirmed != rfd::MessageDialogResult::Ok {
            return Err(CANCELLED);
        }
        app.state::<Desktop>()
            .check_active()
            .map_err(|_| "update_busy")?;
        // Re-open and re-hash after the prompt. Hold the read pin through launch.
        let (path, file) = self.checked_file(version)?;
        #[cfg(target_os = "macos")]
        macos::launch(&path, &file, self.require(version)?)?;
        #[cfg(windows)]
        launch(&path)?;
        drop(file);
        // The installer can still need the package after our event loop exits.
        let _ = self.ready.take().ok_or(STALE)?.keep();
        crate::quit_from_tray(app);
        Ok(())
    }
}

fn staging_dir() -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("WirePilot-update-");
    #[cfg(windows)]
    {
        // Elevated launches must not trust the user's TEMP or launch a setup
        // program from a user-controlled directory.
        let root = if crate::session::admin() {
            crate::health::system_dir()
                .map_err(|_| STORAGE)?
                .parent()
                .ok_or(STORAGE)?
                .join("Temp")
        } else {
            std::env::temp_dir()
        };
        if !root.is_dir() || !crate::local::local_path(&root) {
            return Err(STORAGE);
        }
        builder.tempdir_in(root).map_err(|_| STORAGE)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        builder
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|_| STORAGE)
    }
}

fn open_installer(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        if !crate::local::local_path(path) {
            return Err(INVALID);
        }
        opts.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Err(INVALID);
    }
    opts.open(path).map_err(|_| STORAGE)
}

#[cfg(target_os = "macos")]
fn same_file(file: &File, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().map_err(|_| INVALID)?;
    let name = path.symlink_metadata().map_err(|_| INVALID)?;
    if !name.is_file()
        || meta.dev() != name.dev()
        || meta.ino() != name.ino()
        || name.nlink() != 1
        || name.mode() & 0o022 != 0
    {
        return Err(INVALID);
    }
    Ok(())
}

#[cfg(windows)]
fn launch(path: &Path) -> Result<()> {
    // When already elevated, runas can start setup as our direct child.
    // Avoid terminating it along with the proxy and VPN at desktop exit.
    if crate::session::admin() {
        return wirepilot::windows::launch_verified_update(path).map_err(|_| INSTALL);
    }
    // A standard user still needs the system elevation prompt.
    use std::{
        ffi::c_void,
        os::windows::ffi::OsStrExt,
        ptr::{null, null_mut},
    };
    use windows_sys::core::{PCWSTR, w};
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            verb: PCWSTR,
            file: PCWSTR,
            args: PCWSTR,
            dir: PCWSTR,
            show: i32,
        ) -> windows_sys::Win32::Foundation::HINSTANCE;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved: *const c_void, flags: u32) -> i32;
        fn CoUninitialize();
    }
    let exe: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let dir: Vec<_> = path
        .parent()
        .ok_or(INSTALL)?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    // SAFETY: NUL-terminated paths and fixed arguments live for the full shell call.
    let result = unsafe {
        if CoInitializeEx(null(), 0x2 | 0x4) < 0 {
            return Err(INSTALL);
        }
        let status = ShellExecuteW(
            null_mut(),
            w!("runas"),
            exe.as_ptr(),
            w!("/UPDATE"),
            dir.as_ptr(),
            1,
        );
        let err = std::io::Error::last_os_error().raw_os_error();
        CoUninitialize();
        (status as isize, err)
    };
    match result {
        (code, _) if code > 32 => Ok(()),
        (_, Some(1223)) => Err(CANCELLED),
        _ => Err(INSTALL),
    }
}

async fn with_state<T: Send + 'static>(
    app: AppHandle,
    op: impl FnOnce(&mut State, &AppHandle) -> Result<T> + Send + 'static,
) -> Result<T> {
    crate::blocking(move || {
        if !configured() {
            return Err("update_unavailable");
        }
        app.state::<Desktop>()
            .check_active()
            .map_err(|_| "update_busy")?;
        let updater = app.state::<Updater>();
        let mut state = updater.0.try_lock().map_err(|_| "update_busy")?;
        op(&mut state, &app)
    })
    .await
}

#[tauri::command]
pub(crate) async fn check_update(app: AppHandle) -> Result<Option<Offer>> {
    with_state(app, |state, _| {
        let mut body = Vec::new();
        match fetch(
            &format!("{REPO}/latest/download/update.json"),
            MANIFEST_LIMIT,
            &mut body,
        ) {
            Err("update_not_found") => return state.select(None),
            Err(err) => return Err(err),
            Ok(()) => {}
        }
        let next = verify_manifest(&body, PIN.trim(), env!("CARGO_PKG_VERSION"))?;
        state.select(next)
    })
    .await
}

#[tauri::command]
pub(crate) async fn download_update(app: AppHandle, version: String) -> Result<()> {
    with_state(app, move |state, _| state.download(&version)).await
}

#[tauri::command]
pub(crate) async fn install_update(app: AppHandle, version: String) -> Result<()> {
    with_state(app, move |state, app| state.install(&version, app)).await
}
