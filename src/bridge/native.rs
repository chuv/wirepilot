//! Private bindings to the pinned Windows x64 build of ProxyBridge 4.4.0.
//! The DLL owns process-global rules, so one helper owns one instance.

use std::cell::Cell;
use std::ffi::{CString, c_char};
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::size_of_val;
use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::path::Path;
use std::ptr::{from_mut, from_ref, null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};

use super::rules::Protocol;
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    SetDefaultDllDirectories,
};
use windows_sys::Win32::System::SystemServices::PROCESS_MITIGATION_CHILD_PROCESS_POLICY;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, ProcessChildProcessPolicy,
    SetProcessMitigationPolicy,
};
use windows_sys::core::{BOOL, w};

type Result<T> = std::result::Result<T, &'static str>;

const CORE: &str = "ProxyBridgeCore.dll";
const DIVERT: &str = "WinDivert.dll";
const CORE_SHA: &str = "0e94dd60c1eab81f37c8f571e31b7d410de0187b5d053b78844c17e0bb68f2e3";
const DIVERT_SHA: &str = "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
const DRIVER_SHA: &str = "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

fn pin(path: &Path, expected: &str) -> Result<File> {
    // FILE_SHARE_READ only; prevent replacements and writes while in use.
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(path)
        .map_err(|_| "bridge_file_unavailable")?;
    let mut digest = Sha256::new();
    io::copy(&mut file, &mut digest).map_err(|_| "bridge_file_unavailable")?;
    if format!("{:x}", digest.finalize()) != expected {
        return Err("bridge_hash_mismatch");
    }
    Ok(file)
}

// The controller loads only the signed-package WinDivert runtime. It must
// remain able to launch a replacement worker, unlike the DLL worker itself.
pub(super) fn guard_image() -> Result<(HMODULE, [File; 2])> {
    let exe = std::env::current_exe().map_err(|_| "bridge_path")?;
    let dir = exe.parent().ok_or("bridge_path")?;
    let divert = dir.join(DIVERT);
    let files = [
        pin(&divert, DIVERT_SHA)?,
        pin(&dir.join("WinDivert64.sys"), DRIVER_SHA)?,
    ];
    // SAFETY: pin both images and forbid implicit search before loading.
    unsafe {
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) == 0
            || !GetModuleHandleW(w!("WinDivert.dll")).is_null()
        {
            return Err("guard_dll_search");
        }
        Ok((load_image(&divert)?, files))
    }
}

fn restrict_helper() -> Result<()> {
    // 4.4.0 tries to invoke netsh to grant its executable inbound access on
    // every firewall profile. The desktop manages its own scoped rules.
    const NO_CHILD_PROCESS_CREATION: u32 = 1;
    let mut policy = PROCESS_MITIGATION_CHILD_PROCESS_POLICY::default();
    policy.Anonymous.Flags = NO_CHILD_PROCESS_CREATION;
    let size = size_of_val(&policy);
    // SAFETY: the policy type and size match both APIs. The flags field is
    // read only after successful readback from the current process.
    unsafe {
        if SetProcessMitigationPolicy(ProcessChildProcessPolicy, from_ref(&policy).cast(), size)
            == 0
        {
            return Err("child_policy_failed");
        }
        policy.Anonymous.Flags = 0;
        if GetProcessMitigationPolicy(
            GetCurrentProcess(),
            ProcessChildProcessPolicy,
            from_mut(&mut policy).cast(),
            size,
        ) == 0
            || policy.Anonymous.Flags != NO_CHILD_PROCESS_CREATION
        {
            return Err("child_policy_unverified");
        }
        if SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) == 0 {
            return Err("dll_search_failed");
        }
        if !GetModuleHandleW(w!("WinDivert.dll")).is_null()
            || !GetModuleHandleW(w!("ProxyBridgeCore.dll")).is_null()
        {
            return Err("bridge_preloaded");
        }
    }
    Ok(())
}

// SAFETY: the caller must pin the image before loading it. Keep the module
// reference for process lifetime, including any threads still exiting at Stop.
unsafe fn load_image(path: &Path) -> Result<HMODULE> {
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: absolute path from the running executable, NUL terminated.
    let module = unsafe { LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err("bridge_load_failed");
    }
    Ok(module)
}

type Text = *const c_char;
type AddProxy = unsafe extern "C" fn(i32, Text, u16, Text, Text, BOOL) -> u32;
type AddRule = unsafe extern "C" fn(Text, Text, Text, Text, i32, i32, u32, BOOL) -> u32;
type Toggle = unsafe extern "C" fn(u32) -> BOOL;
type MoveRule = unsafe extern "C" fn(u32, u32) -> BOOL;
type Position = unsafe extern "C" fn(u32) -> u32;
type Lifecycle = unsafe extern "C" fn() -> BOOL;
type Logging = unsafe extern "C" fn(BOOL);

pub(super) struct Bridge {
    _ingress: Option<super::ingress::Barrier>,
    _images: [File; 3],
    add_proxy: AddProxy,
    add_rule: AddRule,
    enable: Toggle,
    disable: Toggle,
    position: Position,
    move_rule: MoveRule,
    start: Lifecycle,
    stop: Lifecycle,
    proxies: Vec<Proxy>,
    rules: Cell<u32>,
    running: bool,
}

fn text(value: &str, capacity: usize) -> Result<CString> {
    // Empty host and port lists mean "*" in the DLL. Never silently widen a rule.
    if value.trim().is_empty() || value.len() >= capacity {
        return Err("invalid_rule_text");
    }
    CString::new(value).map_err(|_| "invalid_rule_text")
}

struct Proxy {
    port: u16,
    transport: Protocol,
    id: u32,
    meter: Option<String>,
}

fn action(
    port: Option<u16>,
    protocol: Option<Protocol>,
    meter: Option<&str>,
    known: &[Proxy],
) -> Result<(i32, u32)> {
    // The DLL treats 0 as default, and an unknown proxy ID as direct.
    let Some(port) = port else { return Ok((1, 0)) }; // RULE_ACTION_DIRECT
    known
        .iter()
        .find(|proxy| {
            proxy.port == port
                && proxy.id != 0
                && proxy.meter.as_deref() == meter
                && (Some(proxy.transport) == protocol
                    || (meter.is_some()
                        && protocol == Some(Protocol::Tcp)
                        && proxy.transport == Protocol::Udp))
        })
        .map(|proxy| (0, proxy.id)) // RULE_ACTION_PROXY
        .ok_or("unknown_proxy")
}

impl Bridge {
    pub(super) fn load() -> Result<Self> {
        static CLAIMED: AtomicBool = AtomicBool::new(false);
        if CLAIMED.swap(true, Ordering::Relaxed) {
            return Err("bridge_already_loaded");
        }
        restrict_helper()?;
        let exe = std::env::current_exe().map_err(|_| "bridge_path")?;
        let dir = exe
            .parent()
            .filter(|p| p.is_absolute())
            .ok_or("bridge_path")?;
        let core = dir.join(CORE);
        let divert = dir.join(DIVERT);
        let images = [
            pin(&core, CORE_SHA)?,
            pin(&divert, DIVERT_SHA)?,
            pin(&dir.join("WinDivert64.sys"), DRIVER_SHA)?,
        ];
        // SAFETY: both verified DLLs are held open. Preload the one non-system
        // import by its full path; resolve everything else only in System32.
        let module = unsafe {
            load_image(&divert)?;
            load_image(&core)?
        };
        macro_rules! export {
            ($name:literal, $signature:ty) => {{
                // SAFETY: signatures below match ProxyBridge.h for the pinned
                // build. Names are NUL-terminated and the module stays loaded.
                unsafe {
                    let raw = GetProcAddress(module, concat!("ProxyBridge_", $name, "\0").as_ptr())
                        .ok_or("bridge_missing_export")?;
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $signature>(raw)
                }
            }};
        }
        let ingress = super::ingress::Barrier::install(true)?;
        let logging = export!("SetTrafficLoggingEnabled", Logging);
        // SAFETY: BOOL argument. No log or connection callbacks are installed.
        unsafe { logging(0) };
        Ok(Self {
            _ingress: ingress,
            _images: images,
            add_proxy: export!("AddProxyConfig", AddProxy),
            add_rule: export!("AddRule", AddRule),
            enable: export!("EnableRule", Toggle),
            disable: export!("DisableRule", Toggle),
            position: export!("GetRulePosition", Position),
            move_rule: export!("MoveRuleToPosition", MoveRule),
            start: export!("Start", Lifecycle),
            stop: export!("Stop", Lifecycle),
            proxies: Vec::new(),
            rules: Cell::new(0),
            running: false,
        })
    }

    pub(super) fn add_proxy(
        &mut self,
        port: u16,
        protocol: Protocol,
        meter: Option<&str>,
    ) -> Result<()> {
        // Proxy configs are shared with worker threads without a write lock.
        if self.running || port == 0 {
            return Err("invalid_proxy");
        }
        if self
            .proxies
            .iter()
            .any(|p| p.port == port && p.transport == protocol && p.meter.as_deref() == meter)
        {
            return Ok(());
        }
        let kind = match protocol {
            Protocol::Tcp => 0, // HTTP CONNECT
            Protocol::Udp => 1, // SOCKS5 UDP ASSOCIATE
        };
        let tag = meter.map(|s| text(s, 33)).transpose()?;
        let (user, password) = tag
            .as_ref()
            .map_or((null(), null()), |s| (c"wp".as_ptr(), s.as_ptr()));
        // SAFETY: constant loopback address, the DLL copies both strings.
        // The last ABI argument requests proxy-side name resolution when
        // ProxyBridge has observed a hostname for this flow. No DNS rewrite
        // on the host.
        let by_name = i32::from(super::rules::DESKTOP);
        let id =
            unsafe { (self.add_proxy)(kind, c"127.0.0.1".as_ptr(), port, user, password, by_name) };
        if id == 0 || self.proxies.iter().any(|p| p.id == id) {
            return Err("proxy_add_failed");
        }
        self.proxies.push(Proxy {
            port,
            transport: protocol,
            id,
            meter: meter.map(str::to_owned),
        });
        Ok(())
    }

    pub(super) fn add_rule(
        &self,
        exe: &str,
        hosts: &str,
        ports: &str,
        profile_port: Option<u16>,
        protocol: Option<Protocol>,
        meter: Option<&str>,
    ) -> Result<u32> {
        let (action, proxy_id) = action(profile_port, protocol, meter, &self.proxies)?;
        let protocol = match protocol {
            Some(Protocol::Tcp) => 0,
            Some(Protocol::Udp) => 1,
            None => 2, // both, for built-in direct exclusions
        };
        let exe = text(exe, 24576)?;
        let hosts = text(hosts, 65536)?;
        let ports = text(ports, 65536)?;
        // SAFETY: the DLL copies the strings on entry. NULL domains means no
        // domain filter. Loopback is always excluded from redirection.
        let id = unsafe {
            (self.add_rule)(
                exe.as_ptr(),
                hosts.as_ptr(),
                ports.as_ptr(),
                null(),
                protocol,
                action,
                proxy_id,
                0,
            )
        };
        if id == 0 {
            return Err("rule_add_failed");
        }
        self.rules.set(self.rules.get() + 1);
        Ok(id)
    }

    pub(super) fn position(&self, id: u32) -> Result<u32> {
        // SAFETY: scalar rule ID. An unknown rule returns zero.
        let pos = unsafe { (self.position)(id) };
        (pos != 0).then_some(pos).ok_or("unknown_rule")
    }

    pub(super) fn move_rule(&self, id: u32, position: u32) -> Result<()> {
        // SAFETY: check the 1-based position before calling the native list API.
        if !(1..=self.rules.get()).contains(&position)
            || unsafe { (self.move_rule)(id, position) } == 0
        {
            return Err("rule_move_failed");
        }
        Ok(())
    }

    pub(super) fn set_enabled(&self, id: u32, enabled: bool) -> Result<()> {
        let toggle = if enabled { self.enable } else { self.disable };
        // SAFETY: scalar rule ID. Both functions check membership under lock.
        if unsafe { toggle(id) } == 0 {
            return Err("rule_toggle_failed");
        }
        Ok(())
    }

    pub(super) fn start(&mut self) -> Result<()> {
        // SAFETY: exclusive access to the singleton, no arguments.
        if self.running || unsafe { (self.start)() } == 0 {
            return Err("bridge_start_failed");
        }
        self.running = true;
        Ok(())
    }

    pub(super) fn stop(&mut self) -> Result<()> {
        // SAFETY: exclusive access. Only stop a successfully started instance.
        if self.running && unsafe { (self.stop)() } == 0 {
            return Err("bridge_stop_failed");
        }
        self.running = false;
        Ok(())
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_implicit_default_or_direct_proxy() {
        use Protocol::{Tcp, Udp};
        let known = [
            (12334, Tcp, 9),
            (12335, Tcp, 2),
            (12334, Udp, 7),
            (12336, Tcp, 0),
        ]
        .map(|(port, transport, id)| Proxy {
            port,
            transport,
            id,
            meter: None,
        });
        let action = |port, protocol, known: &[Proxy]| super::action(port, protocol, None, known);
        assert_eq!(action(None, None, &known), Ok((1, 0)));
        assert_eq!(action(Some(12335), Some(Tcp), &known), Ok((0, 2)));
        assert_eq!(action(Some(12334), Some(Udp), &known), Ok((0, 7)));
        assert!(action(Some(12335), Some(Udp), &known).is_err());
        assert!(action(Some(12335), None, &known).is_err());
        assert!(action(Some(12336), Some(Tcp), &known).is_err());
        assert!(action(Some(12337), Some(Tcp), &known).is_err());
    }

    #[test]
    fn no_empty_or_truncated_filters() {
        assert!(text("", 4).is_err());
        assert!(text(" ", 4).is_err());
        assert!(text("a\0b", 4).is_err());
        assert!(text("3456", 4).is_err());
        assert!(text("443", 4).is_ok());
    }
}
