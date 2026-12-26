use std::fs::{File, OpenOptions};
use std::io::{self, Write};
#[cfg(windows)]
use std::os::windows::{fs::OpenOptionsExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::supervisor::{Engine, Result, Worker};
#[cfg(target_os = "macos")]
use wirepilot::darwin::owns_listener;
#[cfg(windows)]
use wirepilot::windows::owns_listener;
#[cfg(target_os = "macos")]
mod darwin;

// The non-desktop CLI uses the reference image.
#[cfg(all(windows, not(feature = "desktop")))]
const CORE_SHA256: &str = "60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663";
#[cfg(all(windows, feature = "desktop"))]
const CORE_SHA256: &str = include_str!("../desktop/core/windows-amd64.sha256");
const START_LIMIT: Duration = Duration::from_secs(3);
const STOP_LIMIT: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(15);

pub(crate) struct SingBox {
    path: PathBuf,
    _image: File,
    #[cfg(target_os = "macos")]
    identity: darwin::Identity,
}

// FILE_SHARE_READ only. Keep the verified images open for the entire
// manager lifetime, including replacements and rollback.
#[cfg(windows)]
fn pin(path: &Path, expected: &str) -> Result<File> {
    let image = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(path)
        .map_err(|_| "core_unavailable")?;
    verify(image, expected)
}

fn verify(mut image: File, expected: &str) -> Result<File> {
    let mut digest = Sha256::new();
    io::copy(&mut image, &mut digest).map_err(|_| "core_unavailable")?;
    if format!("{:x}", digest.finalize()) != expected {
        return Err("unexpected_core");
    }
    Ok(image)
}

#[cfg(all(windows, feature = "desktop"))]
mod desktop {
    use super::*;
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::System::{
        LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories, SetDllDirectoryW},
        SystemInformation::GetSystemDirectoryW,
    };

    fn child_command(program: &Path, check: bool, system: &Path) -> Result<Command> {
        let windows = system.parent().ok_or("core_unavailable")?;
        let mut command = Command::new(program);
        command
            .arg(if check { "check" } else { "run" })
            .current_dir(system)
            .env_clear()
            .env("SystemRoot", windows)
            .env("WINDIR", windows)
            .env("PATH", system);
        Ok(command)
    }

    impl SingBox {
        pub(crate) fn bundled() -> Result<Self> {
            // SAFETY: this dedicated manager process never loads a provider
            // DLL. SetDllDirectory removes CWD from inherited search order.
            unsafe {
                if SetDllDirectoryW([0u16].as_ptr()) == 0
                    || SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) == 0
                {
                    return Err("invalid_core_path");
                }
            }
            let exe = std::env::current_exe().map_err(|_| "invalid_core_path")?;
            let dir = exe.parent().ok_or("invalid_core_path")?;
            Self::open(&dir.join("sing-box.exe"))
        }

        pub(super) fn command(&self, check: bool) -> Result<Command> {
            let mut buf = [0u16; 32768];
            // SAFETY: the OS writes at most the reported capacity in UTF-16 units.
            let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
            if len == 0 || len >= buf.len() {
                return Err("core_unavailable");
            }
            let dir = PathBuf::from(OsString::from_wide(&buf[..len]));
            child_command(&self.path, check, &dir)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn check_and_run_use_the_same_pinned_stdin_only_worker() {
            let image = Path::new(r"C:\Bundle\bin\sing-box.exe");
            let system = Path::new(r"C:\Windows\System32");
            for (check, action) in [(true, "check"), (false, "run")] {
                let command = child_command(image, check, system).unwrap();
                assert_eq!(command.get_program(), image);
                assert!(command.get_args().eq([action]));
                assert_eq!(command.get_current_dir(), Some(system));
                assert_eq!(command.get_envs().count(), 3);
                assert!(
                    command
                        .get_envs()
                        .any(|(key, value)| key == "PATH" && value == Some(system.as_os_str()))
                );
            }
        }
    }
}

impl SingBox {
    #[cfg(windows)]
    pub(crate) fn open(path: &Path) -> Result<Self> {
        if !path.is_absolute()
            || path
                .extension()
                .is_none_or(|ext| !ext.eq_ignore_ascii_case("exe"))
        {
            return Err("invalid_core_path");
        }
        let path = path.canonicalize().map_err(|_| "core_unavailable")?;
        let image = pin(&path, CORE_SHA256.trim())?;
        Ok(Self {
            path,
            _image: image,
        })
    }

    #[cfg(all(windows, not(feature = "desktop")))]
    fn command(&self, check: bool) -> Result<Command> {
        let mut command = Command::new(&self.path);
        command.args([if check { "check" } else { "run" }, "-c", "stdin"]);
        Ok(command)
    }

    fn spawn(&self, check: bool, config: &[u8]) -> Result<Process> {
        let output = || {
            if cfg!(feature = "desktop") && !check {
                Stdio::piped()
            } else {
                Stdio::null()
            }
        };
        let mut command = self.command(check)?;
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        let child = command
            .stdin(Stdio::piped())
            .stdout(output())
            .stderr(output())
            .spawn()
            .map_err(|_| "spawn_failed")?;
        let mut process = Process {
            child,
            #[cfg(feature = "desktop")]
            errors: diagnostics::Errors::default(),
        };
        #[cfg(target_os = "macos")]
        self.verify_child(process.pid())?;
        #[cfg(feature = "desktop")]
        if !check {
            process
                .errors
                .drain(process.child.stdout.take().ok_or("pipe_failed")?)?;
            process
                .errors
                .drain(process.child.stderr.take().ok_or("pipe_failed")?)?;
        }
        let mut pipe = process.child.stdin.take().ok_or("pipe_failed")?;
        // Do not block the supervisor if a child stalls before reading stdin.
        // On timeout terminating the child also releases the pipe writer.
        let bytes = config.to_vec();
        thread::Builder::new()
            .spawn(move || {
                let _ = pipe.write_all(&bytes);
            })
            .map_err(|_| "pipe_failed")?;
        Ok(process)
    }
}

impl Engine for SingBox {
    type Worker = Process;

    fn check(&self, config: &[u8]) -> Result<()> {
        let mut process = self.spawn(true, config)?;
        let started = Instant::now();
        while started.elapsed() < START_LIMIT {
            if let Some(status) = process.child.try_wait().map_err(|_| "process_error")? {
                return if status.success() {
                    Ok(())
                } else {
                    Err("config_rejected")
                };
            }
            thread::sleep(POLL);
        }
        Err("check_timeout")
    }

    fn launch(&self, port: u16, config: &[u8]) -> Result<Process> {
        let mut process = self.spawn(false, config)?;
        if let Err(error) = process.wait_for_listener(port) {
            // A replacement may need to rebind this port for rollback now.
            process.stop()?;
            // Only a valid document can benefit from trying a different
            // listener port. Diagnose early exits without starting services.
            #[cfg(feature = "desktop")]
            if error == "start_failed" {
                self.check(config)?;
            }
            return Err(error);
        }
        Ok(process)
    }
}

pub(crate) struct Process {
    child: Child,
    #[cfg(feature = "desktop")]
    errors: diagnostics::Errors,
}

impl Process {
    fn wait_for_listener(&mut self, port: u16) -> Result<()> {
        let started = Instant::now();
        while started.elapsed() < START_LIMIT {
            if self.exited()? {
                return Err("start_failed");
            }
            match owns_listener(self.pid(), port) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(_) if self.exited()? => return Err("start_failed"),
                Err(_) => return Err("listener_check_failed"),
            }
            thread::sleep(POLL);
        }
        Err("start_timeout")
    }
}

impl Worker for Process {
    #[cfg(feature = "desktop")]
    fn engine_error(&self) -> Option<crate::supervisor::EngineError> {
        self.errors.snapshot()
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn exited(&mut self) -> Result<bool> {
        self.child
            .try_wait()
            .map(|status| status.is_some())
            .map_err(|_| "process_error")
    }

    fn stop(&mut self) -> Result<()> {
        if self.exited()? {
            return Ok(());
        }
        // Use the owned process handle. Never kill by name or by numeric PID.
        if self.child.kill().is_err() && !self.exited()? {
            return Err("stop_failed");
        }
        let started = Instant::now();
        while !self.exited()? {
            if started.elapsed() >= STOP_LIMIT {
                return Err("stop_timeout");
            }
            thread::sleep(POLL);
        }
        Ok(())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // Also covers failed startup and a closed control pipe. Job Objects
        // or the Darwin worker's kqueue cover a crash of this supervisor.
        let _ = self.child.kill();
        #[cfg(target_os = "macos")]
        let _ = self.child.wait();
    }
}

#[cfg(feature = "desktop")]
mod diagnostics {
    use crate::supervisor::{Category, EngineError, Result};
    use Category::*;
    use std::{
        io::{ErrorKind, Read},
        sync::{Arc, Mutex},
        thread,
    };

    #[derive(Clone, Copy)]
    enum Marker {
        Any(Category),
        InDns(Category),
    }
    use Marker::{Any, InDns};

    // Order is priority. A component name at the start of a line is weaker
    // evidence than a specific cause at its end. Only a literal verification
    // failure from the pinned core identifies a rejected REALITY handshake.
    const PATTERNS: &[(&[u8], Marker)] = &[
        (b"reality verification failed", Any(RealityVerification)),
        (b"nxdomain", Any(DnsNxdomain)),
        (b"rcodenameerror", Any(DnsNxdomain)),
        (b"rcode: 3", InDns(DnsNxdomain)),
        (b"rcode=3", InDns(DnsNxdomain)),
        (b"dns name does not exist", Any(DnsNxdomain)),
        (b"dns name does not exist.", Any(DnsNxdomain)),
        (b"name error", InDns(DnsNxdomain)),
        // A system resolver's "no such host" does not establish an RCODE.
        (b"no such host", Any(DnsNoAddress)),
        (b"no records found for given dns query", Any(DnsNoAddress)),
        (
            b"resolver returned an empty address list",
            Any(DnsNoAddress),
        ),
        (b"empty result", InDns(DnsNoAddress)),
        (b"no address", InDns(DnsNoAddress)),
        (b"no addresses", InDns(DnsNoAddress)),
        (b"no ip address", InDns(DnsNoAddress)),
        (b"no records", InDns(DnsNoAddress)),
        (b"nodata", InDns(DnsNoAddress)),
        (b"timeout", Any(Timeout)),
        (b"timed out", Any(Timeout)),
        (b"deadline exceeded", Any(Timeout)),
        (b"did not properly respond", Any(Timeout)),
        (b"dns:", Any(Dns)),
        (b"dns", Any(Dns)),
        (b"lookup", Any(Dns)),
        (b"resolve domain", Any(Dns)),
        (b"name resolution", Any(Dns)),
        (b"connection reset", Any(Reset)),
        (b"forcibly closed", Any(Reset)),
        (b"connection was aborted", Any(Reset)),
        (b"broken pipe", Any(Reset)),
        (b"connection refused", Any(Refused)),
        (b"actively refused", Any(Refused)),
        (b"unreachable", Any(Unreachable)),
        (b"no route to host", Any(Unreachable)),
        (b"eof", Any(Eof)),
        (b"tls:", Any(Tls)),
        (b"tls handshake", Any(Tls)),
        (b"reality handshake", Any(Tls)),
        (b"x509:", Any(Tls)),
        (b"certificate verification", Any(Tls)),
        (b"authentication failed", Any(Auth)),
        (b"bad credentials", Any(Auth)),
        (b"invalid user", Any(Auth)),
        (b"unauthorized", Any(Auth)),
    ];

    // Incremental matches retain only prefix lengths and completion flags.
    // No String, line buffer, destination, credentials, or child diagnostic
    // survives the read. Even a line without a delimiter costs constant space.
    const HIT: u8 = u8::MAX;
    struct Scanner {
        prefix: [u8; PATTERNS.len()],
        boundary: bool,
        nonempty: bool,
    }
    impl Default for Scanner {
        fn default() -> Self {
            Self {
                prefix: [0; PATTERNS.len()],
                boundary: true,
                nonempty: false,
            }
        }
    }
    impl Scanner {
        fn accept(&mut self, byte: u8) {
            self.nonempty |= !byte.is_ascii_whitespace();
            let byte = byte.to_ascii_lowercase();
            // Avoid matching host labels such as timeout.example or eof.test.
            let end =
                byte.is_ascii_whitespace() || matches!(byte, b',' | b';' | b')' | b']' | 0x1b);
            for ((word, _), prefix) in PATTERNS.iter().zip(&mut self.prefix) {
                if *prefix == HIT {
                    continue;
                }
                let i = usize::from(*prefix);
                *prefix = if i == word.len() && end {
                    HIT
                } else if i > 0 && word.get(i) == Some(&byte) {
                    *prefix + 1
                } else {
                    u8::from(self.boundary && word[0] == byte)
                };
            }
            self.boundary = !byte.is_ascii()
                || byte.is_ascii_whitespace()
                || matches!(byte, b':' | b'=' | b'(' | b'[');
        }
        fn finish(&mut self) -> Option<Category> {
            self.accept(b' ');
            let line = std::mem::take(self);
            if !line.nonempty {
                return None;
            }
            let mut hits = PATTERNS
                .iter()
                .zip(line.prefix)
                .filter_map(|((_, marker), state)| (state == HIT).then_some(*marker));
            let dns = hits.clone().any(|m| matches!(m, Any(Dns)));
            let cause = hits.find_map(|marker| match marker {
                InDns(_) if !dns => None,
                Any(Timeout) if dns => Some(DnsTimeout),
                Any(category) | InDns(category) => Some(category),
            });
            Some(cause.unwrap_or(Other))
        }
    }

    #[derive(Clone, Default)]
    pub(super) struct Errors(Arc<Mutex<Option<EngineError>>>);

    impl Errors {
        pub(super) fn snapshot(&self) -> Option<EngineError> {
            *self.0.lock().unwrap_or_else(|e| e.into_inner())
        }
        fn record(&self, scanner: &mut Scanner) {
            let Some(category) = scanner.finish() else {
                return;
            };
            let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let count = last.map_or(1, |e| e.count.saturating_add(1));
            *last = Some(EngineError { category, count });
        }
        fn consume(&self, mut source: impl Read) {
            let mut scanner = Scanner::default();
            let mut buffer = [0; 1024];
            loop {
                let n = match source.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                for byte in &mut buffer[..n] {
                    let value = *byte;
                    // SAFETY: this reader owns the scratch buffer exclusively.
                    unsafe { std::ptr::write_volatile(byte, 0) };
                    if value == b'\n' {
                        self.record(&mut scanner)
                    } else {
                        scanner.accept(value)
                    }
                }
            }
            self.record(&mut scanner);
        }

        // Separate readers prevent either stream blocking the other. Readers
        // stop on EOF after child exit and cannot carry data into replacements.
        pub(super) fn drain(&self, source: impl Read + Send + 'static) -> Result<()> {
            let target = self.clone();
            thread::Builder::new()
                .spawn(move || target.consume(source))
                .map_err(|_| "pipe_failed")?;
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_fixed_categories_and_a_count_leave_the_readers() {
            let errors = Errors::default();
            assert!(errors.snapshot().is_none());
            for (i, (phrase, category)) in [
                ("tls: failed to verify certificate", Tls),
                ("lookup sensitive.test: i/o timeout", DnsTimeout),
                (
                    "dns: lookup failed for sensitive.test: NXDOMAIN",
                    DnsNxdomain,
                ),
                ("lookup sensitive.test: empty result", DnsNoAddress),
                ("dns: exchange failed for sensitive.test: SERVFAIL", Dns),
                (
                    "tls handshake: reality verification failed",
                    RealityVerification,
                ),
                ("i/o timeout", Timeout),
                ("connection reset by peer", Reset),
                ("connectex: target actively refused it", Refused),
                ("no route to host", Unreachable),
                ("unexpected EOF", Eof),
                ("authentication failed", Auth),
                ("private user-specific value", Other),
            ]
            .into_iter()
            .enumerate()
            {
                let line = format!("\r\nERROR 192.0.2.1:443 synthetic-secret: {phrase}\r\n");
                errors.consume(line.as_bytes());
                assert_eq!(
                    errors.snapshot(),
                    Some(EngineError {
                        category,
                        count: i as u64 + 1
                    })
                );
                let snapshot = serde_json::to_string(&errors.snapshot()).unwrap();
                for marker in ["192.0.2", "synthetic", "private", "sensitive", "secret"] {
                    assert!(!snapshot.contains(marker));
                }
            }
        }

        #[test]
        fn specific_causes_require_evidence_on_the_same_record() {
            for (phrase, expected) in [
                (
                    "dns: exchange failed for demo.test. IN A: NXDOMAIN",
                    "dns_nxdomain",
                ),
                ("lookup demo.test: RCodeNameError", "dns_nxdomain"),
                ("dns: exchange failed: rcode=3", "dns_nxdomain"),
                ("dns: exchange failed: rcode: 32", "dns"),
                ("rpc: rcode: 3", "other"),
                ("DNS name does not exist.", "dns_nxdomain"),
                ("dns: lookup failed: name error", "dns_nxdomain"),
                (
                    "dns: exchange failed: context deadline exceeded",
                    "dns_timeout",
                ),
                (
                    "lookup demo.test on 192.0.2.1:53: i/o timeout",
                    "dns_timeout",
                ),
                (
                    "lookup failed for demo.test: no such host",
                    "dns_no_address",
                ),
                ("resolve domain demo.test: empty result", "dns_no_address"),
                ("No records found for given DNS query.", "dns_no_address"),
                ("dns: lookup failed: NODATA", "dns_no_address"),
                ("DNS: lookup failed: no addresses", "dns_no_address"),
                ("dns: lookup failed: server misbehaving", "dns"),
                ("dns: exchange failed: SERVFAIL", "dns"),
                ("dns: lookup failed\r\nempty result", "other"),
                ("empty result\ndns: unknown", "dns"),
                ("dns: unknown\ni/o timeout", "timeout"),
                ("connect timeout.test:443: connection refused", "refused"),
                ("dns: lookup nxdomain.example: timeout", "dns_timeout"),
                ("lookup nodata.test: unknown", "dns"),
                ("read eof.example:443: unknown", "other"),
                ("tls: failed to verify certificate", "tls"),
                (
                    "TLS handshake: REALITY verification failed",
                    "reality_verification",
                ),
                ("REALITY handshake: unexpected EOF", "eof"),
                ("REALITY handshake: i/o timeout", "timeout"),
                ("REALITY handshake failed", "tls"),
                ("reality verification failed\x1b[0m", "reality_verification"),
                ("reality.test: verification failed", "other"),
                ("reality verification failedx", "other"),
            ] {
                let errors = Errors::default();
                errors.consume(phrase.as_bytes());
                let error = errors.snapshot().unwrap();
                assert_eq!(serde_json::to_value(error.category).unwrap(), expected);
            }
        }

        #[test]
        fn late_causes_survive_read_boundaries_without_exposing_text() {
            for (context, cause, expected) in [
                ("dns: lookup private.test: ", "NXDOMAIN", DnsNxdomain),
                (
                    "lookup private.test: ",
                    "context deadline exceeded",
                    DnsTimeout,
                ),
                ("lookup private.test: ", "empty result", DnsNoAddress),
                ("tls: ", "REALITY verification failed", RealityVerification),
            ] {
                let errors = Errors::default();
                for split in 1..cause.len() {
                    let line = format!(
                        "{context}{}{cause}",
                        " ".repeat(1024 - context.len() - split)
                    );
                    errors.consume(line.as_bytes());
                    let report = errors.snapshot().unwrap();
                    assert_eq!(report.category, expected);
                    assert_eq!(report.count, split as u64);
                    assert!(!serde_json::to_string(&report).unwrap().contains("private"));
                }
            }
        }

        #[test]
        fn split_tokens_invalid_utf8_and_long_unterminated_records_are_bounded() {
            let errors = Errors::default();
            let mut bytes = vec![0xff; 1024 * 64 - 3];
            bytes.extend_from_slice(b"TLS Handshake failed\r\n\n\t\nread: EOF");
            errors.consume(&bytes[..]);
            assert_eq!(
                errors.snapshot(),
                Some(EngineError {
                    category: Eof,
                    count: 2
                })
            );
            errors.consume(&bytes[..1024 * 64 + 20]);
            assert_eq!(
                errors.snapshot(),
                Some(EngineError {
                    category: Tls,
                    count: 3
                })
            );
        }
    }
}
