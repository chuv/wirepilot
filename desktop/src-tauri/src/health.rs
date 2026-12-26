//! A live check must complete trusted HTTPS through our own loopback listener.
//! Only the elapsed time or a fixed error category reaches the WebView.
use crate::Result;
#[cfg(windows)]
use crate::local::local_path;
#[cfg(windows)]
use std::ffi::OsString;
use std::io::Read;
#[cfg(windows)]
use std::os::windows::{ffi::OsStringExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(windows)]
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
#[cfg(target_os = "macos")]
use wirepilot::darwin as sockets;
#[cfg(windows)]
use wirepilot::windows as sockets;
#[cfg(target_os = "macos")]
const CURL: &str = "curl";
#[cfg(windows)]
const CURL: &str = "curl.exe";
#[cfg(target_os = "macos")]
pub(crate) fn system_dir() -> Result<PathBuf> {
    Ok(PathBuf::from("/usr/bin"))
}

const ENDPOINTS: [&str; 2] = [
    "https://www.gstatic.com/generate_204",
    "https://www.microsoft.com/",
];
const LOCAL: &str = "probe_unavailable";
const FAILED: &str = "probe_failed";
const TIMEOUT: &str = "probe_timeout";
const REJECTED: &str = "probe_rejected";

#[cfg(windows)]
pub(crate) fn system_dir() -> Result<PathBuf> {
    let mut buf = [0u16; 32768];
    // SAFETY: this API receives the actual capacity in UTF-16 code units.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(LOCAL);
    }
    let dir = PathBuf::from(OsString::from_wide(&buf[..len]));
    let curl = dir.join(CURL);
    if !local_path(&curl) || !curl.is_file() {
        return Err(LOCAL);
    }
    Ok(dir)
}

fn command(dir: &Path, port: u16, endpoint: &'static str) -> Result<Command> {
    let mut cmd = Command::new(dir.join(CURL));
    // -q has to be first. Do not inherit proxy bypass, TLS overrides, trace
    // settings or key-log destinations. Keep certificate verification enabled.
    cmd.current_dir(dir).env_clear();
    #[cfg(windows)]
    cmd.env("SystemRoot", dir.parent().ok_or(LOCAL)?)
        .creation_flags(CREATE_NO_WINDOW);
    cmd.stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .args([
            "-q",
            "--silent",
            "--head",
            "--proto",
            "=https",
            "--noproxy",
            "",
            "--proxy",
            &format!("socks5h://127.0.0.1:{port}"),
            "--connect-timeout",
            "3",
            "--max-time",
            "3.8",
            "--output",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
            "--write-out",
            "%{http_code}|%{remote_ip}|%{remote_port}|%{time_starttransfer}|%{time_appconnect}",
            "--url",
            endpoint,
        ]);
    Ok(cmd)
}

fn check_response(output: &[u8], port: u16) -> Result<()> {
    let (status, peer) = std::str::from_utf8(output)
        .ok()
        .and_then(|s| s.split_once('|'))
        .ok_or(LOCAL)?;
    if peer != format!("127.0.0.1|{port}")
        || status.len() != 3
        || !status.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(LOCAL);
    }
    match status.as_bytes()[0] {
        b'2' | b'3' => Ok(()),
        b'4' | b'5' => Err(REJECTED),
        _ => Err(FAILED),
    }
}

fn check_owner(port: u16, pid: u32) -> Result<()> {
    match sockets::owns_listener(pid, port) {
        Ok(true) => Ok(()),
        Ok(false) => Err("profile_offline"),
        Err(_) => Err(LOCAL),
    }
}

fn timing(output: &[u8], port: u16, detail: &mut Option<u32>) -> Result<u64> {
    let response = std::str::from_utf8(output).map_err(|_| LOCAL)?;
    let (tuple, seconds) = response.rsplit_once('|').ok_or(LOCAL)?;
    let result = check_response(tuple.as_bytes(), port);
    if result == Err(REJECTED) {
        *detail = tuple[..3].parse().ok();
    }
    result?;
    let value = seconds.parse::<f64>().map_err(|_| LOCAL)?;
    if !value.is_finite() || !(0.0..=8.0).contains(&value) {
        return Err(LOCAL);
    }
    Ok(((value * 1000.0).round() as u64).max(1))
}

fn connected(output: &str, appconnect: &str, port: u16) -> bool {
    let Some((tuple, _)) = output.rsplit_once('|') else {
        return false;
    };
    tuple
        .split_once('|')
        .is_some_and(|(_, peer)| peer == format!("127.0.0.1|{port}"))
        && appconnect.parse::<f64>().is_ok_and(|t| t > 0.0 && t <= 4.0)
}

fn run(
    mut cmd: Command,
    port: u16,
    until: Instant,
    detail: &mut Option<u32>,
    tls: &mut bool,
) -> Result<u64> {
    let mut child = cmd.spawn().map_err(|_| LOCAL)?;
    let status = loop {
        if Instant::now() >= until {
            let _ = child.kill();
            #[cfg(target_os = "macos")]
            let _ = child.wait();
            return Err(TIMEOUT);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                let _ = child.kill();
                #[cfg(target_os = "macos")]
                let _ = child.wait();
                return Err(LOCAL);
            }
        }
    };
    *detail = status
        .code()
        .and_then(|code| u32::try_from(code).ok())
        .filter(|code| *code != 0);
    // curl can supply handshake timing even if the site never replied.
    // Require a completed TLS connection via the expected local listener
    // before repeating a failed transfer against a second destination.
    let mut output = String::new();
    child
        .stdout
        .take()
        .ok_or(LOCAL)?
        .take(96)
        .read_to_string(&mut output)
        .map_err(|_| LOCAL)?;
    let (tuple, appconnect) = output.rsplit_once('|').unwrap_or(("", ""));
    *tls = connected(tuple, appconnect, port);
    match status.code() {
        Some(0) => timing(tuple.as_bytes(), port, detail),
        Some(28) => Err(TIMEOUT),
        // Network, TLS, empty reply, send/receive, HTTP/2 or SOCKS handshake.
        Some(6 | 16 | 18 | 35 | 52 | 55 | 56 | 60 | 92 | 97) => Err(FAILED),
        // A missing feature, malformed command or local I/O failure is not
        // evidence that the remote provider has failed.
        _ => Err(LOCAL),
    }
}

fn first_success(mut attempt: impl FnMut(&'static str, &mut bool) -> Result<u64>) -> Result<u64> {
    let mut tls = false;
    match attempt(ENDPOINTS[0], &mut tls) {
        Err(REJECTED) => attempt(ENDPOINTS[1], &mut tls),
        Err(FAILED | TIMEOUT) if tls => attempt(ENDPOINTS[1], &mut tls),
        other => other,
    }
}

pub fn measure(port: u16, pid: u32, detail: &mut Option<u32>) -> Result<u64> {
    if port < 1024 || pid == 0 {
        return Err(LOCAL);
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    let dir = system_dir()?;
    first_success(|endpoint, tls| {
        check_owner(port, pid)?;
        let start = Instant::now();
        if start >= deadline {
            return Err(TIMEOUT);
        }
        let result = run(
            command(&dir, port, endpoint)?,
            port,
            deadline.min(start + Duration::from_secs(4)),
            detail,
            tls,
        );
        check_owner(port, pid)?;
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_time_excludes_process_startup_and_validates_curl_metric() {
        let mut cause = None;
        assert_eq!(
            timing(b"204|127.0.0.1|2316|0.03145", 2316, &mut cause),
            Ok(31)
        );
        assert_eq!(
            timing(b"403|127.0.0.1|2316|0.03145", 2316, &mut cause),
            Err(REJECTED)
        );
        assert_eq!(cause, Some(403));
        for invalid in ["NaN", "-0.1", "20", "x"] {
            assert_eq!(
                timing(
                    format!("204|127.0.0.1|2316|{invalid}").as_bytes(),
                    2316,
                    &mut cause
                ),
                Err(LOCAL)
            );
        }
    }

    #[test]
    fn no_user_config_proxy_exceptions_redirects_or_tls_overrides() {
        let dir = Path::new(r"C:\Windows\System32");
        for endpoint in ENDPOINTS {
            let cmd = command(dir, 2317, endpoint).unwrap();
            let args = cmd
                .get_args()
                .map(|s| s.to_str().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(cmd.get_program(), dir.join(CURL));
            assert_eq!(args[0], "-q");
            assert!(args.windows(2).any(|p| p == ["--noproxy", ""]));
            assert!(
                args.windows(2)
                    .any(|p| p == ["--proxy", "socks5h://127.0.0.1:2317"])
            );
            assert!(args.contains(&"--head"));
            assert!(
                args.iter()
                    .all(|a| !matches!(*a, "--location" | "--insecure" | "-k" | "-L"))
            );
            assert_eq!(args.last().copied(), Some(endpoint));
            assert!(endpoint.starts_with("https://"));
        }
    }

    #[test]
    fn requires_a_successful_status_on_the_expected_socket() {
        for ok in ["200", "204", "302", "399"] {
            assert_eq!(
                check_response(format!("{ok}|127.0.0.1|2316").as_bytes(), 2316),
                Ok(())
            );
        }
        assert_eq!(check_response(b"503|127.0.0.1|2316", 2316), Err(REJECTED));
        assert_eq!(check_response(b"000|127.0.0.1|2316", 2316), Err(FAILED));
        for bad in [
            "200|127.0.0.1|2317",
            "200|192.0.2.1|443",
            "204|127.0.0.1|2316extra",
            "abc",
            "2000|127.0.0.1|2316",
        ] {
            assert_eq!(check_response(bad.as_bytes(), 2316), Err(LOCAL));
        }
    }

    #[test]
    fn try_another_destination_only_after_a_completed_site_handshake() {
        let tuple = "000|127.0.0.1|2316|0.000000";
        assert!(connected(tuple, "0.124", 2316));
        assert!(!connected(tuple, "0.124", 2317));
        for invalid in ["0.000000", "NaN", "-10.0", "10.0", ""] {
            assert!(!connected(tuple, invalid, 2316));
        }
        for failure in [FAILED, TIMEOUT] {
            assert_eq!(
                first_success(|url, tls| {
                    if url == ENDPOINTS[0] {
                        *tls = true;
                        Err(failure)
                    } else {
                        Ok(12)
                    }
                }),
                Ok(12)
            );
        }
    }

    #[test]
    fn never_retry_an_unconfirmed_transport() {
        for code in [TIMEOUT, REJECTED, FAILED, LOCAL, "profile_offline"] {
            let mut urls = Vec::new();
            let result = first_success(|url, _| {
                urls.push(url);
                Err(code)
            });
            assert_eq!(result, Err(code));
            let expected = if code == REJECTED { 2 } else { 1 };
            assert_eq!(urls, ENDPOINTS[..expected]);
        }
        assert_eq!(
            first_success(|url, _| if url == ENDPOINTS[0] {
                Err(REJECTED)
            } else {
                Ok(12)
            }),
            Ok(12)
        );
    }
}
