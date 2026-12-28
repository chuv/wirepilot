//! Fetch only explicitly selected HTTPS subscriptions. Keep tokens and device
//! IDs out of process arguments, logs and errors. No persistent cookies or curlrc.
use super::{INVALID, MAX_DOCUMENT, MAX_LINK, Metadata, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;
use url::{Host, Url};
#[cfg(windows)]
use windows_sys::Win32::System::{
    SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
};

const FAILED: &str = "subscription_failed";
const DNS: &str = "subscription_dns";
const CONNECT: &str = "subscription_connect";
const TIMEOUT: &str = "subscription_timeout";
const TLS: &str = "subscription_tls";
const DENIED: &str = "subscription_denied";
const MISSING: &str = "subscription_missing";
const HTTP: &str = "subscription_http";
const RATE_LIMIT: &str = "subscription_rate_limit";
const SERVER: &str = "subscription_server";
const REDIRECT: &str = "subscription_redirect";
const LARGE: &str = "subscription_large";
const HTML: &str = "subscription_html";
const EMPTY: &str = "subscription_empty";
const HWID_REQUIRED: &str = "subscription_hwid_required";
const DEVICE_LIMIT: &str = "subscription_device_limit";
const MAX_HEADERS: usize = 64 * 1024;

fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            !(v.is_private()
                || v.is_link_local()
                || v.is_loopback()
                || v.is_documentation()
                || matches!(
                    v.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                ))
        }
        IpAddr::V6(v) => {
            matches!(v.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002 | 0x3fff, ..]
                )
        }
    }
}

pub(super) fn url(text: &str) -> Result<Url> {
    if text.len() > MAX_LINK
        || text.chars().any(char::is_control)
        || text.contains(['\\', '"'])
        || text
            .split('#')
            .next()
            .is_none_or(|body| body.chars().any(char::is_whitespace))
    {
        return Err(INVALID);
    }
    let (_, tail) = text.split_once("://").ok_or(INVALID)?;
    let authority = tail.split(['/', '?', '#']).next().ok_or(INVALID)?;
    let mut url = Url::parse(text).map_err(|_| INVALID)?;
    if url.scheme() != "https"
        || authority.is_empty()
        || authority.contains('@')
        || authority.ends_with(':')
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port() == Some(0)
    {
        return Err(INVALID);
    }
    url.set_fragment(None);
    let valid = match url.host().ok_or(INVALID)? {
        Host::Ipv4(v) => public(v.into()),
        Host::Ipv6(v) => public(v.into()),
        Host::Domain(s) => {
            s.len() <= 253
                && s.contains('.')
                && !s.ends_with(".local")
                && !s.ends_with(".localhost")
                && !s.ends_with(".home.arpa")
                && s.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        }
    };
    if !valid || url.as_str().contains(['\\', '"', '\r', '\n']) {
        return Err(INVALID);
    }
    Ok(url)
}

fn pin(addr: &Url) -> Result<String> {
    let Some(Host::Domain(host)) = addr.host() else {
        return Ok(String::new());
    };
    let port = addr.port_or_known_default().ok_or(INVALID)?;
    let name = host.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let answer = (name, port)
                .to_socket_addrs()
                .ok()
                .map(|list| list.map(|s| s.ip()).collect::<Vec<_>>());
            let _ = tx.send(answer);
        })
        .map_err(|_| FAILED)?;
    let ips = rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|error| match error {
            RecvTimeoutError::Timeout => TIMEOUT,
            RecvTimeoutError::Disconnected => FAILED,
        })?
        .ok_or(DNS)?;
    if ips.is_empty() || ips.iter().any(|ip| !public(*ip)) {
        return Err(DNS);
    }
    let list = ips
        .iter()
        .take(8)
        .map(|ip| match ip {
            IpAddr::V4(v) => v.to_string(),
            IpAddr::V6(v) => format!("[{v}]"),
        })
        .collect::<Vec<_>>()
        .join(",");
    // Pin the reviewed set even if a subsequent DNS answer would change.
    Ok(format!("resolve = \"{host}:{port}:{list}\"\n"))
}

#[cfg(windows)]
fn curl() -> Result<Command> {
    let mut path = [0u16; 512];
    // SAFETY: supply the full number of UTF-16 slots allocated above.
    let len = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if len == 0 || len >= path.len() {
        return Err(FAILED);
    }
    let system = PathBuf::from(String::from_utf16(&path[..len]).map_err(|_| FAILED)?);
    let mut command = Command::new(system.join("curl.exe"));
    command
        .env_clear()
        .env("SystemRoot", system.parent().ok_or(FAILED)?)
        .current_dir(system)
        .creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

#[cfg(target_os = "macos")]
fn curl() -> Result<Command> {
    let mut command = Command::new("/usr/bin/curl");
    command.env_clear().current_dir("/");
    Ok(command)
}

// Only inspect curl's numeric exit code. Its error text may include the URL.
fn curl_error(code: Option<i32>) -> &'static str {
    match code {
        Some(6) => DNS,
        Some(7) => CONNECT,
        Some(28) => TIMEOUT,
        Some(35 | 51 | 58 | 59 | 60 | 77 | 80 | 82 | 83 | 90 | 91 | 98) => TLS,
        Some(47) => REDIRECT,
        Some(63) => LARGE,
        _ => FAILED,
    }
}

fn write_config(
    mut input: impl Write,
    addr: &Url,
    pinned: &str,
    device: Option<&str>,
) -> Result<()> {
    if let Some(id) = device {
        if id.len() != 64 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(FAILED);
        }
        writeln!(input, "header = \"x-hwid: {id}\"").map_err(|_| FAILED)?;
    }
    writeln!(input, "{pinned}url = \"{addr}\"").map_err(|_| FAILED)
}

fn request(addr: &Url, pinned: &str, device: Option<&str>) -> Result<Vec<u8>> {
    let mut child = curl()?
        .args([
            "-q",
            "--silent",
            "--globoff",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--connect-timeout",
            "5",
            "--max-time",
            "12",
            "--max-filesize",
            &MAX_DOCUMENT.to_string(),
            "--dump-header",
            "-",
            "--compressed",
            "--user-agent",
            concat!("WirePilot/", env!("CARGO_PKG_VERSION")),
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| FAILED)?;
    let limit = MAX_HEADERS + MAX_DOCUMENT;
    let mut bytes = Vec::new();
    let read = (|| {
        write_config(child.stdin.take().ok_or(FAILED)?, addr, pinned, device)?;
        child
            .stdout
            .take()
            .ok_or(FAILED)?
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| FAILED)
    })();
    if read.is_err() || bytes.len() > limit {
        let _ = child.kill();
        let _ = child.wait();
        return Err(if bytes.len() > limit { LARGE } else { FAILED });
    }
    let status = child.wait().map_err(|_| FAILED)?;
    if !status.success() {
        return Err(curl_error(status.code()));
    }
    Ok(bytes)
}

enum Response {
    Body(String, Metadata),
    Redirect(Url),
}

// https://docs.rw/features/hwid-device-limit/
// The legacy limit flag can accompany a more specific missing-ID response.
fn check_device_headers(lines: std::str::Lines<'_>) -> Result<()> {
    let mut required = false;
    let mut limit = false;
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        let value = value.trim();
        if value != "1" && !value.eq_ignore_ascii_case("true") {
            continue;
        }
        if name.eq_ignore_ascii_case("x-hwid-max-devices-reached") {
            return Err(DEVICE_LIMIT);
        }
        if name.eq_ignore_ascii_case("x-hwid-not-supported") {
            required = true;
        }
        if name.eq_ignore_ascii_case("x-hwid-limit") {
            limit = true;
        }
    }
    if required {
        Err(HWID_REQUIRED)
    } else if limit {
        Err(DEVICE_LIMIT)
    } else {
        Ok(())
    }
}

fn parse(addr: &Url, bytes: &[u8]) -> Result<Response> {
    let mut rest = bytes;
    loop {
        let split = rest
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(FAILED)?;
        if bytes.len() - rest.len() + split + 4 > MAX_HEADERS {
            return Err(LARGE);
        }
        let head = String::from_utf8_lossy(&rest[..split]);
        rest = &rest[split + 4..];
        let mut lines = head.lines();
        let status = lines
            .next()
            .filter(|s| s.starts_with("HTTP/"))
            .and_then(|s| s.split_ascii_whitespace().nth(1)?.parse::<u16>().ok())
            .ok_or(FAILED)?;
        if matches!(status, 200..=299 | 400..=599) {
            check_device_headers(lines.clone())?;
        }
        match status {
            100 | 102 | 103 => continue,
            301 | 302 | 303 | 307 | 308 => {
                let location = lines
                    .filter_map(|s| s.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .map(|(_, value)| value.trim())
                    .filter(|value| !value.is_empty())
                    .ok_or(REDIRECT)?;
                let next = addr.join(location).map_err(|_| REDIRECT)?;
                let checked = url(next.as_str()).map_err(|_| REDIRECT)?;
                if checked.origin() != addr.origin() {
                    return Err(REDIRECT);
                }
                return Ok(Response::Redirect(checked));
            }
            200 if rest.len() > MAX_DOCUMENT => return Err(LARGE),
            200 => {
                let text = std::str::from_utf8(rest).map_err(|_| FAILED)?;
                let body = super::formats::trim(text);
                if body.is_empty() {
                    return Err(EMPTY);
                }
                // Some panels serve valid links as text/html. Check the body,
                // not just the MIME type, and never echo a landing page.
                if body.starts_with('<') {
                    return Err(HTML);
                }
                let mut metadata = Metadata::default();
                for line in lines {
                    metadata.header(line);
                }
                return Ok(Response::Body(text.into(), metadata));
            }
            204 => return Err(EMPTY),
            401 | 403 | 407 => return Err(DENIED),
            404 | 410 => return Err(MISSING),
            429 => return Err(RATE_LIMIT),
            500..=599 => return Err(SERVER),
            _ => return Err(HTTP),
        }
    }
}

pub(super) fn fetch(link: &str, device: Option<&str>) -> Result<(String, Metadata)> {
    let mut addr = url(link)?;
    let pinned = pin(&addr)?;
    for _ in 0..3 {
        match parse(&addr, &request(&addr, &pinned, device)?)? {
            Response::Body(body, metadata) => return Ok((body, metadata)),
            Response::Redirect(next) => addr = next,
        }
    }
    Err(REDIRECT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_local_special_and_ambiguous_urls_without_dns() {
        for raw in [
            "http://host.test",
            "https:///host.test",
            "https://user@host.test",
            "https://host.test:0",
            "https://127.1",
            "https://localhost",
            "https://host.local",
            "https://192.168.10.2",
            "https://[::1]",
            "https://[::ffff:10.1.1.1]",
            "https://[fe80::1]",
            "https://169.254.169.254",
            "https://100.64.0.1",
            "https://0x7f000001",
            "https://example.test/\"\nurl = file:///secret",
            "https://example.test/a\\b",
        ] {
            assert!(url(raw).is_err());
        }
        assert!(url("https://example.test/a%2Fb?secret=synthetic%2Btest#fragment").is_ok());
        assert!(public("2001:4860:4860::8888".parse().unwrap()));
        assert!(public("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn public_ip_with_custom_port_needs_no_dns_and_keeps_its_origin() {
        let addr = url("https://1.1.1.1:8443/sub/demo").unwrap();
        assert_eq!(addr.port(), Some(8443));
        assert!(pin(&addr).unwrap().is_empty());
        let response = b"HTTP/2 302\r\nLocation: https://1.1.1.1/sub/demo\r\n\r\n";
        assert_eq!(parse(&addr, response).err(), Some(REDIRECT));
    }

    #[test]
    fn curl_config_includes_only_an_explicit_valid_device_id() {
        let addr = url("https://example.test/sub/demo#label").unwrap();
        let pinned = "resolve = \"example.test:443:192.0.2.1\"\n";
        let base = format!("{pinned}url = \"https://example.test/sub/demo\"\n");
        let mut input = Vec::new();
        write_config(&mut input, &addr, pinned, None).unwrap();
        assert_eq!(input, base.as_bytes());
        input.clear();
        let id = "0123456789abcdef".repeat(4);
        write_config(&mut input, &addr, pinned, Some(&id)).unwrap();
        assert_eq!(
            input,
            format!("header = \"x-hwid: {id}\"\n{base}").as_bytes()
        );
        for invalid in [
            String::new(),
            "0".repeat(63),
            "0".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            format!("{}\"\r\n", "a".repeat(61)),
        ] {
            input.clear();
            assert_eq!(
                write_config(&mut input, &addr, pinned, Some(&invalid)),
                Err(FAILED)
            );
            assert!(input.is_empty());
        }
    }

    #[test]
    fn device_errors_override_status_and_body_in_priority_order() {
        let addr = url("https://example.test/source").unwrap();
        let required = "X-HWID-Not-Supported:\tTrUe ";
        let legacy = "x-hwid-limit: 1";
        let limit = "x-hwid-max-devices-reached: true";
        for (headers, expected) in [
            (required.to_owned(), HWID_REQUIRED),
            (legacy.to_owned(), DEVICE_LIMIT),
            (limit.to_owned(), DEVICE_LIMIT),
            (format!("{legacy}\r\n{required}"), HWID_REQUIRED),
            (format!("{required}\r\n{legacy}"), HWID_REQUIRED),
            (format!("{required}\r\n{legacy}\r\n{limit}"), DEVICE_LIMIT),
            (format!("{limit}\r\n{required}"), DEVICE_LIMIT),
            ("x-hwid-not-supported: 1".into(), HWID_REQUIRED),
            ("x-hwid-max-devices-reached: 1".into(), DEVICE_LIMIT),
            ("X-HWID-LIMIT: TRUE".into(), DEVICE_LIMIT),
        ] {
            for status in [200, 403, 404] {
                let response =
                    format!("HTTP/2 {status}\r\n{headers}\r\n\r\n<html>synthetic</html>");
                assert_eq!(parse(&addr, response.as_bytes()).err(), Some(expected));
            }
        }
    }

    #[test]
    fn ignores_inactive_flags_interim_headers_redirects_and_body_text() {
        let addr = url("https://example.test/source").unwrap();
        let headers = "x-hwid-active: true\r\nx-hwid-limit: false\r\nx-hwid-max-devices-reached: 0\r\nx-hwid-not-supported: false";
        let interim = "HTTP/2 103\r\nx-hwid-max-devices-reached: true\r\n\r\n";
        let ok = format!("{interim}HTTP/2 200\r\n{headers}\r\n\r\nx-hwid-not-supported: true");
        assert!(matches!(
            parse(&addr, ok.as_bytes()),
            Ok(Response::Body(..))
        ));
        let missing = format!("HTTP/2 404\r\n{headers}\r\n\r\n");
        assert_eq!(parse(&addr, missing.as_bytes()).err(), Some(MISSING));
        let redirect = b"HTTP/2 302\r\nx-hwid-not-supported: true\r\nLocation: /new\r\n\r\n";
        assert!(matches!(parse(&addr, redirect), Ok(Response::Redirect(_))));
        let unsafe_redirect = b"HTTP/2 302\r\nx-hwid-limit: 1\r\nLocation: //other.test/\r\n\r\n";
        assert_eq!(parse(&addr, unsafe_redirect).err(), Some(REDIRECT));
    }

    #[test]
    fn curl_failures_use_only_static_codes() {
        for (code, expected) in [
            (6, DNS),
            (7, CONNECT),
            (28, TIMEOUT),
            (35, TLS),
            (60, TLS),
            (77, TLS),
            (47, REDIRECT),
            (63, LARGE),
            (1, FAILED),
        ] {
            assert_eq!(curl_error(Some(code)), expected);
        }
        assert_eq!(curl_error(None), FAILED);
    }

    #[test]
    fn http_status_takes_precedence_over_the_error_page() {
        let addr = url("https://example.test/source").unwrap();
        for (status, expected) in [
            (401, DENIED),
            (403, DENIED),
            (407, DENIED),
            (404, MISSING),
            (410, MISSING),
            (400, HTTP),
            (429, RATE_LIMIT),
            (500, SERVER),
            (502, SERVER),
            (599, SERVER),
            (302, REDIRECT),
        ] {
            let response = format!("HTTP/2 {status}\r\n\r\n<html>synthetic</html>");
            assert_eq!(parse(&addr, response.as_bytes()).err(), Some(expected));
        }
        assert_eq!(parse(&addr, b"HTTP/2 204\r\n\r\n").err(), Some(EMPTY));
        assert_eq!(parse(&addr, b"invalid\r\n\r\n").err(), Some(FAILED));
    }

    #[test]
    fn identifies_empty_and_html_responses_without_relying_on_content_type() {
        let addr = url("https://example.test/source").unwrap();
        for (body, expected) in [
            ("", EMPTY),
            ("\u{feff} \n\t", EMPTY),
            ("\n<!DOCTYPE html><html>", HTML),
            ("\u{feff} <HtMl lang=\"en\">", HTML),
            ("<body>synthetic</body>", HTML),
            ("<!-- gateway -->\n<html>", HTML),
            ("<script>location.replace('/')</script>", HTML),
        ] {
            let response = format!("HTTP/1.1 200 OK\r\n\r\n{body}");
            assert_eq!(parse(&addr, response.as_bytes()).err(), Some(expected));
        }
        let response = b"HTTP/2 200\r\nContent-Type: text/html\r\n\r\nhy2://test@192.0.2.5";
        assert!(matches!(parse(&addr, response), Ok(Response::Body(..))));
    }

    #[test]
    fn response_parser_enforces_limits_metadata_and_same_origin_redirects() {
        let addr = url("https://example.test/source").unwrap();
        let bytes=b"HTTP/2 103 Early Hints\r\n\r\nHTTP/2 200 OK\r\nProfile-Title: Unit VPN\r\nSubscription-Userinfo: upload=1; total=50; expire=1800000000\r\n\r\ntext";
        let Response::Body(body, meta) = parse(&addr, bytes).unwrap() else {
            panic!()
        };
        assert_eq!(body, "text");
        assert_eq!(meta.title.as_deref(), Some("Unit VPN"));
        assert_eq!(meta.upload, Some(1));
        assert_eq!(meta.total, Some(50));
        assert_eq!(meta.expire, Some(1800000000));
        let Response::Redirect(next) =
            parse(&addr, b"HTTP/1.1 302 Found\r\nLocation: /new\r\n\r\n").unwrap()
        else {
            panic!()
        };
        assert_eq!(next.path(), "/new");
        for target in [
            "",
            "http://example.test/",
            "//another.test/",
            "https://user@example.test/",
            "https://127.0.0.1/",
        ] {
            let response = format!("HTTP/2 302\r\nLocation: {target}\r\n\r\n");
            assert_eq!(parse(&addr, response.as_bytes()).err(), Some(REDIRECT));
        }
        for response in [
            format!("HTTP/1.1 200 OK\r\n\r\n{}", "x".repeat(MAX_DOCUMENT + 1)),
            format!(
                "HTTP/2 200\r\nX-Header: {}\r\n\r\ntext",
                "x".repeat(MAX_HEADERS)
            ),
        ] {
            assert_eq!(parse(&addr, response.as_bytes()).err(), Some(LARGE));
        }
    }
}
