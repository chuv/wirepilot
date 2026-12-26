//! Fetch only explicitly selected HTTPS subscriptions. Keep the token out
//! of process arguments, logs and errors. No persistent cookies or curlrc.
use super::{INVALID, MAX_DOCUMENT, MAX_LINK, Metadata, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use url::{Host, Url};
#[cfg(windows)]
use windows_sys::Win32::System::{
    SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
};

const FAILED: &str = "subscription_failed";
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
        .ok()
        .flatten()
        .ok_or(FAILED)?;
    if ips.is_empty() || ips.iter().any(|ip| !public(*ip)) {
        return Err(FAILED);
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

fn request(addr: &Url, pinned: &str) -> Result<Vec<u8>> {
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
        let mut input = child.stdin.take().ok_or(FAILED)?;
        writeln!(input, "{pinned}url = \"{addr}\"").map_err(|_| FAILED)?;
        drop(input);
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
        return Err(FAILED);
    }
    if !child.wait().is_ok_and(|s| s.success()) {
        return Err(FAILED);
    }
    Ok(bytes)
}

enum Response {
    Body(String, Metadata),
    Redirect(Url),
}

fn parse(addr: &Url, bytes: &[u8]) -> Result<Response> {
    let mut rest = bytes;
    loop {
        let split = rest
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(FAILED)?;
        if bytes.len() - rest.len() + split + 4 > MAX_HEADERS {
            return Err(FAILED);
        }
        let head = String::from_utf8_lossy(&rest[..split]);
        rest = &rest[split + 4..];
        let mut lines = head.lines();
        let status = lines
            .next()
            .filter(|s| s.starts_with("HTTP/"))
            .and_then(|s| s.split_ascii_whitespace().nth(1)?.parse::<u16>().ok())
            .ok_or(FAILED)?;
        match status {
            100 | 102 | 103 => continue,
            301 | 302 | 303 | 307 | 308 => {
                let location = lines
                    .filter_map(|s| s.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .ok_or(FAILED)?
                    .1
                    .trim();
                let next = addr.join(location).map_err(|_| FAILED)?;
                let checked = url(next.as_str()).map_err(|_| FAILED)?;
                if checked.origin() != addr.origin() {
                    return Err(FAILED);
                }
                return Ok(Response::Redirect(checked));
            }
            200 if rest.len() <= MAX_DOCUMENT => {
                let mut metadata = Metadata::default();
                for line in lines {
                    metadata.header(line);
                }
                let text = std::str::from_utf8(rest).map_err(|_| FAILED)?;
                return Ok(Response::Body(text.into(), metadata));
            }
            _ => return Err(FAILED),
        }
    }
}

pub(super) fn fetch(link: &str) -> Result<(String, Metadata)> {
    let mut addr = url(link)?;
    let pinned = pin(&addr)?;
    for _ in 0..3 {
        match parse(&addr, &request(&addr, &pinned)?)? {
            Response::Body(body, metadata) => return Ok((body, metadata)),
            Response::Redirect(next) => addr = next,
        }
    }
    Err(FAILED)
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
            "http://example.test/",
            "//another.test/",
            "https://user@example.test/",
            "https://127.0.0.1/",
        ] {
            let response = format!("HTTP/2 302\r\nLocation: {target}\r\n\r\n");
            assert!(parse(&addr, response.as_bytes()).is_err());
        }
        assert!(parse(&addr, b"HTTP/1.1 404 Missing\r\n\r\n").is_err());
        assert!(
            parse(
                &addr,
                format!("HTTP/1.1 200 OK\r\n\r\n{}", "x".repeat(MAX_DOCUMENT + 1)).as_bytes()
            )
            .is_err()
        );
    }
}
