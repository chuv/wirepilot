//! Closed, per-session protocol to the launchd socket. Only the authenticated
//! native side has access to a cookie. A disconnect is also a stop request.
use crate::{Result, system::Cisco};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

const SOCKET: &str = "/private/var/run/dev.wirepilot.vpn.sock";
const OFF: &str = "oc_stopped";
const UNAVAILABLE: &str = "oc_unavailable";

pub(crate) struct Client {
    pipe: BufReader<UnixStream>,
    initial: (String, u32),
    closed: bool,
}
unsafe extern "C" {
    fn getpeereid(fd: i32, uid: *mut u32, gid: *mut u32) -> i32;
}

fn read(pipe: &mut BufReader<UnixStream>) -> Result<String> {
    let mut bytes = Vec::new();
    pipe.take(97).read_until(10, &mut bytes).map_err(|_| OFF)?;
    if bytes.len() > 96 || bytes.pop() != Some(10) {
        return Err(OFF);
    }
    String::from_utf8(bytes).map_err(|_| OFF)
}

fn parse(line: &str) -> Result<(String, u32)> {
    match line {
        "oc_routes" => return Err("oc_routes"),
        "oc_client" | "oc_unavailable" => return Err(UNAVAILABLE),
        "oc_busy" => return Err("oc_busy"),
        "oc_profile" => return Err("oc_profile"),
        "oc_failed" => return Err("oc_failed"),
        "stopped" => return Err(OFF),
        _ => (),
    }
    let (interface, count) = line
        .strip_prefix("ready ")
        .and_then(|s| s.split_once(' '))
        .ok_or(OFF)?;
    interface
        .strip_prefix("utun")
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(OFF)?;
    let routes = count
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or("oc_routes")?;
    Ok((interface.to_owned(), routes))
}

impl Client {
    pub fn available() -> bool {
        let path = Path::new(SOCKET);
        path.ancestors().skip(1).all(|p| {
            p.symlink_metadata().is_ok_and(|m| {
                // Darwin ships /private/var/run as root:daemon 0775.
                // Still require a root-owned socket and authenticate its peer.
                let allowed = if p == Path::new("/private/var/run") && m.gid() == 1 {
                    0o002
                } else {
                    0o022
                };
                m.is_dir() && m.uid() == 0 && m.mode() & allowed == 0
            })
        }) && path
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_socket() && m.uid() == 0)
    }
    fn connect() -> Result<UnixStream> {
        if !Self::available() {
            return Err(UNAVAILABLE);
        }
        let socket = UnixStream::connect(SOCKET).map_err(|_| UNAVAILABLE)?;
        let (mut uid, mut gid) = (u32::MAX, u32::MAX);
        // SAFETY: the two output arguments and the descriptor stay valid.
        if unsafe { getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } != 0 || uid != 0 {
            return Err(UNAVAILABLE);
        }
        socket
            .set_read_timeout(Some(Duration::from_secs(40)))
            .map_err(|_| OFF)?;
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .map_err(|_| OFF)?;
        Ok(socket)
    }
    // Verify that the installed helper accepts this exact build before
    // contacting the gateway. Never create a session with an orphan token.
    pub fn check_helper() -> Result<()> {
        let mut socket = Self::connect()?;
        socket
            .set_read_timeout(Some(Duration::from_secs(8)))
            .map_err(|_| OFF)?;
        socket.write_all(b"probe\n").map_err(|_| OFF)?;
        if read(&mut BufReader::new(socket))? != "accepted" {
            return Err(UNAVAILABLE);
        }
        Ok(())
    }
    pub fn start(host: &str, cookie: String, pin: String) -> Result<Self> {
        let mut socket = Self::connect()?;
        #[derive(serde::Serialize)]
        struct Begin<'a> {
            host: &'a str,
            cookie: &'a str,
            pin: &'a str,
        }
        let mut bytes = serde_json::to_vec(&Begin {
            host,
            cookie: &cookie,
            pin: &pin,
        })
        .map_err(|_| "oc_profile")?;
        bytes.push(10);
        let sent = socket.write_all(&bytes);
        for b in &mut bytes {
            // SAFETY: wipe this temporary IPC copy even after a short write.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        sent.map_err(|_| OFF)?;
        let mut pipe = BufReader::new(socket);
        let message = read(&mut pipe)?;
        let initial = parse(&message)?;
        pipe.get_ref()
            .set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|_| OFF)?;
        Ok(Self {
            pipe,
            initial,
            closed: false,
        })
    }
    pub fn snapshot(&mut self) -> Result<Cisco> {
        if self.closed {
            return Err(OFF);
        }
        self.pipe
            .get_mut()
            .write_all(b"status\n")
            .map_err(|_| OFF)?;
        let state = parse(&read(&mut self.pipe)?)?;
        if state != self.initial {
            return Err("oc_routes");
        }
        Ok(Cisco {
            connected: true,
            installed: false,
            dns: true,
            routes: state.1,
        })
    }
    pub fn stop(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.pipe
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(12)))
            .map_err(|_| OFF)?;
        let _ = self.pipe.get_mut().write_all(b"stop\n");
        if read(&mut self.pipe)?.as_str() != "stopped" {
            return Err("oc_routes");
        }
        self.closed = true;
        Ok(())
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.pipe.get_ref().shutdown(std::net::Shutdown::Both);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_confirmed_tunnel_has_a_route_count() {
        assert_eq!(parse("ready utun10 42"), Ok(("utun10".into(), 42)));
        for msg in [
            "ready en0 42",
            "ready utun1 0",
            "ready utun 2",
            "untrusted",
            "ready utun1 5 more",
        ] {
            assert!(parse(msg).is_err());
        }
    }
}
