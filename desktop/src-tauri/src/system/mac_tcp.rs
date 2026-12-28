//! Read-only snapshots of processes running as this user. No timers,
//! packet capture, DNS lookups, or guessed route labels for utun devices.
use super::{Application, Connection};
use crate::Result;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use wirepilot::darwin::{self, SocketRow};

fn visible(exe: &Path) -> Option<&str> {
    let name = exe.file_name()?.to_str()?.to_ascii_lowercase();
    if matches!(
        name.as_str(),
        "wirepilot"
            | "wirepilot-desktop"
            | "wp-manager"
            | "sing-box"
            | "openconnect"
            | "vpnagentd"
            | "vpn"
            | "vpnui"
            | "csc_ui"
    ) {
        return None;
    }
    // A renderer or helper bundled under Frameworks belongs to its outer app.
    let path = exe
        .ancestors()
        .filter(|p| p.extension().is_some_and(|s| s.eq_ignore_ascii_case("app")))
        .last()
        .unwrap_or(exe);
    if matches!(
        path.file_name()?.to_str()?.to_ascii_lowercase().as_str(),
        "wirepilot.app" | "cisco secure client.app" | "cisco anyconnect secure mobility client.app"
    ) {
        return None;
    }
    let text = path.to_str()?;
    (path.is_absolute() && text.len() <= 1023 && !text.chars().any(char::is_control))
        .then_some(text)
}

pub fn applications() -> Result<Vec<Application>> {
    let mut apps = BTreeMap::<String, Application>::new();
    for pid in darwin::user_pids().map_err(|_| "processes_unavailable")? {
        let Ok(exe) = darwin::image_path(pid) else {
            continue;
        };
        let Some(path) = visible(&exe) else {
            continue;
        };
        let Some(name) = Path::new(path).file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let app = apps.entry(path.to_owned()).or_insert_with(|| Application {
            path: path.to_owned(),
            name: name.to_owned(),
            instances: 0,
            parents: Vec::new(),
        });
        app.instances += 1;
    }
    Ok(apps.into_values().take(2048).collect())
}

fn connection(pid: u32, path: &str, row: SocketRow) -> Connection {
    let (protocol, local, peer, state) = match row {
        SocketRow::Tcp(tcp) => (
            "tcp",
            SocketAddr::new(tcp.local, tcp.local_port),
            Some(SocketAddr::new(tcp.remote, tcp.remote_port)),
            if tcp.established {
                "established"
            } else {
                "connecting"
            },
        ),
        SocketRow::Udp { local, peer } => (
            "udp",
            local,
            peer,
            if peer.is_some() { "connected" } else { "bound" },
        ),
    };
    Connection {
        pid,
        path: path.to_owned(),
        protocol,
        local: local.ip().to_string(),
        local_port: local.port(),
        remote: peer.map(|p| p.ip().to_string()).unwrap_or_default(),
        remote_port: peer.map_or(0, |p| p.port()),
        state,
        network: if local.ip().is_loopback() {
            "loopback"
        } else {
            "unknown"
        },
    }
}

pub fn connections() -> Result<Vec<Connection>> {
    let mut entries = Vec::new();
    darwin::visit_sockets(|pid, image, row| {
        if let Some(path) = visible(image) {
            entries.push(connection(pid, path, row));
        }
        entries.len() < 2048
    })
    .map_err(|_| "connections_unavailable")?;
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_bind_has_no_destination_and_tcp_keeps_its_state() {
        let local = "[::1]:52101".parse().unwrap();
        let peer = "[2001:db8::1]:443".parse().unwrap();
        let path = "/Applications/Example.app";
        let bound = connection(12, path, SocketRow::Udp { local, peer: None });
        assert_eq!((bound.protocol, bound.state), ("udp", "bound"));
        assert_eq!((bound.local.as_str(), bound.local_port), ("::1", 52101));
        assert_eq!((bound.remote.as_str(), bound.remote_port), ("", 0));
        assert_eq!(bound.network, "loopback");
        let udp = connection(
            12,
            path,
            SocketRow::Udp {
                local,
                peer: Some(peer),
            },
        );
        assert_eq!((udp.protocol, udp.state), ("udp", "connected"));
        assert_eq!((udp.remote.as_str(), udp.remote_port), ("2001:db8::1", 443));
        for established in [false, true] {
            let tcp = connection(
                12,
                path,
                SocketRow::Tcp(darwin::TcpRow {
                    local: local.ip(),
                    local_port: local.port(),
                    remote: peer.ip(),
                    remote_port: peer.port(),
                    established,
                }),
            );
            assert_eq!(tcp.protocol, "tcp");
            assert_eq!(
                tcp.state,
                if established {
                    "established"
                } else {
                    "connecting"
                }
            );
        }
    }

    #[test]
    fn paths_identify_outer_bundles_or_individual_tools() {
        assert_eq!(
            visible(Path::new(
                "/Applications/Тест.app/Contents/Frameworks/Foo.app/Contents/MacOS/Foo"
            )),
            Some("/Applications/Тест.app")
        );
        assert_eq!(visible(Path::new("/usr/bin/curl")), Some("/usr/bin/curl"));
        for path in [
            "relative/app",
            "/tmp/invalid\npath",
            "/Applications/WirePilot.app/Contents/Helpers/testing",
            "/Applications/Cisco Secure Client.app/Contents/MacOS/ui",
            "/opt/worker/wp-manager",
            "/opt/worker/sing-box",
        ] {
            assert!(visible(Path::new(path)).is_none());
        }
    }
}
