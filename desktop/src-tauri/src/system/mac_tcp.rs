//! Read-only snapshots of processes running as this user. No timers,
//! packet capture, DNS lookups, or guessed route labels for utun devices.
use super::{Application, Connection};
use crate::Result;
use std::collections::BTreeMap;
use std::path::Path;
use wirepilot::darwin;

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

pub fn connections() -> Result<Vec<Connection>> {
    let mut entries = Vec::new();
    darwin::visit_tcp(|pid, image, row| {
        if let Some(path) = visible(image) {
            entries.push(Connection {
                pid,
                path: path.to_owned(),
                local: row.local.to_string(),
                local_port: row.local_port,
                remote: row.remote.to_string(),
                remote_port: row.remote_port,
                state: if row.established {
                    "established"
                } else {
                    "connecting"
                },
                network: if row.local.is_loopback() {
                    "loopback"
                } else {
                    "unknown"
                },
            });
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
