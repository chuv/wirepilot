use std::io::{self, BufRead, Read, Write};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(windows)]
pub mod windows;

mod profile;
pub use profile::Profile;

/// Validate desktop imports with exactly the same schema and renderer as the
/// supervisor. Test fixtures must never be accepted as provider profiles.
pub fn validate_vless(value: serde_json::Value) -> bool {
    value["type"] == "vless"
        && value.get("rtc_peer").is_none()
        && serde_json::from_value::<Profile>(value).is_ok_and(|p| p.config(12334).is_ok())
}

pub const MAX_PROFILES: usize = 16;

/// Background images omitted from the Windows picker. A substring alone
/// must not opt them into interception when the process list changes.
pub const WINDOWS_BACKGROUND_IMAGES: &[&str] = &[
    "dwm.exe",
    "sihost.exe",
    "conhost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "dllhost.exe",
    "runtimebroker.exe",
    "backgroundtaskhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "smartscreen.exe",
];

/// One literal fragment. Only the Windows bridge may introduce ProxyBridge
/// wildcard and list syntax, after validating both sides of the IPC boundary.
pub fn valid_app_substring(text: &str) -> bool {
    text.len() <= 259
        && text.is_ascii()
        && text.trim() == text
        && text.bytes().any(|b| b.is_ascii_alphanumeric())
        && !text.bytes().any(|b| b.is_ascii_control())
        && !text.contains(['*', '?', '/', ';', ',', '|', '"', '<', '>'])
        && !text.eq_ignore_ascii_case("exe")
        && !text.eq_ignore_ascii_case(".exe")
}

/// One loopback port per supervised process, shared by both control protocols.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub port: u16,
    pub pid: u32,
}

/// Both processes use bounded JSON Lines. Never return the parser's diagnostic
/// because it can quote secrets, application paths or destinations.
pub fn read_request<T: DeserializeOwned>(
    input: &mut impl BufRead,
    limit: u64,
) -> io::Result<Option<Result<T, &'static str>>> {
    let mut line = Vec::new();
    if input
        .take(limit.saturating_add(1))
        .read_until(b'\n', &mut line)?
        == 0
    {
        return Ok(None);
    }
    if line.len() as u64 > limit {
        if !line.ends_with(b"\n") {
            input.skip_until(b'\n')?;
        }
        return Ok(Some(Err("request_too_large")));
    }
    Ok(Some(
        serde_json::from_slice(&line).map_err(|_| "invalid_request"),
    ))
}

pub fn send_reply(output: &mut impl Write, reply: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *output, reply)?;
    output.write_all(b"\n")?;
    output.flush()
}
