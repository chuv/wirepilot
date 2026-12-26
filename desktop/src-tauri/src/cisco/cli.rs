use crate::Result;
use serde::Deserialize;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

pub(super) const UNAVAILABLE: &str = "cisco_unavailable";
pub(super) const FAILED: &str = "cisco_failed";
pub(super) const INTERACTION: &str = "cisco_interaction";
pub(super) const UNKNOWN: &str = "cisco_state_unknown";
pub(super) const GUI_ACTIVE: &str = "cisco_gui_active";

#[derive(Deserialize)]
pub(super) struct Preferences {
    #[serde(rename = "DefaultHostName")]
    pub(super) host: String,
    #[serde(rename = "DefaultGroup")]
    pub(super) group: String,
}

// Both clients require one ASCII DNS name, no URLs, switches or extra lines.
// OpenConnect can omit the group. The Secure Client CLI requires a reply.
pub(crate) fn valid_gateway(host: &str, group: &str) -> bool {
    host.len() <= 253
        && host
            .rsplit_once('.')
            .is_some_and(|(_, last)| last.starts_with(|c: char| c.is_ascii_alphabetic()))
        && host.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && group.len() <= 128
        && group
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(super) fn parse_preferences(xml: &[u8]) -> Result<Preferences> {
    let p: Preferences = quick_xml::de::from_reader(xml).map_err(|_| UNAVAILABLE)?;
    if p.group.is_empty() || !valid_gateway(&p.host, &p.group) {
        return Err(UNAVAILABLE);
    }
    Ok(p)
}

fn state(text: &str) -> Result<bool> {
    let mut last = Err(UNKNOWN);
    for line in text.to_ascii_lowercase().lines() {
        let line = line.trim().trim_start_matches(">>").trim();
        if line.contains("another anyconnect application is running")
            || line.contains("another cisco secure client application is running")
        {
            return Err(GUI_ACTIVE);
        }
        if line.starts_with("warning:")
            || [
                "untrusted",
                "certificate warning",
                "username:",
                "password:",
                "passcode",
                "enter pin",
                "y/n",
                "accept?",
                "continue?",
            ]
            .iter()
            .any(|prompt| line.contains(prompt))
        {
            return Err(INTERACTION);
        }
        if line.starts_with("error:") || line.contains("authentication failed") {
            return Err(FAILED);
        }
        if let Some(value) = line.strip_prefix("state:") {
            last = match value.trim() {
                "connected" => Ok(true),
                "disconnected" => Ok(false),
                "connecting" | "disconnecting" | "reconnecting" => Err("cisco_busy"),
                _ => Err(UNKNOWN),
            };
        }
    }
    last
}

// The only prompt we answer is a complete final Group prompt. A saved
// group name is never typed as a response to an arbitrary challenge.
fn group_reply<'a>(text: &'a str, group: &str) -> Result<Option<&'a str>> {
    let last = text.trim_end().lines().next_back().unwrap_or("").trim();
    let Some((heading, prompt)) = last.split_once(':') else {
        return Ok(None);
    };
    if !heading.eq_ignore_ascii_case("group") {
        return Ok(None);
    }
    let default = prompt
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(INTERACTION)?;
    if default == group {
        return Ok(Some(""));
    }
    let mut choices = text.lines().filter_map(|line| {
        let (n, name) = line.trim().split_once(')')?;
        (name.trim() == group
            && n.len() <= 4
            && !n.starts_with('0')
            && !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit()))
        .then_some(n)
    });
    let found = choices.next().ok_or(INTERACTION)?;
    if choices.next().is_some() {
        return Err(INTERACTION);
    }
    Ok(Some(found))
}

fn next_group<'a>(pending: &'a str, group: &str, answered: usize) -> Result<Option<&'a str>> {
    let Some(reply) = group_reply(pending, group)? else {
        return Ok(None);
    };
    if answered > 0 {
        return Err(INTERACTION);
    }
    Ok(Some(reply))
}

struct Client(Child);

impl Drop for Client {
    fn drop(&mut self) {
        // Only our command-line process is owned here. Never stop vpnagent.
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            #[cfg(target_os = "macos")]
            let _ = self.0.wait();
        }
    }
}

pub(super) enum Operation<'a> {
    State,
    Connect(&'a Preferences),
    Disconnect,
    #[cfg(target_os = "macos")]
    Stats,
}

fn command(cli_path: &str) -> Result<Command> {
    let mut command = Command::new(cli_path);
    command.current_dir(Path::new(cli_path).parent().ok_or(UNAVAILABLE)?);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(target_os = "macos")]
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", std::env::home_dir().ok_or(UNAVAILABLE)?)
        .env("LC_ALL", "C");
    Ok(command)
}

pub(super) fn execute(cli_path: &str, operation: Operation<'_>) -> Result<bool> {
    read(cli_path, operation, state)
}

#[cfg(target_os = "macos")]
pub(super) fn stats(cli_path: &str) -> Result<u32> {
    read(cli_path, Operation::Stats, secure_routes)
}

// Secure Client prints the routes it installed in its own section. Do
// not count excluded routes, status fields or malformed rows.
#[cfg(any(target_os = "macos", test))]
fn secure_routes(text: &str) -> Result<u32> {
    use std::net::IpAddr;
    match state(text) {
        Ok(false) => return Err(UNKNOWN),
        Err(error) if error != UNKNOWN => return Err(error),
        _ => {}
    }
    let mut secure = false;
    let mut count = 0;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            secure = matches!(
                line.to_ascii_lowercase().as_str(),
                "[secure routes]" | "[secure routes (ipv4)]" | "[secure routes (ipv6)]"
            );
            continue;
        }
        if !secure {
            continue;
        }
        let mut columns = line.split_whitespace();
        let Some(first) = columns.next() else {
            continue;
        };
        let (network, mask) = match first.split_once('/') {
            Some(parts) => parts,
            None => (first, columns.next().unwrap_or_default()),
        };
        let Ok(ip) = network.parse::<IpAddr>() else {
            continue;
        };
        if mask
            .parse::<u8>()
            .is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })
            || mask
                .parse::<IpAddr>()
                .is_ok_and(|m| m.is_ipv4() == ip.is_ipv4())
        {
            count += 1;
        }
    }
    Ok(count)
}

fn read<T>(cli_path: &str, operation: Operation<'_>, finish: fn(&str) -> Result<T>) -> Result<T> {
    let (arg, seconds) = match operation {
        Operation::State => ("state", 5),
        Operation::Connect(_) => ("-s", 45),
        Operation::Disconnect => ("disconnect", 15),
        #[cfg(target_os = "macos")]
        Operation::Stats => ("stats", 5),
    };
    let deadline = Instant::now() + Duration::from_secs(seconds);
    // Preserve the order of warnings and prompts across both streams.
    let (mut output, writer) = io::pipe().map_err(|_| FAILED)?;
    let mut cli = Client(
        command(cli_path)?
            .arg(arg)
            .stdin(Stdio::piped())
            .stdout(writer.try_clone().map_err(|_| FAILED)?)
            .stderr(writer)
            .spawn()
            .map_err(|_| FAILED)?,
    );
    let (tx, rx) = mpsc::sync_channel(2);
    thread::Builder::new()
        .spawn(move || {
            let mut chunk = [0; 2048];
            loop {
                match output.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Ok(chunk[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = tx.send(Err(FAILED));
                        break;
                    }
                }
            }
        })
        .map_err(|_| FAILED)?;
    if let Operation::Connect(p) = operation {
        writeln!(cli.0.stdin.as_mut().ok_or(FAILED)?, "connect {}", p.host).map_err(|_| FAILED)?;
    } else {
        cli.0.stdin.take();
    }
    let mut bytes = Vec::new();
    let mut examined = 0;
    let mut replied = 0;
    let mut prompt_start = 0;
    while Instant::now() < deadline {
        // vpncli prints prompts without a line terminator. Wait for a
        // quiet interval before interpreting split writes as one prompt.
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(chunk) => {
                bytes.extend(chunk?);
                if bytes.len() > 65536 {
                    return Err(FAILED);
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return finish(&String::from_utf8_lossy(&bytes));
            }
            Err(RecvTimeoutError::Timeout) if bytes.len() != examined => {
                examined = bytes.len();
                let text = String::from_utf8_lossy(&bytes);
                let phase = state(&text);
                if let Err(code @ (INTERACTION | FAILED | GUI_ACTIVE)) = phase {
                    return Err(code);
                }
                if let Operation::Connect(p) = operation
                    && let Some(input) = cli.0.stdin.as_mut()
                {
                    if phase == Ok(true) {
                        if text.trim_end().ends_with("VPN>") {
                            writeln!(input, "quit").map_err(|_| FAILED)?;
                        }
                        cli.0.stdin.take();
                    } else {
                        // The CLI may present a fresh group prompt after a
                        // certificate exchange. Never reuse a previous menu.
                        let pending = String::from_utf8_lossy(&bytes[prompt_start..]);
                        if let Some(reply) = next_group(&pending, &p.group, replied)? {
                            writeln!(input, "{reply}").map_err(|_| FAILED)?;
                            replied += 1;
                            prompt_start = bytes.len();
                        }
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
    Err("cisco_timeout")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stats_count_only_explicit_tunnel_routes() {
        let text = concat!(
            ">> state: Connected\r\n[Tunnel Information]\n192.0.2.3 255.255.255.0\n",
            "[Secure Routes]\nNetwork Subnet\n192.0.2.0 255.255.255.0\n",
            "198.51.100.0/24\ninvalid 0\n192.0.2.3/33\n",
            "[Secure Routes (IPv6)]\n2001:db8::/64\n",
            "[Non-Secure Routes]\n203.0.113.0 255.255.255.0\n"
        );
        assert_eq!(secure_routes(text), Ok(3));
        assert_eq!(secure_routes(">> state: Disconnected"), Err(UNKNOWN));
        assert_eq!(secure_routes(">> error: stats failed"), Err(FAILED));
        assert_eq!(
            state("Another AnyConnect application is running"),
            Err(GUI_ACTIVE)
        );
    }
    #[test]
    fn approved_preferences_fields_are_single_tokens() {
        let xml = |host: &str, group: &str| {
            format!(
                "<Preferences><DefaultHostName>{host}</DefaultHostName>\
                 <DefaultGroup>{group}</DefaultGroup><Other>ignored</Other></Preferences>"
            )
        };
        let p = parse_preferences(xml("vpn.example.test", "Team_1").as_bytes()).unwrap();
        assert_eq!(p.host, "vpn.example.test");
        assert_eq!(p.group, "Team_1");
        for host in [
            "",
            "127.0.0.1",
            "vpn..test",
            "-vpn.test",
            "vpn.test:443",
            "vpn.test/path",
            "vpn.test&#10;quit",
            "vpn.test connect",
        ] {
            assert_eq!(
                parse_preferences(xml(host, "Team_1").as_bytes()).err(),
                Some(UNAVAILABLE)
            );
        }
        assert_eq!(
            parse_preferences(xml("vpn.test", "Test&#13;quit").as_bytes()).err(),
            Some(UNAVAILABLE)
        );
        assert_eq!(parse_preferences(b"not valid xml").err(), Some(UNAVAILABLE));
    }

    #[test]
    fn only_reply_to_the_matching_complete_group_prompt() {
        assert_eq!(group_reply("Group: [Team]", "Team"), Ok(Some("")));
        let text = " 1) Team-West\r\n 2) Team\r\n Group: [Team-West] ";
        assert_eq!(group_reply(text, "Team"), Ok(Some("2")));
        assert_eq!(group_reply(text, "Other"), Err(INTERACTION));
        assert_eq!(
            group_reply("1) Team\n2) Team\nGroup: [Other]", "Team"),
            Err(INTERACTION)
        );
        assert_eq!(group_reply("Group: [Tea", "Team"), Err(INTERACTION));
        assert_eq!(group_reply("Group: [Team]\nToken: ", "Team"), Ok(None));
        assert_eq!(group_reply("notice: Group: [Team]", "Team"), Ok(None));
    }

    #[test]
    fn group_selection_does_not_repeat_after_an_empty_or_partial_update() {
        let list = "1) Team\n2) Other\nGroup: [Other]";
        assert_eq!(next_group(list, "Team", 0), Ok(Some("1")));
        assert_eq!(next_group(" \n", "Team", 1), Ok(None));
        assert_eq!(next_group("Username:", "Team", 1), Ok(None));
        assert_eq!(next_group("\nGroup: [Team]", "Team", 1), Err(INTERACTION));
        assert_eq!(next_group(list, "Team", 1), Err(INTERACTION));
    }

    #[test]
    fn require_an_explicit_stable_cli_state() {
        assert_eq!(
            state(">> state: Unknown\r\n  >> state: Disconnected"),
            Ok(false)
        );
        assert_eq!(
            state(">> state: Connecting\n>> state: Connected\nVPN>"),
            Ok(true)
        );
        assert_eq!(
            state(">> state: Connected\n>> state: Reconnecting"),
            Err("cisco_busy")
        );
        assert_eq!(state("notice: state: Connected"), Err(UNKNOWN));
        assert_eq!(state(">> error: unknown"), Err(FAILED));
        for prompt in [
            ">> warning: Untrusted server",
            "Password:",
            "Accept?",
            "Username:",
        ] {
            assert_eq!(
                state(&format!("{prompt}\n>> state: Connected")),
                Err(INTERACTION)
            );
        }
    }
}
