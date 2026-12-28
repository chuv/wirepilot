use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub(super) type Result<T> = std::result::Result<T, &'static str>;

pub(super) const DESKTOP: bool = cfg!(feature = "desktop");
pub(super) const LIMIT: usize = if DESKTOP { 128 } else { 64 };
#[cfg(windows)]
pub(super) const INPUT_LIMIT: u64 = if DESKTOP { 96 * 1024 } else { 32768 };
// The native worker installs these exclusions ahead of movable rules.
// The guard must honor the same destinations while the worker is down.
pub(super) const SYSTEM: &str = if DESKTOP {
    concat!(
        "sing-box.exe;wirepilot.exe;wirepilot-bridge.exe;wirepilot-desktop.exe;wp-manager.exe;",
        "vpnagent.exe;vpncli.exe;vpnui.exe;csc_ui.exe;openconnect.exe;proxybridge.exe;proxybridge_cli.exe;",
        "proxifier.exe;hiddify.exe;hiddifycli.exe;msedgewebview2.exe;system.exe;svchost.exe;",
        "services.exe;lsass.exe;wininit.exe;csrss.exe;smss.exe;winlogon.exe"
    )
} else {
    "sing-box.exe;wirepilot.exe;wirepilot-bridge.exe;openconnect.exe"
};
pub(super) const LOCAL: &str = if DESKTOP {
    concat!(
        "0.0.0.0/8;10.0.0.0/8;100.64.0.0/10;127.0.0.0/8;169.254.0.0/16;172.16.0.0/12;",
        "192.0.0.0/24;192.0.2.0/24;192.88.99.0/24;192.168.0.0/16;198.18.0.0/15;",
        "198.51.100.0/24;203.0.113.0/24;224.0.0.0/3"
    )
} else {
    "0.0.0.0/8;10.0.0.0/8;100.64.0.0/10;127.0.0.0/8;169.254.0.0/16;172.16.0.0/12;192.168.0.0/16;224.0.0.0/3"
};
pub(super) const RESERVED_PORTS: [u16; 9] = [53, 67, 68, 137, 138, 5353, 5355, 34010, 34011];
pub(super) fn exempt(port: u16) -> bool {
    DESKTOP && RESERVED_PORTS.contains(&port)
}
fn matches_exe(selector: &str, exe: &str) -> bool {
    let candidate = if DESKTOP && !selector.contains('\\') {
        exe.rsplit('\\').next().unwrap_or(exe)
    } else {
        exe
    };
    selector.eq_ignore_ascii_case(candidate)
}
fn matches_port(rule: u16, port: u16) -> bool {
    rule == port || (DESKTOP && rule == 0)
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Action {
    Direct,
    Proxy,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Protocol {
    #[default]
    Tcp,
    Udp,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rule {
    pub id: u32,
    // Opaque, per-plan loopback marker. Never echoed in State.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meter: Option<String>,
    pub exe: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub contains: bool,
    pub action: Action,
    pub enabled: bool,
    pub host: Option<IpAddr>,
    #[serde(default)]
    pub protocol: Protocol,
    pub port: u16,
    // Omission selects the first profile. Reject explicit null instead of
    // accidentally routing a broken selection through that profile.
    #[serde(
        default,
        deserialize_with = "port_if_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub profile_port: Option<u16>,
}

pub(super) fn port_if_present<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<u16>, D::Error> {
    u16::deserialize(d).map(Some)
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct State {
    pub id: u32,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_port: Option<u16>,
}

impl Rule {
    pub fn state(&self) -> State {
        State {
            id: self.id,
            enabled: self.enabled,
            profile_port: self.profile_port,
        }
    }

    fn matches_image(&self, path: &str) -> bool {
        if self.contains {
            let needle = self.exe.as_bytes();
            return path
                .as_bytes()
                .windows(needle.len())
                .any(|s| s.eq_ignore_ascii_case(needle));
        }
        matches_exe(&self.exe, path)
    }

    pub fn exact(&self) -> bool {
        !self.contains && self.exe.contains('\\')
    }

    pub fn targets(&self, target: SocketAddr, protocol: Protocol) -> bool {
        self.enabled
            && self.protocol == protocol
            && matches_port(self.port, target.port())
            && self
                .host
                .map_or_else(|| target.is_ipv4(), |ip| ip == target.ip())
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        // An unknown parent folder could match a substring even when the
        // basename does not. Only an exact path can disprove that overlap.
        let overlap = if self.exact() {
            other.matches_image(&self.exe)
        } else if other.exact() {
            self.matches_image(&other.exe)
        } else {
            self.contains || other.contains || self.exe.eq_ignore_ascii_case(&other.exe)
        };
        overlap
            && self.protocol == other.protocol
            && (matches_port(self.port, other.port) || matches_port(other.port, self.port))
            && match (self.host, other.host) {
                (Some(a), Some(b)) => a == b,
                (Some(ip), None) | (None, Some(ip)) => ip.is_ipv4(),
                _ => true,
            }
    }

    // The DLL accepts wildcard and list syntax, and compares DOS paths using
    // _stricmp. Never broaden a path to a basename or pass ambiguous input.
    fn valid_path(&self) -> bool {
        let path = &self.exe;
        if self.contains {
            return DESKTOP && self.port == 0 && wirepilot::valid_app_substring(path);
        }
        if !(5..260).contains(&path.len())
            || !path.is_ascii()
            || path.bytes().any(|b| b.is_ascii_control())
        {
            return false;
        }
        let body = if path.as_bytes()[0].is_ascii_alphabetic() && path[1..].starts_with(":\\") {
            &path[3..]
        } else if DESKTOP && !path.contains('\\') && !path.starts_with(' ') {
            path
        } else {
            return false;
        };
        if body.contains(['/', '*', '?', ';', ',', ':', '"', '|', '<', '>'])
            || body
                .split('\\')
                .any(|p| p.is_empty() || p.ends_with([' ', '.']))
        {
            return false;
        }
        let name = body.rsplit('\\').next().unwrap().to_ascii_lowercase();
        name.len() > 4
            && name.ends_with(".exe")
            && !SYSTEM.split(';').any(|protected| protected == name)
    }

    pub fn available(&self) -> bool {
        (DESKTOP && (!self.enabled || !self.exact())) || std::path::Path::new(&self.exe).is_file()
    }

    pub fn process_list(&self) -> String {
        if !self.contains {
            return self.exe.clone();
        }
        // ProxyBridgeCore 4.4.0 (pb_rules.c, match_process_pattern) only
        // checks the full path if the pattern includes a separator. Otherwise
        // cover both the filename and matches before a directory separator.
        let needle = &self.exe;
        if needle.contains('\\') {
            format!("*{needle}*")
        } else {
            format!(r"*{needle}*;*{needle}*\*")
        }
    }

    pub fn ports(&self) -> String {
        if DESKTOP && self.port == 0 {
            "*".into()
        } else {
            self.port.to_string()
        }
    }

    pub fn hosts(&self) -> String {
        self.host
            .map_or_else(|| "0.0.0.0/0".into(), |ip| ip.to_string())
    }
}

pub(super) fn validate(rules: &[Rule]) -> Result<()> {
    if !(1..=LIMIT).contains(&rules.len()) {
        return Err("invalid_start");
    }
    for (i, rule) in rules.iter().enumerate() {
        if rule.meter.as_ref().is_some_and(|s| {
            !DESKTOP
                || rule.action != Action::Proxy
                || rule.port != 0
                || s.len() != 32
                || !s.bytes().all(|b| b.is_ascii_hexdigit())
        }) {
            return Err("invalid_rule");
        }
        if rule.id == 0 || rules[..i].iter().any(|r| r.id == rule.id) {
            return Err("invalid_id");
        }
        if !rule.valid_path()
            || matches!(rule.port, 34010 | 34011)
            || (rule.port == 0 && (!DESKTOP || rule.host.is_some()))
        {
            return Err("invalid_rule");
        }
        if (rule.protocol == Protocol::Udp || matches!(rule.host, Some(IpAddr::V6(_))))
            && !(DESKTOP && rule.port == 0 && rule.host.is_none())
        {
            return Err("unsupported_destination");
        }
    }
    Ok(())
}

pub(super) fn excluded(ip: Ipv4Addr) -> bool {
    // Called for each matching UDP datagram. Parse the static table once.
    static FILTERS: std::sync::LazyLock<Vec<(u32, u32)>> = std::sync::LazyLock::new(|| {
        LOCAL
            .split(';')
            .map(|cidr| {
                let (network, bits) = cidr.split_once('/').unwrap();
                let mask = u32::MAX << (32 - bits.parse::<u32>().unwrap());
                (u32::from(network.parse::<Ipv4Addr>().unwrap()), mask)
            })
            .collect()
    });
    let value = u32::from(ip);
    FILTERS.iter().any(|&(prefix, mask)| value & mask == prefix)
}

// Preserve explicitly configured names/paths (including toggleable rows).
// Everything else hidden from the picker stays in the built-in direct list.
fn explicitly_selected(rules: &[Rule], name: &str) -> bool {
    rules.iter().any(|r| {
        !r.contains
            && r.exe
                .rsplit('\\')
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case(name))
    })
}

pub(super) fn system_list(rules: &[Rule]) -> String {
    let mut list = SYSTEM.to_owned();
    if DESKTOP && rules.iter().any(|r| r.contains) {
        for name in wirepilot::WINDOWS_BACKGROUND_IMAGES {
            if !explicitly_selected(rules, name) {
                list.push(';');
                list.push_str(name);
            }
        }
    }
    list
}

pub(super) fn protects(rules: &[Rule], exe: &str, target: SocketAddr, protocol: Protocol) -> bool {
    let name = exe.rsplit('\\').next().unwrap_or(exe);
    if exempt(target.port())
        || SYSTEM.split(';').any(|s| s.eq_ignore_ascii_case(name))
        || (DESKTOP
            && wirepilot::WINDOWS_BACKGROUND_IMAGES
                .iter()
                .any(|s| s.eq_ignore_ascii_case(name))
            && !explicitly_selected(rules, name))
    {
        return false;
    }
    rules
        .iter()
        .find(|rule| rule.targets(target, protocol) && rule.matches_image(exe))
        .is_some_and(|rule| rule.action == Action::Proxy)
}

pub(super) fn position(visible: usize, count: usize) -> Result<u32> {
    if !(1..=count).contains(&visible) {
        return Err("invalid_position");
    }
    Ok((visible + if DESKTOP { 3 } else { 2 }) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn protects(rules: &[Rule], exe: &str, target: std::net::SocketAddrV4) -> bool {
        super::protects(rules, exe, target.into(), Protocol::Tcp)
    }

    fn sample() -> Rule {
        serde_json::from_value(json!({
            "id":1, "exe":r"C:\Program Files\Demo\test.exe", "port":443,
            "action":"proxy", "enabled":false
        }))
        .unwrap()
    }

    #[test]
    fn exact_path_and_no_implicit_enable() {
        let r = sample();
        assert!(!r.enabled && r.action == Action::Proxy);
        assert!(validate(std::slice::from_ref(&r)).is_ok());
        assert_eq!(r.hosts(), "0.0.0.0/0");
        for exe in [
            #[cfg(not(feature = "desktop"))]
            "test.exe",
            r"C:\test.exe,other.exe",
            r"C:\test.exe;*.exe",
            r"C:\foo\..\bar.exe",
            r"C:\test?.exe",
            r"C:\файл.exe",
            r"\\share\demo.exe",
            r"C:\Tools\SING-box.exe",
            r"C:\wirepilot.exe",
            r"C:\a\wirepilot-bridge.exe",
            r"C:\Tools\OpenConnect.EXE",
            "openconnect.exe",
            r"C:\dev\file.exe:alt.exe",
            r"C:\*.exe",
        ] {
            let rule = Rule {
                exe: exe.into(),
                ..sample()
            };
            assert!(!rule.valid_path());
        }
    }

    #[test]
    #[cfg(feature = "desktop")]
    fn literal_fragment_tracks_new_images_and_honors_exclusions() {
        let mut rule = Rule {
            exe: "LateTool.exe".into(),
            contains: true,
            port: 0,
            enabled: true,
            ..sample()
        };
        assert_eq!(rule.process_list(), r"*LateTool.exe*;*LateTool.exe*\*");
        assert!(rule.available());
        let target = "198.17.255.9:443".parse().unwrap();
        let direct = Rule {
            id: 2,
            contains: false,
            exe: "other.exe".into(),
            action: Action::Direct,
            ..rule.clone()
        };
        assert!(rule.overlaps(&direct) && direct.overlaps(&rule));
        let rows = [direct.clone(), rule.clone()];
        for path in [
            r"C:\a\latetool.exe",
            r"D:\b\myLateTool.exe",
            r"C:\LateTool.exe\data\cli.exe",
        ] {
            assert!(protects(&rows, path, target));
        }
        assert!(!protects(&rows, r"C:\LateTool.exe\other.exe", target));
        assert!(!protects(&rows, r"C:\LateTool.exe\openconnect.exe", target));
        assert!(!protects(&rows, r"C:\a\Control.exe", target));
        rule.exe = r"\Vendor\Tool".into();
        assert_eq!(rule.process_list(), r"*\Vendor\Tool*");
        assert!(rule.available());
        assert!(rule.matches_image(r"D:\Vendor\Tools\client.exe"));
        assert!(!rule.matches_image(r"C:\OtherVendor\Tools\client.exe"));
        assert!(!rule.overlaps(&sample()));
        for bad in [
            "", " EXE", ".exe", "eXe", "*", "x*", "a;*", "x,y", "\0x", "x?",
        ] {
            rule.exe = bad.into();
            assert!(validate(std::slice::from_ref(&rule)).is_err());
        }
    }

    #[test]
    #[cfg(feature = "desktop")]
    fn broad_substrings_leave_background_images_direct_by_default() {
        let host = Rule {
            exe: "host".into(),
            contains: true,
            port: 0,
            enabled: true,
            ..sample()
        };
        let path = r"C:\Windows\SearchHost.exe";
        let target = "198.17.255.9:443".parse().unwrap();
        let rules = std::slice::from_ref(&host);
        assert!(system_list(rules).split(';').any(|s| s == "searchhost.exe"));
        assert!(!protects(rules, path, target));
        assert!(protects(rules, r"C:\Demo\Host.exe", target));
        let explicit = Rule {
            id: 2,
            exe: path.into(),
            contains: false,
            ..host.clone()
        };
        let rules = [explicit, host];
        assert!(
            !system_list(&rules)
                .split(';')
                .any(|s| s == "searchhost.exe")
        );
        assert!(protects(&rules, path, target));
    }

    #[test]
    fn rejects_collisions_and_invalid_targets() {
        assert!(validate(&[sample(), sample()]).is_err());
        assert!(validate(&[]).is_err());
        assert!(
            validate(&[Rule {
                port: 34010,
                ..sample()
            }])
            .is_err()
        );
        assert!(
            serde_json::from_value::<Rule>(json!({
                "id":1, "exe":"demo.exe", "port":80, "enabled":true, "action":"direct", "host":"*"
            }))
            .is_err()
        );
    }

    #[test]
    fn protection_respects_direct_override_disabled_and_control() {
        let proxy = Rule {
            enabled: true,
            ..sample()
        };
        let direct = Rule {
            id: 2,
            action: Action::Direct,
            host: Some("192.0.2.21".parse().unwrap()),
            ..proxy.clone()
        };
        let exe = proxy.exe.clone();
        let target = "192.0.2.21:443".parse().unwrap();
        assert!(protects(&[proxy.clone(), direct.clone()], &exe, target));
        assert!(!protects(&[direct.clone(), proxy.clone()], &exe, target));
        assert!(!protects(
            std::slice::from_ref(&proxy),
            r"C:\other\test.exe",
            target
        ));
        assert!(protects(
            &[direct, proxy],
            &exe.to_ascii_lowercase(),
            "192.0.2.20:443".parse().unwrap()
        ));
        assert!(!protects(&[sample()], &exe, target));
        assert_eq!(excluded(*target.ip()), DESKTOP);
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.31.5.1",
            "169.254.1.1",
            "192.168.3.4",
            "224.0.0.1",
        ] {
            assert!(excluded(ip.parse().unwrap()));
        }
    }

    #[test]
    fn reject_fixed_udp_and_ipv6_destinations() {
        let mut rule = Rule {
            protocol: Protocol::Udp,
            ..sample()
        };
        assert!(validate(std::slice::from_ref(&rule)).is_err());
        rule.port = 18081;
        rule.host = Some("2001:db8:50::20".parse().unwrap());
        assert!(validate(std::slice::from_ref(&rule)).is_err());
        rule.protocol = Protocol::Tcp;
        assert!(validate(std::slice::from_ref(&rule)).is_err());
    }

    #[test]
    fn moves_never_displace_exclusions() {
        assert!(position(0, 3).is_err());
        assert_eq!(position(1, 3), Ok(if DESKTOP { 4 } else { 3 }));
        assert_eq!(position(3, 3), Ok(if DESKTOP { 6 } else { 5 }));
        assert!(position(4, 3).is_err());
    }

    #[test]
    fn public_wildcards_require_the_desktop_build_and_a_specific_executable() {
        let all = Rule {
            port: 0,
            enabled: true,
            exe: "Check.exe".into(),
            ..sample()
        };
        assert_eq!(validate(std::slice::from_ref(&all)).is_ok(), DESKTOP);
        assert_eq!(
            validate(&[Rule {
                protocol: Protocol::Udp,
                ..all.clone()
            }])
            .is_ok(),
            DESKTOP
        );
        let by_path = Rule {
            exe: r"C:\Test\Check.exe".into(),
            ..all.clone()
        };
        assert_eq!(validate(std::slice::from_ref(&by_path)).is_ok(), DESKTOP);
        assert!(
            validate(&[Rule {
                host: Some("192.0.2.1".parse().unwrap()),
                ..all.clone()
            }])
            .is_err()
        );
        for name in [
            "*.exe",
            "*",
            "ANY",
            " check.exe",
            r"Test\check.exe",
            "a.exe;b.exe",
            "sys.exe,other.exe",
            r"C:check.exe",
        ] {
            assert!(
                validate(&[Rule {
                    exe: name.into(),
                    ..all.clone()
                }])
                .is_err()
            )
        }
        for name in SYSTEM.split(';') {
            let path = format!(r"C:\Other\{}", name.to_ascii_uppercase());
            assert!(
                validate(&[Rule {
                    exe: path,
                    ..all.clone()
                }])
                .is_err()
            );
            assert!(
                validate(&[Rule {
                    exe: name.to_owned(),
                    ..all.clone()
                }])
                .is_err()
            );
        }
    }

    #[cfg(feature = "desktop")]
    #[test]
    fn name_and_path_share_priority_without_widening_a_path() {
        let name = Rule {
            port: 0,
            enabled: true,
            exe: "Check.exe".into(),
            ..sample()
        };
        let path = Rule {
            action: Action::Direct,
            exe: r"C:\test\CHECK.exe".into(),
            id: 2,
            ..name.clone()
        };
        assert!(name.available());
        assert!(
            Rule {
                enabled: false,
                ..path.clone()
            }
            .available()
        );
        assert!(name.overlaps(&path) && path.overlaps(&name));
        assert_eq!(name.ports(), "*");
        assert_eq!(name.hosts(), "0.0.0.0/0");
        let target = "198.17.255.9:443".parse().unwrap();
        let rows = [path.clone(), name.clone()];
        assert!(!protects(&rows, &path.exe, target));
        assert!(protects(&rows, r"D:\test\Check.exe", target));
        assert!(protects(&[name.clone(), path.clone()], &path.exe, target));
        assert!(!protects(&rows, r"D:\test\Uncheck.exe", target));
        for port in RESERVED_PORTS {
            let mut addr = target;
            addr.set_port(port);
            assert!(!protects(&rows, r"D:\test\Check.exe", addr));
        }
        let rows: Vec<_> = (1..=129).map(|id| Rule { id, ..name.clone() }).collect();
        assert!(validate(&rows[..128]).is_ok());
        assert_eq!(validate(&rows), Err("invalid_start"));
    }
}
