//! One userspace peer per outbound. No native interface name, listen port,
//! route table, peer discovery, file reference or executable directive.
use super::{INVALID, valid_server};
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Tunnel {
    server: String,
    server_port: u16,
    private_key: String,
    peer_public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pre_shared_key: Option<String>,
    local_address: Vec<IpNet>,
    allowed_ips: Vec<IpNet>,
    mtu: u16,
    persistent_keepalive_interval: u16,
    dns: Vec<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    amnezia: Option<BTreeMap<String, String>>,
}

fn key(raw: &str) -> bool {
    let mut buffer = [0; 32];
    raw.len() == 44 && STANDARD.decode_slice(raw, &mut buffer) == Ok(32) && buffer != [0; 32]
}

fn unicast(addr: IpAddr) -> bool {
    if matches!(addr,IpAddr::V6(v) if v.to_ipv4_mapped().is_some() || v.is_unicast_link_local())
        || matches!(addr,IpAddr::V4(v) if v.is_link_local())
    {
        return false;
    }
    let ip = addr;
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && !matches!(ip, IpAddr::V4(v) if v.is_broadcast())
}

fn decimal(s: &str) -> Option<u32> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

// Bound both the text sent to the device and the resulting packet size.
// Reject malformed fragments instead of letting the transport ignore them.
fn signature(mut s: &str) -> Option<()> {
    if s.len() > 4096 {
        return None;
    }
    let mut size = 0u32;
    while !s.is_empty() {
        let (tag, rest) = s.strip_prefix('<')?.split_once('>')?;
        let n = if tag == "t" {
            4
        } else {
            let (kind, data) = tag.split_once(' ')?;
            match kind {
                "b" => {
                    let bytes = data.strip_prefix("0x").unwrap_or(data);
                    if !bytes.len().is_multiple_of(2)
                        || !bytes.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return None;
                    }
                    bytes.len() as u32 / 2
                }
                "r" | "rd" | "rc" => decimal(data)?,
                _ => return None,
            }
        };
        size = size.checked_add(n)?;
        if n == 0 || size > 1500 {
            return None;
        }
        s = rest.trim_start_matches(' ');
    }
    (size > 0).then_some(())
}

fn range(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    let pair = (decimal(a)?, decimal(b)?);
    (pair.0 <= pair.1).then_some(pair)
}

fn validate_awg(options: &BTreeMap<String, String>) -> Option<()> {
    if let Some(raw) = options.get("headerprotectionkey") {
        if !key(raw) {
            return None;
        }
        for k in ["s1", "s2", "s3", "s4"] {
            if decimal(options.get(k)?)? < 12 {
                return None;
            }
        }
    }
    let mut headers = [(1, 1), (2, 2), (3, 3), (4, 4)];
    let (mut count, mut min, mut max) = (0, 0, 0);
    for (name, value) in options {
        match name.as_str() {
            "jc" => count = decimal(value)?,
            "jmin" => min = decimal(value)?,
            "jmax" => max = decimal(value)?,
            "s1" | "s2" | "s3" | "s4" => {
                if decimal(value)? > 1500 {
                    return None;
                }
            }
            "h1" | "h2" | "h3" | "h4" => {
                let pair = range(value)?;
                headers[(name.as_bytes()[1] - b'1') as usize] = pair;
            }
            "i1" | "i2" | "i3" | "i4" | "i5" => signature(value)?,
            "headerprotectionkey" => (),
            "persistentkeepalive" if !value.contains('-') => return None,
            "randomtrailers" | "disablecookies" if matches!(value.as_str(), "on" | "off") => (),
            "contentpaddingaddition" if range(value)?.1 <= 1500 => (),
            "rekeyaftertime"
            | "rekeytimeout"
            | "rejectaftertime"
            | "keepalivetimeout"
            | "maxhandshakeattempts"
            | "persistentkeepalive" => {
                let (lo, hi) = range(value)?;
                if hi > u16::MAX as u32 || (lo == 0 && hi > 0) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    headers.sort_unstable();
    (!options.is_empty()
        && count <= 128
        && min <= max
        && max <= 1500
        && (count == 0 || max > 0)
        && headers.windows(2).all(|pair| pair[0].1 < pair[1].0))
    .then_some(())
}

impl Tunnel {
    pub(super) fn render(&self) -> Result<Value, &'static str> {
        if self.server_port == 0
            || !valid_server(&self.server)
            || self
                .server
                .parse::<IpAddr>()
                .is_ok_and(|addr| !unicast(addr))
            || !key(&self.private_key)
            || !key(&self.peer_public_key)
            || self.pre_shared_key.as_deref().is_some_and(|s| !key(s))
            || !(1..=16).contains(&self.local_address.len())
            || !(1..=512).contains(&self.allowed_ips.len())
            || self.local_address.iter().enumerate().any(|(i, net)| {
                !unicast(net.addr())
                    || self.local_address[..i]
                        .iter()
                        .any(|prev| prev.addr() == net.addr())
            })
            || self
                .allowed_ips
                .iter()
                .any(|net| matches!(net.addr(),IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()))
            || self.dns.len() > 8
            || self
                .dns
                .iter()
                .any(|ip| !unicast(*ip) || self.local_address.iter().any(|n| n.addr() == *ip))
            || !(576..=9000).contains(&self.mtu)
            || (self.mtu < 1280 && self.local_address.iter().any(|n| n.addr().is_ipv6()))
            || self.amnezia.as_ref().is_some_and(|opts| {
                validate_awg(opts).is_none()
                    || (opts.contains_key("persistentkeepalive")
                        && self.persistent_keepalive_interval != 0)
            })
        {
            return Err(INVALID);
        }
        let mut out = serde_json::to_value(self).map_err(|_| INVALID)?;
        out["type"] = json!("wireguard");
        out["tag"] = json!("profile");
        // Only an in-tunnel default, only when reachable via this peer. Do
        // not enlarge AllowedIPs or change a supplied DNS server list.
        if self.dns.is_empty() {
            for addr in [
                IpAddr::from([1, 1, 1, 1]),
                IpAddr::from([0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111]),
            ] {
                if self
                    .local_address
                    .iter()
                    .any(|n| n.addr().is_ipv4() == addr.is_ipv4())
                    && self.allowed_ips.iter().any(|n| n.contains(&addr))
                {
                    out["dns"] = json!([addr]);
                    break;
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(super) fn fixture(awg: bool) -> Value {
    let mut row = json!({
        "type":"wireguard","server":"192.0.2.1","server_port":51820,
        "private_key":STANDARD.encode([1;32]),"peer_public_key":STANDARD.encode([2;32]),
        "pre_shared_key":STANDARD.encode([3;32]),"local_address":["10.0.0.2/32"],
        "allowed_ips":["0.0.0.0/0","::/0"],"mtu":1280,
        "persistent_keepalive_interval":25,"dns":["10.0.0.1"]
    });
    if awg {
        row["amnezia"] = json!({"jc":"4","jmin":"40","jmax":"70","s1":"31","s2":"5","s3":"8","s4":"9",
            "h1":"100-199","h2":"250","h3":"300-333","h4":"400","i1":"<b 0xaaff><r 2><t><rc 5><rd 3>"});
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;
    fn render(row: Value) -> Value {
        let profile: Profile = serde_json::from_value(row).unwrap();
        serde_json::from_slice(&profile.config(2317).unwrap()).unwrap()
    }

    #[test]
    fn one_peer_is_the_only_route_and_dns_stays_inside_allowed_ips() {
        for awg in [true, false] {
            let mut row = fixture(awg);
            let config = render(row.clone());
            assert!(config.get("endpoints").is_none());
            assert_eq!(config["inbounds"][0]["listen"], "127.0.0.1");
            assert_eq!(config["outbounds"].as_array().unwrap().len(), 1);
            let out = &config["outbounds"][0];
            assert_eq!(out["type"], "wireguard");
            assert_eq!(out["amnezia"], row["amnezia"]);
            assert_eq!(out["dns"], json!(["10.0.0.1"]));
            row["dns"] = json!([]);
            assert_eq!(
                render(row.clone())["outbounds"][0]["dns"],
                json!(["1.1.1.1"])
            );
            row["allowed_ips"] = json!(["192.0.2.0/24"]);
            let config = render(row);
            assert_eq!(config["outbounds"][0]["dns"], json!([]));
            assert_eq!(
                config["outbounds"][0]["allowed_ips"],
                json!(["192.0.2.0/24"])
            );
        }
    }

    #[test]
    fn rejects_invalid_addresses_secrets_and_unsafe_transport_options() {
        for (field, value) in [
            ("server", json!("127.0.0.1")),
            ("server_port", json!(0)),
            ("private_key", json!(STANDARD.encode([0; 32]))),
            ("pre_shared_key", json!("invalid")),
            ("peer_public_key", json!("")),
            ("allowed_ips", json!(["0.0.0.0/72"])),
            ("local_address", json!([])),
            ("system_interface", json!(true)),
            ("listen_port", json!(1234)),
            ("dns", json!(["127.0.0.1"])),
            ("dns", json!(["example.test"])),
            ("amnezia", json!({"s1":"2\nlisten_port=1"})),
            ("amnezia", json!({"jc":"2000"})),
            ("amnezia", json!({"h1":"4-8","h2":"6"})),
            ("amnezia", json!({"h4":"1"})),
            ("amnezia", json!({"i1":"<r 4294967295>"})),
            ("amnezia", json!({"i1":"<b 0xaaa>"})),
            ("amnezia", json!({"i1":"<rd 1499><t>"})),
            ("amnezia", json!({"unknown":"1"})),
        ] {
            let mut row = fixture(false);
            row[field] = value;
            assert!(!Profile::valid_provider(&row), "unexpected {field}");
        }
    }
}
