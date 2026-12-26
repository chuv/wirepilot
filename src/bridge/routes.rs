//! Build the same direct-only CIDR list for the guard and the native worker.
//! The worker recomputes this snapshot and must match its launch token. Never
//! pass gateway addresses, interface names or prefixes on the command line.
use super::rules::{self, Result};
use std::{collections::BTreeSet, net::Ipv4Addr};

const LUID: &str = "WIREPILOT_OPENCONNECT_LUID";

#[derive(Clone, PartialEq, Eq)]
struct Tunnel {
    luid: u64,
    networks: BTreeSet<(Ipv4Addr, u8)>,
}

#[derive(Default, Clone, PartialEq, Eq)]
pub(super) struct Routes {
    direct: Vec<(Ipv4Addr, u8)>,
    tunnel: Option<Tunnel>,
}

impl Routes {
    #[cfg(not(feature = "desktop"))]
    pub fn snapshot() -> Result<Self> {
        Ok(Self::default())
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.direct
            .iter()
            .any(|&(prefix, bits)| ip_matches(prefix, bits, ip))
    }

    pub fn hosts(&self) -> String {
        let mut hosts = rules::LOCAL.to_owned();
        for (prefix, bits) in &self.direct {
            use std::fmt::Write;
            write!(&mut hosts, ";{prefix}/{bits}").expect("writing to a string");
        }
        hosts
    }

    pub fn token(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        digest.update(self.hosts().as_bytes());
        if let Some(tunnel) = &self.tunnel {
            digest.update(tunnel.luid.to_le_bytes());
            for (prefix, bits) in &tunnel.networks {
                digest.update(prefix.octets());
                digest.update([*bits]);
            }
        }
        format!("{:x}", digest.finalize())
    }

    pub fn bind_worker(&self, command: &mut std::process::Command) {
        command.env("WIREPILOT_BRIDGE_ROUTES", self.token());
        command.env_remove(LUID);
        if let Some(tunnel) = &self.tunnel {
            command.env(LUID, tunnel.luid.to_string());
        }
    }

    pub fn check_launch(&self) -> Result<()> {
        if let Some(tunnel) = &self.tunnel
            && std::env::var("WIREPILOT_VPN_ROUTES").ok()
                != Some(wirepilot::windows::work_vpn_digest(&tunnel.networks))
        {
            return Err("routes_changed");
        }
        Ok(())
    }

    // A worker restart must not silently move a previously protected VPN
    // prefix to the provider, even if the interface is still present.
    pub fn check_update(&self, next: &Self) -> Result<()> {
        if let Some(old) = &self.tunnel
            && !next
                .tunnel
                .as_ref()
                .is_some_and(|new| new.luid == old.luid && old.networks.is_subset(&new.networks))
        {
            return Err("routes_changed");
        }
        Ok(())
    }

    pub fn checked_worker() -> Result<Self> {
        let routes = Self::snapshot()?;
        if rules::DESKTOP && std::env::var("WIREPILOT_BRIDGE_ROUTES").ok() != Some(routes.token()) {
            return Err("routes_changed");
        }
        Ok(routes)
    }
}

fn ip_matches(prefix: Ipv4Addr, bits: u8, ip: Ipv4Addr) -> bool {
    let mask = u32::MAX << (32 - bits);
    u32::from(ip) & mask == u32::from(prefix)
}

#[cfg(feature = "desktop")]
mod win {
    use super::*;
    use std::{collections::BTreeMap, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::NO_ERROR,
        NetworkManagement::IpHelper::{
            FreeMibTable, GetIfEntry2, GetIpForwardTable2, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
            MIB_IPFORWARD_TABLE2,
        },
        NetworkManagement::Ndis::IfOperStatusUp,
        Networking::WinSock::AF_INET,
    };

    const ERROR: &str = "routes_unavailable";

    struct Table(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            // SAFETY: owned result of GetIpForwardTable2, exactly one free.
            unsafe { FreeMibTable(self.0.cast()) }
        }
    }

    fn destination(
        prefix: Ipv4Addr,
        bits: u8,
        on_link: bool,
        corporate: bool,
    ) -> Result<Option<(Ipv4Addr, u8)>> {
        // Keep the existing IPC code for both incompatible VPN route policies.
        if bits > 32 || (corporate && bits < 2) {
            return Err("unsupported_cisco_routes");
        }
        if !corporate && (!on_link || bits < 8) {
            return Ok(None);
        }
        let network = Ipv4Addr::from(u32::from(prefix) & (u32::MAX << (32 - bits)));
        Ok(Some((network, bits)))
    }

    fn parse_luid(value: Option<std::ffi::OsString>) -> Result<Option<u64>> {
        value
            .map(|s| {
                s.to_str()
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|&v| v != 0)
                    .ok_or(ERROR)
            })
            .transpose()
    }

    fn corporate(adapter: &MIB_IF_ROW2, owned: bool) -> Result<bool> {
        // Only the verified LUID grants the exemption. The reserved alias
        // is an extra check for a stale or substituted tunnel.
        let alias = adapter.Alias.split(|&v| v == 0).next().unwrap_or_default();
        let ours = adapter.OperStatus == IfOperStatusUp
            && wirepilot::windows::work_vpn_alias(&String::from_utf16_lossy(alias));
        if ours != owned {
            return Err("routes_changed");
        }
        let desc = String::from_utf16_lossy(&adapter.Description).to_ascii_lowercase();
        Ok(
            owned
                || desc.starts_with("cisco secure client")
                || desc.starts_with("cisco anyconnect"),
        )
    }

    impl Routes {
        pub fn snapshot() -> Result<Self> {
            let pinned = parse_luid(std::env::var_os(LUID))?;
            let mut raw = null_mut();
            // SAFETY: storage for one output pointer to an OS-owned v4 table.
            if unsafe { GetIpForwardTable2(AF_INET, &mut raw) } != NO_ERROR || raw.is_null() {
                return Err(ERROR);
            }
            let owner = Table(raw);
            // SAFETY: Windows fills NumEntries trailing entries. Table's
            // actual field offset accounts for platform-dependent padding.
            let rows = unsafe {
                std::slice::from_raw_parts(
                    (*owner.0).Table.as_ptr(),
                    (*owner.0).NumEntries as usize,
                )
            };
            Self::collect(rows, pinned, |row| {
                let mut adapter = MIB_IF_ROW2 {
                    InterfaceLuid: row.InterfaceLuid,
                    ..Default::default()
                };
                // SAFETY: correctly sized structure, initialized LUID from
                // the live table. Alias and Description are inline arrays.
                if unsafe { GetIfEntry2(&mut adapter) } != NO_ERROR {
                    return Err(ERROR);
                }
                Ok(adapter)
            })
        }

        fn collect(
            rows: &[MIB_IPFORWARD_ROW2],
            pinned: Option<u64>,
            mut lookup: impl FnMut(&MIB_IPFORWARD_ROW2) -> Result<MIB_IF_ROW2>,
        ) -> Result<Self> {
            let mut interfaces = BTreeMap::new();
            let mut networks = BTreeSet::new();
            let mut entries = BTreeSet::new();
            for row in rows {
                // SAFETY: the live table supplies each LUID union.
                let luid = unsafe { row.InterfaceLuid.Value };
                let owned = pinned == Some(luid);
                let vpn = *interfaces.entry(luid).or_insert_with(|| {
                    let adapter = lookup(row)?;
                    // SAFETY: successful lookup initialized this LUID union.
                    if unsafe { adapter.InterfaceLuid.Value } != luid {
                        return Err("routes_changed");
                    }
                    corporate(&adapter, owned)
                });
                // SAFETY: the query requested AF_INET exclusively. Windows
                // stores network-order octets in this union. A zero next hop
                // indicates a directly connected destination.
                let (address, local) = unsafe {
                    let prefix = row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr;
                    let hop = row.NextHop.Ipv4.sin_addr.S_un.S_addr;
                    (Ipv4Addr::from(prefix.to_ne_bytes()), hop == 0)
                };
                if let Some(value) =
                    destination(address, row.DestinationPrefix.PrefixLength, local, vpn?)?
                {
                    entries.insert(value);
                    if owned {
                        networks.insert(value);
                    }
                    if entries.len() > 1024 {
                        return Err(ERROR);
                    }
                }
            }
            if pinned.is_some() && networks.is_empty() {
                return Err("routes_changed");
            }
            Ok(Self {
                direct: entries.into_iter().collect(),
                tunnel: pinned.map(|luid| Tunnel { luid, networks }),
            })
        }
    }

    #[cfg(test)]
    #[test]
    fn only_on_link_and_corporate_networks_bypass_the_proxy() {
        let ip = Ipv4Addr::new(192, 0, 2, 127);
        assert!(destination(ip, 0, false, false).unwrap().is_none());
        assert!(destination(ip, 1, true, false).unwrap().is_none());
        assert!(destination(ip, 24, false, false).unwrap().is_none());
        assert!(destination(ip, 24, true, false).unwrap().is_some());
        assert!(destination(ip, 0, false, true).is_err());
        assert!(destination(ip, 33, false, false).is_err());
        let entry = destination(ip, 25, false, true).unwrap().unwrap();
        let routes = Routes {
            direct: vec![entry],
            ..Default::default()
        };
        assert!(routes.hosts().ends_with(";192.0.2.0/25"));
        assert!(routes.contains(ip));
        assert!(!routes.contains(Ipv4Addr::new(192, 0, 2, 128)));
        assert_ne!(routes.token(), Routes::default().token());
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const OWNED: u64 = 0x2_0000_0001;
        const OTHER: u64 = 1;
        const VPN: &str = "WirePilot-VPN-0123456789abcdef";

        fn via_gateway(luid: u64, bits: u8) -> MIB_IPFORWARD_ROW2 {
            let mut row = MIB_IPFORWARD_ROW2::default();
            row.InterfaceLuid.Value = luid;
            row.DestinationPrefix.PrefixLength = bits;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                u32::from_ne_bytes([198, 17, 255, 0]);
            row.NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([10, 0, 0, 1]);
            row
        }

        fn adapter(luid: u64, alias: &str) -> MIB_IF_ROW2 {
            let mut row = MIB_IF_ROW2 {
                OperStatus: IfOperStatusUp,
                ..Default::default()
            };
            row.InterfaceLuid.Value = luid;
            for (dst, src) in row.Alias.iter_mut().zip(alias.encode_utf16()) {
                *dst = src;
            }
            row
        }

        #[test]
        fn only_the_pinned_tunnel_adds_its_gateway_routes_and_rejects_default() {
            let routes = Routes::collect(
                &[via_gateway(OTHER, 0), via_gateway(OWNED, 24)],
                Some(OWNED),
                |row| {
                    // SAFETY: initialized by via_gateway.
                    Ok(match unsafe { row.InterfaceLuid.Value } {
                        OWNED => adapter(OWNED, VPN),
                        _ => adapter(OTHER, "Other VPN"),
                    })
                },
            )
            .unwrap();
            let ip = Ipv4Addr::new(198, 17, 255, 9);
            assert!(!rules::excluded(ip));
            assert!(routes.contains(ip));
            assert!(!routes.contains(Ipv4Addr::new(198, 17, 254, 9)));
            assert!(routes.hosts().ends_with(";198.17.255.0/24"));
            for bits in [0, 1] {
                let result = Routes::collect(&[via_gateway(OWNED, bits)], Some(OWNED), |_| {
                    Ok(adapter(OWNED, VPN))
                });
                assert_eq!(result.err(), Some("unsupported_cisco_routes"));
            }
            let mut worker = std::process::Command::new("not-started");
            routes.bind_worker(&mut worker);
            let pin = worker.get_envs().find(|(k, _)| *k == LUID).unwrap().1;
            assert_eq!(parse_luid(pin.map(Into::into)), Ok(Some(OWNED)));
        }

        #[test]
        fn missing_unowned_down_or_substituted_adapter_cannot_be_trusted() {
            let row = via_gateway(OWNED, 24);
            let mut down = adapter(OWNED, VPN);
            down.OperStatus = 2;
            for (pin, iface) in [
                (Some(OWNED), down),
                (Some(OWNED), adapter(OTHER, VPN)),
                (Some(OWNED), adapter(OWNED, "Other VPN")),
                (None, adapter(OWNED, VPN)),
                (Some(OTHER), adapter(OWNED, VPN)),
            ] {
                assert_eq!(
                    Routes::collect(&[row], pin, |_| Ok(iface)).err(),
                    Some("routes_changed")
                );
            }
            assert_eq!(
                Routes::collect(&[], Some(OWNED), |_| unreachable!()).err(),
                Some("routes_changed")
            );
            for invalid in ["", "0", "234x", "-1", "18446744073709551616"] {
                assert!(parse_luid(Some(invalid.into())).is_err());
            }
            assert_eq!(parse_luid(None), Ok(None));
        }

        #[test]
        fn cannot_lose_tunnel_exclusions_on_worker_restart() {
            let collect = |luid: u64, lengths: &[u8]| {
                let rows = lengths
                    .iter()
                    .map(|&len| via_gateway(luid, len))
                    .collect::<Vec<_>>();
                Routes::collect(&rows, Some(luid), |_| Ok(adapter(luid, VPN))).unwrap()
            };
            let previous = collect(OWNED, &[24, 7]);
            let replacement = collect(OTHER, &[24, 7]);
            assert_eq!(previous.hosts(), replacement.hosts());
            assert_ne!(previous.token(), replacement.token());
            assert!(previous.check_update(&replacement).is_err());
            assert!(previous.check_update(&Routes::default()).is_err());
            assert!(previous.check_update(&collect(OWNED, &[24])).is_err());
            assert!(previous.check_update(&collect(OWNED, &[7, 24, 32])).is_ok());
        }
    }
}
