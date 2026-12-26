use crate::{Result, system};
use std::ptr::{addr_of, null_mut};
use std::{collections::BTreeSet, net::Ipv4Addr};
use windows_sys::Win32::{
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_NAME, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND,
        NO_ERROR,
    },
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, FreeMibTable, GetBestInterfaceEx, GetIfEntry2,
            GetIpForwardTable2, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
        },
        Ndis::{IfOperStatusUp, NET_LUID_LH},
    },
    Networking::WinSock::{AF_INET, SOCKADDR_IN},
};
const BAD: &str = "oc_routes";

/// Reject existing interfaces even if they are down. The name is reserved
/// only for creation. Subsequent observations must also match the same LUID.
pub(super) fn adapter(alias: &str) -> Result<Option<u64>> {
    let name: Vec<_> = alias.encode_utf16().chain([0]).collect();
    let mut id = NET_LUID_LH::default();
    // SAFETY: the name is terminated and the output is a valid NET_LUID.
    match unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut id) } {
        // Windows 11 returns ERROR_INVALID_PARAMETER for an unknown alias.
        // Both pointer arguments above are fixed, non-null and valid.
        ERROR_FILE_NOT_FOUND | ERROR_INVALID_NAME | ERROR_NOT_FOUND | ERROR_INVALID_PARAMETER => {
            Ok(None)
        }
        NO_ERROR => {
            // SAFETY: the OS initialized the LUID union.
            let value = unsafe { id.Value };
            (value != 0).then_some(Some(value)).ok_or(BAD)
        }
        _ => Err(BAD),
    }
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Network {
    pub id: u64,
    pub routes: BTreeSet<(Ipv4Addr, u8)>,
    pub dns: bool,
}
impl Network {
    pub fn ready(&self) -> bool {
        self.id != 0 && self.dns && !self.routes.is_empty()
    }
    pub fn covers(&self, original: &Self) -> bool {
        self.ready() && self.id == original.id && original.routes.is_subset(&self.routes)
    }
}

pub(super) fn inspect(alias: &str) -> Result<Network> {
    let Some(id) = adapter(alias)? else {
        return Ok(Network::default());
    };
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: id },
        ..Default::default()
    };
    // SAFETY: the OS receives a writable row with the requested LUID.
    if unsafe { GetIfEntry2(&mut row) } != NO_ERROR || row.OperStatus != IfOperStatusUp {
        return Ok(Network::default());
    }
    let description = String::from_utf16_lossy(&row.Description).to_ascii_lowercase();
    if !description.contains("wintun") && !description.contains("openconnect") {
        return Err("oc_conflict");
    }
    let mut status = Network {
        id,
        ..Default::default()
    };
    system::active_adapters(AF_INET, |a, _| {
        // SAFETY: active_adapters keeps the linked IP Helper allocation alive
        // during the visitor. Only pass IPv4 sockaddr pointers back to Windows.
        unsafe {
            if a.Luid.Value != id || a.FirstUnicastAddress.is_null() {
                return Ok(());
            }
            let mut item = a.FirstDnsServerAddress;
            while !item.is_null() {
                let addr = (*item).Address;
                let mut index = 0;
                if !addr.lpSockaddr.is_null()
                    && addr.iSockaddrLength >= size_of::<SOCKADDR_IN>() as i32
                    && (*addr.lpSockaddr).sa_family == AF_INET
                {
                    if GetBestInterfaceEx(addr.lpSockaddr, &mut index) != NO_ERROR
                        || index != row.InterfaceIndex
                    {
                        return Err(BAD);
                    }
                    status.dns = true;
                }
                item = (*item).Next;
            }
        }
        Ok(())
    })
    .map_err(|_| BAD)?;
    let mut table = null_mut();
    // SAFETY: a successful call owns exactly one table of NumEntries rows.
    // Free it before interpreting the result or returning any policy error.
    let mut wide = false;
    unsafe {
        if GetIpForwardTable2(AF_INET, &mut table) != NO_ERROR || table.is_null() {
            return Err(BAD);
        }
        let rows = std::slice::from_raw_parts(
            addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        );
        for route in rows {
            if route.InterfaceLuid.Value == id {
                let bits = route.DestinationPrefix.PrefixLength;
                if !(2..=32).contains(&bits) {
                    wide = true;
                    continue;
                }
                let addr = route.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr;
                let prefix = u32::from_be(addr) & (u32::MAX << (32 - bits));
                status.routes.insert((Ipv4Addr::from(prefix), bits));
            }
        }
        FreeMibTable(table.cast());
    }
    if wide {
        return Err(BAD);
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_new_guard_still_needs_the_original_routes() {
        let network = |end| Network {
            id: 8,
            dns: true,
            routes: [(Ipv4Addr::new(192, 0, 2, end), 32)].into(),
        };
        let initial = network(1);
        let mut next = network(2);
        assert!(!next.covers(&initial));
        next.routes.extend(&initial.routes);
        assert!(next.covers(&initial));
        next.dns = false;
        assert!(!next.covers(&initial));
        next.dns = true;
        next.id = 9;
        assert!(!next.covers(&initial));
    }
}
