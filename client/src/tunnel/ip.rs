use crate::routing::{Route, RouteTable};
use std::{io, net::Ipv4Addr};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS,
        NO_ERROR,
    },
    NetworkManagement::IpHelper as ip,
    Networking::WinSock::{
        IpDadStatePreferred, IpDadStateTentative, IpPrefixOriginManual, IpSuffixOriginManual,
        AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
    },
};

fn sockaddr(address: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(address.octets()),
                },
            },
            ..Default::default()
        },
    }
}

// Только успешный Create даёт право удалить запись при отключении.
fn created(status: u32) -> io::Result<bool> {
    match status {
        NO_ERROR => Ok(true),
        ERROR_OBJECT_ALREADY_EXISTS | ERROR_ALREADY_EXISTS => Ok(false),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

fn removed(status: u32) -> io::Result<()> {
    match status {
        NO_ERROR | ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

// The adapter can still be missing from GetAdaptersAddresses before its first IP.
pub fn adapter_index(adapter: &wintun::Adapter) -> io::Result<u32> {
    let luid = windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH {
        Value: unsafe { adapter.get_luid().Value },
    };
    let mut index = 0;
    let status = unsafe { ip::ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(index)
}

// Leave room for the outer UDP, IP and WireGuard headers.
pub fn configure_mtu(interface: u32) -> io::Result<()> {
    let mut row = ip::MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceIndex: interface,
        ..Default::default()
    };
    let status = unsafe { ip::GetIpInterfaceEntry(&mut row) };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    row.SitePrefixLength = 0; // required by SetIpInterfaceEntry for IPv4
    row.NlMtu = 1420;
    let status = unsafe { ip::SetIpInterfaceEntry(&mut row) };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

fn address_row(interface: u32, address: Ipv4Addr) -> ip::MIB_UNICASTIPADDRESS_ROW {
    let mut row = ip::MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { ip::InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceIndex = interface;
    row.Address = sockaddr(address);
    row.OnLinkPrefixLength = 32;
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    // Setting Preferred here would opt into optimistic DAD on Windows 10+.
    // Wait for the stack to report Preferred via GetUnicastIpAddressEntry.
    row
}

pub fn add_address(interface: u32, address: Ipv4Addr) -> io::Result<bool> {
    let row = address_row(interface, address);
    created(unsafe { ip::CreateUnicastIpAddressEntry(&row) })
}

// CreateUnicastIpAddressEntry can succeed before duplicate address detection
// completes. Also check the prefix and source eligibility of any existing row.
pub fn address_ready(interface: u32, address: Ipv4Addr) -> io::Result<bool> {
    let mut row = address_row(interface, address);
    let status = unsafe { ip::GetUnicastIpAddressEntry(&mut row) };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    if row.OnLinkPrefixLength != 32 || row.SkipAsSource {
        return Err(io::Error::other("Wintun needs a usable IPv4 /32 source"));
    }
    if row.DadState == IpDadStateTentative {
        return Ok(false);
    }
    if row.DadState != IpDadStatePreferred {
        return Err(io::Error::other("Wintun IPv4 address is not usable"));
    }
    Ok(true)
}

pub fn remove_address(interface: u32, address: Ipv4Addr) -> io::Result<()> {
    let row = address_row(interface, address);
    removed(unsafe { ip::DeleteUnicastIpAddressEntry(&row) })
}

impl Route {
    fn row(self) -> ip::MIB_IPFORWARD_ROW2 {
        let mut row = ip::MIB_IPFORWARD_ROW2::default();
        unsafe { ip::InitializeIpForwardEntry(&mut row) };
        row.InterfaceIndex = self.interface;
        row.DestinationPrefix.Prefix = sockaddr(self.network);
        row.DestinationPrefix.PrefixLength = self.prefix;
        row.SitePrefixLength = self.prefix;
        row.NextHop = sockaddr(self.gateway);
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Metric = 0;
        // InitializeIpForwardEntry sets all four flags. These static routes
        // must never be treated as loopback, advertised or used for autoconfig.
        row.Loopback = false;
        row.AutoconfigureAddress = false;
        row.Publish = false;
        // Best effort after a crash. Normal shutdown always deletes our rows.
        row.Immortal = false;
        row.ValidLifetime = 120;
        row.PreferredLifetime = row.ValidLifetime;
        row
    }
}

// Windows keys routes by interface, prefix and next hop. The same key may
// have been reused for an unrelated permanent route after ours expired.
fn still_owned(row: &ip::MIB_IPFORWARD_ROW2) -> io::Result<bool> {
    let mut current = *row;
    match unsafe { ip::GetIpForwardEntry2(&mut current) } {
        NO_ERROR => Ok(current.Protocol == row.Protocol
            && current.Metric == row.Metric
            && !current.Immortal
            && !current.Publish
            && current.ValidLifetime <= row.ValidLifetime),
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(false),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

pub struct WindowsTable;

impl RouteTable for WindowsTable {
    fn add(&mut self, route: Route) -> io::Result<bool> {
        created(unsafe { ip::CreateIpForwardEntry2(&route.row()) })
    }

    fn renew(&mut self, route: Route) -> io::Result<bool> {
        let row = route.row();
        if !still_owned(&row)? {
            return Ok(false);
        }
        match unsafe { ip::SetIpForwardEntry2(&row) } {
            NO_ERROR => Ok(true),
            ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(false),
            code => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn remove(&mut self, route: Route) -> io::Result<()> {
        let row = route.row();
        if still_owned(&row)? {
            removed(unsafe { ip::DeleteIpForwardEntry2(&row) })?;
        }
        Ok(())
    }
}

fn physical_default(row: &ip::MIB_IPFORWARD_ROW2) -> Option<(u64, u32, Ipv4Addr)> {
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    if row.DestinationPrefix.PrefixLength != 0 || row.Loopback || row.ValidLifetime == 0 {
        return None;
    }
    // Таблица запрошена только для AF_INET.
    let gateway = Ipv4Addr::from(unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
    if gateway.is_unspecified() {
        return None;
    }

    let mut link = ip::MIB_IF_ROW2 {
        InterfaceIndex: row.InterfaceIndex,
        ..Default::default()
    };
    // HardwareInterface — первый бит InterfaceAndOperStatusFlags в netioapi.h.
    const HARDWARE_INTERFACE: u8 = 1;
    if unsafe { ip::GetIfEntry2(&mut link) } != NO_ERROR
        || link.OperStatus != IfOperStatusUp
        || link.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE == 0
    {
        return None;
    }
    let mut iface = ip::MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceIndex: row.InterfaceIndex,
        ..Default::default()
    };
    if unsafe { ip::GetIpInterfaceEntry(&mut iface) } != NO_ERROR
        || !iface.Connected
        || iface.DisableDefaultRoutes
    {
        return None;
    }
    let metric = u64::from(row.Metric) + u64::from(iface.Metric);
    Some((metric, row.InterfaceIndex, gateway))
}

/// Вызывается до добавления адресов и маршрутов RouteX.
pub fn endpoint_route(endpoint: Ipv4Addr) -> anyhow::Result<Route> {
    let mut table = std::ptr::null_mut();
    let status = unsafe { ip::GetIpForwardTable2(AF_INET, &mut table) };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32).into());
    }
    // GetIpForwardTable2 возвращает выделенный блок с NumEntries строками
    // переменной длины массива Table. Сохраняем только скопированные значения.
    let rows = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<ip::MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        )
    };
    let best = rows.iter().filter_map(physical_default).min();
    unsafe { ip::FreeMibTable(table.cast()) };
    let (_, interface, gateway) =
        best.ok_or_else(|| anyhow::anyhow!("No active physical IPv4 default gateway"))?;
    Ok(Route {
        network: endpoint,
        prefix: 32,
        interface,
        gateway,
    })
}

/// Не перезаписываем чужие /32. Если Windows предпочитает другой путь,
/// подключение должно завершиться до отправки первого пакета.
pub fn verify_endpoint(route: Route) -> anyhow::Result<()> {
    let mut best = ip::MIB_IPFORWARDROW::default();
    let destination = u32::from_ne_bytes(route.network.octets());
    let status = unsafe { ip::GetBestRoute(destination, 0, &mut best) };
    if status != NO_ERROR {
        return Err(io::Error::from_raw_os_error(status as i32).into());
    }
    anyhow::ensure!(
        best.dwForwardDest == destination
            && best.dwForwardMask == u32::MAX
            && best.dwForwardIfIndex == route.interface
            && best.dwForwardNextHop.to_ne_bytes() == route.gateway.octets(),
        "WireGuard endpoint is not routed through the original gateway"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_route_is_temporary_static_and_not_advertised() {
        let route = Route {
            network: Ipv4Addr::new(104, 29, 1, 2),
            prefix: 32,
            interface: 17,
            gateway: Ipv4Addr::UNSPECIFIED,
        };
        let row = route.row();
        assert_eq!(row.InterfaceIndex, 17);
        assert_eq!(row.DestinationPrefix.PrefixLength, 32);
        assert_eq!(row.Protocol, MIB_IPPROTO_NETMGMT);
        assert_eq!(row.Metric, 0);
        assert!(!row.Loopback && !row.AutoconfigureAddress && !row.Publish && !row.Immortal);
        assert_eq!(row.PreferredLifetime, 120);
        assert_eq!(row.ValidLifetime, 120);
        // Both socket addresses were explicitly initialized as IPv4.
        unsafe {
            assert_eq!(
                row.DestinationPrefix
                    .Prefix
                    .Ipv4
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes(),
                route.network.octets()
            );
            assert_eq!(row.NextHop.Ipv4.sin_addr.S_un.S_addr, 0);
        }
    }

    /// Run explicitly in an elevated, isolated Windows environment. Only changes
    /// a TEST-NET host route. No datagrams are sent during the test.
    #[test]
    #[ignore = "requires Windows administrator rights and about five minutes"]
    fn windows_renews_and_expires_a_real_route() -> anyhow::Result<()> {
        use std::{thread::sleep, time::Duration};

        struct Cleanup(Route);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = WindowsTable.remove(self.0);
            }
        }

        let route = endpoint_route(Ipv4Addr::new(192, 0, 2, 123))?;
        anyhow::ensure!(WindowsTable.add(route)?, "test route already exists");
        let _cleanup = Cleanup(route);
        let row = route.row();
        for _ in 0..5 {
            sleep(Duration::from_secs(30));
            anyhow::ensure!(WindowsTable.renew(route)?, "route lost before renewal");
        }
        // Check the actual table, not just the stored ownership information.
        sleep(Duration::from_secs(90));
        anyhow::ensure!(still_owned(&row)?, "last renewal did not extend the route");
        for _ in 0..12 {
            sleep(Duration::from_secs(5));
            let mut query = row;
            match unsafe { ip::GetIpForwardEntry2(&mut query) } {
                ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => return Ok(()),
                NO_ERROR => {}
                code => return Err(io::Error::from_raw_os_error(code as i32).into()),
            }
        }
        anyhow::bail!("route still present 150 seconds after the last renewal")
    }
}
