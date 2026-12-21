use std::{io, net::Ipv4Addr};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS,
        NO_ERROR,
    },
    NetworkManagement::IpHelper as ip,
    Networking::WinSock::{
        IpDadStatePreferred, IpPrefixOriginManual, IpSuffixOriginManual, AF_INET, IN_ADDR,
        IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
    },
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Route {
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub interface: u32,
    pub gateway: Ipv4Addr,
}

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
    row.DadState = IpDadStatePreferred;
    row
}

pub fn add_address(interface: u32, address: Ipv4Addr) -> io::Result<bool> {
    let row = address_row(interface, address);
    created(unsafe { ip::CreateUnicastIpAddressEntry(&row) })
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
        row
    }

    pub fn add(self) -> io::Result<bool> {
        created(unsafe { ip::CreateIpForwardEntry2(&self.row()) })
    }

    pub fn remove(self) -> io::Result<()> {
        removed(unsafe { ip::DeleteIpForwardEntry2(&self.row()) })
    }
}
