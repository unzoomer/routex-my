mod discord;
#[cfg(windows)]
mod monitor;
#[cfg(windows)]
pub use monitor::Monitor;

use std::{collections::HashSet, io, net::Ipv4Addr};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Route {
    pub network: Ipv4Addr,
    pub prefix: u8,
    pub interface: u32,
    pub gateway: Ipv4Addr,
}

pub trait RouteTable {
    /// False means the row already existed and is not ours to delete.
    fn add(&mut self, route: Route) -> io::Result<bool>;
    fn remove(&mut self, route: Route) -> io::Result<()>;
}

pub struct Routes<T: RouteTable> {
    table: T,
    interface: u32,
    endpoint: Ipv4Addr,
    owned: HashSet<Route>,
}

impl<T: RouteTable> Routes<T> {
    pub fn new(table: T, interface: u32, endpoint: Ipv4Addr) -> Self {
        Self {
            table,
            interface,
            endpoint,
            owned: HashSet::new(),
        }
    }

    fn install(&mut self, route: Route) -> io::Result<()> {
        if !self.owned.contains(&route) && self.table.add(route)? {
            self.owned.insert(route);
        }
        Ok(())
    }

    pub fn server_subnet(&mut self) -> io::Result<()> {
        self.install(Route {
            network: Ipv4Addr::new(10, 0, 0, 0),
            prefix: 24,
            interface: self.interface,
            gateway: Ipv4Addr::UNSPECIFIED,
        })
    }

    pub fn discord(&mut self, ip: Ipv4Addr) -> io::Result<()> {
        if ip == self.endpoint || !remote_unicast(ip) {
            return Ok(());
        }
        self.install(Route {
            network: ip,
            prefix: 32,
            interface: self.interface,
            gateway: Ipv4Addr::UNSPECIFIED,
        })
    }
}

impl<T: RouteTable> Drop for Routes<T> {
    fn drop(&mut self) {
        for route in self.owned.drain() {
            if let Err(err) = self.table.remove(route) {
                log::warn!("Failed to remove {route:?}: {err}");
            }
        }
    }
}

fn remote_unicast(ip: Ipv4Addr) -> bool {
    let [first, second, ..] = ip.octets();
    !(first == 0
        || first >= 224
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || (first == 100 && (64..=127).contains(&second))
        || (first == 198 && (18..=19).contains(&second)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Table {
        added: Vec<Route>,
        removed: Vec<Route>,
        preexisting: Option<Ipv4Addr>,
        fail: bool,
    }

    impl RouteTable for &mut Table {
        fn add(&mut self, route: Route) -> io::Result<bool> {
            if self.fail {
                return Err(io::Error::other("add"));
            }
            self.added.push(route);
            Ok(Some(route.network) != self.preexisting)
        }
        fn remove(&mut self, route: Route) -> io::Result<()> {
            self.removed.push(route);
            Ok(())
        }
    }

    const SERVER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
    const VOICE: Ipv4Addr = Ipv4Addr::new(104, 29, 1, 2);

    #[test]
    fn only_public_remote_addresses_are_candidates() {
        for addr in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "10.0.0.2",
            "172.16.0.1",
            "192.168.9.9",
            "100.64.1.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!remote_unicast(addr.parse().unwrap()), "{addr}");
        }
        assert!(remote_unicast(VOICE));
    }

    #[test]
    fn duplicate_observations_create_one_host_route() {
        let mut table = Table::default();
        {
            let mut routes = Routes::new(&mut table, 12, SERVER);
            routes.server_subnet().unwrap();
            routes.discord(VOICE).unwrap();
            routes.discord(VOICE).unwrap();
        }
        assert_eq!(table.added.len(), 2);
        assert_eq!(
            table.added[1],
            Route {
                network: VOICE,
                prefix: 32,
                interface: 12,
                gateway: Ipv4Addr::UNSPECIFIED
            }
        );
        assert_eq!(table.removed.len(), 2);
    }

    #[test]
    fn failed_add_is_retryable_and_existing_routes_are_not_owned() {
        let mut table = Table {
            fail: true,
            ..Default::default()
        };
        {
            let mut routes = Routes::new(&mut table, 5, SERVER);
            assert!(routes.discord(VOICE).is_err());
            routes.table.fail = false;
            routes.table.preexisting = Some(VOICE);
            routes.discord(VOICE).unwrap();
        }
        assert_eq!(table.added.len(), 1);
        assert!(table.removed.is_empty());
    }
}
