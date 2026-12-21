mod discord;
#[cfg(windows)]
pub use discord::recover_trace;
#[cfg(windows)]
mod monitor;
#[cfg(windows)]
pub use monitor::Monitor;

use std::{
    collections::{HashMap, HashSet},
    io,
    net::Ipv4Addr,
    time::{Duration, Instant},
};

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
    /// False if the row has expired or been replaced.
    fn renew(&mut self, route: Route) -> io::Result<bool>;
    fn remove(&mut self, route: Route) -> io::Result<()>;
}

pub enum DiscordState {
    Stopped,
    Running {
        ips: HashSet<Ipv4Addr>,
        local: Vec<(Ipv4Addr, u8)>,
    },
}

fn in_prefix(address: Ipv4Addr, base: Ipv4Addr, prefix: u8) -> bool {
    (u32::from(address) ^ u32::from(base)).leading_zeros() >= u32::from(prefix)
}

pub struct Routes<T: RouteTable> {
    table: T,
    interface: u32,
    endpoint: Ipv4Addr,
    owned: HashSet<Route>,
    recent: HashMap<Ipv4Addr, Instant>,
}

impl<T: RouteTable> Routes<T> {
    pub fn new(table: T, interface: u32, endpoint: Ipv4Addr) -> Self {
        Self {
            table,
            interface,
            endpoint,
            owned: HashSet::new(),
            recent: HashMap::new(),
        }
    }

    fn install(&mut self, route: Route) -> io::Result<()> {
        // Guard every route source, including a future prefix covering the endpoint.
        if route.interface == self.interface
            && in_prefix(self.endpoint, route.network, route.prefix)
        {
            return Err(io::Error::other(
                "WireGuard endpoint would enter the tunnel",
            ));
        }
        if !self.owned.contains(&route) && self.table.add(route)? {
            self.owned.insert(route);
        }
        Ok(())
    }

    pub fn pin_endpoint(&mut self, route: Route) -> io::Result<()> {
        if route.network != self.endpoint
            || route.prefix != 32
            || route.gateway.is_unspecified()
            || route.interface == self.interface
        {
            return Err(io::Error::other("Invalid physical endpoint route"));
        }
        self.install(route)
    }

    pub fn renew(&mut self) -> io::Result<()> {
        // A suspend or adapter reset can outlast the Windows route lifetime.
        // Recreate missing rows with Create, never take ownership on a collision.
        for route in self.owned.iter().copied().collect::<Vec<_>>() {
            if !self.table.renew(route)? {
                self.owned.remove(&route);
                self.install(route)?;
            }
        }
        Ok(())
    }

    /// Wintun can also deliver interface-local Windows traffic (e.g. multicast).
    /// The peer is registered for exactly one IPv4 /32. Only forward packets
    /// from that address to destinations accepted by the Discord filter.
    pub fn allows_outbound(&self, packet: &[u8], source: Ipv4Addr) -> bool {
        if packet.len() < 20 || packet[0] >> 4 != 4 || packet[12..16] != source.octets() {
            return false;
        }
        let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        self.recent.contains_key(&dst)
    }

    fn discord(&mut self, ip: Ipv4Addr) -> io::Result<()> {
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

    /// Keep discoveries for a minute while Discord is running. Recheck cached
    /// destinations too: a network change can bring a public IP on-link.
    pub fn update_discord(&mut self, state: DiscordState, connected: bool, now: Instant) {
        match state {
            DiscordState::Stopped => self.recent.clear(),
            DiscordState::Running { ips, local } => {
                for ip in ips {
                    if ip != self.endpoint && remote_unicast(ip) {
                        self.recent.insert(ip, now);
                    }
                }
                self.recent.retain(|&ip, seen| {
                    now.duration_since(*seen) < Duration::from_secs(60)
                        && !local.iter().any(|&(addr, bits)| in_prefix(ip, addr, bits))
                });
            }
        }
        self.owned.retain(|route| {
            if route.interface != self.interface
                || route.prefix != 32
                || (connected && self.recent.contains_key(&route.network))
            {
                return true;
            }
            if let Err(err) = self.table.remove(*route) {
                log::warn!("Failed to remove {route:?}: {err}");
                return true; // Retry removal at the next poll.
            }
            false
        });
        if connected {
            for ip in self.recent.keys().copied().collect::<Vec<_>>() {
                if let Err(err) = self.discord(ip) {
                    log::warn!("Cannot route Discord destination {ip}: {err}");
                }
            }
        }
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
        renewed: Vec<Route>,
        expired: HashSet<Route>,
        fail_remove: bool,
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
        fn renew(&mut self, route: Route) -> io::Result<bool> {
            self.renewed.push(route);
            Ok(!self.expired.remove(&route))
        }
        fn remove(&mut self, route: Route) -> io::Result<()> {
            self.removed.push(route);
            if self.fail_remove {
                return Err(io::Error::other("remove"));
            }
            Ok(())
        }
    }

    const SERVER: Ipv4Addr = Ipv4Addr::new(44, 55, 66, 77);
    const PIN: Route = Route {
        network: SERVER,
        prefix: 32,
        interface: 3,
        gateway: Ipv4Addr::new(192, 168, 1, 1),
    };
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
            routes.pin_endpoint(PIN).unwrap();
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

    #[test]
    fn endpoint_only_uses_physical_gateway_even_when_seen_by_discord() {
        assert!(remote_unicast(SERVER));
        let mut table = Table::default();
        {
            let mut routes = Routes::new(&mut table, 12, SERVER);
            routes.discord(SERVER).unwrap();
            assert!(routes
                .pin_endpoint(Route {
                    interface: 12,
                    ..PIN
                })
                .is_err());
            assert!(routes
                .install(Route {
                    interface: 12,
                    prefix: 24,
                    network: Ipv4Addr::new(44, 55, 66, 0),
                    ..PIN
                })
                .is_err());
            routes.pin_endpoint(PIN).unwrap();
            routes.discord(SERVER).unwrap();
            routes.renew().unwrap();
        }
        assert_eq!(table.added, [PIN]);
        assert_eq!(table.removed, [PIN]);
        assert_eq!(table.renewed, [PIN]);
    }

    #[test]
    fn existing_endpoint_is_never_changed_or_removed() {
        let mut table = Table {
            preexisting: Some(SERVER),
            ..Default::default()
        };
        {
            let mut routes = Routes::new(&mut table, 12, SERVER);
            routes.pin_endpoint(PIN).unwrap();
            routes.discord(VOICE).unwrap();
            routes.renew().unwrap();
        }
        assert_eq!(table.removed, [table.added[1]]);
        assert_eq!(table.renewed, table.removed);
    }

    #[test]
    fn renewal_recreates_expired_rows_without_claiming_replacements() {
        let mut table = Table::default();
        {
            let mut routes = Routes::new(&mut table, 12, SERVER);
            routes.pin_endpoint(PIN).unwrap();
            routes.discord(VOICE).unwrap();
            routes.table.expired.clone_from(&routes.owned);
            routes.table.preexisting = Some(VOICE);
            routes.renew().unwrap();
            assert_eq!(routes.table.added.len(), 4);
            routes.renew().unwrap();
            assert_eq!(routes.table.renewed.len(), 3);
            assert_eq!(routes.table.renewed.last(), Some(&PIN));
        }
        assert_eq!(table.removed, [PIN]);
    }

    #[test]
    fn unwind_attempts_every_owned_row_even_on_remove_failure() {
        let mut table = Table {
            fail_remove: true,
            ..Default::default()
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut routes = Routes::new(&mut table, 12, SERVER);
            routes.pin_endpoint(PIN).unwrap();
            routes.discord(Ipv4Addr::new(104, 29, 1, 3)).unwrap();
            routes.discord(VOICE).unwrap();
            panic!("simulated worker failure");
        }));
        assert!(result.is_err());
        assert_eq!(table.removed.len(), 3);
        assert!(table
            .added
            .iter()
            .all(|route| table.removed.contains(route)));
    }

    fn running(ips: HashSet<Ipv4Addr>) -> DiscordState {
        DiscordState::Running { ips, local: vec![] }
    }

    #[test]
    fn only_observed_remote_ipv4_traffic_from_the_assigned_ip_can_leave_wintun() {
        let start = Instant::now();
        let mut table = Table::default();
        let mut routes = Routes::new(&mut table, 12, SERVER);
        let source = Ipv4Addr::new(10, 0, 0, 2);
        let lan = Ipv4Addr::new(10, 0, 0, 1);
        let group = Ipv4Addr::new(224, 0, 0, 251);
        routes.update_discord(
            running(HashSet::from([VOICE, SERVER, lan, group])),
            true,
            start,
        );
        assert_eq!(routes.table.added.len(), 1);
        let mut packet = [0; 20];
        packet[0] = 0x45;
        packet[12..16].copy_from_slice(&source.octets());
        for dest in [SERVER, lan, group, Ipv4Addr::new(104, 29, 1, 4)] {
            packet[16..20].copy_from_slice(&dest.octets());
            assert!(!routes.allows_outbound(&packet, source));
        }
        packet[16..20].copy_from_slice(&VOICE.octets());
        assert!(routes.allows_outbound(&packet, source));
        assert!(!routes.allows_outbound(&packet, lan));
        assert!(!routes.allows_outbound(&packet[..19], source));
        packet[0] = 0x60;
        assert!(!routes.allows_outbound(&packet, source));
    }

    #[test]
    fn public_lan_and_discord_exit_invalidate_cached_routes() {
        let start = Instant::now();
        let mut table = Table::default();
        let mut routes = Routes::new(&mut table, 12, SERVER);
        routes.pin_endpoint(PIN).unwrap();
        routes.update_discord(running(HashSet::from([VOICE])), true, start);
        let host = routes.table.added[1];
        let local = Ipv4Addr::new(104, 29, 1, 200);
        let state = DiscordState::Running {
            ips: HashSet::from([local, VOICE, SERVER]),
            local: vec![(local, 24)],
        };
        routes.update_discord(state, true, start);
        assert_eq!(routes.table.added, [PIN, host]);
        assert_eq!(routes.table.removed, [host]);
        routes.update_discord(running(HashSet::from([VOICE])), true, start);
        routes.update_discord(DiscordState::Stopped, true, start);
        routes.update_discord(running(HashSet::new()), true, start);
        assert_eq!(routes.table.added, [PIN, host, host]);
        assert_eq!(routes.table.removed, [host, host]);
    }

    #[test]
    fn early_udp_is_routed_after_handshake_and_ages_out_without_touching_pin() {
        let start = Instant::now();
        let mut table = Table::default();
        let mut routes = Routes::new(&mut table, 12, SERVER);
        routes.pin_endpoint(PIN).unwrap();
        routes.update_discord(running(HashSet::from([VOICE, SERVER])), false, start);
        assert_eq!(routes.table.added, [PIN]);
        routes.update_discord(
            running(HashSet::new()),
            true,
            start + Duration::from_secs(2),
        );
        let host = routes.table.added[1];
        assert_eq!(host.network, VOICE);
        routes.update_discord(
            running(HashSet::new()),
            true,
            start + Duration::from_secs(61),
        );
        assert_eq!(routes.table.removed, [host]);
        routes.update_discord(
            running(HashSet::from([VOICE])),
            true,
            start + Duration::from_secs(62),
        );
        routes.update_discord(
            running(HashSet::new()),
            false,
            start + Duration::from_secs(63),
        );
        assert_eq!(routes.table.removed, [host, host]);
    }
}
