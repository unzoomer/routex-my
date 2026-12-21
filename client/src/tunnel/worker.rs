use super::{
    engine::{Engine, Input, Output},
    ip, PacketWriter,
};
use crate::{
    config::Config,
    routing::{Monitor, Routes},
};
use anyhow::{Context, Result};
use boringtun::{noise::Tunn, x25519};
use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    os::windows::io::AsRawSocket,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, TryRecvError},
        Arc,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{WAIT_FAILED, WAIT_OBJECT_0},
    Networking::WinSock::*,
    System::Threading::WaitForMultipleObjects,
};

const TICK: Duration = Duration::from_millis(200);

struct AdapterConfig {
    interface: u32,
    address: Ipv4Addr,
    owns_address: bool,
}

impl AdapterConfig {
    fn install(interface: u32, address: Ipv4Addr) -> Result<Self> {
        ip::configure_mtu(interface)?;
        Ok(Self {
            interface,
            address,
            owns_address: ip::add_address(interface, address)?,
        })
    }
}

impl Drop for AdapterConfig {
    fn drop(&mut self) {
        if self.owns_address {
            if let Err(err) = ip::remove_address(self.interface, self.address) {
                log::warn!("Failed to remove Wintun address: {err}");
            }
        }
    }
}

fn socket_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

// Wait on both drivers without blocking the WireGuard timer on either one.
struct ReadEvent(WSAEVENT);

impl ReadEvent {
    fn new(socket: &UdpSocket) -> io::Result<Self> {
        let handle = unsafe { WSACreateEvent() };
        if handle == WSA_INVALID_EVENT {
            return Err(socket_error());
        }
        let event = Self(handle);
        // WSAEventSelect also puts the socket into nonblocking mode.
        if unsafe { WSAEventSelect(socket.as_raw_socket() as _, handle, FD_READ as i32) }
            == SOCKET_ERROR
        {
            return Err(socket_error());
        }
        Ok(event)
    }

    fn wait(&self, socket: &UdpSocket, session: &wintun::Session, timeout: Duration) -> Result<()> {
        let events = [self.0 as _, session.get_read_wait_event()?.0 as _];
        let signaled = unsafe {
            WaitForMultipleObjects(2, events.as_ptr(), 0, timeout.as_millis().max(1) as u32)
        };
        match signaled {
            WAIT_FAILED => return Err(io::Error::last_os_error().into()),
            WAIT_OBJECT_0 => {
                let mut activity = WSANETWORKEVENTS::default();
                if unsafe {
                    WSAEnumNetworkEvents(socket.as_raw_socket() as _, self.0, &mut activity)
                } == SOCKET_ERROR
                {
                    return Err(socket_error().into());
                }
                let err = activity.iErrorCode[FD_READ_BIT as usize];
                if err != 0 {
                    return Err(io::Error::from_raw_os_error(err).into());
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl Drop for ReadEvent {
    fn drop(&mut self) {
        unsafe { WSACloseEvent(self.0) };
    }
}

pub(super) fn run(config: &Config, stop: Receiver<()>, connected: &AtomicBool) -> Result<()> {
    let stopping =
        || super::exit_requested() || !matches!(stop.try_recv(), Err(TryRecvError::Empty));
    if stopping() {
        return Ok(());
    }
    let endpoint = ip::endpoint_route(*config.server_addr.ip())?;
    let tunnel = Tunn::new(
        x25519::StaticSecret::from(config.private_key),
        x25519::PublicKey::from(config.server_public_key),
        None,
        Some(25),
        0,
        None,
    )
    .map_err(anyhow::Error::msg)?;
    let mut engine = Engine::new(tunnel);
    let dll = std::env::current_exe()?.with_file_name("wintun.dll");
    let wintun = unsafe { wintun::load_from_path(dll) }.context("Loading wintun.dll")?;
    let adapter = wintun::Adapter::create(&wintun, "RouteX", "RouteX Tunnel", None)?;
    let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY)?);
    let interface = ip::adapter_index(&adapter)?;
    // Release routes and the address before waiting for ETW to finish on shutdown.
    let monitor;
    let _address = AdapterConfig::install(interface, config.client_ip)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !ip::address_ready(interface, config.client_ip)? {
        if stopping() {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "Wintun IPv4 address still tentative"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut routes = Routes::new(ip::WindowsTable, interface, *config.server_addr.ip());
    routes.pin_endpoint(endpoint)?;
    // The API pool is not a route: 10.0.0.0/24 can be the physical LAN.
    // Wintun needs only the assigned /32 and observed remote destinations.
    ip::verify_endpoint(endpoint)?;

    // Drop the socket first so closesocket cancels WSAEventSelect before
    // WSACloseEvent releases its handle, including on early returns.
    let event;
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    // Pin the transport socket too, even if a network change invalidates the route.
    let index = endpoint.interface.to_be_bytes();
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            IPPROTO_IP,
            IP_UNICAST_IF,
            index.as_ptr(),
            4,
        )
    } == SOCKET_ERROR
    {
        return Err(socket_error().into());
    }
    socket.connect(config.server_addr)?;
    event = ReadEvent::new(&socket)?;
    let mut network_out = PacketWriter::new(|data| match socket.send(data) {
        Ok(n) if n == data.len() => Ok(true),
        Ok(_) => anyhow::bail!("Incomplete UDP datagram"),
        Err(err)
            if err.kind() == io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(WSAENOBUFS) =>
        {
            Ok(false)
        }
        Err(err) => Err(err.into()),
    });
    let mut blocked_since = None;
    let mut adapter_out = PacketWriter::new(|data| {
        // wintun 0.4 reports a full ring as a localized string. Retry by
        // elapsed time: a single network burst can contain hundreds of packets.
        let mut packet = match session.allocate_send_packet(data.len().try_into()?) {
            Ok(packet) => packet,
            Err(err) => {
                let since = blocked_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= Duration::from_secs(2) {
                    return Err(err.into());
                }
                return Ok(false);
            }
        };
        blocked_since = None;
        packet.bytes_mut().copy_from_slice(data);
        session.send_packet(packet);
        Ok(true)
    });

    if stopping() {
        return Ok(());
    }
    let mut network = vec![0u8; u16::MAX as usize];
    monitor = Monitor::start()?;
    let mut start = Some(Input::Start);
    let mut next_tick = Instant::now();
    let mut next_renewal = Instant::now() + Duration::from_secs(30);
    while !stopping() {
        let now = Instant::now();
        network_out.retry(now)?;
        adapter_out.retry(now)?;
        let mut write = |packet: Output<'_>| match packet {
            Output::Network(data) => network_out.write(data),
            Output::Adapter(data) => adapter_out.write(data),
        };
        if now >= next_tick {
            engine.process(start.take().unwrap_or(Input::Timer), &mut write)?;
            next_tick = Instant::now() + TICK;
            connected.store(engine.connected(), Ordering::Release);
            if Instant::now() >= next_renewal {
                anyhow::ensure!(
                    ip::address_ready(interface, config.client_ip)?,
                    "Wintun IPv4 address no longer ready"
                );
                routes.renew()?;
                next_renewal = Instant::now() + Duration::from_secs(30);
            }
            if let Some(state) = monitor.poll()? {
                // The pin can disappear between renewals, including on resume.
                // Retry a missing row once. A competing better route still fails closed.
                if ip::verify_endpoint(endpoint).is_err() {
                    routes.renew()?;
                    routes.pin_endpoint(endpoint)?;
                    ip::verify_endpoint(endpoint)?;
                }
                routes.update_discord(state, engine.connected(), Instant::now());
            }
        }
        // At most one packet per direction before checking the clock and stop signal.
        let mut idle = true;
        if let Some(packet) = session.try_receive()? {
            if routes.allows_outbound(packet.bytes(), config.client_ip) {
                engine.process(Input::Adapter(packet.bytes()), &mut write)?;
            }
            idle = false;
        }
        match socket.recv(&mut network) {
            Ok(n) => engine.process(Input::Network(&network[..n]), write)?,
            // Winsock reports ICMP port unreachable / TTL expired for a
            // previous UDP datagram here. Let the WireGuard retry timer run.
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || matches!(err.raw_os_error(), Some(WSAECONNRESET | WSAENETRESET)) =>
            {
                if idle {
                    let wake = next_tick
                        .min(network_out.retry_at.unwrap_or(next_tick))
                        .min(adapter_out.retry_at.unwrap_or(next_tick));
                    event.wait(
                        &socket,
                        &session,
                        wake.saturating_duration_since(Instant::now()),
                    )?;
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}
