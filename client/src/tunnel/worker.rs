use super::{
    engine::{Engine, Input, Output},
    ip,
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
        let signaled =
            unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, timeout.as_millis() as u32) };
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

pub fn run(config: &Config, stop: Receiver<bool>) -> Result<()> {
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
    let interface = adapter.get_adapter_index()?;
    let _address = AdapterConfig::install(interface, config.client_ip)?;
    let mut routes = Routes::new(ip::WindowsTable, interface, *config.server_addr.ip());
    routes.server_subnet()?;

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(config.server_addr)?;
    let event = ReadEvent::new(&socket)?;
    let write = |packet: Output<'_>| -> Result<()> {
        match packet {
            Output::Network(data) => {
                socket.send(data)?;
            }
            Output::Adapter(data) => {
                let mut packet = session.allocate_send_packet(data.len().try_into()?)?;
                packet.bytes_mut().copy_from_slice(data);
                session.send_packet(packet);
            }
        }
        Ok(())
    };

    let mut network = vec![0u8; u16::MAX as usize];
    engine.process(Input::Start, write)?;
    let monitor = Monitor::start()?;
    let mut next_tick = Instant::now() + TICK;
    while matches!(stop.try_recv(), Err(TryRecvError::Empty)) {
        if Instant::now() >= next_tick {
            engine.process(Input::Timer, write)?;
            next_tick = Instant::now() + TICK;
            if let Some(ips) = monitor.poll()? {
                if engine.connected() {
                    for ip in ips {
                        if let Err(err) = routes.discord(ip) {
                            log::warn!("Cannot route Discord destination {ip}: {err}");
                        }
                    }
                }
            }
        }
        // At most one packet per direction before checking the clock and stop signal.
        let mut idle = true;
        if let Some(packet) = session.try_receive()? {
            engine.process(Input::Adapter(packet.bytes()), write)?;
            idle = false;
        }
        match socket.recv(&mut network) {
            Ok(n) => engine.process(Input::Network(&network[..n]), write)?,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if idle {
                    event.wait(
                        &socket,
                        &session,
                        next_tick.saturating_duration_since(Instant::now()),
                    )?;
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}
