//! Windows exposes remote TCP addresses by PID, but its UDP table lists local
//! bindings only. Observe outbound UDP metadata from the system ETW provider.
//! The first datagrams can leave before the next poll installs a host route.

use std::{collections::HashSet, ffi::OsStr, net::Ipv4Addr};

#[cfg(windows)]
pub use win::recover_trace;
#[cfg(windows)]
pub(super) use win::DiscordMonitor;

fn is_discord(name: &OsStr) -> bool {
    name.eq_ignore_ascii_case("Discord.exe")
}

fn tcp_remote(pids: &HashSet<u32>, owner: u32, address: u32) -> Option<Ipv4Addr> {
    pids.contains(&owner)
        .then(|| Ipv4Addr::from(address.to_ne_bytes()))
}

// UdpIp_TypeGroup1 v2 (IPv4 Send): PID, size, daddr, saddr, ports, ...
// https://learn.microsoft.com/windows/win32/etw/udpip-typegroup1
// The event header may refer to a system thread. Use the payload PID.
fn udp_sender(version: u8, data: &[u8]) -> Option<(u32, Ipv4Addr)> {
    if version != 2 || data.len() < 12 {
        return None;
    }
    let pid = u32::from_le_bytes(data.get(..4)?.try_into().ok()?);
    let addr: [u8; 4] = data.get(8..12)?.try_into().ok()?;
    Some((pid, addr.into()))
}

struct Observations {
    pids: HashSet<u32>,
    pending: HashSet<(u32, Ipv4Addr)>,
}

impl Observations {
    fn new(pids: &HashSet<u32>) -> Self {
        Self {
            pids: pids.clone(),
            pending: HashSet::new(),
        }
    }

    fn record(&mut self, pid: u32, ip: Ipv4Addr) {
        if self.pids.contains(&pid) {
            self.pending.insert((pid, ip));
        }
    }

    fn poll(&mut self, pids: &HashSet<u32>) -> HashSet<Ipv4Addr> {
        self.pids.clone_from(pids);
        self.pending
            .drain()
            .filter_map(|(pid, ip)| pids.contains(&pid).then_some(ip))
            .collect()
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::routing::DiscordState;
    use std::{
        io,
        mem::{offset_of, size_of, size_of_val},
        os::windows::io::{FromRawHandle, OwnedHandle},
        ptr::{from_mut, null},
        sync::{mpsc, Arc, Mutex},
        thread,
        time::{Duration, Instant},
    };
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    use windows_sys::{
        core::{w, GUID},
        Win32::{
            Foundation::{
                GetLastError, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, ERROR_CTX_CLOSE_PENDING,
                ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SUCCESS,
                ERROR_WMI_INSTANCE_NOT_FOUND,
            },
            NetworkManagement::IpHelper::{
                FreeMibTable, GetExtendedTcpTable, GetUnicastIpAddressTable, MIB_TCPROW_OWNER_PID,
                MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_SENT, MIB_UNICASTIPADDRESS_ROW,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
            },
            Networking::WinSock::AF_INET,
            System::{Diagnostics::Etw::*, Threading::CreateMutexW},
        },
    };

    pub struct DiscordMonitor {
        processes: System,
        udp: Option<UdpTrace>,
        retry_after: Instant,
    }

    impl DiscordMonitor {
        pub fn new() -> Self {
            Self {
                processes: System::new(),
                udp: None,
                retry_after: Instant::now(),
            }
        }

        pub fn poll(&mut self) -> DiscordState {
            self.processes.refresh_processes_specifics(
                ProcessesToUpdate::All,
                true,
                ProcessRefreshKind::nothing(),
            );
            let pids: HashSet<_> = self
                .processes
                .processes()
                .iter()
                .filter(|(_, process)| is_discord(process.name()))
                .map(|(pid, _)| pid.as_u32())
                .collect();
            if pids.is_empty() {
                self.udp = None;
                self.retry_after = Instant::now();
                return DiscordState::Stopped;
            }

            // Only keep the system trace running while Discord is present.
            if self
                .udp
                .as_ref()
                .and_then(|trace| trace.worker.as_ref())
                .is_some_and(thread::JoinHandle::is_finished)
            {
                self.udp = None;
            }
            if self.udp.is_none() && Instant::now() >= self.retry_after {
                self.retry_after = Instant::now() + Duration::from_secs(30);
                match UdpTrace::start(&pids) {
                    Ok(trace) => self.udp = Some(trace),
                    Err(err) => log::warn!("Discord UDP tracking unavailable (ETW): {err}"),
                }
            }
            let mut ips = self.udp.as_ref().map_or_else(HashSet::new, |trace| {
                trace
                    .events
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .poll(&pids)
            });
            if let Err(err) = add_tcp(&pids, &mut ips) {
                log::warn!("GetExtendedTcpTable: {err}");
            }
            match local_prefixes() {
                Ok(local) => DiscordState::Running { ips, local },
                Err(err) => {
                    log::warn!("Cannot exclude local IPv4 destinations: {err}");
                    DiscordState::Stopped
                }
            }
        }
    }

    fn local_prefixes() -> io::Result<Vec<(Ipv4Addr, u8)>> {
        let mut table = std::ptr::null_mut();
        let status = unsafe { GetUnicastIpAddressTable(AF_INET, &mut table) };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // SAFETY: IP Helper supplies NumEntries aligned rows for AF_INET.
        // Copy the addresses before releasing the variable-length table.
        let rows = unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!((*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
                (*table).NumEntries as usize,
            )
        };
        let local = rows
            .iter()
            .map(|row| {
                let raw = unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr };
                let prefix = match row.OnLinkPrefixLength {
                    n @ 1..=32 => n,
                    _ => 32,
                };
                (Ipv4Addr::from(raw.to_ne_bytes()), prefix)
            })
            .collect();
        unsafe { FreeMibTable(table.cast()) };
        Ok(local)
    }

    fn add_tcp(pids: &HashSet<u32>, ips: &mut HashSet<Ipv4Addr>) -> io::Result<()> {
        // MIB_TCPTABLE_OWNER_PID is a DWORD count followed by DWORD-aligned
        // rows. The table may grow between the size query and the actual read.
        let mut table = vec![0u32; 1024];
        for _ in 0..4 {
            let mut bytes = size_of_val(table.as_slice()) as u32;
            let result = unsafe {
                GetExtendedTcpTable(
                    table.as_mut_ptr().cast(),
                    &mut bytes,
                    0,
                    AF_INET.into(),
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            if result == ERROR_INSUFFICIENT_BUFFER {
                table.resize((bytes as usize).div_ceil(size_of::<u32>()), 0);
                continue;
            }
            if result != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(result as i32));
            }
            let count = table[0] as usize;
            if count > size_of_val(&table[1..]) / size_of::<MIB_TCPROW_OWNER_PID>() {
                return Err(io::Error::other("invalid TCP table size"));
            }
            // SAFETY: count is bounded above and the row contains only u32s.
            let rows = unsafe {
                std::slice::from_raw_parts(
                    table[1..].as_ptr().cast::<MIB_TCPROW_OWNER_PID>(),
                    count,
                )
            };
            for row in rows {
                if matches!(
                    row.dwState as i32,
                    MIB_TCP_STATE_SYN_SENT | MIB_TCP_STATE_ESTAB
                ) {
                    if let Some(ip) = tcp_remote(pids, row.dwOwningPid, row.dwRemoteAddr) {
                        ips.insert(ip);
                    }
                }
            }
            return Ok(());
        }
        Err(io::Error::from_raw_os_error(
            ERROR_INSUFFICIENT_BUFFER as i32,
        ))
    }

    // ETW expects room for the name immediately after EVENT_TRACE_PROPERTIES.
    #[repr(C)]
    struct Properties {
        inner: EVENT_TRACE_PROPERTIES,
        name: [u16; 128],
    }

    impl Properties {
        fn as_mut_ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
            // ETW also writes past the first field into the inline name buffer.
            from_mut(self).cast()
        }

        fn new() -> Self {
            Self {
                inner: EVENT_TRACE_PROPERTIES {
                    Wnode: WNODE_HEADER {
                        BufferSize: size_of::<Self>() as u32,
                        Flags: WNODE_FLAG_TRACED_GUID,
                        ClientContext: 1,
                        ..Default::default()
                    },
                    LoggerNameOffset: offset_of!(Self, name) as u32,
                    ..Default::default()
                },
                name: [0; 128],
            }
        }
    }

    const TRACE_GUID: GUID = GUID::from_u128(0xf2412f38_fa87_4809_baa0_0e309683e94c);
    const TRACE_NAME: &str = "RouteX-Discord-UDP\0";

    fn same_guid(a: GUID, b: GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    fn stop_trace(controller: CONTROLTRACE_HANDLE) -> io::Result<()> {
        let mut props = Properties::new();
        props.inner.Wnode.Guid = TRACE_GUID;
        let code = unsafe {
            ControlTraceW(
                controller,
                null(),
                props.as_mut_ptr(),
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        // On ERROR_MORE_DATA the session has already been stopped.
        match code {
            ERROR_SUCCESS | ERROR_MORE_DATA | ERROR_WMI_INSTANCE_NOT_FOUND => Ok(()),
            _ => Err(io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn orphan_handle(header: &WNODE_HEADER) -> io::Result<CONTROLTRACE_HANDLE> {
        // On successful QUERY, HistoricalContext is the session handle.
        let value = unsafe { header.Anonymous1.HistoricalContext };
        if !same_guid(header.Guid, TRACE_GUID) || value == 0 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "ETW name belongs to an unknown session",
            ));
        }
        Ok(CONTROLTRACE_HANDLE { Value: value })
    }

    // Unlike the system trace, a non-inheritable kernel handle is closed on
    // process death. Only the creator of this named object may reclaim a trace.
    fn claim_trace() -> io::Result<OwnedHandle> {
        let raw = unsafe { CreateMutexW(null(), 0, w!("Global\\RouteX-Discord-UDP-Owner")) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let exists = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        // SAFETY: CreateMutexW returned a new, non-null handle for this process.
        let owner = unsafe { OwnedHandle::from_raw_handle(raw) };
        if exists {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another RouteX instance owns the UDP trace",
            ));
        }

        let name: Vec<_> = TRACE_NAME.encode_utf16().collect();
        let mut props = Properties::new();
        let code = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                name.as_ptr(),
                props.as_mut_ptr(),
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        match code {
            ERROR_WMI_INSTANCE_NOT_FOUND => {}
            ERROR_SUCCESS => stop_trace(orphan_handle(&props.inner.Wnode)?)?,
            _ => return Err(io::Error::from_raw_os_error(code as i32)),
        }
        Ok(owner)
    }

    // Run before loading the config, even if Discord has since been closed.
    pub fn recover_trace() {
        if let Err(err) = claim_trace() {
            if err.kind() != io::ErrorKind::WouldBlock {
                log::warn!("Discord ETW recovery: {err}");
            }
        }
    }

    struct UdpTrace {
        _owner: OwnedHandle,
        controller: CONTROLTRACE_HANDLE,
        consumer: Option<PROCESSTRACE_HANDLE>,
        worker: Option<thread::JoinHandle<()>>,
        events: Arc<Mutex<Observations>>,
    }

    impl UdpTrace {
        fn start(pids: &HashSet<u32>) -> io::Result<Self> {
            let owner = claim_trace()?;
            let mut name: Vec<_> = TRACE_NAME.encode_utf16().collect();
            let mut props = Properties::new();
            props.inner.Wnode.Guid = TRACE_GUID;
            props.inner.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
            props.inner.EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
            props.inner.FlushTimer = 1;
            let mut controller = CONTROLTRACE_HANDLE::default();
            let code = unsafe { StartTraceW(&mut controller, name.as_ptr(), props.as_mut_ptr()) };
            if code != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(code as i32));
            }

            // From here on, every failed startup path also stops our session.
            let mut trace = Self {
                _owner: owner,
                controller,
                consumer: None,
                worker: None,
                // ProcessTrace may deliver a send before the first poll.
                events: Arc::new(Mutex::new(Observations::new(pids))),
            };
            let events = Arc::clone(&trace.events);
            let (opened, ready) = mpsc::channel();
            trace.worker = Some(thread::Builder::new().spawn(move || {
                let mut file = EVENT_TRACE_LOGFILEW {
                    LoggerName: name.as_mut_ptr(),
                    Context: Arc::as_ptr(&events).cast_mut().cast(),
                    ..Default::default()
                };
                file.Anonymous1.ProcessTraceMode =
                    PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
                file.Anonymous2.EventRecordCallback = Some(on_event);
                let consumer = unsafe { OpenTraceW(&mut file) };
                if consumer.Value == u64::MAX {
                    let _ = opened.send(Err(io::Error::last_os_error()));
                    return;
                }
                if opened.send(Ok(consumer)).is_err() {
                    unsafe { CloseTrace(consumer) };
                    return;
                }
                let code = unsafe { ProcessTrace(&consumer, 1, null(), null()) };
                if !matches!(code, ERROR_SUCCESS | ERROR_CANCELLED) {
                    log::warn!("Discord UDP ProcessTrace: {code}");
                }
            })?);
            trace.consumer = Some(ready.recv().map_err(io::Error::other)??);
            Ok(trace)
        }
    }

    impl Drop for UdpTrace {
        fn drop(&mut self) {
            // Always stop by our own handle. Never take over another logger.
            if let Err(err) = stop_trace(self.controller) {
                log::warn!("Discord UDP ControlTraceW(STOP): {err}");
            }
            if let Some(consumer) = self.consumer.take() {
                let code = unsafe { CloseTrace(consumer) };
                if !matches!(code, ERROR_SUCCESS | ERROR_CTX_CLOSE_PENDING) {
                    log::warn!("Discord UDP CloseTrace: {code}");
                }
            }
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
        // ETW owns record and UserData for this callback. The consumer thread
        // holds the Arc backing UserContext until ProcessTrace returns.
        let event = unsafe { &*record };
        let provider = event.EventHeader.ProviderId;
        let descriptor = event.EventHeader.EventDescriptor;
        if descriptor.Opcode as u32 != EVENT_TRACE_TYPE_SEND
            || !same_guid(provider, UdpIpGuid)
            || event.UserData.is_null()
            || event.UserContext.is_null()
        {
            return;
        }
        let data = unsafe {
            std::slice::from_raw_parts(event.UserData.cast::<u8>(), event.UserDataLength.into())
        };
        if let Some((pid, ip)) = udp_sender(descriptor.Version, data) {
            let events = unsafe { &*event.UserContext.cast::<Mutex<Observations>>() };
            if let Ok(mut state) = events.lock() {
                state.record(pid, ip);
            }
        }
    }

    #[test]
    fn recovery_requires_both_routex_guid_and_a_session_handle() {
        let mut header = WNODE_HEADER::default();
        header.Anonymous1.HistoricalContext = 42;
        assert!(orphan_handle(&header).is_err());
        header.Guid = TRACE_GUID;
        assert_eq!(orphan_handle(&header).unwrap().Value, 42);
        header.Anonymous1.HistoricalContext = 0;
        assert!(orphan_handle(&header).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_process_name_ignores_case() {
        assert!(is_discord(OsStr::new("dIsCoRd.ExE")));
        assert!(!is_discord(OsStr::new("FakeDiscord.exe")));
        assert!(!is_discord(OsStr::new("Discord.exe.bak")));
    }

    #[test]
    fn tcp_uses_the_owner_and_network_order_address() {
        let pids = HashSet::from([5, 6]);
        let raw = u32::from_ne_bytes([162, 159, 128, 233]);
        assert_eq!(
            tcp_remote(&pids, 6, raw),
            Some(Ipv4Addr::new(162, 159, 128, 233))
        );
        assert_eq!(tcp_remote(&pids, 7, raw), None);
    }

    #[test]
    fn ipv4_udp_send_uses_payload_pid_and_network_order_address() {
        let data = [0x34, 0x12, 0, 0, 100, 0, 0, 0, 104, 29, 1, 2, 10, 0, 0, 2];
        assert_eq!(
            udp_sender(2, &data),
            Some((0x1234, Ipv4Addr::new(104, 29, 1, 2)))
        );
        assert_eq!(udp_sender(2, &data[..11]), None);
        assert_eq!(udp_sender(1, &data), None);
    }

    #[test]
    fn first_send_can_arrive_before_the_monitor_polls() {
        let current = HashSet::from([42]);
        let mut events = Observations::new(&current);
        let voice = Ipv4Addr::new(104, 29, 42, 3);
        events.record(42, voice);
        events.record(7, Ipv4Addr::new(104, 29, 42, 4));
        assert_eq!(events.poll(&current), HashSet::from([voice]));
    }

    #[test]
    fn only_keep_distinct_destinations_of_current_discord_processes() {
        let mut events = Observations::new(&HashSet::from([1, 2]));
        let voice = Ipv4Addr::new(104, 29, 42, 3);
        events.record(1, voice);
        events.record(1, voice);
        events.record(2, Ipv4Addr::new(104, 29, 42, 4));
        events.record(3, Ipv4Addr::new(104, 29, 42, 5));
        let current = HashSet::from([1, 3]);
        assert_eq!(events.poll(&current), HashSet::from([voice]));
        assert!(events.poll(&current).is_empty());
    }
}
