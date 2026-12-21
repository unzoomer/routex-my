use super::discord::DiscordMonitor;
use std::{
    collections::HashSet,
    io,
    net::Ipv4Addr,
    sync::mpsc::{self, Receiver, Sender, TryRecvError},
    thread::{self, JoinHandle},
    time::Duration,
};

// Process enumeration and ETW startup/shutdown must not stall packet forwarding.
pub struct Monitor {
    stop: Sender<()>,
    worker: Option<JoinHandle<()>>,
    destinations: Receiver<HashSet<Ipv4Addr>>,
}

impl Monitor {
    pub fn start() -> io::Result<Self> {
        let (stop, cancelled) = mpsc::channel();
        let (tx, destinations) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("Discord".into())
            .spawn(move || {
                let mut monitor = DiscordMonitor::new();
                loop {
                    let ips = monitor.poll();
                    if tx.send(ips).is_err()
                        || !matches!(
                            cancelled.recv_timeout(Duration::from_secs(1)),
                            Err(mpsc::RecvTimeoutError::Timeout)
                        )
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
            destinations,
        })
    }

    pub fn poll(&self) -> io::Result<Option<HashSet<Ipv4Addr>>> {
        match self.destinations.try_recv() {
            Ok(ips) => Ok(Some(ips)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(io::Error::other("Discord monitor stopped")),
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
