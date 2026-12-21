use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket},
    sync::mpsc::{self, Receiver, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_millis(400);
const DIRECT: IpAddr = IpAddr::V4(Ipv4Addr::new(162, 254, 197, 36));

pub enum Sample {
    Relay(f32),
    Direct(f32),
}

pub struct LatencyMeter {
    pub samples: Receiver<Sample>,
    cancel: Sender<()>,
    worker: Option<JoinHandle<()>>,
}

impl LatencyMeter {
    pub fn start(server: Ipv4Addr) -> io::Result<Self> {
        let (cancel, stop) = mpsc::channel();
        let (tx, samples) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("Latency".into())
            .spawn(move || {
                let mut next_direct = Instant::now();
                loop {
                    if let Ok(ms) = relay_ping(server) {
                        let _ = tx.send(Sample::Relay(ms));
                    }
                    if !matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                        break;
                    }
                    if Instant::now() >= next_direct {
                        if let Ok(reply) = ping::new(DIRECT).timeout(TIMEOUT).send() {
                            let _ = tx.send(Sample::Direct(reply.rtt.as_secs_f32() * 1000.0));
                        }
                        next_direct = Instant::now() + Duration::from_secs(5);
                    }
                    if !matches!(
                        stop.recv_timeout(Duration::from_secs(1)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        break;
                    }
                }
            })?;
        Ok(Self {
            samples,
            cancel,
            worker: Some(worker),
        })
    }
}

impl Drop for LatencyMeter {
    fn drop(&mut self) {
        let _ = self.cancel.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn relay_ping(server: Ipv4Addr) -> io::Result<f32> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(SocketAddrV4::new(server, 7777))?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    let start = Instant::now();
    socket.send(b"ping")?;
    let mut buf = [0; 4];
    if socket.recv(&mut buf)? != 4 || &buf != b"pong" {
        return Err(io::Error::other("Invalid relay reply"));
    }
    Ok(start.elapsed().as_secs_f32() * 1000.0)
}
