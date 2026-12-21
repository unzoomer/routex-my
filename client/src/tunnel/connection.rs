use crate::config::Config;
use anyhow::{anyhow, Result};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

// The worker publishes ACTIVE before checking EXIT. The close handler does
// the reverse. Both stores and loads need a single order: acquire/release
// alone allows both threads to read false and skip the shutdown handshake.
static EXIT: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub fn exit_requested() -> bool {
    EXIT.load(Ordering::SeqCst)
}

unsafe extern "system" fn console_close(_: u32) -> i32 {
    // The OS may terminate the process as soon as a close handler returns.
    // The worker does the cleanup. Do not take its locks on this thread.
    EXIT.store(true, Ordering::SeqCst);
    for _ in 0..200 {
        if !ACTIVE.load(Ordering::SeqCst) {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    1
}

pub fn install_exit_handler() {
    if unsafe { SetConsoleCtrlHandler(Some(console_close), 1) } == 0 {
        log::warn!(
            "Console shutdown handler unavailable: {}",
            std::io::Error::last_os_error()
        );
    }
}

struct Active;

impl Drop for Active {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::SeqCst);
    }
}

pub struct Connection {
    stop: mpsc::Sender<()>,
    worker: Option<JoinHandle<Result<()>>>,
    connected: Arc<AtomicBool>,
}

impl Connection {
    pub fn start(config: Config) -> Result<Self> {
        let (stop, rx) = mpsc::channel();
        let connected = Arc::new(AtomicBool::new(false));
        let status = connected.clone();
        let worker = thread::Builder::new()
            .name("WireGuard".into())
            .spawn(move || {
                ACTIVE.store(true, Ordering::SeqCst);
                let _active = Active;
                if exit_requested() {
                    return Ok(());
                }
                super::worker::run(&config, rx, &status)
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
            connected,
        })
    }

    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    pub fn finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    pub fn stop(&mut self) -> Result<()> {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| anyhow!("WireGuard worker panicked"))??;
        }
        Ok(())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Err(err) = self.stop() {
            log::error!("WireGuard stopped: {err:#}");
        }
    }
}
