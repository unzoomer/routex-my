#[cfg(windows)]
mod connection;
mod engine;
#[cfg(windows)]
mod ip;
#[cfg(windows)]
mod worker;
#[cfg(windows)]
pub use connection::{exit_requested, install_exit_handler, Connection};

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

// A handshake confirmation and all 256 queued boringtun packets can arrive
// together. Only copy packets when the nonblocking destination is congested.
const MAX_PENDING: usize = 257;
const RETRY_DELAY: Duration = Duration::from_millis(5);

struct PacketWriter<F> {
    send: F,
    pending: VecDeque<Vec<u8>>,
    retry_at: Option<Instant>,
    overflow: bool,
}

impl<F: FnMut(&[u8]) -> anyhow::Result<bool>> PacketWriter<F> {
    fn new(send: F) -> Self {
        Self {
            send,
            pending: VecDeque::new(),
            retry_at: None,
            overflow: false,
        }
    }

    fn write(&mut self, data: &[u8]) -> anyhow::Result<()> {
        if self.pending.is_empty() {
            if (self.send)(data)? {
                return Ok(());
            }
            self.retry_at = Some(Instant::now() + RETRY_DELAY);
        }
        if self.pending.len() < MAX_PENDING {
            self.pending.push_back(data.to_vec());
        } else if !self.overflow {
            self.overflow = true;
            log::warn!("Tunnel output queue full, dropping excess packets");
        }
        Ok(())
    }

    fn retry(&mut self, now: Instant) -> anyhow::Result<()> {
        if self.retry_at.is_none_or(|deadline| now < deadline) {
            return Ok(());
        }
        while let Some(data) = self.pending.front() {
            if !(self.send)(data)? {
                self.retry_at = Some(now + RETRY_DELAY);
                return Ok(());
            }
            self.pending.pop_front();
        }
        self.retry_at = None;
        self.overflow = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn backpressure_preserves_order_and_waits_between_retries() {
        let calls = Cell::new(0);
        let mut sent = Vec::new();
        let mut writer = PacketWriter::new(|data| {
            calls.set(calls.get() + 1);
            if calls.get() <= 2 {
                return Ok(false);
            }
            sent.push(data[0]);
            Ok(true)
        });
        for i in 0..=MAX_PENDING {
            writer.write(&[i as u8]).unwrap();
        }
        assert_eq!(writer.pending.len(), MAX_PENDING);
        assert!(writer.overflow);
        let first = writer.retry_at.unwrap();
        writer.retry(first - RETRY_DELAY).unwrap();
        assert_eq!(calls.get(), 1);
        writer.retry(first).unwrap();
        writer.retry(first).unwrap();
        assert_eq!(calls.get(), 2);
        writer.retry(first + RETRY_DELAY).unwrap();
        assert!(writer.retry_at.is_none());
        assert!(!writer.overflow);
        assert_eq!(sent, (0..MAX_PENDING).map(|i| i as u8).collect::<Vec<_>>());
    }
}
