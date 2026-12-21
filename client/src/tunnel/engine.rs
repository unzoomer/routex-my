use anyhow::{bail, Result};
use boringtun::noise::{errors::WireGuardError, Tunn, TunnResult};

pub enum Input<'a> {
    Start,
    Timer,
    Network(&'a [u8]),
    Adapter(&'a [u8]),
}

pub enum Output<'a> {
    Network(&'a [u8]),
    Adapter(&'a [u8]),
}

/// One owner of the WireGuard state, including the retransmit queue.
pub struct Engine {
    tunnel: Tunn,
    buffer: Vec<u8>,
}

impl Engine {
    pub fn new(tunnel: Tunn) -> Self {
        Self {
            tunnel,
            // encapsulate requires space for the transport header and tag.
            buffer: vec![0; u16::MAX as usize + 32],
        }
    }

    pub fn connected(&self) -> bool {
        self.tunnel.time_since_last_handshake().is_some()
    }

    pub fn process(
        &mut self,
        input: Input<'_>,
        mut write: impl FnMut(Output<'_>) -> Result<()>,
    ) -> Result<()> {
        use TunnResult::*;
        let tun = &mut self.tunnel;
        let dst = &mut self.buffer;
        let mut result = match input {
            Input::Start => tun.format_handshake_initiation(dst, false),
            Input::Timer => match tun.update_timers(dst) {
                Err(error) => {
                    log::warn!("WireGuard timer: {error:?}, restarting handshake");
                    tun.format_handshake_initiation(dst, true)
                }
                other => other,
            },
            Input::Adapter(packet) => tun.encapsulate(packet, dst),
            Input::Network([]) => return Ok(()),
            Input::Network(packet) => tun.decapsulate(None, packet, dst),
        };

        loop {
            match result {
                WriteToNetwork(packet) => {
                    write(Output::Network(packet))?;
                    if !matches!(input, Input::Network(_)) {
                        break;
                    }
                    // A handshake reply may release multiple queued IP packets.
                    result = tun.decapsulate(None, &[], dst);
                }
                WriteToTunnelV4(packet, _) | WriteToTunnelV6(packet, _) => {
                    write(Output::Adapter(packet))?;
                    break;
                }
                Done => break,
                Err(WireGuardError::ConnectionExpired)
                    if matches!(input, Input::Network(_) | Input::Adapter(_)) =>
                {
                    return self.process(Input::Start, write);
                }
                Err(error) if matches!(input, Input::Network(_)) => {
                    log::debug!("Ignoring invalid WireGuard datagram: {error:?}");
                    break;
                }
                Err(error) => bail!("WireGuard error: {error:?}"),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::x25519::{PublicKey, StaticSecret};
    use mock_instant::MockClock;
    use std::time::Duration;

    fn pair() -> (Engine, Engine) {
        let a = StaticSecret::from([1; 32]);
        let b = StaticSecret::from([2; 32]);
        let a_pub = PublicKey::from(&a);
        let b_pub = PublicKey::from(&b);
        let client = Tunn::new(a, b_pub, None, Some(25), 1, None).unwrap();
        let server = Tunn::new(b, a_pub, None, None, 2, None).unwrap();
        (Engine::new(client), Engine::new(server))
    }

    #[derive(Debug, Default, PartialEq)]
    struct Packets {
        network: Vec<Vec<u8>>,
        adapter: Vec<Vec<u8>>,
    }

    fn step(engine: &mut Engine, input: Input<'_>) -> Packets {
        let mut out = Packets::default();
        engine
            .process(input, |packet| {
                match packet {
                    Output::Adapter(data) => out.adapter.push(data.to_vec()),
                    Output::Network(data) => out.network.push(data.to_vec()),
                }
                Ok(())
            })
            .unwrap();
        out
    }

    fn ipv4(last: u8) -> Vec<u8> {
        vec![
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 2, 10, 0, 0, last,
        ]
    }

    #[test]
    fn handshake_drains_queue_and_forwards_both_directions() {
        let (mut client, mut server) = pair();
        let init = step(&mut client, Input::Start);
        assert_eq!(init.network.len(), 1);
        assert!(!client.connected());
        for dst in [3, 4] {
            assert_eq!(
                step(&mut client, Input::Adapter(&ipv4(dst))),
                Packets::default()
            );
        }
        let reply = step(&mut server, Input::Network(&init.network[0]));
        let queued = step(&mut client, Input::Network(&reply.network[0]));
        assert!(client.connected());
        assert_eq!(queued.network.len(), 3); // confirmation + both packets
        let mut delivered = Vec::new();
        for packet in queued.network {
            delivered.extend(step(&mut server, Input::Network(&packet)).adapter);
        }
        assert_eq!(delivered, [ipv4(3), ipv4(4)]);
        let mut v6 = vec![0; 40];
        v6[0] = 0x60;
        v6[7] = 64;
        for data in [ipv4(2), v6] {
            let tx = step(&mut server, Input::Adapter(&data));
            assert_eq!(
                step(&mut client, Input::Network(&tx.network[0])).adapter,
                [data]
            );
        }
        MockClock::advance(Duration::from_secs(25));
        let keepalive = step(&mut client, Input::Timer);
        assert_eq!(keepalive.network[0].len(), 32);
        assert_eq!(
            step(&mut server, Input::Network(&keepalive.network[0])),
            Packets::default()
        );
    }

    #[test]
    fn lost_handshake_retries_and_expired_connection_restarts() {
        let (mut client, mut server) = pair();
        let init = step(&mut client, Input::Start);
        MockClock::advance(Duration::from_secs(6));
        let retry = step(&mut client, Input::Timer);
        assert_eq!(retry.network[0].len(), 148);
        assert_ne!(init, retry);
        MockClock::advance(Duration::from_secs(90));
        let fresh = step(&mut client, Input::Timer);
        let reply = step(&mut server, Input::Network(&fresh.network[0]));
        let ack = step(&mut client, Input::Network(&reply.network[0]));
        assert_eq!(ack.network[0].len(), 32);
    }

    #[test]
    fn send_failure_is_propagated() {
        let (mut client, _) = pair();
        assert!(client
            .process(Input::Start, |_| bail!("send failed"))
            .is_err());
    }
}
