//! Clean-room model of a kernel networking packet-buffer subsystem.
//!
//! The crate models four coupled components found in operating system
//! kernel network stacks:
//!
//! * `pkt_filter`: a packet filter that loads words and bytes from a
//!   packet at register-derived offsets.
//! * `ring_buf`: a fixed capacity producer/consumer ring of frame slots.
//! * `skb_parse`: an IPv4/TCP header and option parser for socket buffers.
//! * `sock_ref`: socket-buffer reference counting with hook detach.
//!
//! All packet fixtures are synthetic and generated from seed 2284804.
//! The crate has zero external dependencies and builds fully offline.

pub mod pkt_filter;
pub mod ring_buf;
pub mod skb_parse;
pub mod sock_ref;

/// Deterministic fixture seed used by every proof-of-concept in this task.
pub const FIXTURE_SEED: u64 = 2_284_804;

/// Tiny deterministic linear congruential generator for test fixtures.
///
/// This is not cryptographic. It exists so packet fixtures are byte for
/// byte reproducible across machines and runs.
#[derive(Debug, Clone)]
pub struct FixtureRng {
    state: u64,
}

impl FixtureRng {
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.state >> 11
    }

    pub fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let value = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
    }

    #[must_use]
    pub fn packet(&mut self, len: usize) -> Vec<u8> {
        let mut packet = vec![0u8; len];
        self.fill_bytes(&mut packet);
        packet
    }
}

#[cfg(test)]
mod tests {
    use super::{FixtureRng, FIXTURE_SEED};

    #[test]
    fn fixture_rng_is_deterministic() {
        let mut a = FixtureRng::new(FIXTURE_SEED);
        let mut b = FixtureRng::new(FIXTURE_SEED);
        assert_eq!(a.packet(64), b.packet(64));
        let mut c = FixtureRng::new(FIXTURE_SEED + 1);
        assert_ne!(a.packet(64), c.packet(64));
    }
}
