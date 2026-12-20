//! Keep completed descriptors on their queue until the capture worker
//! has decoded and reposted them. The backing slots stay registered.
use super::{Frame, BATCH};

pub(super) struct Pending {
    frames: [Frame; 2 * BATCH],
    held: usize,
    window_ns: u64,
    high: u64,
    pub(super) late: u64,
    pub(super) forced: u64,
}

impl Pending {
    pub(super) fn new(window_ns: u64) -> Self {
        Self {
            frames: [Frame::default(); 2 * BATCH],
            held: 0,
            window_ns,
            high: 0,
            late: 0,
            forced: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.held == 0
    }

    pub(super) fn len(&self) -> usize {
        self.held
    }

    pub(super) fn spare(&mut self) -> &mut [Frame] {
        &mut self.frames[self.held..self.held + BATCH]
    }

    // Sort before converting to microseconds. Equal clock readings retain
    // completion order. A zero-length input flushes the quiet queue.
    pub(super) fn ready(&mut self, added: usize) -> &[Frame] {
        if self.window_ns == 0 {
            return &self.frames[..added];
        }
        let frames = &mut self.frames[..self.held + added];
        frames.sort_by_key(|frame| frame.ns);
        let mut ready = frames.len();
        if added != 0 {
            let newest = frames[ready - 1].ns;
            while ready > 0 && newest - frames[ready - 1].ns < self.window_ns {
                ready -= 1;
            }
            // Leave room for another full device poll, even if every
            // timestamp falls inside the window. Release oldest first.
            let overflow = (frames.len() - ready).saturating_sub(BATCH);
            ready += overflow;
            self.forced += overflow as u64;
        }
        ready = ready.min(BATCH);
        if ready != 0 {
            self.late += frames[..ready]
                .iter()
                .take_while(|frame| frame.ns < self.high)
                .count() as u64;
            self.high = self.high.max(frames[ready - 1].ns);
        }
        &frames[..ready]
    }

    pub(super) fn advance(&mut self, added: usize, ready: usize) {
        let total = self.held + added;
        self.held = total - ready;
        if self.held != 0 && ready != 0 {
            self.frames.copy_within(ready..total, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(pending: &mut Pending, input: &[(u32, u64)]) -> Vec<u32> {
        for (frame, &(slot, ns)) in pending.spare().iter_mut().zip(input) {
            *frame = Frame {
                slot,
                ns,
                ..Default::default()
            };
        }
        let ready: Vec<_> = pending.ready(input.len()).iter().map(|f| f.slot).collect();
        pending.advance(input.len(), ready.len());
        assert!(pending.len() <= BATCH);
        ready
    }

    #[test]
    fn disabled_keeps_completion_order_and_releases_immediately() {
        let mut pending = Pending::new(0);
        assert_eq!(feed(&mut pending, &[(1, 200), (2, 100)]), [1, 2]);
        assert!(pending.is_empty());
    }

    #[test]
    fn orders_across_polls_keeps_ties_and_drains_a_quiet_tail() {
        let mut pending = Pending::new(200);
        // A new SYN-ACK completed ahead of the old final ACK and new SYN.
        assert!(feed(&mut pending, &[(3, 1148), (1, 1000)]).is_empty());
        assert_eq!(feed(&mut pending, &[(2, 1074), (4, 1148), (5, 1200)]), [1]);
        assert_eq!(feed(&mut pending, &[(6, 1348)]), [2, 3, 4]);
        assert_eq!(feed(&mut pending, &[]), [5, 6]);
        assert_eq!((pending.len(), pending.late, pending.forced), (0, 0, 0));
        assert_eq!(feed(&mut pending, &[(7, 1000), (8, 1500)]), [7]);
        assert_eq!(pending.late, 1);
    }

    #[test]
    fn full_window_forces_oldest_and_preserves_every_slot() {
        let mut pending = Pending::new(1_000_000);
        let mut slots = Vec::new();
        let mut expected = Vec::new();
        let mut rng = 43_u32;
        for batch in 0..2048 {
            let count = if batch < 2 {
                BATCH
            } else {
                rng as usize % BATCH + 1
            };
            let mut input = Vec::new();
            for _ in 0..count {
                rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
                let slot = expected.len() as u32;
                expected.push(slot);
                input.push((slot, u64::from(rng % 512)));
            }
            slots.extend(feed(&mut pending, &input));
            if batch == 1 {
                assert_eq!(
                    (slots.len(), pending.len(), pending.forced),
                    (BATCH, BATCH, BATCH as u64)
                );
            }
        }
        slots.extend(feed(&mut pending, &[]));
        assert!(pending.is_empty());
        assert_eq!(pending.forced as usize, expected.len() - BATCH);
        slots.sort_unstable();
        assert_eq!(slots, expected);
    }
}
