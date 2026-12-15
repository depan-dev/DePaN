use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Where a [`Node`](crate::Node) reads wall-clock time.
///
/// Everything time-shaped in a node derives from this: which round it is,
/// which slot inside that round, the timestamp it stamps into a block it
/// proposes, and whether a block a peer offers belongs to the round
/// happening now. In production that is the system clock.
///
/// It is swappable because some rules can only be tested by controlling
/// time. A node refuses to certify a block for a round that is already
/// over (see [`Node::vote_on_block`](crate::Node::vote_on_block)), and a
/// test for that has to be able to say "it is now round 7" rather than
/// wait seven minutes. Before this existed, tests drove synthetic round
/// numbers against a genesis time far in the past, which meant they were
/// exercising rounds no node's clock agreed were happening -- exactly the
/// situation the rule now rejects.
///
/// Cloning a manual clock shares it: hand the same clock to every node in
/// a test network and one `set` moves them all, which is what makes them
/// agree on the round the way real nodes with roughly-synced clocks do.
#[derive(Clone, Debug)]
pub struct Clock(Source);

#[derive(Clone, Debug)]
enum Source {
    System,
    Manual(Arc<AtomicU64>),
}

impl Clock {
    /// The system clock. What a real node runs on.
    pub fn system() -> Self {
        Clock(Source::System)
    }

    /// A clock that stays where it is put, starting at `unix_seconds`.
    pub fn manual(unix_seconds: u64) -> Self {
        Clock(Source::Manual(Arc::new(AtomicU64::new(unix_seconds))))
    }

    /// Move a manual clock. No effect on a system clock -- nothing can
    /// move that one, and a caller asking to is better off being ignored
    /// than having its node panic.
    pub fn set(&self, unix_seconds: u64) {
        if let Source::Manual(now) = &self.0 {
            now.store(unix_seconds, Ordering::SeqCst);
        }
    }

    /// Seconds since the Unix epoch, as this clock sees them.
    pub fn now(&self) -> u64 {
        match &self.0 {
            Source::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock is set before 1970")
                .as_secs(),
            Source::Manual(now) => now.load(Ordering::SeqCst),
        }
    }
}

impl Default for Clock {
    fn default() -> Self {
        Clock::system()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manual_clock_stays_where_it_is_put() {
        let clock = Clock::manual(1_800_000_000);
        assert_eq!(clock.now(), 1_800_000_000);
        clock.set(1_800_000_060);
        assert_eq!(clock.now(), 1_800_000_060);
    }

    #[test]
    fn clones_of_a_manual_clock_move_together() {
        // What lets one `set` in a test move a whole network of nodes.
        let clock = Clock::manual(100);
        let other = clock.clone();
        clock.set(500);
        assert_eq!(other.now(), 500);
    }

    #[test]
    fn a_system_clock_ignores_being_set_and_still_reads_the_real_time() {
        let clock = Clock::system();
        let before = clock.now();
        clock.set(0);
        assert!(clock.now() >= before, "setting a system clock must not move it backwards");
        assert!(clock.now() > 1_700_000_000, "and it should still be reading the real time");
    }
}
