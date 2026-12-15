use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How many distinct source addresses [`Limiter`] tracks before it starts
/// forgetting idle ones. Keeps its own memory bounded against a peer that
/// connects from a huge number of addresses (easy over IPv6).
const MAX_TRACKED_IPS: usize = 4096;

/// How long an address with no open connections is remembered for rate
/// limiting purposes once the table is full.
const IDLE_FORGET_AFTER: Duration = Duration::from_secs(60);

/// Limits on what a single remote host, and all remote hosts together,
/// can make a [`crate::Node`]'s listener do. Everything a `Node` receives
/// arrives on an unauthenticated TCP connection -- a peer's identity is
/// only established *after* its message is parsed and (where it matters)
/// its signature checked, and every message costs real work (parsing,
/// signature verification, sometimes signing a reply) -- so without limits
/// one client can starve every other peer, including the validators the
/// network depends on.
///
/// The defaults suit a testnet of a few dozen validators plus wallets;
/// [`crate::Node::with_limits`] overrides them. They deliberately don't
/// try to be clever: a fixed cap on concurrent connections (total and per
/// source address), a deadline on receiving a request and on sending the
/// reply, and a per-source token bucket on how fast new connections (one
/// request each) are accepted. Anything over a limit is refused by simply
/// closing the connection, without reading a byte of it.
#[derive(Clone, Debug)]
pub struct ConnectionLimits {
    /// Connections being served at once, across all sources.
    pub max_connections: usize,
    /// Connections being served at once from any single source address.
    pub max_connections_per_ip: usize,
    /// Total time allowed to receive a whole request. Covers a peer that
    /// connects and says nothing, and one that trickles bytes in to keep
    /// the connection (and the memory it holds) alive as long as possible.
    pub read_timeout: Duration,
    /// Total time allowed to send the reply, so a peer that never reads it
    /// can't hold the connection open either.
    pub write_timeout: Duration,
    /// Sustained new connections per second allowed from one source.
    pub requests_per_second: f64,
    /// How many a source may make in a burst before that rate applies.
    pub burst: f64,
    /// Connection slots kept back for addresses this node already knows
    /// as validators, out of [`Self::max_connections`].
    ///
    /// Per-source caps do nothing against an attacker with many
    /// addresses: each one stays politely under its own limit while the
    /// crowd fills the listener, and the validators the network actually
    /// depends on can't get in. A reserve doesn't stop the flood -- it
    /// stops the flood from being the thing that silences consensus.
    ///
    /// It is only as good as knowing who a peer is, which here means its
    /// IP. On a testnet where everything runs on 127.0.0.1 that makes
    /// everyone a peer and the reserve does nothing; on a real network,
    /// where a validator's address is in `network.json` and an attacker's
    /// isn't, it is the difference between degraded and stopped.
    pub reserved_for_peers: usize,
    /// Sustained new connections per second across *all* non-peer
    /// sources, and the burst allowed before that rate applies. The
    /// per-source bucket bounds one attacker; this one bounds a crowd.
    pub global_requests_per_second: f64,
    pub global_burst: f64,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        ConnectionLimits {
            max_connections: 512,
            max_connections_per_ip: 64,
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(10),
            requests_per_second: 200.0,
            burst: 500.0,
            // Twice a committee: the members of the one serving and of the next
            // can all get in, however full the rest is.
            reserved_for_peers: 2 * depan_core::COMMITTEE_SIZE,
            global_requests_per_second: 1_000.0,
            global_burst: 2_000.0,
        }
    }
}

struct IpState {
    active: usize,
    tokens: f64,
    last_refill: Instant,
}

struct State {
    total: usize,
    ips: HashMap<IpAddr, IpState>,
    /// Token bucket shared by every non-peer source (see
    /// [`ConnectionLimits::global_requests_per_second`]).
    global_tokens: f64,
    global_refill: Instant,
}

/// Decides whether to serve a new connection, and tracks the ones being
/// served. Shared by every connection task of one [`crate::Node`].
pub(crate) struct Limiter {
    limits: ConnectionLimits,
    state: Mutex<State>,
}

/// Proof a connection was admitted; releases its slot when dropped, on
/// every exit path (success, error, timeout, or the task being cancelled).
pub(crate) struct Permit {
    limiter: Arc<Limiter>,
    ip: IpAddr,
}

impl Limiter {
    pub(crate) fn new(limits: ConnectionLimits) -> Arc<Self> {
        let limits_for_state = limits.clone();
        Arc::new(Limiter {
            limits,
            state: Mutex::new(State {
                total: 0,
                ips: HashMap::new(),
                global_tokens: limits_for_state.global_burst,
                global_refill: Instant::now(),
            }),
        })
    }

    /// A connection from `ip` is asking to be served. `None` means refuse
    /// it -- over a connection cap, or over a rate. Refusals on the
    /// connection caps don't spend rate tokens, so an attacker hammering
    /// a full listener doesn't also drain a legitimate peer sharing its
    /// address of its own allowance.
    ///
    /// `known_peer` says whether `ip` belongs to a validator this node
    /// already knows. Such a connection may use the slots reserved by
    /// [`ConnectionLimits::reserved_for_peers`] and skips the shared
    /// non-peer rate bucket; the absolute connection caps still apply to
    /// it, so a misbehaving validator is still bounded.
    pub(crate) fn admit(self: &Arc<Self>, ip: IpAddr, known_peer: bool) -> Option<Permit> {
        let now = Instant::now();
        let mut state = lock(&self.state);

        if state.total >= self.limits.max_connections {
            return None;
        }
        if !known_peer {
            let general = self.limits.max_connections.saturating_sub(self.limits.reserved_for_peers);
            if state.total >= general {
                return None;
            }
        }
        if state.ips.len() >= MAX_TRACKED_IPS {
            state
                .ips
                .retain(|_, s| s.active > 0 || now.duration_since(s.last_refill) < IDLE_FORGET_AFTER);
        }
        let entry = state.ips.entry(ip).or_insert_with(|| IpState {
            active: 0,
            tokens: self.limits.burst,
            last_refill: now,
        });

        if entry.active >= self.limits.max_connections_per_ip {
            return None;
        }
        let refill = now.duration_since(entry.last_refill).as_secs_f64() * self.limits.requests_per_second;
        entry.tokens = (entry.tokens + refill).min(self.limits.burst);
        entry.last_refill = now;
        if entry.tokens < 1.0 {
            return None;
        }

        if !known_peer {
            // Checked after the per-source bucket so one source can't
            // drain the shared one faster than its own rate allows.
            let refill = now.duration_since(state.global_refill).as_secs_f64() * self.limits.global_requests_per_second;
            state.global_tokens = (state.global_tokens + refill).min(self.limits.global_burst);
            state.global_refill = now;
            if state.global_tokens < 1.0 {
                return None;
            }
            state.global_tokens -= 1.0;
        }

        let entry = state.ips.get_mut(&ip).expect("inserted above");
        entry.tokens -= 1.0;
        entry.active += 1;
        state.total += 1;

        Some(Permit {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = lock(&self.limiter.state);
        state.total = state.total.saturating_sub(1);
        if let Some(entry) = state.ips.get_mut(&self.ip) {
            entry.active = entry.active.saturating_sub(1);
        }
    }
}

/// A poisoned lock here only means some other connection task panicked
/// while holding it; the counters are still usable, and refusing to
/// release slots would turn one bug into a listener that slowly fills up.
fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    fn limits() -> ConnectionLimits {
        ConnectionLimits {
            max_connections: 4,
            max_connections_per_ip: 2,
            requests_per_second: 0.0,
            global_requests_per_second: 0.0,
            global_burst: 1_000.0,
            reserved_for_peers: 0,
            burst: 100.0,
            ..ConnectionLimits::default()
        }
    }

    #[test]
    fn a_source_is_capped_and_gets_its_slots_back_when_connections_finish() {
        let limiter = Limiter::new(limits());
        let first = limiter.admit(ip(1), false).expect("first");
        let _second = limiter.admit(ip(1), false).expect("second");
        assert!(limiter.admit(ip(1), false).is_none(), "third from the same source");
        assert!(limiter.admit(ip(2), false).is_some(), "a different source is unaffected");

        drop(first);
        assert!(limiter.admit(ip(1), false).is_some(), "the slot came back");
    }

    #[test]
    fn the_total_cap_applies_across_sources() {
        let limiter = Limiter::new(limits());
        let held: Vec<_> = (1..=4).map(|n| limiter.admit(ip(n), false).expect("under the cap")).collect();
        assert!(limiter.admit(ip(9), false).is_none(), "fifth connection is over the total cap");
        drop(held);
        assert!(limiter.admit(ip(9), false).is_some());
    }

    #[test]
    fn a_source_is_rate_limited_and_refusals_on_the_caps_do_not_spend_its_tokens() {
        let limiter = Limiter::new(ConnectionLimits {
            max_connections: 100,
            max_connections_per_ip: 1,
            requests_per_second: 0.0,
            global_requests_per_second: 0.0,
            global_burst: 1_000.0,
            reserved_for_peers: 0,
            burst: 3.0,
            ..ConnectionLimits::default()
        });
        // Each call is admitted then finishes; the third exhausts the burst.
        for _ in 0..3 {
            drop(limiter.admit(ip(1), false).expect("within the burst"));
        }
        assert!(limiter.admit(ip(1), false).is_none(), "burst spent, and no refill");

        // Refusals for being at the per-source cap must not cost tokens.
        let other = Limiter::new(ConnectionLimits {
            max_connections: 100,
            max_connections_per_ip: 1,
            requests_per_second: 0.0,
            global_requests_per_second: 0.0,
            global_burst: 1_000.0,
            reserved_for_peers: 0,
            burst: 2.0,
            ..ConnectionLimits::default()
        });
        let held = other.admit(ip(1), false).expect("one token spent");
        for _ in 0..50 {
            assert!(other.admit(ip(1), false).is_none(), "at the per-source cap");
        }
        drop(held);
        assert!(other.admit(ip(1), false).is_some(), "the refusals didn't drain the last token");
    }

    #[test]
    fn a_crowd_cannot_take_the_slots_kept_for_validators() {
        // Every source here stays politely inside its own per-source cap;
        // what makes it an attack is how many of them there are. The
        // reserve is what a validator still finds waiting afterwards.
        let limiter = Limiter::new(ConnectionLimits {
            max_connections: 6,
            max_connections_per_ip: 1,
            reserved_for_peers: 2,
            requests_per_second: 0.0,
            burst: 100.0,
            global_requests_per_second: 0.0,
            global_burst: 100.0,
            ..ConnectionLimits::default()
        });

        let crowd: Vec<_> = (1..=4).map(|n| limiter.admit(ip(n), false).expect("under the general cap")).collect();
        assert!(
            limiter.admit(ip(9), false).is_none(),
            "the general pool is full -- the rest of the listener is not for the crowd"
        );
        // Held, not dropped: a permit releases its slot the moment it
        // goes out of scope, which would hand the reserve straight back.
        let first_validator = limiter.admit(ip(9), true).expect("a known validator still gets in");
        let _second_validator = limiter.admit(ip(10), true).expect("and so does the next one");
        assert!(
            limiter.admit(ip(11), true).is_none(),
            "but the reserve is a reserve, not an exemption from the absolute cap"
        );
        drop(first_validator);

        drop(crowd);
        assert!(limiter.admit(ip(9), false).is_some(), "the crowd's slots come back");
    }

    #[test]
    fn the_shared_rate_bounds_a_crowd_and_validators_are_not_held_behind_it() {
        let limiter = Limiter::new(ConnectionLimits {
            max_connections: 100,
            max_connections_per_ip: 100,
            reserved_for_peers: 0,
            requests_per_second: 0.0,
            burst: 100.0,
            global_requests_per_second: 0.0,
            global_burst: 3.0,
            ..ConnectionLimits::default()
        });

        // Three different sources, each well inside its own allowance,
        // together spend the shared budget.
        for n in 1..=3 {
            assert!(limiter.admit(ip(n), false).is_some(), "source {n} is within every limit");
        }
        assert!(limiter.admit(ip(4), false).is_none(), "the shared rate is spent");
        assert!(
            limiter.admit(ip(5), true).is_some(),
            "a validator is not queued behind a flood it had no part in"
        );
    }

    #[test]
    fn tokens_refill_over_time() {
        let limiter = Limiter::new(ConnectionLimits {
            requests_per_second: 1_000.0,
            burst: 1.0,
            ..ConnectionLimits::default()
        });
        drop(limiter.admit(ip(1), false).expect("the one token"));
        std::thread::sleep(Duration::from_millis(20));
        assert!(limiter.admit(ip(1), false).is_some(), "refilled after 20ms at 1000/s");
    }
}
