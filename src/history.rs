//! Bounded, time-expiring NAT history trackers.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::{CanonicalIp, PrivatePairKey};

/// Key type with default TTL and capacity bounds for [`TtlHistory`].
pub trait HistoryKey: Copy + Eq + Hash {
    /// Default entry TTL used by [`TtlHistory::new`] and [`Default`].
    const DEFAULT_TTL: Duration;
    /// Default maximum number of retained entries.
    const DEFAULT_MAX_ENTRIES: usize = 2_048;
}

impl HistoryKey for PrivatePairKey {
    const DEFAULT_TTL: Duration = Duration::from_secs(120);
}

/// Canonical `(public_ip, primary_port)` key for [`GlobalPortHistory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GlobalPortKey {
    pub public_ip: IpAddr,
    pub port: u16,
}

impl GlobalPortKey {
    /// Builds a canonical key from any [`CanonicalIp`] and primary port.
    #[must_use]
    pub fn new(ip: impl CanonicalIp, port: u16) -> Self {
        Self {
            public_ip: ip.canonical_ip(),
            port,
        }
    }
}

impl<A: CanonicalIp> From<(A, u16)> for GlobalPortKey {
    fn from((ip, port): (A, u16)) -> Self {
        Self::new(ip, port)
    }
}

impl HistoryKey for GlobalPortKey {
    const DEFAULT_TTL: Duration = Duration::from_secs(600);
}

/// Bounded, time-expiring key tracker backed by a capacity-capped TTL map.
#[derive(Debug, Clone)]
pub struct TtlHistory<K> {
    entries: HashMap<K, Instant>,
    ttl: Duration,
    max_entries: usize,
}

impl<K: HistoryKey> Default for TtlHistory<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: HistoryKey> TtlHistory<K> {
    /// Default entry TTL for this history tracker.
    pub const DEFAULT_TTL: Duration = K::DEFAULT_TTL;

    /// Default maximum number of retained entries for this history tracker.
    pub const DEFAULT_MAX_ENTRIES: usize = K::DEFAULT_MAX_ENTRIES;

    /// Creates a history tracker with [`Self::DEFAULT_TTL`] and
    /// [`Self::DEFAULT_MAX_ENTRIES`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(Self::DEFAULT_TTL, Self::DEFAULT_MAX_ENTRIES)
    }
}

impl<K: Copy + Eq + Hash> TtlHistory<K> {
    /// Creates a history tracker with explicit TTL and capacity bounds.
    ///
    /// A `max_entries` of `0` disables retention.
    #[must_use]
    pub fn with_limits(ttl: Duration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            max_entries,
        }
    }

    /// Records `key` at `now`, sweeping expired entries and evicting the oldest
    /// entry if at capacity.
    pub fn record(&mut self, key: impl Into<K>, now: Instant) {
        if self.max_entries == 0 {
            return;
        }
        let key = key.into();
        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&key) {
            self.sweep(now);
            if self.entries.len() >= self.max_entries
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, seen)| **seen)
                    .map(|(&k, _)| k)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, now);
    }

    /// Returns `true` if `key` was recorded within the configured TTL as of `now`.
    #[must_use]
    pub fn has_recent(&self, key: impl Into<K>, now: Instant) -> bool {
        self.entries
            .get(&key.into())
            .is_some_and(|&seen| now.saturating_duration_since(seen) <= self.ttl)
    }

    /// Removes `key` from the tracker.
    pub fn clear(&mut self, key: impl Into<K>) {
        self.entries.remove(&key.into());
    }

    /// Drops all entries older than the configured TTL.
    pub fn sweep(&mut self, now: Instant) {
        self.entries
            .retain(|_, &mut seen| now.saturating_duration_since(seen) <= self.ttl);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Bounded TTL tracker recording same-public-IP private-address pairs whose
/// direct LAN punch recently failed (for example, two separate households
/// behind an ISP CGNAT sharing an RFC 1918 subnet), steering retries to public
/// hairpinning.
pub type FailedPrivateHistory = TtlHistory<PrivatePairKey>;

/// Bounded TTL tracker remembering `(canonical_public_ip, primary_port)` pairs
/// previously observed on a global-sequential symmetric NAT, so subsequent
/// negotiations reusing a persistent game socket predict `p3 + delta` instead
/// of a stale `game_port + delta`.
pub type GlobalPortHistory = TtlHistory<GlobalPortKey>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn failed_private_history_respects_ttl_clear_and_capacity() {
        let mut hist = FailedPrivateHistory::with_limits(Duration::from_secs(60), 2);
        let pub_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let k1 = PrivatePairKey::new(
            pub_ip,
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 3658),
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 11), 3658),
        );
        let k2 = PrivatePairKey::new(
            pub_ip,
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 12), 3658),
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 13), 3658),
        );
        let k3 = PrivatePairKey::new(
            pub_ip,
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 14), 3658),
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 15), 3658),
        );
        let t0 = Instant::now();
        hist.record(k1, t0);
        hist.record(k2, t0 + Duration::from_secs(1));
        assert!(hist.has_recent(k1, t0 + Duration::from_secs(30)));
        assert_eq!(hist.len(), 2);

        // Capacity eviction drops oldest entry (k1).
        hist.record(k3, t0 + Duration::from_secs(2));
        assert_eq!(hist.len(), 2);
        assert!(!hist.has_recent(k1, t0 + Duration::from_secs(3)));
        assert!(hist.has_recent(k2, t0 + Duration::from_secs(3)));
        assert!(hist.has_recent(k3, t0 + Duration::from_secs(3)));

        // Explicit clear removes entry.
        hist.clear(k2);
        assert!(!hist.has_recent(k2, t0 + Duration::from_secs(3)));

        // TTL expiry hides and sweeps entry.
        assert!(!hist.has_recent(k3, t0 + Duration::from_secs(63)));
        hist.sweep(t0 + Duration::from_secs(63));
        assert!(hist.is_empty());
    }

    #[test]
    fn global_port_history_canonicalizes_ipv4_mapped_and_expires() {
        let mut hist = GlobalPortHistory::with_limits(Duration::from_secs(30), 2);
        let v4 = Ipv4Addr::new(203, 0, 113, 88);
        let mapped = IpAddr::V6(v4.to_ipv6_mapped());
        let t0 = Instant::now();
        hist.record((mapped, 50001), t0);
        assert!(hist.has_recent((v4, 50001), t0 + Duration::from_secs(10)));
        assert!(!hist.has_recent((v4, 50002), t0 + Duration::from_secs(10)));
        assert!(!hist.has_recent((v4, 50001), t0 + Duration::from_secs(31)));
        hist.sweep(t0 + Duration::from_secs(31));
        assert!(hist.is_empty());
    }
}
