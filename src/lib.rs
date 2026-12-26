//! Dependency-free, protocol-agnostic NAT/endpoint types and anti-reflection helpers.
//!
//! Exposes [`CanonicalIp`] and [`CanonicalAddr`] extension traits over `core::net`
//! address types, [`NormalizedPeerEndpoints`] normalization, [`RelayDecision`]
//! anti-reflection classification, and symmetric NAT port-stride prediction.
#![no_std]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// IP-level canonicalization, classification, and anti-reflection checks for
/// `core::net` IP and socket address types.
pub trait CanonicalIp: Copy {
    /// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4 so
    /// dual-stack listeners never split per-IP limits or emit IPv6 literals for IPv4 peers.
    #[must_use]
    fn canonical_ip(self) -> IpAddr;

    /// Extracts an IPv4 address from either plain IPv4 or IPv4-mapped IPv6.
    #[must_use]
    fn ipv4_addr(self) -> Option<Ipv4Addr> {
        match self.canonical_ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }
    }

    /// Returns `true` when this address is a routable non-placeholder client IPv4 address.
    ///
    /// Rejects non-IPv4 addresses, `0.0.0.0`, loopback (`127.0.0.0/8`),
    /// link-local (`169.254.0.0/16`), multicast (`224.0.0.0/4`), and
    /// broadcast (`255.255.255.255`).
    #[must_use]
    fn is_usable_client_ipv4(self) -> bool {
        self.ipv4_addr().is_some_and(|ip| {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_broadcast()
        })
    }

    /// Returns `true` for RFC 1918 private LAN and RFC 6598 CGNAT (`100.64.0.0/10`)
    /// IPv4 ranges.
    #[must_use]
    fn is_private_lan_ipv4(self) -> bool {
        self.ipv4_addr().is_some_and(|ip| {
            let [a, b, ..] = ip.octets();
            let is_cgnat = a == 100 && (b & 0xc0) == 64;
            ip.is_private() || is_cgnat
        })
    }

    /// Returns `true` when this address is an IPv4 (or IPv4-mapped) address that
    /// is not globally routable (unusable client ranges or private/CGNAT ranges).
    #[must_use]
    fn is_non_public_ipv4(self) -> bool {
        self.ipv4_addr()
            .is_some_and(|ip| !ip.is_usable_client_ipv4() || ip.is_private_lan_ipv4())
    }

    /// Returns `true` when `self` and `other` represent the same canonical IP address.
    #[must_use]
    fn same_public_ip(self, other: impl CanonicalIp) -> bool {
        self.canonical_ip() == other.canonical_ip()
    }

    /// Authorizes reflecting a UDP reply (e.g., STUN `RESPONSE-ADDRESS`) only back
    /// to a non-zero port on the sender's own canonical IP.
    #[must_use]
    fn allow_same_ip_reflection(self, target: impl CanonicalAddr) -> bool {
        let target = target.canonical_addr();
        target.port() != 0 && self.same_public_ip(target)
    }
}

impl CanonicalIp for IpAddr {
    fn canonical_ip(self) -> IpAddr {
        self.to_canonical()
    }
}

impl CanonicalIp for Ipv4Addr {
    fn canonical_ip(self) -> IpAddr {
        IpAddr::V4(self)
    }
}

impl CanonicalIp for Ipv6Addr {
    fn canonical_ip(self) -> IpAddr {
        self.to_canonical()
    }
}

impl CanonicalIp for SocketAddr {
    fn canonical_ip(self) -> IpAddr {
        self.ip().canonical_ip()
    }
}

impl CanonicalIp for SocketAddrV4 {
    fn canonical_ip(self) -> IpAddr {
        self.ip().canonical_ip()
    }
}

impl CanonicalIp for SocketAddrV6 {
    fn canonical_ip(self) -> IpAddr {
        self.ip().canonical_ip()
    }
}

/// Endpoint-level canonicalization, NAT detection, and probe-relay authorization
/// for `core::net` socket address types.
pub trait CanonicalAddr: CanonicalIp {
    /// Canonicalizes the IP component of this socket address while preserving its port.
    #[must_use]
    fn canonical_addr(self) -> SocketAddr;

    /// Returns `false` only when a reported local `(ip, port)` matches
    /// `self.canonical_addr()` exactly; otherwise assumes the peer is behind NAT.
    #[must_use]
    fn is_behind_nat(self, reported_locals: &[SocketAddr]) -> bool {
        let obs = self.canonical_addr();
        !reported_locals
            .iter()
            .any(|local| local.canonical_addr() == obs)
    }

    /// Classifies whether a caller's probe-relay request may use its observed
    /// public endpoint, one of its own registered private LAN addresses (same-LAN
    /// only), or must be rejected to block UDP reflection.
    #[must_use]
    fn classify_probe_relay(
        self,
        caller_registered_privates: &[SocketAddrV4],
        requested_addr: Option<IpAddr>,
        requested_port: Option<u16>,
    ) -> RelayDecision {
        match requested_addr {
            Some(addr) if !self.same_public_ip(addr) => {
                if let (Some(req_v4), Some(port)) =
                    (addr.ipv4_addr(), requested_port.filter(|&p| p != 0))
                {
                    let candidate = SocketAddrV4::new(req_v4, port);
                    if req_v4.is_usable_client_ipv4()
                        && req_v4.is_private_lan_ipv4()
                        && caller_registered_privates.contains(&candidate)
                    {
                        return RelayDecision::UseRegisteredPrivateSameLan(candidate);
                    }
                }
                RelayDecision::RejectUnowned
            }
            _ => RelayDecision::UseObservedPublic,
        }
    }
}

impl CanonicalAddr for SocketAddr {
    fn canonical_addr(self) -> SocketAddr {
        SocketAddr::new(self.canonical_ip(), self.port())
    }
}

impl CanonicalAddr for SocketAddrV4 {
    fn canonical_addr(self) -> SocketAddr {
        SocketAddr::V4(self)
    }
}

impl CanonicalAddr for SocketAddrV6 {
    fn canonical_addr(self) -> SocketAddr {
        SocketAddr::new(self.canonical_ip(), self.port())
    }
}

/// Normalized external and internal P2P endpoints for a connected peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalizedPeerEndpoints {
    pub external: SocketAddr,
    pub internal: SocketAddr,
}

fn is_valid_endpoint_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast()
}

impl NormalizedPeerEndpoints {
    /// Normalizes client-reported external and internal P2P endpoints using the
    /// server-observed peer IP as a safety net whenever STUN/UPnP failed or
    /// reported a non-public/loopback address for an internet or LAN peer.
    #[must_use]
    pub fn normalize(
        observed_ip: impl CanonicalIp,
        reported_ext_ip: Option<Ipv4Addr>,
        reported_ext_port: Option<u16>,
        reported_int_ip: Option<Ipv4Addr>,
        reported_int_port: Option<u16>,
        default_port: u16,
    ) -> Self {
        let canonical_obs = observed_ip.canonical_ip();
        let observed_v4 = canonical_obs
            .ipv4_addr()
            .filter(|&ip| is_valid_endpoint_ipv4(ip));
        let peer_is_public = observed_v4.is_some_and(|ip| !ip.is_non_public_ipv4());
        let parsed_ex = reported_ext_ip.filter(|&ip| is_valid_endpoint_ipv4(ip));

        let ex_ip = match (parsed_ex, observed_v4) {
            (Some(ex), Some(obs)) if peer_is_public && ex.is_non_public_ipv4() => IpAddr::V4(obs),
            (Some(ex), Some(obs)) if ex.is_loopback() && !obs.is_loopback() => IpAddr::V4(obs),
            (Some(ex), _) => IpAddr::V4(ex),
            (None, Some(obs)) => IpAddr::V4(obs),
            (None, None) => canonical_obs,
        };

        let parsed_in_port = reported_int_port.filter(|&p| p != 0);
        let ex_port = reported_ext_port
            .filter(|&p| p != 0)
            .or(parsed_in_port)
            .unwrap_or(default_port);

        let parsed_in = reported_int_ip.filter(|&ip| is_valid_endpoint_ipv4(ip));
        let in_ip = match parsed_in {
            Some(in_v4) if in_v4.is_loopback() && ex_ip != IpAddr::V4(in_v4) => ex_ip,
            Some(in_v4) => IpAddr::V4(in_v4),
            None => ex_ip,
        };

        let in_port = parsed_in_port.unwrap_or(ex_port);

        Self {
            external: SocketAddr::new(ex_ip, ex_port),
            internal: SocketAddr::new(in_ip, in_port),
        }
    }
}

/// Authorization decision for relaying a caller's probe endpoint to other peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayDecision {
    /// Caller omitted an address or requested its own observed public IP: relay
    /// the server-observed public endpoint to any target peer.
    UseObservedPublic,
    /// Caller requested one of its own registered private LAN endpoints: relay
    /// only to target peers sharing the caller's canonical public IP.
    UseRegisteredPrivateSameLan(SocketAddrV4),
    /// Caller requested an unowned or foreign endpoint: drop to prevent UDP
    /// probe reflection.
    RejectUnowned,
}

/// Predicts the next external port and stride `(predicted_port, delta)` for an
/// incremental symmetric NAT (`|delta| in 1..=4`) from three ordered probe
/// mappings `p1`, `p2`, `p3`.
///
/// Supports global sequential allocators (when `game_port` satisfies
/// `p1 - game_port == delta`), per-socket sequential allocators (when
/// `game_port` is present on an independent sequence), and the `mixed` scheme
/// (`d23 == 1` with `local_port == Some(p1)` when no separate `game_port` is in
/// use). Returns `None` for cone NATs (`delta == 0`), strides outside `1..=4`,
/// non-incremental allocators, or out-of-range ports (`0` or `> 65535`).
#[must_use]
pub fn predict_incremental_port(
    p1: u16,
    p2: u16,
    p3: u16,
    game_port: Option<u16>,
    local_port: Option<u16>,
) -> Option<(u16, i32)> {
    let p1_i = i32::from(p1);
    let p2_i = i32::from(p2);
    let p3_i = i32::from(p3);
    let d12 = p2_i - p1_i;
    let d23 = p3_i - p2_i;
    if d23 == 0 || d23.abs() > 4 {
        return None;
    }
    let predicted = if d12 == d23 {
        if let Some(gp) = game_port {
            let p0 = i32::from(gp);
            if p1_i - p0 == d23 {
                p3_i + d23
            } else {
                p0 + d23
            }
        } else {
            p3_i + d23
        }
    } else if d23 == 1 && game_port.is_none() && local_port == Some(p1) {
        p3_i + 1
    } else {
        return None;
    };
    let port = u16::try_from(predicted).ok().filter(|&p| p != 0)?;
    Some((port, d23))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalization_and_ipv4_extraction() {
        let v4 = Ipv4Addr::new(203, 0, 113, 42);
        let mapped_v6 = v4.to_ipv6_mapped();
        let mapped = IpAddr::V6(mapped_v6);
        let sock_v4 = SocketAddrV4::new(v4, 41_001);
        let sock_v6 = SocketAddrV6::new(mapped_v6, 41_001, 0, 0);
        let sock_mapped = SocketAddr::new(mapped, 41_001);
        let sock_plain = SocketAddr::V4(sock_v4);

        assert_eq!(v4.canonical_ip(), IpAddr::V4(v4));
        assert_eq!(mapped_v6.canonical_ip(), IpAddr::V4(v4));
        assert_eq!(mapped.canonical_ip(), IpAddr::V4(v4));
        assert_eq!(sock_v4.canonical_ip(), IpAddr::V4(v4));
        assert_eq!(sock_v6.canonical_ip(), IpAddr::V4(v4));
        assert_eq!(sock_mapped.canonical_ip(), IpAddr::V4(v4));

        assert_eq!(v4.ipv4_addr(), Some(v4));
        assert_eq!(mapped_v6.ipv4_addr(), Some(v4));
        assert_eq!(mapped.ipv4_addr(), Some(v4));
        assert_eq!(IpAddr::V4(v4).ipv4_addr(), Some(v4));
        assert_eq!(sock_mapped.ipv4_addr(), Some(v4));
        assert_eq!(Ipv6Addr::LOCALHOST.ipv4_addr(), None);
        assert_eq!(IpAddr::V6(Ipv6Addr::LOCALHOST).ipv4_addr(), None);

        assert_eq!(sock_mapped.canonical_addr(), sock_plain);
        assert_eq!(sock_v6.canonical_addr(), sock_plain);
        assert_eq!(sock_v4.canonical_addr(), sock_plain);

        assert!(mapped.same_public_ip(v4));
        assert!(sock_mapped.same_public_ip(sock_v4));
        assert!(!v4.same_public_ip(Ipv4Addr::new(198, 51, 100, 1)));
    }

    #[test]
    fn ipv4_classification_ranges() {
        // Unusable client IPv4 ranges
        assert!(!Ipv4Addr::UNSPECIFIED.is_usable_client_ipv4());
        assert!(!Ipv4Addr::LOCALHOST.is_usable_client_ipv4());
        assert!(!Ipv4Addr::new(127, 0, 1, 1).is_usable_client_ipv4());
        assert!(!Ipv4Addr::new(169, 254, 10, 20).is_usable_client_ipv4());
        assert!(!Ipv4Addr::new(224, 0, 0, 1).is_usable_client_ipv4());
        assert!(!Ipv4Addr::BROADCAST.is_usable_client_ipv4());

        // Private LAN (RFC 1918) + CGNAT (RFC 6598 100.64.0.0/10)
        for lan in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 254),
            Ipv4Addr::new(192, 168, 1, 50),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 127, 255, 254),
        ] {
            assert!(lan.is_usable_client_ipv4(), "{lan} should be usable");
            assert!(lan.is_private_lan_ipv4(), "{lan} should be private/CGNAT");
            assert!(lan.is_non_public_ipv4(), "{lan} should be non-public");
            // IPv4-mapped IPv6 and SocketAddr classify identically.
            let mapped_sock = SocketAddr::new(IpAddr::V6(lan.to_ipv6_mapped()), 9000);
            assert!(mapped_sock.is_usable_client_ipv4());
            assert!(mapped_sock.is_private_lan_ipv4());
            assert!(mapped_sock.is_non_public_ipv4());
        }

        // Boundaries just outside CGNAT (100.63.255.255 and 100.128.0.0) & public IPs
        for public in [
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 128, 0, 0),
            Ipv4Addr::new(203, 0, 113, 10),
            Ipv4Addr::new(8, 8, 8, 8),
        ] {
            assert!(public.is_usable_client_ipv4());
            assert!(!public.is_private_lan_ipv4());
            assert!(!public.is_non_public_ipv4());
        }

        // Link-local and loopback are non-public
        assert!(Ipv4Addr::new(169, 254, 1, 1).is_non_public_ipv4());
        assert!(Ipv4Addr::LOCALHOST.is_non_public_ipv4());

        // Pure (non-IPv4-mapped) IPv6 returns false for all IPv4 predicates.
        for v6 in [Ipv6Addr::LOCALHOST, "2001:db8::1".parse().unwrap()] {
            assert!(!v6.is_usable_client_ipv4());
            assert!(!v6.is_private_lan_ipv4());
            assert!(!v6.is_non_public_ipv4());
        }
    }

    #[test]
    fn behind_nat_detection() {
        let pub_addr: SocketAddr = "203.0.113.5:41001".parse().unwrap();
        let mapped_pub = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(203, 0, 113, 5).to_ipv6_mapped()),
            41_001,
        );
        assert!(pub_addr.is_behind_nat(&[]));
        assert!(pub_addr.is_behind_nat(&["192.168.1.10:9103".parse().unwrap()]));
        // Same IP but different port still indicates port-translating NAT.
        assert!(pub_addr.is_behind_nat(&["203.0.113.5:9103".parse().unwrap()]));
        // Exact canonical (ip, port) match means directly reachable (not behind NAT).
        assert!(!pub_addr.is_behind_nat(&[pub_addr]));
        assert!(!mapped_pub.is_behind_nat(&[pub_addr]));
    }

    #[test]
    fn endpoint_normalization_handles_nat_cgnat_loopback_and_ipv4_mapped() {
        let pub_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));

        // Valid public external + LAN internal preserved.
        let ok = NormalizedPeerEndpoints::normalize(
            pub_peer,
            Some(Ipv4Addr::new(203, 0, 113, 10)),
            Some(5730),
            Some(Ipv4Addr::new(192, 168, 1, 50)),
            Some(5730),
            5730,
        );
        assert_eq!(ok.external, "203.0.113.10:5730".parse().unwrap());
        assert_eq!(ok.internal, "192.168.1.50:5730".parse().unwrap());

        // Public peer reporting private LAN or CGNAT external IP -> override external, keep internal.
        let stun_failed = NormalizedPeerEndpoints::normalize(
            SocketAddr::new(pub_peer, 41_000),
            Some(Ipv4Addr::new(100, 64, 1, 2)),
            Some(0),
            Some(Ipv4Addr::new(192, 168, 0, 5)),
            Some(5732),
            5730,
        );
        assert_eq!(stun_failed.external, "203.0.113.10:5732".parse().unwrap());
        assert_eq!(stun_failed.internal, "192.168.0.5:5732".parse().unwrap());

        // Unspecified/broadcast reported IPs & port 0 -> fall back cleanly.
        let fallback = NormalizedPeerEndpoints::normalize(
            pub_peer,
            Some(Ipv4Addr::UNSPECIFIED),
            Some(0),
            Some(Ipv4Addr::BROADCAST),
            Some(0),
            5730,
        );
        assert_eq!(fallback.external, "203.0.113.10:5730".parse().unwrap());
        assert_eq!(fallback.internal, "203.0.113.10:5730".parse().unwrap());

        // IPv4-mapped IPv6 public peer reporting private IP.
        let mapped_pub = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 20).to_ipv6_mapped());
        let mapped_res = NormalizedPeerEndpoints::normalize(
            mapped_pub,
            Some(Ipv4Addr::new(10, 0, 0, 5)),
            Some(5731),
            Some(Ipv4Addr::new(10, 0, 0, 5)),
            Some(5731),
            5730,
        );
        assert_eq!(mapped_res.external, "203.0.113.20:5731".parse().unwrap());
        assert_eq!(mapped_res.internal, "10.0.0.5:5731".parse().unwrap());

        // LAN peer reporting loopback -> overridden to LAN IP.
        let lan_peer = Ipv4Addr::new(192, 168, 1, 50);
        let lan_res = NormalizedPeerEndpoints::normalize(
            lan_peer,
            Some(Ipv4Addr::LOCALHOST),
            Some(5730),
            Some(Ipv4Addr::LOCALHOST),
            Some(5730),
            5730,
        );
        assert_eq!(lan_res.external, "192.168.1.50:5730".parse().unwrap());
        assert_eq!(lan_res.internal, "192.168.1.50:5730".parse().unwrap());
    }

    #[test]
    fn reflection_guard_and_probe_relay_classification() {
        let sender = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
        let mapped_sender = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 5).to_ipv6_mapped());
        let same_target_v4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 5730);
        assert!(sender.allow_same_ip_reflection(SocketAddr::V4(same_target_v4)));
        assert!(mapped_sender.allow_same_ip_reflection(same_target_v4));
        assert!(
            !sender.allow_same_ip_reflection(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), 0))
        );
        assert!(
            !sender
                .allow_same_ip_reflection(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 5730))
        );

        let obs: SocketAddr = "203.0.113.5:41001".parse().unwrap();
        let priv_lan: SocketAddrV4 = "192.168.1.10:9103".parse().unwrap();
        let privates = [priv_lan];

        // Omitted address or own observed public IP -> UseObservedPublic
        assert_eq!(
            obs.classify_probe_relay(&privates, None, None),
            RelayDecision::UseObservedPublic
        );
        assert_eq!(
            obs.classify_probe_relay(&privates, Some(mapped_sender), Some(9999)),
            RelayDecision::UseObservedPublic
        );

        // Registered private LAN address (plain IPv4 and IPv4-mapped IPv6) -> UseRegisteredPrivateSameLan
        assert_eq!(
            obs.classify_probe_relay(
                &privates,
                Some(IpAddr::V4(*priv_lan.ip())),
                Some(priv_lan.port())
            ),
            RelayDecision::UseRegisteredPrivateSameLan(priv_lan)
        );
        assert_eq!(
            obs.classify_probe_relay(
                &privates,
                Some(IpAddr::V6(priv_lan.ip().to_ipv6_mapped())),
                Some(priv_lan.port())
            ),
            RelayDecision::UseRegisteredPrivateSameLan(priv_lan)
        );

        // Foreign public IP, unregistered private IP, or port 0 -> RejectUnowned
        assert_eq!(
            obs.classify_probe_relay(
                &privates,
                Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
                Some(53)
            ),
            RelayDecision::RejectUnowned
        );
        assert_eq!(
            obs.classify_probe_relay(
                &privates,
                Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99))),
                Some(9103)
            ),
            RelayDecision::RejectUnowned
        );
        assert_eq!(
            obs.classify_probe_relay(&privates, Some(IpAddr::V4(*priv_lan.ip())), Some(0)),
            RelayDecision::RejectUnowned
        );
    }

    #[test]
    fn symmetric_nat_stride_prediction() {
        // Cone NAT (delta == 0) and excessive stride (> 4) return None.
        assert_eq!(
            predict_incremental_port(40000, 40000, 40000, None, None),
            None
        );
        assert_eq!(
            predict_incremental_port(40000, 40005, 40010, None, None),
            None
        );

        // Simple positive and negative strides.
        assert_eq!(
            predict_incremental_port(40000, 40001, 40002, None, None),
            Some((40003, 1))
        );
        assert_eq!(
            predict_incremental_port(40010, 40008, 40006, None, None),
            Some((40004, -2))
        );

        // Global sequential allocator across gameSock + negotiateSock.
        assert_eq!(
            predict_incremental_port(40002, 40004, 40006, Some(40000), None),
            Some((40008, 2))
        );

        // Per-socket sequential allocator (gameSock on separate port sequence).
        assert_eq!(
            predict_incremental_port(40000, 40002, 40004, Some(50000), None),
            Some((50002, 2))
        );

        // Mixed scheme: first mapping preserves local port, subsequent increment by +1.
        assert_eq!(
            predict_incremental_port(3658, 41000, 41001, None, Some(3658)),
            Some((41002, 1))
        );
        // Mixed scheme disabled if local port mismatches or game_port is set.
        assert_eq!(
            predict_incremental_port(3658, 41000, 41001, None, Some(9999)),
            None
        );
        assert_eq!(
            predict_incremental_port(3658, 41000, 41001, Some(3658), Some(3658)),
            None
        );

        // Out-of-range port bounds (0 and > 65535).
        assert_eq!(
            predict_incremental_port(65533, 65534, 65535, None, None),
            None
        );
        assert_eq!(predict_incremental_port(3, 2, 1, None, None), None);
    }
}
