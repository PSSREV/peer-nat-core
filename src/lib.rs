//! Dependency-free, protocol-agnostic NAT/endpoint types, symmetric port
//! prediction, CGNAT endpoint selection, reachability routing, bounded NAT
//! history trackers, and anti-reflection helpers.

pub mod history;

pub use history::{FailedPrivateHistory, GlobalPortHistory, GlobalPortKey, HistoryKey, TtlHistory};

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// Coarse private IPv4 address family (RFC 1918, RFC 6598 CGNAT, or RFC 3927
/// link-local).
///
/// Peers behind one home router typically occupy the same private range (for
/// example `192.168/16`), whereas separate households behind an ISP CGNAT
/// often use disjoint private ranges (`192.168/16` vs. `10/8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrivateNetworkFamily {
    /// `10.0.0.0/8` (RFC 1918)
    Rfc1918Ten,
    /// `172.16.0.0/12` (RFC 1918)
    Rfc1918OneSeventyTwo,
    /// `192.168.0.0/16` (RFC 1918)
    Rfc1918OneNinetyTwo,
    /// `100.64.0.0/10` (RFC 6598 CGNAT)
    Cgnat,
    /// `169.254.0.0/16` (RFC 3927 link-local)
    LinkLocal,
}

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

    /// Returns the coarse private IPv4 network family for RFC 1918, RFC 6598
    /// CGNAT, or RFC 3927 link-local addresses; `None` for public, loopback,
    /// unspecified, multicast, broadcast, or pure IPv6 addresses.
    #[must_use]
    fn private_network_family(self) -> Option<PrivateNetworkFamily> {
        let [a, b, ..] = self.ipv4_addr()?.octets();
        match (a, b) {
            (10, _) => Some(PrivateNetworkFamily::Rfc1918Ten),
            (172, 16..=31) => Some(PrivateNetworkFamily::Rfc1918OneSeventyTwo),
            (192, 168) => Some(PrivateNetworkFamily::Rfc1918OneNinetyTwo),
            (100, 64..=127) => Some(PrivateNetworkFamily::Cgnat),
            (169, 254) => Some(PrivateNetworkFamily::LinkLocal),
            _ => None,
        }
    }

    /// Returns `true` for RFC 1918 private LAN and RFC 6598 CGNAT (`100.64.0.0/10`)
    /// IPv4 ranges.
    #[must_use]
    fn is_private_lan_ipv4(self) -> bool {
        self.private_network_family()
            .is_some_and(|family| family != PrivateNetworkFamily::LinkLocal)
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

/// Endpoint-level canonicalization, NAT detection, rebound-host validation, and
/// probe-relay authorization for `core::net` socket address types.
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
                    if req_v4.is_private_lan_ipv4()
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

    /// Returns `true` when an incoming packet from a different UDP source port
    /// on the same canonical public IP carries the exact same usable LAN IPv4
    /// (`local_ip`) and matching non-zero `local_port` (when both specify one)
    /// as the held session at `self`, proving a legitimate NAT source-port
    /// rebind rather than a sibling host behind the same NAT.
    #[must_use]
    fn matches_rebound_host(
        self,
        held_local_ip: Option<Ipv4Addr>,
        held_local_port: Option<u16>,
        incoming_source: impl CanonicalAddr,
        incoming_local_ip: Ipv4Addr,
        incoming_local_port: Option<u16>,
    ) -> bool {
        incoming_local_ip.is_usable_client_ipv4()
            && self.same_public_ip(incoming_source)
            && self.canonical_addr() != incoming_source.canonical_addr()
            && held_local_ip == Some(incoming_local_ip)
            && match (
                held_local_port.filter(|&p| p != 0),
                incoming_local_port.filter(|&p| p != 0),
            ) {
                (Some(held), Some(incoming)) => held == incoming,
                _ => true,
            }
    }
}

macro_rules! impl_canonical_socket {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl CanonicalIp for $ty {
                fn canonical_ip(self) -> IpAddr {
                    self.ip().canonical_ip()
                }
            }

            impl CanonicalAddr for $ty {
                fn canonical_addr(self) -> SocketAddr {
                    SocketAddr::new(self.canonical_ip(), self.port())
                }
            }
        )+
    };
}

impl_canonical_socket!(SocketAddr, SocketAddrV4, SocketAddrV6);

/// Extension trait for disambiguating colliding advertised ports across hosts
/// sharing the same canonical public IP.
pub trait DisambiguatePorts: Sized {
    /// Disambiguates listed host ports when two or more hosts behind the same
    /// NAT or CGNAT advertise the exact same `(public_ip, advertised_port)`
    /// while arriving from distinct non-zero observed UDP source ports.
    ///
    /// Each input tuple is `(public_ip, advertised_port, observed_source_port)`.
    /// Returns one resolved `Option<u16>` per input in the same order:
    /// - Single hosts per public IP and non-colliding pairs keep
    ///   `advertised_port` unchanged.
    /// - Colliding entries with at least two distinct non-zero
    ///   `observed_source_port` values receive `Some(observed_source_port)`
    ///   (entries with `0` keep `advertised_port`).
    fn disambiguate_colliding_ports(self) -> impl ExactSizeIterator<Item = Option<u16>>;
}

impl<I, A> DisambiguatePorts for I
where
    I: IntoIterator<Item = (A, Option<u16>, u16)>,
    A: CanonicalIp,
{
    fn disambiguate_colliding_ports(self) -> impl ExactSizeIterator<Item = Option<u16>> {
        let items: Vec<_> = self
            .into_iter()
            .map(|(ip, adv, src)| (ip.canonical_ip(), adv, src))
            .collect();
        // `Some(port)` = one distinct non-zero source seen; `None` = 2+ distinct sources (collision).
        let mut seen: HashMap<(IpAddr, Option<u16>), Option<u16>> = HashMap::new();
        for &(ip, adv, src) in &items {
            if src != 0 {
                seen.entry((ip, adv))
                    .and_modify(|first| {
                        if *first != Some(src) {
                            *first = None;
                        }
                    })
                    .or_insert(Some(src));
            }
        }
        items.into_iter().map(move |(ip, adv, src)| {
            (src != 0 && seen.get(&(ip, adv)) == Some(&None))
                .then_some(src)
                .or(adv)
        })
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
            (Some(ex), Some(obs))
                if (peer_is_public && ex.is_non_public_ipv4())
                    || (ex.is_loopback() && !obs.is_loopback()) =>
            {
                IpAddr::V4(obs)
            }
            (Some(ip), _) | (None, Some(ip)) => IpAddr::V4(ip),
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

/// Result of incremental symmetric NAT port prediction from [`PredictPort`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortPrediction {
    /// Predicted external port for the peer's next outbound flow.
    pub port: u16,
    /// Observed port stride (`|delta| in 1..=4`).
    pub delta: i32,
    /// `true` when the mappings demonstrate a global sequential port allocator
    /// shared across `game_mapping` and probe sockets, so subsequent sessions
    /// reusing a persistent game port should set `known_global_game_port = true`.
    pub global_allocator: bool,
}

/// One observed UDP probe mapping: which server endpoint received the probe
/// and which public peer socket address it arrived from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeObservation {
    pub server: SocketAddr,
    pub observed: SocketAddr,
}

/// Predicted next public [`SocketAddr`] for a peer behind an incremental
/// symmetric NAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointPortPrediction {
    pub address: SocketAddr,
    pub delta: i32,
    pub global_allocator: bool,
}

/// Incremental symmetric NAT port prediction (`|delta| in 1..=4`) from three
/// ordered probe mappings.
pub trait PredictPort: Sized {
    /// Optional primary/game socket mapping type (`u16` for raw ports,
    /// `SocketAddr` for observed probe endpoints).
    type GameMapping;
    /// Prediction output type (`PortPrediction` for raw ports,
    /// `EndpointPortPrediction` for observed probe endpoints).
    type Output;

    /// Predicts the next external mapping from three ordered probe samples.
    ///
    /// Supports:
    /// - global sequential allocators (including pre-probe / reordered bursts
    ///   where `game_mapping` landed before `p1`, between `p1` and `p2`,
    ///   between `p2` and `p3`, or after `p3`)
    /// - persistent host game-socket reuse across sessions when
    ///   `known_global_game_port` is `true`
    /// - per-socket sequential allocators
    /// - the `mixed` port-preserving + `+1` scheme
    ///
    /// Returns `None` for cone NATs (`delta == 0`), strides outside `1..=4`,
    /// non-incremental allocators, invalid probe sets, or out-of-range ports
    /// (`0` or `> 65535`).
    #[must_use]
    fn predict_port(
        self,
        game_mapping: Option<Self::GameMapping>,
        local_port: Option<u16>,
        known_global_game_port: bool,
    ) -> Option<Self::Output>;
}

impl PredictPort for [u16; 3] {
    type GameMapping = u16;
    type Output = PortPrediction;

    fn predict_port(
        self,
        game_mapping: Option<u16>,
        local_port: Option<u16>,
        known_global_game_port: bool,
    ) -> Option<PortPrediction> {
        let [p1, p2, p3] = self.map(i32::from);
        let (d12, d23) = (p2 - p1, p3 - p2);
        let p0 = game_mapping.map(i32::from);
        let local = local_port.filter(|&p| p != 0).map(i32::from);
        let valid_step = |d: i32| (1..=4).contains(&d.abs());

        let global_4 = p0.and_then(|p0| {
            [
                [p0, p1, p2, p3],
                [p1, p0, p2, p3],
                [p1, p2, p0, p3],
                [p1, p2, p3, p0],
            ]
            .into_iter()
            .find_map(|[a, b, c, d]| {
                let step = b - a;
                (valid_step(step) && c - b == step && d - c == step).then_some((
                    d + step,
                    step,
                    true,
                ))
            })
        });

        let (predicted, delta, global_allocator) = if let Some(pred) = global_4 {
            pred
        } else if valid_step(d23) && d12 == d23 {
            match p0 {
                Some(p0) if !known_global_game_port => (p0 + d23, d23, false),
                _ => (p3 + d23, d23, true),
            }
        } else if d23 == 1 && local.is_some_and(|l| l == p1 || p0 == Some(l)) {
            (p3 + 1, 1, false)
        } else {
            return None;
        };

        let port = u16::try_from(predicted).ok().filter(|&p| p != 0)?;
        Some(PortPrediction {
            port,
            delta,
            global_allocator,
        })
    }
}

impl PredictPort for [ProbeObservation; 3] {
    type GameMapping = SocketAddr;
    type Output = EndpointPortPrediction;

    fn predict_port(
        self,
        game_mapping: Option<SocketAddr>,
        local_port: Option<u16>,
        known_global_game_port: bool,
    ) -> Option<EndpointPortPrediction> {
        let [o1, o2, o3] = self;
        let [s1, s2, s3] = self.map(|o| o.server.canonical_addr());
        if s1 == s2 || s2 == s3 || s1 == s3 {
            return None;
        }
        let ip1 = o1.observed.canonical_ip();
        if !ip1.same_public_ip(o2.observed) || !ip1.same_public_ip(o3.observed) {
            return None;
        }
        let game_port = game_mapping
            .filter(|mapping| ip1.same_public_ip(*mapping))
            .map(|mapping| mapping.port());
        let pred = self.map(|o| o.observed.port()).predict_port(
            game_port,
            local_port,
            known_global_game_port,
        )?;
        Some(EndpointPortPrediction {
            address: SocketAddr::new(ip1, pred.port),
            delta: pred.delta,
            global_allocator: pred.global_allocator,
        })
    }
}

/// Order-independent key identifying two peers' private LAN endpoints behind a
/// shared canonical public IP (used to track failed CGNAT private introductions).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PrivatePairKey {
    pub public_ip: IpAddr,
    pub local_low: SocketAddrV4,
    pub local_high: SocketAddrV4,
}

impl PrivatePairKey {
    /// Builds a canonical order-independent key for two private endpoints under
    /// `public_ip`.
    #[must_use]
    pub fn new(public_ip: impl CanonicalIp, a: SocketAddrV4, b: SocketAddrV4) -> Self {
        Self {
            public_ip: public_ip.canonical_ip(),
            local_low: a.min(b),
            local_high: a.max(b),
        }
    }

    /// Builds a key from optional usable private endpoints, falling back to
    /// `(partner_local, partner_local)` when only `partner_local` is usable.
    #[must_use]
    pub fn from_optional(
        public_ip: impl CanonicalIp,
        target_local: Option<SocketAddrV4>,
        partner_local: Option<SocketAddrV4>,
    ) -> Option<Self> {
        let partner = usable_local_v4(partner_local)?;
        let other = usable_local_v4(target_local).unwrap_or(partner);
        Some(Self::new(public_ip, other, partner))
    }
}

fn usable_local_v4(addr: Option<SocketAddrV4>) -> Option<SocketAddrV4> {
    addr.filter(|a| a.port() != 0 && a.ip().is_usable_client_ipv4())
}

/// Selected connect address for a peer to punch toward its partner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerConnectAddress {
    /// Punch the partner's public mapping (or predicted symmetric NAT mapping).
    Public(SocketAddr),
    /// Punch the partner's private LAN address directly (same-NAT path).
    Private(SocketAddrV4),
}

/// Classification explaining why [`PeerConnectDecision::select`] chose its
/// public or private endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerConnectReason {
    DifferentPublicAddresses,
    SameNatPrivate,
    SamePublicNoUsableLocal,
    SamePublicIdenticalLocalEndpoints,
    SamePublicIncompatiblePrivateRanges,
    SamePublicRecentPrivateFailure,
}

/// Endpoint selection result returned by [`PeerConnectDecision::select`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerConnectDecision {
    pub address: PeerConnectAddress,
    pub reason: PeerConnectReason,
    /// `Some` when symmetric NAT port prediction produced the chosen public endpoint.
    pub prediction: Option<EndpointPortPrediction>,
}

impl PeerConnectDecision {
    /// Returns `true` when symmetric NAT port prediction produced the chosen
    /// public endpoint.
    #[must_use]
    pub const fn is_predicted(self) -> bool {
        self.prediction.is_some()
    }

    /// Chooses between a partner's public mapping (or symmetric-NAT predicted
    /// endpoint) and its announced private LAN endpoint, guarding against CGNAT
    /// self-pings, disjoint private IPv4 ranges, and recently failed private
    /// introductions.
    #[must_use]
    pub fn select(
        target_public: impl CanonicalIp,
        target_local: Option<SocketAddrV4>,
        partner_public: impl CanonicalAddr,
        partner_local: Option<SocketAddrV4>,
        predicted_public: Option<EndpointPortPrediction>,
        private_previously_failed: bool,
    ) -> Self {
        let public_choice = |reason| Self {
            address: PeerConnectAddress::Public(
                predicted_public.map_or_else(|| partner_public.canonical_addr(), |p| p.address),
            ),
            reason,
            prediction: predicted_public,
        };

        if !target_public.same_public_ip(partner_public) {
            return public_choice(PeerConnectReason::DifferentPublicAddresses);
        }

        let Some(partner_lan) = usable_local_v4(partner_local) else {
            return public_choice(PeerConnectReason::SamePublicNoUsableLocal);
        };

        if let Some(target_lan) = usable_local_v4(target_local) {
            if target_lan == partner_lan {
                return public_choice(PeerConnectReason::SamePublicIdenticalLocalEndpoints);
            }
            if let (Some(tf), Some(pf)) = (
                target_lan.private_network_family(),
                partner_lan.private_network_family(),
            ) && tf != pf
            {
                return public_choice(PeerConnectReason::SamePublicIncompatiblePrivateRanges);
            }
        }

        if private_previously_failed {
            return public_choice(PeerConnectReason::SamePublicRecentPrivateFailure);
        }

        Self {
            address: PeerConnectAddress::Private(partner_lan),
            reason: PeerConnectReason::SameNatPrivate,
            prediction: None,
        }
    }
}

/// Which reachability reply source a STUN / `NATify` probe requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachabilityProbe {
    /// Solicited reply from the receiving socket (same IP and port).
    Solicited,
    /// Unsolicited-IP reply from a distinct concrete local IP (preferring the
    /// same port) to test IP-restricted filtering. Never satisfied by
    /// unspecified binds (`0.0.0.0` / `::`).
    AlternateIp,
    /// Unsolicited-port reply from a distinct local port, preferring the same
    /// local IP so address-restricted cone NATs are not misclassified as
    /// port-restricted.
    AlternatePort,
}

impl ReachabilityProbe {
    /// Selects the index in `socket_addrs` that satisfies `self` relative to
    /// the receiving socket `received_index` for `peer`, returning `None`
    /// rather than falsifying IP or port restriction when no matching socket is
    /// bound.
    #[must_use]
    pub fn select_reply_socket(
        self,
        socket_addrs: &[SocketAddr],
        received_index: usize,
        peer: SocketAddr,
    ) -> Option<usize> {
        let here = *socket_addrs.get(received_index)?;
        match self {
            Self::Solicited => Some(received_index),
            Self::AlternateIp if here.ip().is_unspecified() => None,
            _ => socket_addrs
                .iter()
                .enumerate()
                .filter(|&(i, a)| i != received_index && a.is_ipv4() == peer.is_ipv4())
                .filter_map(|(i, &a)| {
                    let rank = match self {
                        Self::AlternateIp if !a.ip().is_unspecified() && a.ip() != here.ip() => {
                            u8::from(a.port() != here.port())
                        }
                        Self::AlternatePort if a.port() != here.port() => {
                            u8::from(a.ip() != here.ip())
                        }
                        _ => return None,
                    };
                    Some((rank, i))
                })
                .min_by_key(|&(rank, _)| rank)
                .map(|(_, i)| i),
        }
    }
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
        assert!(!Ipv4Addr::new(169, 254, 1, 1).is_private_lan_ipv4());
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
        assert_eq!([40000, 40000, 40000].predict_port(None, None, false), None);
        assert_eq!([40000, 40005, 40010].predict_port(None, None, false), None);

        // Simple positive and negative strides.
        assert_eq!(
            [40000, 40001, 40002].predict_port(None, None, false),
            Some(PortPrediction {
                port: 40003,
                delta: 1,
                global_allocator: true,
            })
        );
        assert_eq!(
            [40010, 40008, 40006].predict_port(None, None, false),
            Some(PortPrediction {
                port: 40004,
                delta: -2,
                global_allocator: true,
            })
        );

        // Global sequential allocator across gameSock + negotiateSock.
        assert_eq!(
            [40002, 40004, 40006].predict_port(Some(40000), None, false),
            Some(PortPrediction {
                port: 40008,
                delta: 2,
                global_allocator: true,
            })
        );

        // Per-socket sequential allocator (gameSock on separate port sequence).
        assert_eq!(
            [40000, 40002, 40004].predict_port(Some(50000), None, false),
            Some(PortPrediction {
                port: 50002,
                delta: 2,
                global_allocator: false,
            })
        );

        // Mixed scheme: first mapping preserves local port, subsequent increment by +1.
        assert_eq!(
            [3658, 41000, 41001].predict_port(None, Some(3658), false),
            Some(PortPrediction {
                port: 41002,
                delta: 1,
                global_allocator: false,
            })
        );
        // Mixed scheme disabled if local port mismatches.
        assert_eq!(
            [3658, 41000, 41001].predict_port(None, Some(9999), false),
            None
        );

        // Out-of-range port bounds (0 and > 65535).
        assert_eq!([65533, 65534, 65535].predict_port(None, None, false), None);
        assert_eq!([3, 2, 1].predict_port(None, None, false), None);
    }

    #[test]
    fn detailed_prediction_handles_preinit_burst_persistent_socket_and_endpoints() {
        // Pre-probe / v4 PREINIT burst: p1=50000, game_port=50001, p2=50002, p3=50003 -> 50004.
        assert_eq!(
            [50000, 50002, 50003].predict_port(Some(50001), Some(3658), false),
            Some(PortPrediction {
                port: 50004,
                delta: 1,
                global_allocator: true,
            })
        );

        // game_port between p2 and p3 -> 50004.
        let mid = [50000, 50001, 50003]
            .predict_port(Some(50002), None, false)
            .unwrap();
        assert_eq!(mid.port, 50004);
        assert!(mid.global_allocator);

        // game_port after p3 -> 50004.
        let after = [50000, 50001, 50002]
            .predict_port(Some(50003), None, false)
            .unwrap();
        assert_eq!(after.port, 50004);
        assert!(after.global_allocator);

        // Persistent game_port reuse on known global sequential NAT -> p3 + d (not stale p0 + d).
        let persistent = [50010, 50011, 50012]
            .predict_port(Some(50001), Some(3658), true)
            .unwrap();
        assert_eq!(persistent.port, 50013);
        assert!(persistent.global_allocator);

        // Without global history, separate game_port stays per-socket (p0 + d).
        let per_sock = [50000, 50002, 50004]
            .predict_port(Some(30000), None, false)
            .unwrap();
        assert_eq!(per_sock.port, 30002);
        assert!(!per_sock.global_allocator);

        // Mixed scheme with game_port preserving local port -> p3 + 1.
        let mixed_gp = [40000, 45000, 45001]
            .predict_port(Some(3658), Some(3658), false)
            .unwrap();
        assert_eq!(mixed_gp.port, 45002);

        // Endpoint prediction rejects duplicate server endpoints and mismatched peer IPs.
        let s1 = SocketAddr::from(([198, 51, 100, 1], 27901));
        let s2 = SocketAddr::from(([198, 51, 100, 2], 27901));
        let s3 = SocketAddr::from(([198, 51, 100, 3], 27901));
        let peer_ip = Ipv4Addr::new(203, 0, 113, 50);
        let probes = [
            ProbeObservation {
                server: s1,
                observed: SocketAddr::from((peer_ip, 50000)),
            },
            ProbeObservation {
                server: s2,
                observed: SocketAddr::from((peer_ip, 50002)),
            },
            ProbeObservation {
                server: s3,
                observed: SocketAddr::from((peer_ip, 50003)),
            },
        ];
        let ep = probes
            .predict_port(Some(SocketAddr::from((peer_ip, 50001))), Some(3658), false)
            .unwrap();
        assert_eq!(ep.address, SocketAddr::from((peer_ip, 50004)));
        assert!(
            [probes[0], probes[0], probes[2]]
                .predict_port(None, None, false)
                .is_none()
        );
    }

    #[test]
    fn disambiguate_colliding_ports_rewrites_only_same_ip_collisions() {
        let shared = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let mapped_shared = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 10).to_ipv6_mapped());
        let solo = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));

        let entries = [
            (shared, Some(5476), 5476),
            (mapped_shared, Some(5476), 41002),
            (solo, Some(5476), 12102),
        ];
        let out: Vec<_> = entries
            .iter()
            .copied()
            .disambiguate_colliding_ports()
            .collect();
        assert_eq!(out, vec![Some(5476), Some(41002), Some(5476)]);

        // Identical source ports cannot disambiguate -> keep advertised port.
        let same_src: Vec<_> = [(shared, Some(5476), 5476), (shared, Some(5476), 5476)]
            .disambiguate_colliding_ports()
            .collect();
        assert_eq!(same_src, vec![Some(5476), Some(5476)]);

        // Zero source port in a colliding group keeps advertised port.
        let with_zero: Vec<_> = [
            (shared, Some(5476), 5476),
            (shared, Some(5476), 41002),
            (shared, Some(5476), 0),
        ]
        .into_iter()
        .disambiguate_colliding_ports()
        .collect();
        assert_eq!(with_zero, vec![Some(5476), Some(41002), Some(5476)]);
    }

    #[test]
    fn cgnat_safe_connect_selection_and_private_families() {
        assert_eq!(
            Ipv4Addr::new(10, 1, 2, 3).private_network_family(),
            Some(PrivateNetworkFamily::Rfc1918Ten)
        );
        assert_eq!(
            Ipv4Addr::new(172, 20, 0, 1).private_network_family(),
            Some(PrivateNetworkFamily::Rfc1918OneSeventyTwo)
        );
        assert_eq!(
            Ipv4Addr::new(192, 168, 1, 5).private_network_family(),
            Some(PrivateNetworkFamily::Rfc1918OneNinetyTwo)
        );
        assert_eq!(
            Ipv4Addr::new(100, 64, 5, 6).private_network_family(),
            Some(PrivateNetworkFamily::Cgnat)
        );
        assert_eq!(Ipv4Addr::new(203, 0, 113, 1).private_network_family(), None);

        let shared_pub = SocketAddr::from(([203, 0, 113, 10], 41000));
        let lan_a = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 3658);
        let lan_b = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 11), 3658);
        let lan_other_class = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 5), 3658);

        // Same LAN -> Private
        let same_lan = PeerConnectDecision::select(
            shared_pub,
            Some(lan_a),
            shared_pub,
            Some(lan_b),
            None,
            false,
        );
        assert_eq!(same_lan.address, PeerConnectAddress::Private(lan_b));
        assert_eq!(same_lan.reason, PeerConnectReason::SameNatPrivate);
        assert!(!same_lan.is_predicted());

        // Identical local endpoint -> Public (blocks CGNAT self-ping)
        let self_ping = PeerConnectDecision::select(
            shared_pub,
            Some(lan_a),
            shared_pub,
            Some(lan_a),
            None,
            false,
        );
        assert_eq!(self_ping.address, PeerConnectAddress::Public(shared_pub));
        assert_eq!(
            self_ping.reason,
            PeerConnectReason::SamePublicIdenticalLocalEndpoints
        );
        assert!(!self_ping.is_predicted());

        // Incompatible private ranges -> Public
        let cross_class = PeerConnectDecision::select(
            shared_pub,
            Some(lan_a),
            shared_pub,
            Some(lan_other_class),
            None,
            false,
        );
        assert_eq!(cross_class.address, PeerConnectAddress::Public(shared_pub));
        assert_eq!(
            cross_class.reason,
            PeerConnectReason::SamePublicIncompatiblePrivateRanges
        );

        // Recent private failure -> Public (and uses symmetric prediction if provided)
        let predicted = EndpointPortPrediction {
            address: SocketAddr::from(([203, 0, 113, 10], 41001)),
            delta: 1,
            global_allocator: true,
        };
        let retry = PeerConnectDecision::select(
            shared_pub,
            Some(lan_a),
            shared_pub,
            Some(lan_b),
            Some(predicted),
            true,
        );
        assert_eq!(retry.address, PeerConnectAddress::Public(predicted.address));
        assert_eq!(
            retry.reason,
            PeerConnectReason::SamePublicRecentPrivateFailure
        );
        assert!(retry.is_predicted());
        assert_eq!(retry.prediction, Some(predicted));
    }

    #[test]
    fn reachability_socket_selection_and_rebound_host_matching() {
        let peer = SocketAddr::from(([203, 0, 113, 5], 50000));
        let addrs = [
            SocketAddr::from(([198, 51, 100, 1], 27901)),
            SocketAddr::from(([198, 51, 100, 2], 27901)),
            SocketAddr::from(([198, 51, 100, 1], 27902)),
        ];
        assert_eq!(
            ReachabilityProbe::Solicited.select_reply_socket(&addrs, 0, peer),
            Some(0)
        );
        assert_eq!(
            ReachabilityProbe::AlternateIp.select_reply_socket(&addrs, 0, peer),
            Some(1)
        );
        assert_eq!(
            ReachabilityProbe::AlternatePort.select_reply_socket(&addrs, 0, peer),
            Some(2)
        );
        // Unspecified bind never satisfies AlternateIp.
        let unspec = [
            SocketAddr::from(([0, 0, 0, 0], 27901)),
            SocketAddr::from(([198, 51, 100, 2], 27901)),
        ];
        assert_eq!(
            ReachabilityProbe::AlternateIp.select_reply_socket(&unspec, 0, peer),
            None
        );

        let held_src = SocketAddr::from(([203, 0, 113, 5], 7000));
        let rebound_src = SocketAddr::from(([203, 0, 113, 5], 7001));
        let other_pub = SocketAddr::from(([198, 51, 100, 9], 7001));
        assert!(held_src.matches_rebound_host(
            Some(Ipv4Addr::new(192, 168, 1, 50)),
            Some(6500),
            rebound_src,
            Ipv4Addr::new(192, 168, 1, 50),
            Some(6500),
        ));
        assert!(!held_src.matches_rebound_host(
            Some(Ipv4Addr::new(192, 168, 1, 50)),
            Some(6500),
            rebound_src,
            Ipv4Addr::new(192, 168, 1, 51),
            Some(6500),
        ));
        assert!(!held_src.matches_rebound_host(
            Some(Ipv4Addr::new(192, 168, 1, 50)),
            Some(6500),
            other_pub,
            Ipv4Addr::new(192, 168, 1, 50),
            Some(6500),
        ));
    }
}
