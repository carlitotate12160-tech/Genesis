//! Egress IP Guard for `connect_bounded` (`Direct` live mode, S17 / R7).
//!
//! Built-in `const` CIDR classification tables with zero external dependencies.
//! Every resolved address of an origin (and every redirect hop) must classify
//! as globally routable before any TCP connect is attempted; any non-global
//! address is refused with a reason class and never persisted.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::ConnectError;

/// Classification of a resolved peer IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum IpClass {
    Global,
    NonGlobal(NonGlobalClass),
}

/// Deterministic reason class for refused non-global addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NonGlobalClass {
    Unspecified,
    Loopback,
    Private,
    Cgnat,
    LinkLocal,
    UniqueLocal,
    Multicast,
    Broadcast,
    Documentation,
    Benchmarking,
    Discard,
    Reserved,
}

impl NonGlobalClass {
    #[must_use]
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Loopback => "loopback",
            Self::Private => "private_rfc1918",
            Self::Cgnat => "cgnat_rfc6598",
            Self::LinkLocal => "link_local",
            Self::UniqueLocal => "unique_local",
            Self::Multicast => "multicast",
            Self::Broadcast => "broadcast",
            Self::Documentation => "documentation",
            Self::Benchmarking => "benchmarking",
            Self::Discard => "discard",
            Self::Reserved => "reserved",
        }
    }
}

/// Built-in IPv4 non-global CIDR ranges `(network_u32, prefix_len, class)`.
pub(super) const NON_GLOBAL_RANGES: &[(u32, u8, NonGlobalClass)] = &[
    (0x0000_0000, 8, NonGlobalClass::Unspecified), // 0.0.0.0/8
    (0x0a00_0000, 8, NonGlobalClass::Private),     // 10.0.0.0/8
    (0x6440_0000, 10, NonGlobalClass::Cgnat),      // 100.64.0.0/10
    (0x7f00_0000, 8, NonGlobalClass::Loopback),    // 127.0.0.0/8
    (0xa9fe_0000, 16, NonGlobalClass::LinkLocal),  // 169.254.0.0/16 (incl. 169.254.169.254)
    (0xac10_0000, 12, NonGlobalClass::Private),    // 172.16.0.0/12
    (0xc000_0000, 24, NonGlobalClass::Reserved),   // 192.0.0.0/24 (IETF protocol assignments)
    (0xc000_0200, 24, NonGlobalClass::Documentation), // 192.0.2.0/24 (TEST-NET-1)
    (0xc058_6300, 24, NonGlobalClass::Reserved),   // 192.88.99.0/24 (deprecated 6to4 relay)
    (0xc0a8_0000, 16, NonGlobalClass::Private),    // 192.168.0.0/16
    (0xc612_0000, 15, NonGlobalClass::Benchmarking), // 198.18.0.0/15
    (0xc633_6400, 24, NonGlobalClass::Documentation), // 198.51.100.0/24 (TEST-NET-2)
    (0xcb00_7100, 24, NonGlobalClass::Documentation), // 203.0.113.0/24 (TEST-NET-3)
    (0xe000_0000, 4, NonGlobalClass::Multicast),   // 224.0.0.0/4
    (0xffff_ffff, 32, NonGlobalClass::Broadcast),  // 255.255.255.255/32
    (0xf000_0000, 4, NonGlobalClass::Reserved),    // 240.0.0.0/4
];

/// Built-in IPv6 non-global CIDR ranges `(network_u128, prefix_len, class)`.
pub(super) const NON_GLOBAL_V6_RANGES: &[(u128, u8, NonGlobalClass)] = &[
    (
        0x0000_0000_0000_0000_0000_0000_0000_0000,
        128,
        NonGlobalClass::Unspecified,
    ), // ::/128
    (
        0x0000_0000_0000_0000_0000_0000_0000_0001,
        128,
        NonGlobalClass::Loopback,
    ), // ::1/128
    (
        0x0000_0000_0000_0000_0000_0000_0000_0000,
        96,
        NonGlobalClass::Reserved,
    ), // ::/96 (IPv4-compat)
    (
        0x0064_ff9b_0001_0000_0000_0000_0000_0000,
        48,
        NonGlobalClass::Private,
    ), // 64:ff9b:1::/48 (NAT64 local)
    (
        0x0100_0000_0000_0001_0000_0000_0000_0000,
        64,
        NonGlobalClass::Reserved,
    ), // 100:0:0:1::/64 (RFC 9780 dummy)
    (
        0x0100_0000_0000_0000_0000_0000_0000_0000,
        64,
        NonGlobalClass::Discard,
    ), // 100::/64
    (
        0x2001_0002_0000_0000_0000_0000_0000_0000,
        48,
        NonGlobalClass::Benchmarking,
    ), // 2001:2::/48
    (
        0x2001_0db8_0000_0000_0000_0000_0000_0000,
        32,
        NonGlobalClass::Documentation,
    ), // 2001:db8::/32
    (
        0x3fff_0000_0000_0000_0000_0000_0000_0000,
        20,
        NonGlobalClass::Documentation,
    ), // 3fff::/20 (RFC 9637 doc)
    (
        0xfc00_0000_0000_0000_0000_0000_0000_0000,
        7,
        NonGlobalClass::UniqueLocal,
    ), // fc00::/7
    (
        0xfe80_0000_0000_0000_0000_0000_0000_0000,
        10,
        NonGlobalClass::LinkLocal,
    ), // fe80::/10
    (
        0xfec0_0000_0000_0000_0000_0000_0000_0000,
        10,
        NonGlobalClass::Reserved,
    ), // fec0::/10
    (
        0xff00_0000_0000_0000_0000_0000_0000_0000,
        8,
        NonGlobalClass::Multicast,
    ), // ff00::/8
];

const fn ipv4_matches(ip: u32, net: u32, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    (ip & mask) == (net & mask)
}

const fn ipv6_matches(ip: u128, net: u128, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        !0u128 << (128 - prefix)
    };
    (ip & mask) == (net & mask)
}

#[must_use]
pub(super) fn classify_v4(addr: Ipv4Addr) -> IpClass {
    let bits = u32::from_be_bytes(addr.octets());
    // IANA RFC 6890 / 7723 / 8155: 192.0.0.9 (PCP) and 192.0.0.10 (TURN) are
    // globally reachable /32 exceptions inside 192.0.0.0/24.
    if bits == 0xc000_0009 || bits == 0xc000_000a {
        return IpClass::Global;
    }
    for &(net, prefix, class) in NON_GLOBAL_RANGES {
        if ipv4_matches(bits, net, prefix) {
            return IpClass::NonGlobal(class);
        }
    }
    IpClass::Global
}

#[must_use]
pub(super) fn classify_v6(addr: Ipv6Addr) -> IpClass {
    if let Some(v4) = addr.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    let segs = addr.segments();
    // Well-known NAT64 prefix 64:ff9b::/96 embeds an IPv4 address in the low 32 bits.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::from(((u32::from(segs[6])) << 16) | u32::from(segs[7]));
        if let IpClass::NonGlobal(class) = classify_v4(embedded) {
            return IpClass::NonGlobal(class);
        }
    }
    // 6to4 prefix 2002::/16 embeds an IPv4 address in segments 1..=2.
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::from(((u32::from(segs[1])) << 16) | u32::from(segs[2]));
        if let IpClass::NonGlobal(class) = classify_v4(embedded) {
            return IpClass::NonGlobal(class);
        }
    }
    let bits = u128::from_be_bytes(addr.octets());
    for &(net, prefix, class) in NON_GLOBAL_V6_RANGES {
        if ipv6_matches(bits, net, prefix) {
            return IpClass::NonGlobal(class);
        }
    }
    // Only IANA Global Unicast (2000::/3) is globally routable outside
    // IPv4-mapped / NAT64 handled above; unallocated IPv6 space is reserved.
    if (bits >> 125) != 0b001 {
        return IpClass::NonGlobal(NonGlobalClass::Reserved);
    }
    IpClass::Global
}

#[must_use]
pub(super) fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// Validate every resolved address for `origin` before any socket connect.
///
/// Refuses closed on any non-global address without echoing the resolved IP
/// literal in the error.
///
/// # Errors
/// Returns `ConnectError::EgressGuardRefused` if any address is non-global, or
/// `ConnectError::DirectConnect` when `addrs` is empty.
pub(super) fn validate_resolved_addrs(
    origin: &str,
    addrs: &[SocketAddr],
) -> Result<(), ConnectError> {
    if addrs.is_empty() {
        return Err(ConnectError::DirectConnect(format!(
            "{origin} resolved to no addresses"
        )));
    }
    for addr in addrs {
        if let IpClass::NonGlobal(class) = classify_ip(addr.ip()) {
            return Err(ConnectError::EgressGuardRefused {
                origin: origin.to_string(),
                reason_class: class.as_str(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_non_global(ip_str: &str, expected: NonGlobalClass) {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(
            classify_ip(ip),
            IpClass::NonGlobal(expected),
            "expected {ip_str} -> {expected:?}"
        );
    }

    fn assert_global(ip_str: &str) {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert_eq!(
            classify_ip(ip),
            IpClass::Global,
            "expected {ip_str} -> Global"
        );
    }

    #[test]
    fn classifier_refuses_full_non_global_v4_and_v6_set_and_allows_global() {
        // IPv4 non-global ranges required by S17.
        assert_non_global("0.0.0.0", NonGlobalClass::Unspecified);
        assert_non_global("0.1.2.3", NonGlobalClass::Unspecified);
        assert_non_global("10.0.0.1", NonGlobalClass::Private);
        assert_non_global("10.255.255.254", NonGlobalClass::Private);
        assert_non_global("100.64.0.1", NonGlobalClass::Cgnat);
        assert_non_global("100.127.255.254", NonGlobalClass::Cgnat);
        assert_non_global("127.0.0.1", NonGlobalClass::Loopback);
        assert_non_global("127.255.255.254", NonGlobalClass::Loopback);
        assert_non_global("169.254.0.1", NonGlobalClass::LinkLocal);
        assert_non_global("169.254.169.254", NonGlobalClass::LinkLocal);
        assert_non_global("172.16.0.1", NonGlobalClass::Private);
        assert_non_global("172.31.255.254", NonGlobalClass::Private);
        assert_non_global("192.0.0.1", NonGlobalClass::Reserved);
        assert_non_global("192.0.0.8", NonGlobalClass::Reserved);
        assert_global("192.0.0.9");
        assert_global("192.0.0.10");
        assert_non_global("192.0.0.11", NonGlobalClass::Reserved);
        assert_non_global("192.0.2.1", NonGlobalClass::Documentation);
        assert_non_global("192.88.99.1", NonGlobalClass::Reserved);
        assert_non_global("192.168.0.1", NonGlobalClass::Private);
        assert_non_global("192.168.255.254", NonGlobalClass::Private);
        assert_non_global("198.18.0.1", NonGlobalClass::Benchmarking);
        assert_non_global("198.19.255.254", NonGlobalClass::Benchmarking);
        assert_non_global("198.51.100.1", NonGlobalClass::Documentation);
        assert_non_global("203.0.113.10", NonGlobalClass::Documentation);
        assert_non_global("224.0.0.1", NonGlobalClass::Multicast);
        assert_non_global("239.255.255.254", NonGlobalClass::Multicast);
        assert_non_global("240.0.0.1", NonGlobalClass::Reserved);
        assert_non_global("254.255.255.254", NonGlobalClass::Reserved);
        assert_non_global("255.255.255.255", NonGlobalClass::Broadcast);

        // IPv6 non-global ranges and IPv4-mapped / NAT64 / 6to4 equivalents.
        assert_non_global("::", NonGlobalClass::Unspecified);
        assert_non_global("::1", NonGlobalClass::Loopback);
        assert_non_global("::127.0.0.1", NonGlobalClass::Reserved);
        assert_non_global("fe80::1", NonGlobalClass::LinkLocal);
        assert_non_global("febf::ffff", NonGlobalClass::LinkLocal);
        assert_non_global("fc00::1", NonGlobalClass::UniqueLocal);
        assert_non_global("fd12:3456:789a::1", NonGlobalClass::UniqueLocal);
        assert_non_global("ff02::1", NonGlobalClass::Multicast);
        assert_non_global("2001:db8::1", NonGlobalClass::Documentation);
        assert_non_global("3fff::1", NonGlobalClass::Documentation);
        assert_non_global("3fff:0fff:ffff::1", NonGlobalClass::Documentation);
        assert_non_global("4000::1", NonGlobalClass::Reserved);
        assert_non_global("100::1", NonGlobalClass::Discard);
        assert_non_global("100:0:0:1::1", NonGlobalClass::Reserved);
        assert_non_global("100:0:0:1:ffff::1", NonGlobalClass::Reserved);
        assert_non_global("100:0:0:2::1", NonGlobalClass::Reserved);
        assert_non_global("::ffff:127.0.0.1", NonGlobalClass::Loopback);
        assert_non_global("::ffff:10.0.0.1", NonGlobalClass::Private);
        assert_non_global("::ffff:169.254.169.254", NonGlobalClass::LinkLocal);
        assert_non_global("::ffff:100.64.0.1", NonGlobalClass::Cgnat);
        assert_non_global("::ffff:192.168.1.1", NonGlobalClass::Private);
        assert_non_global("64:ff9b::127.0.0.1", NonGlobalClass::Loopback);
        assert_non_global("64:ff9b:1::1", NonGlobalClass::Private);
        assert_non_global("2002:0a00:0001::1", NonGlobalClass::Private);

        // Adjacent global boundaries & real global addresses must pass.
        assert_global("1.1.1.1");
        assert_global("8.8.8.8");
        assert_global("93.184.216.34");
        assert_global("100.63.255.254");
        assert_global("100.128.0.1");
        assert_global("172.15.255.254");
        assert_global("172.32.0.1");
        assert_global("198.17.255.254");
        assert_global("198.20.0.1");
        assert_global("2606:4700:4700::1111");
        assert_global("2001:4860:4860::8888");
        assert_global("::ffff:93.184.216.34");
    }

    #[test]
    fn validate_resolved_addrs_refuses_mixed_set_without_leaking_ip() {
        let addrs = vec![
            SocketAddr::new("93.184.216.34".parse().unwrap(), 443),
            SocketAddr::new("169.254.169.254".parse().unwrap(), 443),
        ];
        let err = validate_resolved_addrs("https://rebind.invalid:443", &addrs).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("link_local"), "msg: {msg}");
        assert!(!msg.contains("169.254.169.254"), "leaked IP: {msg}");
        assert!(!msg.contains("93.184.216.34"), "leaked IP: {msg}");
    }
}
