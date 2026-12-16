//! Client-IP resolution: [`resolve_client_ip`] derives the *real* client IP
//! from the socket peer and a possibly-spoofed `X-Forwarded-For` header,
//! honoring a configured list of trusted proxy CIDRs.
//!
//! ## XFF trust model
//! The client IP is the **socket peer** unless the peer is itself a trusted
//! proxy. When the peer is trusted, we walk `X-Forwarded-For` **right-to-left**,
//! dropping trusted hops, and take the first untrusted address. A malformed XFF
//! (an empty or unparsable entry we reach) falls back to the peer's address.
//! We never trust XFF from an untrusted peer.
//!
//! ## Clients inside the trusted ranges
//! The walk cannot tell a proxy from a client whose address lies in the same
//! range, as on Kubernetes, where the gateway has no fixed address and the
//! trusted range is a pod network the clients' pods share: it drops the
//! client's hop like a proxy's and ends at the peer. A **hop count** says how
//! many proxies a request passes, the peer included. The walk then drops at
//! most that many proxies' worth of trusted hops, and the hop the last counted
//! proxy appended is the client, whatever its address. An untrusted hop still
//! ends the walk at once, so a request that skipped the outer proxies cannot
//! name a client of its choice in the hop they would have appended.
//!
//! A request may carry several `X-Forwarded-For` header lines (a proxy may add
//! its hop as a new line rather than extending the one the client sent);
//! [`forwarded_for`] joins them in order so the walk sees every hop. Reading
//! only the first line would hand the client-written line to the walk and let
//! it pick its own address. Each hop is decoded on its own: a proxy such as
//! nginx (`$proxy_add_x_forwarded_for`) appends the real client to the line
//! the client sent, so a byte the client wrote must spoil only its own hop,
//! never the one appended to its right.
//!
//! IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`, as a dual-stack listener
//! reports IPv4 peers) are canonicalized to plain IPv4 before every CIDR check
//! — the peer and each parsed hop — so they match IPv4 CIDRs.

use std::net::IpAddr;
use std::num::NonZeroU32;

use http::HeaderMap;
use ipnet::IpNet;

/// Every hop of every `X-Forwarded-For` header line of `headers`, in order,
/// joined with `,` — the input [`resolve_client_ip`] expects. `None` when
/// there is none.
///
/// The raw bytes are split at `,` before they are decoded: a hop that is not
/// visible ASCII is kept as an unparsable hop, so the walk treats the header
/// as malformed if it gets that far (and ignores it if an untrusted hop to its
/// right already decided). Decoding a whole line instead would let one byte
/// the client wrote hide the address a proxy appended to the same line.
pub fn forwarded_for(headers: &HeaderMap) -> Option<String> {
    let mut lines = headers.get_all("x-forwarded-for").iter().peekable();
    lines.peek()?;
    Some(
        lines
            .flat_map(|v| v.as_bytes().split(|b| *b == b','))
            .map(|hop| {
                std::str::from_utf8(hop)
                    .ok()
                    .filter(|s| s.bytes().all(|b| b == b'\t' || (0x20..0x7f).contains(&b)))
                    .unwrap_or("_")
            })
            .collect::<Vec<_>>()
            .join(","),
    )
}

/// Resolve the effective client IP.
///
/// * `peer` — the socket peer address (always trustworthy as *a* hop).
/// * `xff` — the combined `X-Forwarded-For` value ([`forwarded_for`]), if
///   present.
/// * `trusted` — CIDRs of proxies we operate / trust to prepend XFF.
/// * `hops` — how many trusted proxies a request passes, the peer included;
///   `None` when the proxies are told from the clients by `trusted` alone.
///
/// Rules:
/// * If `peer` is **not** in `trusted`, return `peer` (ignore XFF entirely —
///   an untrusted peer's XFF is attacker-controlled).
/// * If `peer` **is** trusted, split XFF on commas and walk **right-to-left**,
///   skipping addresses that are themselves trusted; the first untrusted,
///   parseable address wins.
/// * With `hops`, the peer is the first proxy and each skipped address one
///   more: once `hops` proxies are counted, the next parseable address wins
///   even when it is trusted. It is the one the last proxy appended, so the
///   client behind it did not write it.
/// * If we exhaust XFF (all hops trusted, or it is absent) → `peer`.
/// * If we encounter an empty or **unparseable** hop before finding the
///   client's address → treat as malformed → `peer`.
///
/// A hop may carry a port (`198.51.100.5:4711`, `[2001:db8::1]:4711`), as
/// some proxies (Azure Application Gateway) write it.
///
/// The peer and every hop are canonicalized (IPv4-mapped IPv6 → IPv4) before
/// the CIDR checks, and the returned address is canonical too.
pub fn resolve_client_ip(
    peer: IpAddr,
    xff: Option<&str>,
    trusted: &[IpNet],
    hops: Option<NonZeroU32>,
) -> IpAddr {
    let peer = peer.to_canonical();
    if !ip_in_any(peer, trusted) {
        return peer;
    }

    let Some(xff) = xff else {
        return peer;
    };

    // The proxies counted so far: the peer is the first.
    let mut proxies: u32 = 1;

    // Walk right-to-left. The right-most entry is the hop closest to us.
    for raw in xff.split(',').rev() {
        match parse_hop(raw.trim()) {
            Some(ip) => {
                let more_proxies = hops.is_none_or(|hops| proxies < hops.get());
                if more_proxies && ip_in_any(ip, trusted) {
                    // Another trusted hop; keep walking left.
                    proxies = proxies.saturating_add(1);
                    continue;
                }
                // The first untrusted address, or the one the last counted
                // proxy appended: this is the client.
                return ip;
            }
            // Empty or malformed hop → the whole XFF is untrustworthy.
            None => return peer,
        }
    }

    // All hops were trusted → the peer is the client.
    peer
}

/// Whether the socket `peer` is one of the `trusted` proxies (canonicalized
/// like every other check here). What such a proxy says about the client,
/// its `X-Forwarded-For` or the headers a trusted-header realm reads, counts;
/// from any other peer it is the client's own word and is ignored.
pub fn is_trusted_peer(peer: IpAddr, trusted: &[IpNet]) -> bool {
    ip_in_any(peer, trusted)
}

/// One `X-Forwarded-For` hop as a canonical address: a bare address, or one
/// with a port (`a.b.c.d:port`, `[v6]:port`). `None` when it is neither.
fn parse_hop(entry: &str) -> Option<IpAddr> {
    entry
        .parse::<IpAddr>()
        .or_else(|_| entry.parse::<std::net::SocketAddr>().map(|sa| sa.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

fn ip_in_any(ip: IpAddr, nets: &[IpNet]) -> bool {
    let ip = ip.to_canonical();
    nets.iter().any(|n| n.contains(&ip))
}

/// An IPv4-mapped IPv6 network (`::ffff:a.b.c.d/(96+n)`) as the IPv4 network
/// `a.b.c.d/n`; any other network unchanged. Peer and forwarded addresses are
/// canonicalized (`to_canonical`) before they are matched, so a configured
/// entry in the mapped form — as older logs printed peers on a `[::]` bind —
/// would otherwise never match anything.
pub fn canonical_net(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net {
        if let (Some(v4), true) = (v6.addr().to_ipv4_mapped(), v6.prefix_len() >= 96) {
            if let Ok(mapped) = ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96) {
                return IpNet::V4(mapped.trunc());
            }
        }
    }
    net
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn hops(n: u32) -> Option<NonZeroU32> {
        Some(NonZeroU32::new(n).unwrap())
    }

    #[test]
    fn trusted_peers_are_the_listed_proxies_mapped_ones_included() {
        let trusted = nets(&["10.0.0.0/8", "2001:db8::/32"]);
        assert!(is_trusted_peer(ip("10.1.2.3"), &trusted));
        assert!(is_trusted_peer(ip("::ffff:10.1.2.3"), &trusted));
        assert!(is_trusted_peer(ip("2001:db8::7"), &trusted));
        assert!(!is_trusted_peer(ip("203.0.113.9"), &trusted));
        assert!(!is_trusted_peer(ip("10.1.2.3"), &[]));
    }

    // ── resolve_client_ip ────────────────────────────────────────────────

    #[test]
    fn untrusted_peer_ignores_xff() {
        let trusted = nets(&["10.0.0.0/8"]);
        // Peer is public, not trusted → XFF is attacker-controlled, ignore it.
        let got = resolve_client_ip(ip("203.0.113.9"), Some("1.2.3.4, 5.6.7.8"), &trusted, None);
        assert_eq!(got, ip("203.0.113.9"));
    }

    #[test]
    fn trusted_peer_walks_right_to_left_first_untrusted() {
        // Two trusted proxies (10.x) prepended by an untrusted client (198.51.100.5).
        let trusted = nets(&["10.0.0.0/8"]);
        let got = resolve_client_ip(
            ip("10.0.0.1"),
            Some("198.51.100.5, 10.0.0.9, 10.0.0.1"),
            &trusted,
            None,
        );
        assert_eq!(got, ip("198.51.100.5"));
    }

    #[test]
    fn trusted_peer_all_hops_trusted_falls_back_to_peer() {
        let trusted = nets(&["10.0.0.0/8"]);
        let got = resolve_client_ip(ip("10.0.0.1"), Some("10.0.0.2, 10.0.0.3"), &trusted, None);
        assert_eq!(got, ip("10.0.0.1"));
    }

    #[test]
    fn malformed_xff_falls_back_to_peer() {
        let trusted = nets(&["10.0.0.0/8"]);
        let got = resolve_client_ip(ip("10.0.0.1"), Some("not-an-ip"), &trusted, None);
        assert_eq!(got, ip("10.0.0.1"));
    }

    #[test]
    fn malformed_or_empty_hop_falls_back_to_peer() {
        let trusted = nets(&["10.0.0.0/8"]);
        for xff in ["not-an-ip", "198.51.100.5, ", ",10.0.0.9", ""] {
            let got = resolve_client_ip(ip("10.0.0.1"), Some(xff), &trusted, None);
            assert_eq!(got, ip("10.0.0.1"), "{xff:?}");
        }
        // An untrusted peer's XFF is never read, malformed or not.
        assert_eq!(
            resolve_client_ip(ip("203.0.113.9"), Some("junk"), &trusted, None),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn hops_with_a_port_parse() {
        let trusted = nets(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), Some("198.51.100.5:4711"), &trusted, None),
            ip("198.51.100.5")
        );
        assert_eq!(
            resolve_client_ip(
                ip("10.0.0.1"),
                Some("[2001:db8::1]:4711, 10.0.0.9:80"),
                &trusted,
                None
            ),
            ip("2001:db8::1")
        );
    }

    #[test]
    fn a_non_ascii_hop_does_not_hide_the_hop_a_proxy_appended_to_its_line() {
        // nginx `$proxy_add_x_forwarded_for`: "<client's value>, <real client>"
        // on ONE line. A byte the client wrote spoils only its own hop.
        let trusted = nets(&["10.0.0.0/8"]);
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            http::HeaderValue::from_bytes(b"\xff, 198.51.100.5").unwrap(),
        );
        let xff = forwarded_for(&headers);
        assert_eq!(xff.as_deref(), Some("_, 198.51.100.5"));
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), xff.as_deref(), &trusted, None),
            ip("198.51.100.5")
        );

        // The proxy's own hop unreadable: malformed → the peer.
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            http::HeaderValue::from_bytes(b"198.51.100.5, \xfe").unwrap(),
        );
        assert_eq!(
            resolve_client_ip(
                ip("10.0.0.1"),
                forwarded_for(&headers).as_deref(),
                &trusted,
                None
            ),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn absent_xff_returns_trusted_peer() {
        let trusted = nets(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), None, &trusted, None),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn ipv6_trusted_peer_walks_xff() {
        let trusted = nets(&["fd00::/8"]);
        let got = resolve_client_ip(ip("fd00::1"), Some("2001:db8::1, fd00::2"), &trusted, None);
        assert_eq!(got, ip("2001:db8::1"));
    }

    #[test]
    fn every_xff_line_is_walked_in_order() {
        // M12: the client sends its own (spoofed) line; the trusted proxy adds
        // the real client as a second line. Reading only the first line would
        // let the client pick its address.
        let trusted = nets(&["10.0.0.0/8"]);
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "203.0.113.50".parse().unwrap());
        headers.append("x-forwarded-for", "198.51.100.5, 10.0.0.9".parse().unwrap());
        let xff = forwarded_for(&headers);
        assert_eq!(xff.as_deref(), Some("203.0.113.50,198.51.100.5, 10.0.0.9"));
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), xff.as_deref(), &trusted, None),
            ip("198.51.100.5")
        );
        assert_eq!(forwarded_for(&HeaderMap::new()), None);
    }

    #[test]
    fn unreadable_xff_line_is_malformed_only_when_reached() {
        let trusted = nets(&["10.0.0.0/8"]);
        let opaque = http::HeaderValue::from_bytes(b"\xff\xfe").unwrap();
        // The unreadable line sits left of the decisive untrusted hop: ignored.
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", opaque.clone());
        headers.append("x-forwarded-for", "198.51.100.5".parse().unwrap());
        let xff = forwarded_for(&headers);
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), xff.as_deref(), &trusted, None),
            ip("198.51.100.5")
        );
        // Reached by the walk: malformed → the peer.
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "198.51.100.5".parse().unwrap());
        headers.append("x-forwarded-for", opaque);
        let xff = forwarded_for(&headers);
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), xff.as_deref(), &trusted, None),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn ipv4_mapped_addresses_match_ipv4_cidrs() {
        // M12: a dual-stack listener reports IPv4 peers as ::ffff:a.b.c.d.
        let trusted = nets(&["10.0.0.0/8"]);
        // A mapped trusted peer still walks XFF; a mapped hop is canonical.
        assert_eq!(
            resolve_client_ip(
                ip("::ffff:10.0.0.1"),
                Some("::ffff:198.51.100.5, ::ffff:10.0.0.9"),
                &trusted,
                None
            ),
            ip("198.51.100.5")
        );
        // A mapped untrusted peer is returned canonical.
        assert_eq!(
            resolve_client_ip(ip("::ffff:203.0.113.9"), Some("1.2.3.4"), &trusted, None),
            ip("203.0.113.9")
        );
    }

    // ── resolve_client_ip with a hop count ───────────────────────────────

    #[test]
    fn a_hop_count_names_a_client_inside_the_trusted_range() {
        // A gateway pod and the client's pod share the trusted pod network.
        let trusted = nets(&["10.244.0.0/16"]);
        let gateway = ip("10.244.1.10");
        // By the ranges alone the client's hop is one more proxy.
        assert_eq!(
            resolve_client_ip(gateway, Some("10.244.2.5"), &trusted, None),
            gateway
        );
        assert_eq!(
            resolve_client_ip(gateway, Some("10.244.2.5"), &trusted, hops(1)),
            ip("10.244.2.5")
        );
        // A client outside the ranges is found either way.
        for count in [None, hops(1), hops(2)] {
            assert_eq!(
                resolve_client_ip(gateway, Some("198.51.100.5"), &trusted, count),
                ip("198.51.100.5"),
                "{count:?}"
            );
        }
    }

    #[test]
    fn a_hop_count_ignores_the_hops_the_client_wrote() {
        // The proxy appends the client to whatever the client sent: neither a
        // public address nor one of the trusted range moves the client's own.
        let trusted = nets(&["10.244.0.0/16"]);
        let gateway = ip("10.244.1.10");
        for xff in [
            "203.0.113.50, 10.244.2.5",
            "10.244.3.1, 10.244.2.5",
            "10.244.3.1, 10.244.3.2, 10.244.2.5",
            "junk, 10.244.2.5",
            ", 10.244.2.5",
        ] {
            assert_eq!(
                resolve_client_ip(gateway, Some(xff), &trusted, hops(1)),
                ip("10.244.2.5"),
                "{xff:?}"
            );
        }
        // The same when the proxy adds its hop as a line of its own.
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", "10.244.3.1".parse().unwrap());
        headers.append("x-forwarded-for", "10.244.2.5".parse().unwrap());
        assert_eq!(
            resolve_client_ip(
                gateway,
                forwarded_for(&headers).as_deref(),
                &trusted,
                hops(1)
            ),
            ip("10.244.2.5")
        );
    }

    #[test]
    fn a_hop_count_of_several_proxies_takes_the_hop_the_last_one_appended() {
        let trusted = nets(&["10.0.0.0/8"]);
        let peer = ip("10.0.0.1");
        // client → 10.0.0.9 → 10.0.0.1 → Forge, the client inside the range.
        assert_eq!(
            resolve_client_ip(peer, Some("10.0.0.7, 10.0.0.9"), &trusted, hops(2)),
            ip("10.0.0.7")
        );
        // What the client sent in front of it does not count.
        assert_eq!(
            resolve_client_ip(
                peer,
                Some("10.0.0.3, 10.0.0.7, 10.0.0.9"),
                &trusted,
                hops(2)
            ),
            ip("10.0.0.7")
        );
        // A count of one stops at the inner proxy's hop.
        assert_eq!(
            resolve_client_ip(peer, Some("10.0.0.7, 10.0.0.9"), &trusted, hops(1)),
            ip("10.0.0.9")
        );
    }

    #[test]
    fn an_untrusted_hop_ends_the_walk_before_the_hop_count_does() {
        // The request reached the inner proxy without passing the outer one:
        // the hop the outer proxy would have appended is the client's own
        // word, and the untrusted hop to its right is the client.
        let trusted = nets(&["10.0.0.0/8"]);
        let peer = ip("10.0.0.1");
        for xff in ["203.0.113.50, 198.51.100.5", "10.0.0.7, 198.51.100.5"] {
            assert_eq!(
                resolve_client_ip(peer, Some(xff), &trusted, hops(2)),
                ip("198.51.100.5"),
                "{xff:?}"
            );
        }
        // A count larger than the chain changes nothing for such a client.
        assert_eq!(
            resolve_client_ip(peer, Some("198.51.100.5, 10.0.0.9"), &trusted, hops(5)),
            ip("198.51.100.5")
        );
    }

    #[test]
    fn a_hop_count_falls_back_to_the_peer_like_the_walk() {
        let trusted = nets(&["10.0.0.0/8"]);
        let peer = ip("10.0.0.1");
        // Fewer hops than proxies counted, all of them trusted.
        assert_eq!(
            resolve_client_ip(peer, Some("10.0.0.9"), &trusted, hops(2)),
            peer
        );
        // No header at all.
        assert_eq!(resolve_client_ip(peer, None, &trusted, hops(1)), peer);
        // The hop that would decide is empty or unreadable.
        for (xff, count) in [
            ("10.0.0.7, junk", 1),
            ("10.0.0.7, ", 1),
            ("", 1),
            ("junk, 10.0.0.9", 2),
        ] {
            assert_eq!(
                resolve_client_ip(peer, Some(xff), &trusted, hops(count)),
                peer,
                "{xff:?}"
            );
        }
        // An untrusted peer's header is never read, hop count or not.
        assert_eq!(
            resolve_client_ip(ip("203.0.113.9"), Some("10.0.0.7"), &trusted, hops(1)),
            ip("203.0.113.9")
        );
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), Some("10.0.0.7"), &[], hops(1)),
            ip("10.0.0.1")
        );
    }

    #[test]
    fn a_hop_count_reads_mapped_addresses_and_ports() {
        let trusted = nets(&["10.0.0.0/8"]);
        assert_eq!(
            resolve_client_ip(
                ip("::ffff:10.0.0.1"),
                Some("::ffff:10.0.0.7"),
                &trusted,
                hops(1)
            ),
            ip("10.0.0.7")
        );
        assert_eq!(
            resolve_client_ip(ip("10.0.0.1"), Some("10.0.0.7:4711"), &trusted, hops(1)),
            ip("10.0.0.7")
        );
        // A mapped hop of the trusted range is a proxy while proxies are left
        // to count.
        assert_eq!(
            resolve_client_ip(
                ip("10.0.0.1"),
                Some("10.0.0.7, ::ffff:10.0.0.9"),
                &trusted,
                hops(2)
            ),
            ip("10.0.0.7")
        );
    }

    #[test]
    fn ipv4_mapped_entries_are_configured_as_ipv4() {
        // An entry written in the mapped form still matches once peers are
        // canonicalized.
        assert_eq!(
            canonical_net("::ffff:172.17.0.0/112".parse().unwrap()),
            "172.17.0.0/16".parse::<IpNet>().unwrap()
        );
        assert_eq!(
            canonical_net("2001:db8::/32".parse().unwrap()),
            "2001:db8::/32".parse::<IpNet>().unwrap()
        );
        let trusted = vec![canonical_net("::ffff:172.17.0.1/128".parse().unwrap())];
        assert!(is_trusted_peer(ip("172.17.0.1"), &trusted));
        assert!(is_trusted_peer(ip("::ffff:172.17.0.1"), &trusted));
        assert!(!is_trusted_peer(ip("172.17.0.2"), &trusted));
    }
}
