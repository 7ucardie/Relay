//! What an address is (this Mac, the local network, the internet) and what a port is
//! usually used for.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    /// This Mac talking to itself.
    Loopback,
    /// Not routed on the internet: a home or office network, a VPN, link-local.
    Private,
    /// One sender, many receivers; includes broadcast.
    Multicast,
    Public,
    /// No address at all: `*` in nettop, or 0.0.0.0 and `::`.
    Unspecified,
}

impl Class {
    pub fn label(self) -> &'static str {
        match self {
            Class::Loopback => "loopback",
            Class::Private => "private",
            Class::Multicast => "multicast",
            Class::Public => "public",
            Class::Unspecified => "any",
        }
    }
}

pub fn classify(addr: IpAddr) -> Class {
    match addr {
        IpAddr::V4(a) => classify_v4(a),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => classify_v4(v4),
            None => classify_v6(a),
        },
    }
}

fn classify_v4(a: Ipv4Addr) -> Class {
    let o = a.octets();
    if a.is_unspecified() {
        Class::Unspecified
    } else if a.is_loopback() {
        Class::Loopback
    } else if a.is_multicast() || a.is_broadcast() {
        Class::Multicast
    } else if a.is_private() || a.is_link_local() || cgnat(o) {
        Class::Private
    } else {
        Class::Public
    }
}

/// 100.64.0.0/10: shared by carriers for NAT, and what Tailscale hands out.
fn cgnat(o: [u8; 4]) -> bool {
    o[0] == 100 && (o[1] & 0xC0) == 64
}

fn classify_v6(a: Ipv6Addr) -> Class {
    let first = a.segments()[0];
    if a.is_unspecified() {
        Class::Unspecified
    } else if a.is_loopback() {
        Class::Loopback
    } else if first & 0xFF00 == 0xFF00 {
        Class::Multicast
    } else if link_local_v6(a) || first & 0xFE00 == 0xFC00 {
        Class::Private
    } else {
        Class::Public
    }
}

fn link_local_v6(a: Ipv6Addr) -> bool {
    a.segments()[0] & 0xFFC0 == 0xFE80
}

/// The class in a sentence, for the inspector.
pub fn explain(addr: IpAddr) -> &'static str {
    let v4 = match addr {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(a) => a.to_ipv4_mapped(),
    };
    match (classify(addr), v4, addr) {
        (Class::Loopback, ..) => "Loopback: this Mac talking to itself",
        (Class::Unspecified, ..) => "Any address",
        (Class::Multicast, Some(a), _) if a.is_broadcast() => {
            "Broadcast: everyone on the local network"
        }
        (Class::Multicast, ..) => "Multicast: a group of listeners, usually on the local network",
        (Class::Private, Some(a), _) if a.is_link_local() => {
            "Private: link-local, self-assigned on this network"
        }
        (Class::Private, Some(a), _) if cgnat(a.octets()) => {
            "Private: carrier-grade NAT range (100.64/10), also used by VPNs such as Tailscale"
        }
        (Class::Private, Some(_), _) => "Private: a local network address (RFC 1918)",
        (Class::Private, None, IpAddr::V6(a)) if link_local_v6(a) => {
            "Private: link-local, only valid on this network"
        }
        (Class::Private, ..) => "Private: a unique local address (ULA), not routed on the internet",
        (Class::Public, ..) => "Public: on the internet",
    }
}

/// Whether a reverse lookup can say anything. Never for wildcard, loopback or multicast;
/// link-local addresses only mean something together with an interface.
pub fn resolvable(addr: IpAddr) -> bool {
    match classify(addr) {
        Class::Public => true,
        Class::Private => match addr {
            IpAddr::V4(a) => !a.is_link_local(),
            IpAddr::V6(a) => !link_local_v6(a),
        },
        _ => false,
    }
}

/// Sorted by port, for the binary search.
const PORTS: [(u16, &str); 61] = [
    (20, "ftp-data"),
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (53, "dns"),
    (67, "dhcp"),
    (68, "dhcp"),
    (80, "http"),
    (88, "kerberos"),
    (110, "pop3"),
    (123, "ntp"),
    (137, "netbios"),
    (138, "netbios"),
    (139, "netbios"),
    (143, "imap"),
    (161, "snmp"),
    (389, "ldap"),
    (443, "https"),
    (445, "smb"),
    (465, "smtps"),
    (500, "ike"),
    (514, "syslog"),
    (515, "lpd"),
    (548, "afp"),
    (554, "rtsp"),
    (587, "mail submission"),
    (631, "ipp"),
    (636, "ldaps"),
    (853, "dns over tls"),
    (993, "imaps"),
    (995, "pop3s"),
    (1194, "openvpn"),
    (1433, "sql server"),
    (1883, "mqtt"),
    (1900, "ssdp"),
    (3283, "apple remote desktop"),
    (3306, "mysql"),
    (3389, "rdp"),
    (3478, "stun"),
    (3689, "daap"),
    (4500, "ipsec"),
    (5000, "airplay"),
    (5060, "sip"),
    (5222, "xmpp"),
    (5223, "apple push"),
    (5228, "google push"),
    (5353, "mdns"),
    (5432, "postgres"),
    (5900, "vnc"),
    (6379, "redis"),
    (7000, "airplay"),
    (8080, "http-alt"),
    (8443, "https-alt"),
    (8883, "mqtt over tls"),
    (9100, "printing"),
    (11434, "ollama"),
    (27017, "mongodb"),
    (32400, "plex"),
    (41641, "tailscale"),
    (51820, "wireguard"),
];

/// What a port is usually used for. The port only suggests it: nothing checks the traffic.
pub fn port_name(port: u16) -> Option<&'static str> {
    PORTS
        .binary_search_by_key(&port, |&(p, _)| p)
        .ok()
        .map(|i| PORTS[i].1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(text: &str) -> Class {
        classify(text.parse().unwrap())
    }

    #[test]
    fn ipv4_classes() {
        assert_eq!(class("127.0.0.1"), Class::Loopback);
        assert_eq!(class("127.8.9.10"), Class::Loopback);
        assert_eq!(class("10.1.2.3"), Class::Private);
        assert_eq!(class("172.16.0.1"), Class::Private);
        assert_eq!(class("172.31.255.255"), Class::Private);
        assert_eq!(class("172.32.0.1"), Class::Public);
        assert_eq!(class("192.168.1.20"), Class::Private);
        assert_eq!(class("169.254.10.1"), Class::Private);
        assert_eq!(class("100.64.0.1"), Class::Private);
        assert_eq!(class("100.127.255.255"), Class::Private);
        assert_eq!(class("100.128.0.1"), Class::Public);
        assert_eq!(class("100.63.0.1"), Class::Public);
        assert_eq!(class("224.0.0.251"), Class::Multicast);
        assert_eq!(class("239.255.255.250"), Class::Multicast);
        assert_eq!(class("255.255.255.255"), Class::Multicast);
        assert_eq!(class("0.0.0.0"), Class::Unspecified);
        assert_eq!(class("198.51.100.7"), Class::Public);
        assert_eq!(class("203.0.113.9"), Class::Public);
    }

    #[test]
    fn ipv6_classes() {
        assert_eq!(class("::1"), Class::Loopback);
        assert_eq!(class("::"), Class::Unspecified);
        assert_eq!(class("fe80::1"), Class::Private);
        assert_eq!(class("febf::1"), Class::Private);
        assert_eq!(class("fd12:3456::1"), Class::Private);
        assert_eq!(class("fc00::1"), Class::Private);
        assert_eq!(class("ff02::fb"), Class::Multicast);
        assert_eq!(class("2001:db8::1"), Class::Public);
        // An IPv4 address inside an IPv6 socket is what the IPv4 address is.
        assert_eq!(class("::ffff:127.0.0.1"), Class::Loopback);
        assert_eq!(class("::ffff:192.168.1.1"), Class::Private);
        assert_eq!(class("::ffff:198.51.100.7"), Class::Public);
    }

    #[test]
    fn only_addresses_with_a_possible_name_are_looked_up() {
        let ok = |text: &str| resolvable(text.parse().unwrap());
        assert!(ok("198.51.100.7") && ok("2001:db8::1"));
        assert!(ok("192.168.1.20") && ok("100.64.0.1") && ok("fd12:3456::1"));
        assert!(!ok("127.0.0.1") && !ok("::1"));
        assert!(!ok("0.0.0.0") && !ok("::"));
        assert!(!ok("224.0.0.251") && !ok("ff02::fb") && !ok("255.255.255.255"));
        assert!(!ok("169.254.10.1") && !ok("fe80::1"));
    }

    #[test]
    fn explanations() {
        let say = |text: &str| explain(text.parse().unwrap());
        assert!(say("127.0.0.1").starts_with("Loopback"));
        assert!(say("192.168.1.20").contains("RFC 1918"));
        assert!(say("100.64.0.1").contains("100.64/10"));
        assert!(say("169.254.10.1").contains("link-local"));
        assert!(say("fe80::1").contains("link-local"));
        assert!(say("fd12:3456::1").contains("ULA"));
        assert!(say("255.255.255.255").starts_with("Broadcast"));
        assert!(say("ff02::fb").starts_with("Multicast"));
        assert!(say("2001:db8::1").starts_with("Public"));
    }

    #[test]
    fn well_known_ports() {
        for (port, name) in [
            (22, "ssh"),
            (53, "dns"),
            (80, "http"),
            (123, "ntp"),
            (443, "https"),
            (993, "imaps"),
            (5223, "apple push"),
            (5353, "mdns"),
        ] {
            assert_eq!(port_name(port), Some(name));
        }
        assert_eq!(port_name(49152), None);
        assert_eq!(port_name(0), None);
        assert!(PORTS.windows(2).all(|w| w[0].0 < w[1].0));
    }
}
