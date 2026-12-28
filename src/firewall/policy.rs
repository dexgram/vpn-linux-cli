//! Render a single nft transaction from typed values. Never interpolate a
//! host name, account, process argument or configuration string into a rule.
use super::{exclude::Classes, interface::Link, net_cls, routing::MARK};
use std::fmt::Write;
use std::net::SocketAddr;

pub(super) const TABLE: &str = "inet dexgram_vpn";
pub(super) const OWNER: &str = "dexgram_v1";
pub(crate) const INTERFACE: &str = "dexgram0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase<'a> {
    Blocked,
    Bootstrap,
    Api,
    Connecting,
    Connected(&'a Link),
    Excluding(&'a Link, &'a Classes),
}

impl Phase<'_> {
    pub fn label(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Bootstrap => "bootstrap",
            Self::Api => "api",
            Self::Connecting => "connecting",
            Self::Connected(_) | Self::Excluding(..) => "connected",
        }
    }
}

pub(super) struct Policy<'a> {
    pub phase: Phase<'a>,
    pub allow_lan: bool,
    pub peers: &'a [SocketAddr],
}

impl Policy<'_> {
    pub fn batch(&self, replace: bool) -> String {
        let mut batch = String::new();
        if replace {
            writeln!(batch, "delete table {TABLE}").unwrap();
        }
        // A concurrent name collision must abort the whole transaction.
        writeln!(batch, "create table {TABLE}").unwrap();
        writeln!(batch, "add chain {TABLE} {OWNER}_{}", self.phase.label()).unwrap();
        for hook in ["input", "output", "forward"] {
            writeln!(
                batch,
                "add chain {TABLE} {hook} {{ type filter hook {hook} priority -10; policy drop; }}"
            )
            .unwrap();
        }
        if let Phase::Excluding(link, classes) = self.phase {
            exclusion_rules(&mut batch, link, classes);
        }
        let mut rule =
            |chain: &str, expr: &str| writeln!(batch, "add rule {TABLE} {chain} {expr}").unwrap();
        rule("output", "oifname \"lo\" accept");
        rule("input", "iifname \"lo\" accept");
        // Only DHCP discovery and local IPv6 neighbor discovery can use
        // physical links without an endpoint or a LAN exception.
        rule(
            "output",
            "ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
        );
        rule(
            "input",
            "meta nfproto ipv4 udp sport 67 udp dport 68 accept",
        );
        rule(
            "output",
            "ip6 saddr fe80::/10 ip6 daddr { ff02::1:2, ff05::1:3 } udp sport 546 udp dport 547 accept",
        );
        rule(
            "input",
            "ip6 saddr fe80::/10 ip6 daddr fe80::/10 udp sport 547 udp dport 546 accept",
        );
        rule(
            "output",
            "ip6 hoplimit 255 ip6 daddr ff02::2 icmpv6 type nd-router-solicit accept",
        );
        rule(
            "output",
            "ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
        );
        rule(
            "input",
            "ip6 hoplimit 255 ip6 saddr fe80::/10 icmpv6 type nd-router-advert accept",
        );
        rule(
            "input",
            "ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
        );

        // Require both the device index and the name. Never let a physical
        // interface impersonate the tunnel through the LAN exceptions.
        if let Phase::Connected(link) | Phase::Excluding(link, _) = self.phase {
            rule(
                "output",
                &format!("meta oif {} oifname \"{INTERFACE}\" accept", link.index),
            );
            rule(
                "input",
                &format!("meta iif {} iifname \"{INTERFACE}\" accept", link.index),
            );
            for ip in &link.addresses {
                let family = if ip.is_ipv4() { "ip" } else { "ip6" };
                rule("input", &format!("{family} daddr {ip} drop"));
                rule("output", &format!("{family} saddr {ip} drop"));
            }
        }
        // Replies, including path MTU errors, are allowed inbound only.
        // Never allow all existing outbound connections or all root HTTPS.
        rule("input", "meta l4proto { 1, 58 } ct state related accept");
        if self.phase != Phase::Blocked {
            for peer in self.peers {
                let family = if peer.is_ipv4() { "ip" } else { "ip6" };
                rule(
                    "output",
                    &format!(
                        "meta skuid 0 {family} daddr {} tcp dport {} accept",
                        peer.ip(),
                        peer.port()
                    ),
                );
                rule(
                    "input",
                    &format!(
                        "{family} saddr {} tcp sport {} ct state established accept",
                        peer.ip(),
                        peer.port()
                    ),
                );
            }
        }
        if self.allow_lan {
            // Local resolvers may otherwise forward requests over the physical link.
            for proto in ["udp", "tcp"] {
                rule("output", &format!("{proto} dport {{ 53, 853 }} drop"));
            }
            for (family, networks) in [
                (
                    "ip",
                    "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }",
                ),
                ("ip6", "{ fc00::/7, fe80::/10 }"),
            ] {
                rule("output", &format!("{family} daddr {networks} accept"));
                rule("input", &format!("{family} saddr {networks} accept"));
            }
        }
        batch
    }
}

// Match both the socket owner and its inherited network class. A route
// hook triggers a second lookup after setting the packet mark.
// The initial lookup may already have selected a TUN source address, so
// masquerade those flows and accept only their conntracked replies.
fn exclusion_rules(batch: &mut String, link: &Link, classes: &Classes) {
    for (name, hook) in [
        ("split_route", "route hook output priority -160"),
        ("split_reply", "filter hook prerouting priority -160"),
        ("split_egress", "filter hook postrouting priority filter"),
        ("split_nat", "nat hook postrouting priority srcnat"),
    ] {
        writeln!(
            batch,
            "add chain {TABLE} {name} {{ type {hook}; policy accept; }}"
        )
        .unwrap();
    }
    let mut rule =
        |chain: &str, expr: &str| writeln!(batch, "add rule {TABLE} {chain} {expr}").unwrap();
    // Keep loopback, LAN policy, multicast, DNS and DoT on their usual paths.
    rule("split_route", "oifname \"lo\" return");
    rule(
        "split_route",
        "ip daddr { 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } return",
    );
    rule("split_route", "ip6 daddr != 2000::/3 return");
    rule("split_route", "tcp dport { 53, 853 } return");
    rule("split_route", "udp dport { 53, 853 } return");
    let outbound = format!("ct mark {MARK} ct direction original");
    let direct = format!("meta mark {MARK} {outbound}");
    for &uid in classes.keys() {
        let socket = format!("meta skuid {uid} meta cgroup {:#x}", net_cls::class_id(uid));
        rule(
            "split_route",
            &format!(
                "meta l4proto {{ tcp, udp }} ct direction original {socket} ct mark set {MARK} meta mark set {MARK}"
            ),
        );
        // Check the socket and both marks here. LOCAL_OUT still exposes
        // the original output device even after a new route was selected.
        rule("output", &format!("{direct} {socket} accept"));
    }
    rule("output", &format!("meta mark {MARK} drop"));

    // POST_ROUTING sees the final device. Use a filter before source NAT
    // so the guard also runs for established connections after a route
    // change. The NAT chain only processes the first packet of each flow.
    rule(
        "split_egress",
        &format!("{outbound} meta mark != {MARK} drop"),
    );
    rule(
        "split_egress",
        &format!("{outbound} meta oif {} drop", link.index),
    );
    rule(
        "split_egress",
        &format!("{outbound} oifname {{ \"{INTERFACE}\", \"lo\" }} drop"),
    );
    rule("split_nat", &format!("{direct} masquerade"));

    // Restore the mark before host reverse path filtering, including on NixOS.
    rule(
        "split_reply",
        &format!(
            "iifname != \"{INTERFACE}\" ct direction reply ct mark {MARK} meta mark set {MARK}"
        ),
    );
    rule(
        "input",
        &format!(
            "iifname != \"{INTERFACE}\" ct direction reply ct mark {MARK} ct state established accept"
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_connected_opt_in_can_exclude_a_socket() {
        let link = Link {
            index: 9,
            addresses: vec!["172.16.0.2".parse().unwrap()],
        };
        let batch = |phase| {
            Policy {
                phase,
                peers: &[],
                allow_lan: false,
            }
            .batch(true)
        };
        for phase in [
            Phase::Blocked,
            Phase::Bootstrap,
            Phase::Api,
            Phase::Connecting,
            Phase::Connected(&link),
        ] {
            let rules = batch(phase);
            for value in ["meta cgroup", MARK, "split_", "masquerade", "policy accept"] {
                assert!(!rules.contains(value));
            }
        }
        let classes = Classes::from([(0, 40), (1000, 42), (1001, 77)]);
        let rules = batch(Phase::Excluding(&link, &classes));
        assert_eq!(rules.matches("policy drop").count(), 3);
        assert_eq!(rules.matches("policy accept").count(), 4);
        assert!(!rules.contains("forward accept"));
        let socket = "meta skuid 1000 meta cgroup 0x444703e8".to_string();
        let other = "meta skuid 1001 meta cgroup 0x444703e9".to_string();
        let root = "meta skuid 0 meta cgroup 0x44470000".to_string();
        for expected in [&socket, &other, &root] {
            assert_eq!(rules.matches(expected).count(), 2);
        }
        assert_eq!(rules.matches("meta cgroup").count(), 6);
        assert!(!rules.contains("socket cgroupv2"));
        assert_eq!(rules.matches("masquerade").count(), 1);
        assert!(!rules.contains("meta skuid 1002"));
        assert!(rules.contains(&format!(
            "ct direction original {socket} ct mark set {MARK} meta mark set {MARK}"
        )));
        assert!(rules.contains(&format!(
            "output meta mark {MARK} ct mark {MARK} ct direction original {socket} accept"
        )));
        assert!(rules.contains(&format!(
            "ct direction reply ct mark {MARK} ct state established accept"
        )));
        assert!(rules.contains("type route hook output priority -160"));
        assert!(rules.contains("type nat hook postrouting priority srcnat"));
        assert!(rules.contains("type filter hook prerouting priority -160"));
        for skip in [
            "tcp dport { 53, 853 } return",
            "udp dport { 53, 853 } return",
            "oifname \"lo\" return",
            "192.168.0.0/16",
            "ip6 daddr != 2000::/3 return",
        ] {
            assert!(rules.find(skip).unwrap() < rules.find(&socket).unwrap());
        }
        // A forged packet mark must not reach the normal TUN allow rule.
        assert!(
            rules
                .find(&format!("output meta mark {MARK} drop"))
                .unwrap()
                < rules
                    .find("meta oif 9 oifname \"dexgram0\" accept")
                    .unwrap()
        );
    }

    #[test]
    fn check_the_final_interface_after_rerouting_on_every_packet() {
        let link = Link {
            index: 27,
            addresses: vec!["172.16.0.2".parse().unwrap()],
        };
        let classes = Classes::from([(1000, 7)]);
        let rules = Policy {
            phase: Phase::Excluding(&link, &classes),
            allow_lan: false,
            peers: &[],
        }
        .batch(false);

        // LOCAL_OUT can still report dexgram0 after the mark has changed
        // the route. An oif check here would drop the first outbound SYN.
        let output = rules
            .lines()
            .find(|line| {
                line.contains(" output ")
                    && line.contains("meta cgroup")
                    && line.ends_with(" accept")
            })
            .unwrap();
        assert!(!output.contains("oif"), "{output}");
        assert!(rules.contains(
            "split_egress { type filter hook postrouting priority filter; policy accept; }"
        ));
        let guard = format!("split_egress ct mark {MARK} ct direction original");
        assert!(rules.contains(&format!("{guard} meta oif 27 drop")));
        assert!(rules.contains(&format!("{guard} oifname {{ \"dexgram0\", \"lo\" }} drop")));
        assert!(rules.contains(&format!("{guard} meta mark != {MARK} drop")));
        assert!(rules.contains(&format!(
            "split_nat meta mark {MARK} ct mark {MARK} ct direction original masquerade"
        )));
    }

    #[test]
    fn only_a_confirmed_interface_is_allowed_and_forwarding_is_closed() {
        let peers = [
            "192.0.2.5:443".parse().unwrap(),
            "[2001:db8::5]:443".parse().unwrap(),
        ];
        let link = Link {
            index: 21,
            addresses: vec!["172.16.0.2".parse().unwrap()],
        };
        for phase in [
            Phase::Blocked,
            Phase::Bootstrap,
            Phase::Api,
            Phase::Connecting,
            Phase::Connected(&link),
        ] {
            let text = Policy {
                phase,
                peers: &peers,
                allow_lan: false,
            }
            .batch(true);
            assert!(
                text.starts_with("delete table inet dexgram_vpn\ncreate table inet dexgram_vpn\n")
            );
            assert_eq!(text.matches("policy drop").count(), 3);
            assert_eq!(
                text.contains("meta oif 21 oifname \"dexgram0\" accept"),
                phase == Phase::Connected(&link)
            );
            assert_eq!(
                text.contains("meta skuid 0 ip daddr 192.0.2.5 tcp dport 443 accept"),
                phase != Phase::Blocked
            );
            assert_eq!(
                text.contains("meta skuid 0 ip6 daddr 2001:db8::5 tcp dport 443 accept"),
                phase != Phase::Blocked
            );
            for unexpected in [
                "output ct state",
                "flush",
                "192.168.",
                "tun0",
                "policy accept",
                "forward accept",
            ] {
                assert!(!text.contains(unexpected));
            }
        }
    }

    #[test]
    fn lan_exceptions_cannot_open_plain_dns_or_dot() {
        let text = Policy {
            phase: Phase::Connected(&Link {
                index: 9,
                addresses: vec!["172.16.0.2".parse().unwrap(), "fd01::2".parse().unwrap()],
            }),
            allow_lan: true,
            peers: &[],
        }
        .batch(false);
        assert!(text.starts_with("create table"));
        for deny in [
            "input ip daddr 172.16.0.2 drop",
            "input ip6 daddr fd01::2 drop",
            "output ip saddr 172.16.0.2 drop",
        ] {
            assert!(text.find(deny).unwrap() < text.find("192.168.0.0/16").unwrap());
        }
        assert!(text.contains("ip daddr 255.255.255.255 udp sport 68"));
        assert!(text.contains("ip6 daddr { ff02::1:2, ff05::1:3 } udp sport 546"));
        for proto in ["tcp", "udp"] {
            let deny = text
                .find(&format!("{proto} dport {{ 53, 853 }} drop"))
                .unwrap();
            assert!(text.find("oifname \"dexgram0\"").unwrap() < deny);
            assert!(deny < text.find("192.168.0.0/16").unwrap());
            assert!(deny < text.find("fc00::/7").unwrap());
        }
    }
}
