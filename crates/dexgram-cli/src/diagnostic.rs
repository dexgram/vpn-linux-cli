//! Translate TrustTunnel 1.3.0 events. Raw log lines can contain
//! credentials. Retain only state and predefined local messages,
//! including when the TOML parser reports an error.

use crate::Protocol;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Connection {
    generation: u64,
    pub transport: Option<Protocol>,
}

#[derive(Default)]
pub(crate) struct Diagnostic {
    protocol: Protocol,
    pub connected: bool,
    selected: Option<Protocol>,
    generation: u64,
    pub dns_issue: bool,
    reached: bool,
    ping_failed: bool,
    failure: Option<&'static str>,
    fallback: Option<&'static str>,
    ipv4: Option<&'static str>,
    ipv6: Option<&'static str>,
    tls_started: bool,
}

impl Diagnostic {
    pub fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            ..Self::default()
        }
    }

    // A disconnect and reconnect can both occur within one poll or health request.
    pub fn connection(&self) -> Option<Connection> {
        self.connected.then_some(Connection {
            generation: self.generation,
            transport: self.selected,
        })
    }

    const fn disconnected(&mut self) {
        self.connected = false;
        self.selected = None;
    }

    pub fn observe(&mut self, line: &str) {
        let lower = line.to_ascii_lowercase();
        if lower.contains("system dns servers are not set")
            || lower.contains("can't get the list of system dns servers set")
            || lower.contains("can't enable dns leak protection settings")
        {
            self.dns_issue = true;
        }
        if let Some((_, endpoint)) = lower.split_once("selected endpoint: ") {
            self.reached = true;
            let target = endpoint.split_ascii_whitespace().next();
            self.selected = match target.and_then(|value| value.split_once("://")) {
                Some(("tcp", address)) if !address.is_empty() => Some(Protocol::Http2),
                Some(("udp", address)) if !address.is_empty() => Some(Protocol::Http3),
                _ => None,
            };
        }
        if lower.contains("successfully connected to endpoint") {
            *self = Self {
                protocol: self.protocol,
                selected: self.selected,
                connected: true,
                generation: self.generation.wrapping_add(u64::from(!self.connected)),
                dns_issue: self.dns_issue,
                reached: true,
                ..Self::default()
            };
            return;
        }
        if lower.contains("using endpoint:") {
            self.reached = true;
            self.ping_failed = false;
        }
        if lower.contains("waiting recovery:") {
            self.disconnected();
            self.fallback = Some("connection lost, reconnecting");
        }

        self.observe_disconnect(&lower);
        if self.failure.is_some() || self.blocked_tcp_probe(&lower) {
            return;
        }
        if let Some((_, hint)) = MESSAGES.iter().find(|(marker, _)| lower.contains(marker)) {
            self.failure = Some(hint);
            return;
        }

        // After a successful probe, TLS verification or HTTP session
        // setup may still fail.
        if self.reached && !self.connected {
            self.failure = protocol_failure(&lower, self.protocol);
        }

        self.observe_probe(&lower);
    }

    // The stock engine can try TCP internally after a failed QUIC round.
    // A protected TUN still permits only UDP. Wait for the location result
    // before replacing the firewall exception and starting a TCP attempt.
    fn blocked_tcp_probe(&self, lower: &str) -> bool {
        self.protocol == Protocol::Http3
            && self.pending_probe()
            && lower.contains("[hello-location]")
            && (lower.contains("tcp_socket_connect:") || lower.contains("tcp://"))
            && lower.contains("failed to start connection")
            && (lower.contains("operation not permitted") || lower.contains("permission denied"))
    }

    fn observe_disconnect(&mut self, lower: &str) {
        // VPN_EC_* codes from VPN_SS_DISCONNECTED. The generic code 10
        // often follows the original cause.
        let code = lower
            .rsplit_once("error: ")
            .and_then(|(_, suffix)| suffix.split_ascii_whitespace().next());
        let hard_error = match code {
            Some("2") => Some("TrustTunnel configuration rejected (code 2)"),
            Some("3") => Some("local address already in use (code 3)"),
            Some("4") => Some("invalid TrustTunnel engine state (code 4)"),
            Some("5") => Some("VPN authentication failed (code 5)"),
            Some("7") => Some("VPN server certificate rejected (code 7)"),
            Some("8") => Some("VPN certificate not yet valid, check the system clock (code 8)"),
            Some("9") => Some("TrustTunnel network loop stopped (code 9)"),
            Some("11") => Some("VPN server closed the connection (code 11)"),
            _ => None,
        };
        if let Some(reason) = hard_error {
            self.disconnected();
            self.failure = Some(reason);
            return;
        }
        if code == Some("10") {
            self.disconnected();
            self.fallback = Some("initial connection to the VPN server failed (code 10)");
        }
        // One address can fail while another works.
        // Only try another server if the entire location failed.
        if code == Some("6")
            || lower.contains("failed to ping location")
            || lower.contains("none of the endpoints were pinged successfully")
            || lower.contains("none of the endpoints has been pinged successfully")
        {
            self.disconnected();
            self.ping_failed = true;
        }
    }

    // net/src/ping.cpp labels each probe with the transport and address.
    fn observe_probe(&mut self, lower: &str) {
        if lower.contains("starting tls handshake") && lower.contains("[hello-location]") {
            self.tls_started = true;
        }
        let scheme = match self.protocol {
            Protocol::Http2 => "tcp://",
            Protocol::Http3 => "udp://",
        };
        let Some((_, target)) = lower.split_once(scheme) else {
            return;
        };
        let Some((_, address)) = target.split_once(" (") else {
            return;
        };
        let Some(detail) = ping_detail(target) else {
            return;
        };
        if address.starts_with('[') {
            self.ipv6 = Some(detail);
        } else {
            self.ipv4 = Some(detail);
        }
    }

    pub fn pending_probe(&self) -> bool {
        !self.reached && self.failure.is_none() && self.selected.is_none()
    }

    pub fn can_retry(&self) -> bool {
        self.ping_failed && self.pending_probe()
    }

    pub fn reason(&self) -> Option<String> {
        if let Some(reason) = self.failure {
            return Some(reason.into());
        }
        if self.ping_failed {
            let mut reason = String::from("connection probe failed on port 443");
            for (family, detail) in [("IPv4", self.ipv4), ("IPv6", self.ipv6)] {
                if let Some(detail) = detail {
                    reason.push_str(" · ");
                    reason.push_str(family);
                    reason.push(' ');
                    reason.push_str(detail);
                }
            }
            if self.tls_started {
                reason.push_str(" · the engine started the TLS handshake");
            }
            return Some(reason);
        }
        self.fallback.map(str::to_owned)
    }
}

const MESSAGES: &[(&str, &str)] = &[
    (
        "407 proxy authentication",
        "VPN authentication failed (407)",
    ),
    ("authentication failed", "VPN authentication failed"),
    (
        "proxy authentication required",
        "VPN authentication failed (407)",
    ),
    (
        "failed to verify certificate",
        "VPN server certificate rejected",
    ),
    (
        "certificate verify failed",
        "VPN server certificate rejected",
    ),
    (
        "failed to parse config",
        "TrustTunnel configuration rejected",
    ),
    ("failed parsing configuration", "invalid TOML configuration"),
    ("address already in use", "SOCKS5 port already in use"),
    (
        "failed to bind socket to interface",
        "cannot bind the connection to the network interface",
    ),
    (
        "failed to protect socket",
        "cannot select a network interface",
    ),
    ("permission denied", "network access denied by the system"),
    ("operation not permitted", "operation blocked by the system"),
    (
        "failed to start network monitor",
        "network monitoring unavailable",
    ),
    (
        "couldn't detect active network interface",
        "no active network interface detected",
    ),
    ("failed to collect dns servers", "cannot read DNS settings"),
    ("failed to create an ssl object", "cannot initialize TLS"),
    ("failed to create listener", "cannot create the listener"),
    ("failed to start listening", "cannot start the listener"),
];

fn protocol_failure(lower: &str, protocol: Protocol) -> Option<&'static str> {
    if lower.contains("unexpected protocol is selected by server") {
        Some(match protocol {
            Protocol::Http2 => "the VPN server did not negotiate HTTP/2 (ALPN)",
            Protocol::Http3 => "the VPN server did not negotiate HTTP/3 (ALPN)",
        })
    } else if lower.contains("failed to start http session with endpoint")
        || lower.contains("failed to initiate http2 session")
        || lower.contains("failed to initiate http3 session")
    {
        Some(match protocol {
            Protocol::Http2 => "cannot open an HTTP/2 session",
            Protocol::Http3 => "cannot open an HTTP/3 session",
        })
    } else if lower.contains("ssl handshake completed with error")
        || lower.contains("error in tls handshake")
    {
        Some("TLS handshake with the VPN server failed")
    } else if lower.contains("got eof from endpoint") {
        Some("the VPN server closed the connection during session setup")
    } else {
        None
    }
}

fn ping_detail(line: &str) -> Option<&'static str> {
    [
        ("network is unreachable", "no network route"),
        ("network unreachable", "no network route"),
        ("no route to host", "no route to host"),
        ("host is unreachable", "no route to host"),
        ("address family not supported", "unsupported"),
        ("connection refused", "connection refused"),
        ("connection reset", "connection reset"),
        ("timed out", "timed out"),
        (
            "unexpected eof during tls handshake",
            "connection closed during TLS",
        ),
        ("error in tls handshake", "TLS handshake failed"),
        ("failed to get a response", "no usable response"),
        ("failed to start connection", "cannot open connection"),
    ]
    .into_iter()
    .find(|(key, _)| line.contains(key))
    .map(|(_, hint)| hint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_diagnostics_use_udp_and_keep_the_protocol_after_recovery() {
        let mut state = Diagnostic::new(Protocol::Http3);
        state.observe("Round 1: udp://vpn.test (192.0.2.1:443) via wlan0: Timed out");
        state.observe("Failed to ping location");
        assert!(state.reason().unwrap().contains("IPv4 timed out"));
        state.observe("Successfully connected to endpoint");
        state.observe("Waiting recovery: to next=5000ms error=1");
        state.observe("Failed to start HTTP session with endpoint: private");
        assert_eq!(
            state.reason().as_deref(),
            Some("cannot open an HTTP/3 session")
        );
    }

    #[test]
    fn a_denied_internal_tcp_probe_does_not_hide_the_quic_failure() {
        let mut state = Diagnostic::new(Protocol::Http3);
        for line in [
            "PING on_timer: [hello-location] Round 1: udp://vpn.test (192.0.2.1:443) via wlan0: Timed out",
            "TCP_SOCKET tcp_socket_connect: [hello-location] Failed to start connection (bufferevent_socket_connect returned error): Operation not permitted (1)",
            "PING do_connect: [hello-location] Round 2: tcp://vpn.test (192.0.2.1:443) via wlan0: Failed to start connection: (1) Operation not permitted",
        ] {
            state.observe(line);
            assert!(!state.can_retry());
        }
        state.observe("None of the endpoints has been pinged successfully");
        assert!(state.can_retry());
        assert!(state.reason().unwrap().contains("IPv4 timed out"));
        state.observe("Error: 7");
        assert!(!state.can_retry());

        for (protocol, scheme) in [(Protocol::Http2, "tcp"), (Protocol::Http3, "udp")] {
            let mut denied = Diagnostic::new(protocol);
            denied.observe(&format!(
                "PING do_connect: [hello-location] {scheme}://vpn.test Failed to start connection: (1) Operation not permitted"
            ));
            denied.observe("Failed to ping location");
            assert!(!denied.can_retry());
            assert!(denied.reason().unwrap().contains("blocked by the system"));
        }
    }

    #[test]
    fn report_both_families_even_after_generic_disconnect() {
        let mut state = Diagnostic::new(Protocol::Http2);
        for line in [
            "PING [hello-location] Round 1: tcp://vpn.test ([2001:db8::1]:443) via wlan0: Failed to get a response: (101) Network is unreachable",
            "TCP_SOCKET [hello-location] [id=2/192.0.2.1:443] Starting TLS handshake (profile=chrome)...",
            "PING [hello-location] Round 1: tcp://vpn.test (192.0.2.1:443) via wlan0: Timed out",
            "Failed to ping location",
            "Error: 10 Number of connection attempts exceeded",
        ] {
            state.observe(line);
        }
        let reason = state.reason().unwrap();
        assert!(reason.contains("IPv4 timed out"));
        assert!(reason.contains("IPv6 no network route"));
        assert!(reason.contains("TLS"));
        assert!(!reason.contains("vpn.test") && !reason.contains("wlan0"));
        assert!(state.can_retry());
    }

    #[test]
    fn a_single_failed_address_is_not_a_location_failure() {
        let mut state = Diagnostic::new(Protocol::Http2);
        state.observe(
            "Failed to ping endpoint vpn.test ([2001:db8::1]:443) - error code PING_SOCKET_ERROR",
        );
        assert!(!state.can_retry());
        assert!(state.reason().is_none());
        state.observe("Failed to ping location");
        state.observe("Using endpoint: vpn.test");
        assert!(!state.can_retry());
        state.observe("Successfully connected to endpoint");
        assert!(state.connected);
        assert!(state.reason().is_none());
        state.observe("Waiting recovery: to next=5000ms error=1 Failed to ping location");
        assert!(!state.can_retry());
    }

    #[test]
    fn a_new_connection_clears_probe_details_but_retains_the_dns_warning() {
        let mut state = Diagnostic::new(Protocol::Http2);
        for line in [
            "Can't enable DNS leak protection settings",
            "tcp://vpn.test (192.0.2.1:443) Connection refused",
            "[hello-location] Starting TLS handshake",
            "Error: 6",
            "Successfully connected to endpoint",
        ] {
            state.observe(line);
        }
        assert!(state.connected && state.dns_issue);
        state.observe("Error: 6");
        assert!(!state.connected && !state.can_retry());
        assert_eq!(
            state.reason().as_deref(),
            Some("connection probe failed on port 443")
        );
    }

    #[test]
    fn a_specific_failure_wins_over_the_last_ping_or_exit_code() {
        for (error, hint) in [
            ("Error: 5 private", "authentication"),
            ("407 Proxy Authentication Required", "407"),
            ("Failed to verify certificate: private", "certificate"),
            ("Error: 8 private", "clock"),
            (
                "Failed to bind socket to interface: (1) Operation not permitted",
                "interface",
            ),
            ("Failed to parse config private", "configuration"),
        ] {
            let mut state = Diagnostic::new(Protocol::Http2);
            state.observe("Failed to ping location");
            state.observe(error);
            state.observe("Error: 6 None of the endpoints were pinged successfully");
            state.observe("Error: 10 Number of connection attempts exceeded");
            let reason = state.reason().unwrap();
            assert!(reason.contains(hint), "{reason}");
            assert!(!reason.contains("private"));
            assert!(!state.can_retry());
        }
    }

    #[test]
    fn the_protocol_failure_after_a_ping_is_kept_without_the_remote_text() {
        for (line, expected) in [
            ("SSL handshake completed with error: private", "TLS"),
            ("Unexpected protocol is selected by server: private", "ALPN"),
            (
                "Failed to start HTTP session with endpoint: private",
                "HTTP/2",
            ),
        ] {
            let mut state = Diagnostic::new(Protocol::Http2);
            state.observe("Using endpoint: vpn.test, ping=15ms");
            state.observe(line);
            state.observe("Failed to ping location");
            state.observe("Error: 10 Number of connection attempts exceeded");
            let reason = state.reason().unwrap();
            assert!(reason.contains(expected), "{reason}");
            assert!(!reason.contains("private"));
            assert!(!state.can_retry());
        }
    }
}
