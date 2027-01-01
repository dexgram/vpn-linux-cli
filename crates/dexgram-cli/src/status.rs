//! Translate Linux engine events into the shared status format.
use dexgram_cli_support::status::Dns;
#[cfg(test)]
pub use dexgram_cli_support::status::write_json;
pub use dexgram_cli_support::status::{MAX_REPLY_BYTES, Status};
use dexgram_vpn::{Event, KillSwitch, Mode};

// The socket worker and switch eligibility check read the same snapshot.
// Keep TUN settings and the engine's DNS advisory across recovery.
pub struct ConnectionStatus {
    current: Status,
    pending_protocol: Option<dexgram_vpn::Protocol>,
    protected_tun: bool,
    dns: Dns,
    dns_issue: bool,
}

impl Default for ConnectionStatus {
    fn default() -> Self {
        Self::new(None, false)
    }
}

impl ConnectionStatus {
    pub fn new(protection: Option<KillSwitch>, custom_dns: bool) -> Self {
        Self {
            pending_protocol: None,
            current: Status::default(),
            protected_tun: protection.is_some_and(|policy| policy.enabled),
            dns: if custom_dns {
                Dns::Custom
            } else {
                Dns::Default
            },
            dns_issue: false,
        }
    }

    pub const fn connected(&self) -> bool {
        self.current.connected()
    }

    pub fn snapshot(&self) -> Status {
        self.current.clone()
    }

    pub fn observe(&mut self, event: &Event<'_>) {
        match event {
            Event::Transport(protocol) => self.pending_protocol = Some(*protocol),
            Event::Connecting(s) => {
                self.pending_protocol = None;
                self.current = Status::connecting(s);
                self.dns_issue = false;
            }
            Event::Verifying(port) => self.current.verifying(*port),
            Event::Recovering => {
                self.pending_protocol = None;
                self.current.recovering();
            }
            Event::Connected(Mode::Socks(port)) => self.current.connected_socks(*port),
            Event::Connected(Mode::Tun) => {
                self.current
                    .connected_tun(self.protected_tun, self.dns, self.dns_issue);
            }
            Event::DnsWarning => {
                self.current.dns_warning();
                self.dns_issue = true;
            }
            Event::Failed => {
                self.pending_protocol = None;
                self.current = Status::unavailable();
            }
            Event::Connected(Mode::Check(_))
            | Event::Catalog(_)
            | Event::Checked
            | Event::Trying(_)
            | Event::Retrying(_)
            | Event::Gateway { .. } => {}
        }
        if matches!(event, Event::Connected(_))
            && let Some(protocol) = self.pending_protocol.take()
        {
            self.current.set_protocol(protocol);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context, Result};
    use dexgram_core::{Catalog, Server};
    use serde_json::{Value, json};

    fn gateway(city: &str) -> Server {
        let data = json!([{
            "country":"CA", "city":city, "domain":"ca.test",
            "ipv4":"192.0.2.1", "ipv6":"2001:db8::1", "token":"private-value",
            "premiumOnly":true, "loadRate":25
        }]);
        Catalog::from_snapshot(&serde_json::to_vec(&data).unwrap())
            .unwrap()
            .into_servers()
            .pop()
            .unwrap()
    }

    fn round_trip(status: Status) -> Value {
        let bytes = status.encode().unwrap();
        assert!(bytes.len() <= MAX_REPLY_BYTES);
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(!text.chars().any(char::is_control));
        let status = Status::decode(text).unwrap();
        let actual = serde_json::to_value(status).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), actual);
        actual
    }

    #[test]
    fn only_json_v2_exposes_the_current_confirmed_protocol() -> Result<()> {
        use dexgram_cli_support::{json::Version, status::write_json_version};
        use dexgram_vpn::Protocol;

        fn public(tracker: &ConnectionStatus, version: Version) -> Result<Value> {
            let mut out = Vec::new();
            write_json_version(Ok(tracker.snapshot()), version, &mut out)?;
            Ok(serde_json::from_slice(&out)?)
        }

        let mut tracker = ConnectionStatus::default();
        tracker.observe(&Event::Connecting(&gateway("Québec")));
        tracker.observe(&Event::Trying(Protocol::Http3));
        tracker.observe(&Event::Connected(Mode::Socks(1080)));
        assert!(public(&tracker, Version::V2)?.get("protocol").is_none());
        tracker.observe(&Event::Recovering);
        tracker.observe(&Event::Transport(Protocol::Http3));
        assert!(public(&tracker, Version::V2)?.get("protocol").is_none());
        tracker.observe(&Event::Connected(Mode::Socks(1080)));
        let current = public(&tracker, Version::V2)?;
        assert_eq!(current["version"], 2);
        assert_eq!(current["protocol"], "http3");
        let v1 = public(&tracker, Version::V1)?;
        assert_eq!(v1["version"], 1);
        assert!(v1.get("protocol").is_none());
        tracker.observe(&Event::Recovering);
        assert!(public(&tracker, Version::V2)?.get("protocol").is_none());
        tracker.observe(&Event::Connected(Mode::Socks(1080)));
        assert!(public(&tracker, Version::V2)?.get("protocol").is_none());
        tracker.observe(&Event::Recovering);
        tracker.observe(&Event::Transport(Protocol::Http2));
        tracker.observe(&Event::Connected(Mode::Socks(1080)));
        assert_eq!(public(&tracker, Version::V2)?["protocol"], "http2");
        Ok(())
    }

    #[test]
    fn startup_shutdown_and_unavailable_states_are_distinct() {
        assert_eq!(
            round_trip(Status::default()),
            json!({"version":1,"state":"connecting"})
        );
        assert_eq!(
            round_trip(Status::stopping()),
            json!({"version":1,"state":"stopping"})
        );
        assert_eq!(
            round_trip(Status::unavailable()),
            json!({"version":1,"state":"unavailable","reason":"internal"})
        );
    }

    #[test]
    fn a_proxy_only_reports_its_port_after_selection_and_rechecks_after_loss() {
        let mut tracker = ConnectionStatus::new(None, false);
        let selected = gateway("Québec");
        let server = json!({"country":"CA","city":"Québec","domain":"ca.test"});
        for (event, expected) in [
            (
                Event::Connecting(&selected),
                json!({"version":1,"state":"connecting","server":server}),
            ),
            (
                Event::Verifying(1080),
                json!({"version":1,"state":"verifying","port":1080,"server":server}),
            ),
            (
                Event::Connected(Mode::Socks(1080)),
                json!({"version":1,"state":"connected","server":server,"connection":{"mode":"socks5","port":1080}}),
            ),
            (
                Event::Recovering,
                json!({"version":1,"state":"recovering","server":server}),
            ),
            (
                Event::Verifying(1080),
                json!({"version":1,"state":"verifying","port":1080,"server":server}),
            ),
        ] {
            tracker.observe(&event);
            let current = tracker.snapshot();
            assert_eq!(
                round_trip(current.with_dns_advisory(|| panic!("unexpected DNS check"))),
                expected
            );
        }
    }

    #[test]
    fn tun_snapshot_combines_persistent_and_live_dns_advisories_without_resolver_details() {
        let mut tracker = ConnectionStatus::new(Some(KillSwitch::default()), true);
        let selected = gateway("A \"city\" \\ name");
        tracker.observe(&Event::Connecting(&selected));
        tracker.observe(&Event::Connected(Mode::Tun));
        let connected = tracker.snapshot();
        let expected = json!({"version":1,"state":"connected",
           "server":{"country":"CA","city":"A \"city\" \\ name","domain":"ca.test"},
           "connection":{"mode":"tun","killSwitch":true,"dns":"custom","dnsWarning":false,"lanDnsOnly":false}});
        assert_eq!(round_trip(connected), expected);
        tracker.observe(&Event::DnsWarning);
        let warned = tracker.snapshot();
        let mut expected = expected;
        expected["connection"]["dnsWarning"] = json!(true);
        expected["connection"]["lanDnsOnly"] = json!(true);
        assert_eq!(round_trip(warned.with_dns_advisory(|| true)), expected);
        tracker.observe(&Event::Recovering);
        tracker.observe(&Event::Connected(Mode::Tun));
        let recovered = tracker.snapshot();
        expected["connection"]["lanDnsOnly"] = json!(false);
        assert_eq!(round_trip(recovered.with_dns_advisory(|| false)), expected);
    }

    #[test]
    fn escaped_or_oversized_cities_never_displace_the_country_or_domain() {
        let mut tracker = ConnectionStatus::new(Some(KillSwitch::default()), false);
        for city in ["象".repeat(1024), "\\".repeat(1500)] {
            let selected = gateway(&city);
            tracker.observe(&Event::Connecting(&selected));
            tracker.observe(&Event::Connected(Mode::Tun));
            let connected = tracker.snapshot();
            let status = round_trip(connected.with_dns_advisory(|| true));
            assert_eq!(
                status["server"],
                json!({"country":"CA","city":null,"domain":"ca.test"})
            );
            assert_eq!(status["connection"]["lanDnsOnly"], true);
            assert_eq!(selected.city, city);
        }
    }

    #[test]
    fn malformed_or_unsupported_status_never_becomes_a_disconnect_or_leaks_input() {
        for (index, invalid) in [
            "Disconnected.",
            "Connected to private-value",
            r#"{"state":"connecting"}"#,
            r#"{"version":2,"state":"connecting"}"#,
            r#"{"version":1,"state":"disconnected"}"#,
            r#"{"version":1,"state":"unavailable","reason":"legacy"}"#,
            r#"{"version":1,"state":"unavailable","reason":"control"}"#,
            r#"{"version":1,"state":"unknown"}"#,
            r#"{"version":1,"state":"connected"}"#,
            r#"{"version":1,"state":"verifying","server":{"country":"CA","domain":"ca.test","city":null},"port":0}"#,
            r#"{"version":1,"state":"connecting","server":{"country":"Canada","domain":"ca.test","city":null}}"#,
            r#"{"version":1,"state":"connecting","server":{"country":"CA","domain":"ca:443","city":null}}"#,
            r#"{"version":1,"state":"connecting","server":{"country":"CA","domain":"ca.test","city":"private-value\n"}}"#,
            r#"{"version":1,"state":"connecting","token":"private-value"}"#,
            r#"{"version":1,"state":"stopping","token":"private-value"}"#,
            r#"{"version":1,"state":"connecting","state":"stopping"}"#,
            r#"{"version":1,"state":"connected","server":{"country":"CA","city":"Québec","domain":"ca.test","city":null},"connection":{"mode":"socks5","port":0}}"#,
            r#"{"version":1,"state":"connected","server":{"country":"CA","domain":"ca.test","city":null},"connection":{"mode":"socks5","port":1080,"password":"private-value"}}"#,
            r#"{"version":1,"state":"connected","server":{"country":"CA","domain":"ca.test","city":null},"connection":{"mode":"tun","killSwitch":false,"dns":"default","dnsWarning":false,"lanDnsOnly":true}}"#,
        ].into_iter().enumerate() {
            let error = Status::decode(invalid)
                .err()
                .unwrap_or_else(|| panic!("invalid status case {index} accepted"));
            assert!(!format!("{error:#}").contains("private-value"));
        }
    }

    #[test]
    fn control_replies_require_named_tags_and_object_fields() -> Result<()> {
        let valid = json!({
            "version":1,"state":"connected",
            "server":{"country":"FR","city":"Paris","domain":"fr.test"},
            "connection":{"mode":"socks5","port":1080}
        });
        for (field, invalid) in [
            ("state", json!(2)),
            ("connection", json!({"mode":0,"port":1080})),
            (
                "connection",
                json!({"mode":1,"killSwitch":true,"dns":"default","dnsWarning":false,"lanDnsOnly":false}),
            ),
            (
                "connection",
                json!({"mode":"tun","killSwitch":true,"dns":{"default":null},"dnsWarning":false,"lanDnsOnly":false}),
            ),
            ("server", json!(["FR", "Paris", "fr.test"])),
            ("server", json!({"country":"FR","domain":"fr.test"})),
        ] {
            let mut reply = valid.clone();
            reply[field] = invalid;
            assert!(
                Status::decode(&reply.to_string()).is_err(),
                "accepted {reply}"
            );
        }
        for reply in [
            r#"{"version":1,"state":0}"#,
            r#"{"version":1,"state":4}"#,
            r#"{"version":1,"state":"connecting","server":null}"#,
            r#"{"version":1,"state":"unavailable","reason":{"internal":null}}"#,
            r#"{"version":1,"version":1,"state":"connecting"}"#,
            r#"{"version":1,"state":"connecting","server":{"country":"FR","country":"FR","city":"Paris","domain":"fr.test"}}"#,
            r#"{"version":1,"state":"connected","server":{"country":"FR","city":"Paris","domain":"fr.test"},"connection":{"mode":"socks5","port":1080,"port":1081}}"#,
        ] {
            assert!(Status::decode(reply).is_err(), "accepted {reply}");
        }
        // JSON permits escapes, whitespace and any object key order.
        let text = r#"{ "connection":{"port":1080,"mode":"socks5"}, "state":"conn\u0065cted", "server":{"city":"Paris","country":"FR","domain":"fr.test"}, "version":1 }"#;
        assert_eq!(round_trip(Status::decode(text)?), valid);
        Ok(())
    }

    #[test]
    fn an_output_failure_preserves_the_unavailable_status_diagnostic() -> Result<()> {
        for (reply, message) in [
            (Ok(Status::legacy()), "does not support JSON status"),
            (Ok(Status::unavailable()), "Local VPN status unavailable"),
            (Err(anyhow::anyhow!("socket timeout")), "socket timeout"),
        ] {
            let error = write_json(reply, std::io::Cursor::new(&mut [0_u8; 1][..]))
                .err()
                .context("An unavailable status and a failed write reported success.")?;
            let report = format!("{error:#}");
            assert!(report.contains(message), "{report}");
            assert!(report.contains("Cannot write command output"), "{report}");
        }
        Ok(())
    }

    #[test]
    fn failure_or_an_incomplete_event_invalidates_the_connected_snapshot() {
        let mut tracker = ConnectionStatus::default();
        let server = gateway("Québec");
        let unavailable = json!({"version":1,"state":"unavailable","reason":"internal"});
        tracker.observe(&Event::Connected(Mode::Tun));
        assert_eq!(round_trip(tracker.snapshot()), unavailable);
        for event in [
            Event::Verifying(0),
            Event::Connected(Mode::Socks(0)),
            Event::Failed,
        ] {
            tracker.observe(&Event::Connecting(&server));
            tracker.observe(&Event::Connected(Mode::Socks(1080)));
            assert!(tracker.connected());
            tracker.observe(&event);
            assert!(!tracker.connected());
            assert_eq!(tracker.snapshot().render(), "Status unavailable.");
            assert_eq!(round_trip(tracker.snapshot()), unavailable);
        }
    }

    #[test]
    fn a_dns_warning_is_never_connection_confirmation() {
        let mut tracker = ConnectionStatus::new(Some(KillSwitch::default()), false);
        tracker.observe(&Event::Connecting(&gateway("Québec")));
        tracker.observe(&Event::DnsWarning);
        assert!(!tracker.connected());
        tracker.observe(&Event::Connected(Mode::Tun));
        tracker.observe(&Event::Recovering);
        tracker.observe(&Event::DnsWarning);
        assert!(!tracker.connected());
    }
}
