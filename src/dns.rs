//! Resolver choices passed to TrustTunnel after connection. Bootstrap DNS
//! is deliberately separate so these choices cannot open firewall exceptions.
pub(crate) mod bootstrap;

use std::net::SocketAddr;

use anyhow::{Result, ensure};
use reqwest::Url;
use serde::Deserialize;

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsSettings {
    pub upstreams: Vec<String>,
}

impl DnsSettings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.upstreams.len() <= 8 && self.upstreams.iter().all(|s| valid_upstream(s)),
            "Specify up to eight DNS upstreams using IP:port, tls://host or https://host/path without credentials."
        );
        Ok(())
    }
}

fn valid_upstream(input: &str) -> bool {
    if input.len() > 1024
        || input.contains(['@', '\\'])
        || input.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if let Ok(address) = input.parse::<SocketAddr>() {
        return address.port() != 0 && !input.contains('%');
    }
    let Ok(url) = Url::parse(input) else {
        return false;
    };
    url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url.query().is_none()
        && url.port() != Some(0)
        && ((input.starts_with("https://") && !url.path().is_empty())
            || (input.starts_with("tls://") && matches!(url.path(), "" | "/")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_resolvers_only_and_no_credentials_in_errors() {
        for input in [
            "1.1.1.1:53",
            "[2001:db8::1]:53",
            "tls://dns.example:853",
            "https://dns.example/dns-query",
        ] {
            assert!(valid_upstream(input), "{input}");
        }
        for input in [
            "",
            "http://example.test",
            "1.1.1.1:0",
            "1.1.1.1",
            "tls://host/path",
            "https://user:secret@example.test",
            "https://example.test/dns?token=secret",
            "dns.example\n",
            "https://",
        ] {
            assert!(!valid_upstream(input), "{input}");
        }
        let settings = DnsSettings {
            upstreams: vec!["https://example.test/secret".into(); 9],
        };
        assert!(
            !settings
                .validate()
                .unwrap_err()
                .to_string()
                .contains("secret")
        );
    }
}
