use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroize;

#[derive(Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub country: Option<String>,
    pub city: Option<String>,
    pub server: Option<String>,
}

impl Selection {
    pub fn is_empty(&self) -> bool {
        self.country.is_none() && self.city.is_none() && self.server.is_none()
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(country) = &self.country {
            ensure!(valid_country(country), "country must contain two letters.");
        }
        if let Some(city) = &self.city {
            ensure!(
                !city.trim().is_empty() && !city.chars().any(char::is_control),
                "Invalid city name."
            );
        }
        if let Some(server) = &self.server {
            ensure!(
                valid_domain(server),
                "server must be a domain from the catalog."
            );
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Server {
    pub domain: String,
    pub country: String,
    pub city: String,
    ipv4: Ipv4Addr,
    #[serde(default)]
    ipv6: Option<String>,
    #[serde(default)]
    pub load_rate: u8,
    #[serde(default)]
    pub premium_only: bool,
}

pub(crate) fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub(crate) fn valid_country(country: &str) -> bool {
    country.len() == 2 && country.bytes().all(|c| c.is_ascii_alphabetic())
}

impl Server {
    fn valid(&self) -> bool {
        valid_domain(&self.domain)
            && valid_country(&self.country)
            && !self.city.chars().any(char::is_control)
            && self.load_rate <= 100
    }

    fn matches(&self, selection: &Selection) -> bool {
        selection
            .country
            .as_ref()
            .is_none_or(|value| self.country.eq_ignore_ascii_case(value))
            && selection
                .city
                .as_ref()
                .is_none_or(|value| self.city.to_lowercase() == value.to_lowercase())
            && selection
                .server
                .as_ref()
                .is_none_or(|value| self.domain.eq_ignore_ascii_case(value))
    }

    pub(crate) fn sockets(&self, ipv4_only: bool) -> impl Iterator<Item = SocketAddr> {
        let v6 = self
            .ipv6
            .as_deref()
            .filter(|_| !ipv4_only)
            .and_then(|s| s.parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6);
        std::iter::once(IpAddr::V4(self.ipv4))
            .chain(v6)
            .map(|ip| SocketAddr::new(ip, 443))
    }

    pub fn addresses(&self, ipv4_only: bool) -> Vec<String> {
        self.sockets(ipv4_only)
            .map(|addr| addr.to_string())
            .collect()
    }
}

pub struct Catalog(Vec<Server>);

impl Catalog {
    pub fn parse(rows: Vec<Value>, selection: &Selection) -> Result<Self> {
        // Skip malformed records so the rest of the catalog stays available.
        let mut servers: Vec<Server> = rows
            .into_iter()
            .filter_map(|row| serde_json::from_value::<Server>(row).ok())
            .filter(|s| s.valid() && s.matches(selection))
            .collect();
        ensure!(
            !servers.is_empty(),
            "No matching servers. Run dexgram-vpn list to see available servers."
        );
        servers
            .sort_unstable_by(|a, b| a.load_rate.cmp(&b.load_rate).then(a.domain.cmp(&b.domain)));
        Ok(Self(servers))
    }

    pub fn into_servers(self) -> Vec<Server> {
        self.0
    }

    pub fn choose(self, full: bool) -> Result<(Server, Option<Server>)> {
        let mut eligible = self.0.into_iter().filter(|s| full || !s.premium_only);
        let first = eligible
            .next()
            .context("Your plan does not include any of the selected servers.")?;
        // City and domain filters already apply. Keep the same country
        // even without a country filter and skip aliases for the same host.
        let next = eligible.find(|s| {
            s.country.eq_ignore_ascii_case(&first.country)
                && !s.domain.eq_ignore_ascii_case(&first.domain)
                && s.ipv4 != first.ipv4
        });
        Ok((first, next))
    }
}

// Only the VPN username and password are used for TrustTunnel authentication.
#[derive(Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl Credentials {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            [&self.username, &self.password]
                .iter()
                .all(|s| !s.is_empty() && !s.chars().any(char::is_control)),
            "Missing or invalid VPN credentials."
        );
        Ok(())
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rows() -> Vec<Value> {
        vec![
            json!({"domain":"invalid|host","country":"FR","city":"Lyon","ipv4":"192.0.2.3"}),
            json!({"domain":"lyon.test","country":"FR","city":"Lyon","loadRate":72,"ipv4":"192.0.2.2","ipv6":null}),
            json!({"domain":"paris.test","country":"FR","city":"Paris","loadRate":4,"premiumOnly":true,"ipv4":"192.0.2.1","ipv6":"2001:db8::1"}),
        ]
    }

    #[test]
    fn load_and_entitlement_select_the_server() {
        let select = Selection::default();
        let (full, next) = Catalog::parse(rows(), &select)
            .unwrap()
            .choose(true)
            .unwrap();
        assert_eq!(full.domain, "paris.test");
        assert_eq!(next.unwrap().domain, "lyon.test");
        assert_eq!(
            full.addresses(false),
            ["192.0.2.1:443", "[2001:db8::1]:443"]
        );
        assert_eq!(full.addresses(true), ["192.0.2.1:443"]);
        let (limited, next) = Catalog::parse(rows(), &select)
            .unwrap()
            .choose(false)
            .unwrap();
        assert_eq!(limited.domain, "lyon.test");
        assert!(next.is_none());
        assert_eq!(limited.addresses(false), ["192.0.2.2:443"]);
    }

    #[test]
    fn no_fallback_outside_requested_selection() {
        let mut select = Selection {
            city: Some("PARIS".into()),
            ..Selection::default()
        };
        assert!(
            Catalog::parse(rows(), &select)
                .unwrap()
                .choose(true)
                .unwrap()
                .1
                .is_none()
        );
        assert!(
            Catalog::parse(rows(), &select)
                .unwrap()
                .choose(false)
                .is_err()
        );
        select.country = Some("DE".into());
        assert!(Catalog::parse(rows(), &select).is_err());
    }

    #[test]
    fn another_country_an_alias_or_a_duplicate_is_never_an_alternate() {
        let mut servers = rows();
        servers.extend([
            json!({"domain":"de.test","country":"DE","city":"Berlin","ipv4":"192.0.2.3","loadRate":8}),
            json!({"domain":"alias.test","country":"FR","city":"Paris","ipv4":"192.0.2.1","loadRate":9}),
            json!({"domain":"PARIS.test","country":"FR","city":"Paris","ipv4":"192.0.2.4","loadRate":10}),
        ]);
        let (_, next) = Catalog::parse(servers.clone(), &Selection::default())
            .unwrap()
            .choose(true)
            .unwrap();
        assert_eq!(next.unwrap().domain, "lyon.test");
        let selection = Selection {
            server: Some("paris.test".into()),
            ..Default::default()
        };
        assert!(
            Catalog::parse(servers, &selection)
                .unwrap()
                .choose(true)
                .unwrap()
                .1
                .is_none()
        );
    }
}
