use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub country: Option<String>,
    pub city: Option<String>,
    pub server: Option<String>,
}

impl Selection {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.country.is_none() && self.city.is_none() && self.server.is_none()
    }

    /// Check the filter syntax without querying the catalog.
    ///
    /// # Errors
    /// Rejects a malformed country code, city name or server domain.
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

    /// Prepare a filter before authenticating or changing the host network.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::validate`].
    pub fn filter(&self) -> Result<ServerFilter<'_>> {
        self.validate()?;
        Ok(ServerFilter {
            country: self.country.as_deref(),
            city: self.city.as_deref().map(str::to_lowercase),
            domain: self.server.as_deref(),
        })
    }
}

/// Validated criteria with the city normalized once. The default matches all servers.
#[derive(Default)]
pub struct ServerFilter<'a> {
    country: Option<&'a str>,
    city: Option<String>,
    domain: Option<&'a str>,
}

impl ServerFilter<'_> {
    fn matches(&self, server: &Server) -> bool {
        self.country
            .is_none_or(|value| server.country.eq_ignore_ascii_case(value))
            && self
                .city
                .as_ref()
                .is_none_or(|value| server.city.to_lowercase() == *value)
            && self
                .domain
                .is_none_or(|value| server.domain.eq_ignore_ascii_case(value))
    }
}

#[derive(Clone, Deserialize, Serialize)]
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

/// Check the DNS label and hostname limits used by the catalog.
#[must_use]
pub fn valid_domain(domain: &str) -> bool {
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

/// Country filters accept two ASCII letters in either case.
#[must_use]
pub fn valid_country(country: &str) -> bool {
    country.len() == 2 && country.bytes().all(|c| c.is_ascii_alphabetic())
}

impl Server {
    fn valid(&self) -> bool {
        valid_domain(&self.domain)
            && valid_country(&self.country)
            && !self.city.chars().any(char::is_control)
            && self.load_rate <= 100
    }

    /// Return the gateway addresses in connection order.
    pub fn sockets(&self, ipv4_only: bool) -> impl Iterator<Item = SocketAddr> {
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

    #[must_use]
    pub fn addresses(&self, ipv4_only: bool) -> Vec<String> {
        self.sockets(ipv4_only)
            .map(|addr| addr.to_string())
            .collect()
    }
}

/// Server records only. Authentication, device and tunnel credentials are
/// never part of a shared catalog snapshot.
#[derive(Serialize)]
pub struct Catalog(Vec<Server>);

/// No usable server survived validation and filtering.
#[derive(Debug)]
pub struct NoMatchingServers;

impl std::fmt::Display for NoMatchingServers {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("No matching servers.")
    }
}

impl std::error::Error for NoMatchingServers {}

impl Catalog {
    pub(crate) fn parse(rows: Vec<Value>, filter: &ServerFilter<'_>) -> Result<Self> {
        // Skip malformed records so the rest of the catalog stays available.
        let mut servers: Vec<Server> = rows
            .into_iter()
            .filter_map(|row| serde_json::from_value::<Server>(row).ok())
            .filter(|s| s.valid() && filter.matches(s))
            .collect();
        ensure!(!servers.is_empty(), NoMatchingServers);
        servers.sort_unstable_by(|a, b| {
            a.load_rate
                .cmp(&b.load_rate)
                .then_with(|| a.domain.cmp(&b.domain))
        });
        Ok(Self(servers))
    }

    /// Validate local records exactly like the server list from the API.
    ///
    /// # Errors
    /// Rejects invalid JSON and lists with no usable server. Individual
    /// malformed records are skipped.
    pub fn from_snapshot(bytes: &[u8]) -> Result<Self> {
        let rows = serde_json::from_slice(bytes)
            .map_err(|_| anyhow::anyhow!("Invalid server list from the running VPN."))?;
        Self::parse(rows, &ServerFilter::default())
    }

    // Peek before provisioning so an empty selection never registers a device.
    pub(crate) fn candidates(
        &self,
        filter: &ServerFilter<'_>,
    ) -> Result<impl Iterator<Item = &Server>> {
        let mut servers = self.0.iter().filter(|s| filter.matches(s)).peekable();
        ensure!(servers.peek().is_some(), NoMatchingServers);
        Ok(servers)
    }

    /// Check a destination against this snapshot before requesting a switch.
    ///
    /// # Errors
    /// Fails for invalid filters or if no record matches all supplied filters.
    pub fn check(&self, selection: &Selection) -> Result<()> {
        self.candidates(&selection.filter()?).map(drop)
    }

    /// Return an owned subset in catalog order.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::check`].
    pub fn matching(&self, selection: &Selection) -> Result<Self> {
        Ok(Self(
            self.candidates(&selection.filter()?)?.cloned().collect(),
        ))
    }

    #[must_use]
    pub fn into_servers(self) -> Vec<Server> {
        self.0
    }

    pub(crate) fn choose<'a>(
        servers: impl Iterator<Item = &'a Server>,
        full: bool,
    ) -> Result<(Server, Option<Server>)> {
        let mut eligible = servers.filter(|s| full || !s.premium_only);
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
        Ok((first.clone(), next.cloned()))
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
    fn matching_preserves_unicode_city_names_and_breaks_load_ties_by_domain() {
        let catalog = Catalog::parse(vec![
            json!({"domain":"z.test", "country":"CA", "city":"Québec", "ipv4":"192.0.2.1"}),
            json!({"domain":"a.test", "country":"CA", "city":"Québec", "ipv4":"192.0.2.2", "ipv6":"invalid"}),
            json!({"domain":"b.test", "country":"CA", "city":"Montréal", "ipv4":"192.0.2.3"}),
        ], &ServerFilter::default()).unwrap();
        let selection = Selection {
            city: Some("QUÉBEC".into()),
            ..Selection::default()
        };
        let servers = catalog.matching(&selection).unwrap().into_servers();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0].domain, "a.test");
        assert_eq!(servers[0].addresses(false), ["192.0.2.2:443"]);
        assert_eq!(servers[1].domain, "z.test");
        assert_eq!(catalog.into_servers().len(), 3);
    }

    #[test]
    fn snapshot_queries_distinguish_invalid_filters_from_missing_servers() {
        let catalog = Catalog::parse(rows(), &ServerFilter::default()).unwrap();
        let mut selection = Selection {
            country: Some("France".into()),
            ..Selection::default()
        };
        let check = catalog.check(&selection).unwrap_err();
        let matching = catalog.matching(&selection).err().unwrap();
        for error in [check, matching] {
            assert_eq!(error.to_string(), "country must contain two letters.");
        }

        selection.country = Some("DE".into());
        let check = catalog.check(&selection).unwrap_err();
        let matching = catalog.matching(&selection).err().unwrap();
        for error in [check, matching] {
            assert!(error.is::<NoMatchingServers>());
        }
    }

    #[test]
    fn switching_uses_all_locations_from_the_last_login() {
        let mut records = rows();
        records.push(
            json!({"domain":"vienna.test","country":"AT","city":"Vienna",
                            "ipv4":"192.0.2.5","loadRate":15,"unrelated":"private-field"}),
        );
        let catalog = Catalog::parse(records, &ServerFilter::default()).unwrap();
        let fr = Selection {
            country: Some("FR".into()),
            ..Default::default()
        };
        let filter = fr.filter().unwrap();
        let (first, next) = Catalog::choose(catalog.candidates(&filter).unwrap(), true).unwrap();
        assert_eq!(first.domain, "paris.test");
        assert_eq!(next.unwrap().domain, "lyon.test");

        let data = serde_json::to_string(&catalog).unwrap();
        assert!(!data.contains("private-field") && !data.contains("invalid|host"));
        let snapshot = Catalog::from_snapshot(data.as_bytes()).unwrap();
        let mut at = Selection {
            country: Some("at".into()),
            server: Some("VIENNA.TEST".into()),
            city: Some("vienna".into()),
        };
        snapshot.check(&at).unwrap();
        let servers = snapshot.matching(&at).unwrap().into_servers();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].domain, "vienna.test");
        at.city = Some("Paris".into());
        assert!(snapshot.check(&at).is_err());
        assert!(snapshot.matching(&at).is_err());
    }

    #[test]
    fn corrupt_snapshots_never_supply_a_destination_or_expose_raw_values() {
        for data in [
            "[]",
            "private-input",
            r#"[{"domain":"private-input","country":"AT","city":"bad\ncity","ipv4":"192.0.2.2"}]"#,
            r#"[{"domain":"private-input","country":"AT","city":"Wien","ipv4":"192.0.2.2","loadRate":101}]"#,
        ] {
            let err = Catalog::from_snapshot(data.as_bytes()).err().unwrap();
            assert!(!format!("{err:#}").contains("private-input"));
        }
    }

    #[test]
    fn load_and_entitlement_select_the_server() {
        let all = ServerFilter::default();
        let catalog = Catalog::parse(rows(), &all).unwrap();
        let (full, next) = Catalog::choose(catalog.candidates(&all).unwrap(), true).unwrap();
        assert_eq!(full.domain, "paris.test");
        assert_eq!(next.unwrap().domain, "lyon.test");
        assert_eq!(
            full.addresses(false),
            ["192.0.2.1:443", "[2001:db8::1]:443"]
        );
        assert_eq!(full.addresses(true), ["192.0.2.1:443"]);
        let (limited, next) = Catalog::choose(catalog.candidates(&all).unwrap(), false).unwrap();
        assert_eq!(limited.domain, "lyon.test");
        assert!(next.is_none());
        assert_eq!(limited.addresses(false), ["192.0.2.2:443"]);
    }

    #[test]
    fn no_fallback_outside_requested_selection() {
        let mut selection = Selection {
            city: Some("PARIS".into()),
            ..Selection::default()
        };
        let filter = selection.filter().unwrap();
        let catalog = Catalog::parse(rows(), &filter).unwrap();
        assert_eq!(catalog.0.len(), 1);
        assert!(
            Catalog::choose(catalog.candidates(&filter).unwrap(), true)
                .unwrap()
                .1
                .is_none()
        );
        assert!(Catalog::choose(catalog.candidates(&filter).unwrap(), false).is_err());
        selection.country = Some("DE".into());
        assert!(Catalog::parse(rows(), &selection.filter().unwrap()).is_err());
    }

    #[test]
    fn another_country_an_alias_or_a_duplicate_is_never_an_alternate() {
        let mut servers = rows();
        servers.extend([
            json!({"domain":"de.test","country":"DE","city":"Berlin","ipv4":"192.0.2.3","loadRate":8}),
            json!({"domain":"alias.test","country":"FR","city":"Paris","ipv4":"192.0.2.1","loadRate":9}),
            json!({"domain":"PARIS.test","country":"FR","city":"Paris","ipv4":"192.0.2.4","loadRate":10}),
        ]);
        let all = ServerFilter::default();
        let catalog = Catalog::parse(servers.clone(), &all).unwrap();
        let (_, next) = Catalog::choose(catalog.candidates(&all).unwrap(), true).unwrap();
        assert_eq!(next.unwrap().domain, "lyon.test");
        let selection = Selection {
            server: Some("paris.test".into()),
            ..Default::default()
        };
        let pinned = Catalog::parse(servers, &selection.filter().unwrap()).unwrap();
        assert_eq!(pinned.0.len(), 2);
        assert!(
            Catalog::choose(pinned.candidates(&all).unwrap(), true)
                .unwrap()
                .1
                .is_none()
        );
    }
}
