//! Index the CLI catalog without copying server records or changing load order.
use crate::language::Language;
use crate::model::Server;
use std::collections::BTreeMap;

mod names;

const SERVER_BATCH: usize = 24;

pub struct Country {
    pub code: String,
    pub name: Option<&'static str>,
    indices: Vec<usize>,
    pub matches: Vec<usize>,
    pub expanded: bool,
    pub visible: usize,
}

impl Country {
    pub fn label(&self) -> &str {
        self.name.unwrap_or(&self.code)
    }

    pub fn toggle(&mut self) {
        self.expanded = !self.expanded;
        self.visible = SERVER_BATCH;
    }

    pub fn show_more(&mut self) {
        self.visible = self
            .visible
            .saturating_add(SERVER_BATCH)
            .min(self.matches.len());
    }

    pub fn count(&self) -> usize {
        self.indices.len()
    }
}

pub struct Directory {
    pub servers: Vec<Server>,
    pub countries: Vec<Country>,
}

impl Directory {
    pub fn new(servers: Vec<Server>, query: &str, language: Language) -> Self {
        let mut grouped = BTreeMap::<String, Vec<usize>>::new();
        for (index, server) in servers.iter().enumerate() {
            grouped
                .entry(server.location.country.to_ascii_uppercase())
                .or_default()
                .push(index);
        }
        let mut countries = Vec::with_capacity(grouped.len());
        let mut add = |code, name, indices| {
            countries.push(Country {
                code,
                name,
                indices,
                matches: Vec::new(),
                expanded: false,
                visible: SERVER_BATCH,
            })
        };
        for &(code, name) in names::countries(language) {
            if let Some((key, indices)) = grouped.remove_entry(code) {
                add(key, Some(name), indices);
            }
        }
        for (code, indices) in grouped {
            add(code, None, indices);
        }
        let mut directory = Self { servers, countries };
        directory.filter(query, language);
        directory
    }

    pub fn filter(&mut self, query: &str, language: Language) {
        let query = query.trim().to_lowercase();
        for country in &mut self.countries {
            let all = query.is_empty()
                || country.label().to_lowercase().contains(&query)
                || country.code.to_ascii_lowercase().contains(&query);
            country.matches.clear();
            country
                .matches
                .extend(country.indices.iter().copied().filter(|&index| {
                    all || self.servers.get(index).is_some_and(|server| {
                        server.location.matches(&query)
                            || language
                                .city(&server.location)
                                .to_lowercase()
                                .contains(&query)
                    })
                }));
            country.visible = SERVER_BATCH;
            country.expanded = !all && !country.matches.is_empty();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Location;

    fn server(country: &str, city: &str, domain: &str) -> Server {
        Server {
            location: Location {
                country: country.into(),
                city: Some(city.into()),
                domain: domain.into(),
            },
            premium_only: false,
            load_rate: 20,
        }
    }

    #[test]
    fn groups_follow_localized_order_and_preserve_server_indices() {
        let servers = vec![
            server("DE", "München", "de.test"),
            server("CA", "Québec", "ca.test"),
            server("de", "Berlin", "ber.test"),
        ];
        let mut directory = Directory::new(servers, "", Language::English);
        assert_eq!(directory.countries.len(), 2);
        assert_eq!(directory.countries[0].label(), "Canada");
        assert_eq!(directory.countries[1].matches, [0, 2]);
        directory.filter("Munich", Language::English);
        assert!(directory.countries[1].expanded);
        assert_eq!(directory.countries[1].matches, [0]);
        directory.filter("münchen", Language::English);
        assert_eq!(directory.countries[1].matches, [0]);
        let french = Directory::new(directory.servers, "allemagne", Language::French);
        assert_eq!(french.countries[0].label(), "Allemagne");
        assert_eq!(french.countries[0].matches, [0, 2]);
        assert!(french.countries[1].matches.is_empty());
    }
}
