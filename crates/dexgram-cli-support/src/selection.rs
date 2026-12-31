//! Destination syntax shared by the command-line clients.
use anyhow::{Result, ensure};
use clap::Args;
use dexgram_core::{Selection, valid_country};

#[derive(Args)]
pub struct CountrySelection {
    /// Two-letter ISO country code, e.g. FR.
    #[arg(value_name = "COUNTRY", value_parser = country_code, conflicts_with = "country")]
    code: Option<String>,

    #[command(flatten)]
    filters: Filters,
}

#[derive(Args)]
pub struct Destination {
    /// Two-letter country code (FR), city (Paris or Silicon Valley), or server domain (vpn.example.org).
    #[arg(value_name = "DESTINATION", num_args = 1.., conflicts_with = "country")]
    words: Vec<String>,

    #[command(flatten)]
    filters: Filters,
}

#[derive(Args)]
struct Filters {
    /// Alternative way to specify the country code.
    #[arg(long, value_parser = country_code)]
    country: Option<String>,

    /// Exact city name from the catalog.
    #[arg(long, value_name = "CITY")]
    city: Option<String>,

    /// Use a specific server domain from the catalog and disable fallback.
    #[arg(long, value_name = "DOMAIN")]
    server: Option<String>,
}

/// Normalize a positional or named country code for Clap.
///
/// # Errors
/// Returns a static diagnostic when the input is not a two-letter code.
pub fn country_code(value: &str) -> Result<String, &'static str> {
    if valid_country(value) {
        Ok(value.to_ascii_uppercase())
    } else {
        Err("the country code must contain two letters")
    }
}

impl Filters {
    fn resolve(self) -> Result<Selection> {
        let selection = Selection {
            country: self.country,
            city: self.city,
            server: self.server,
        };
        selection.validate()?;
        Ok(selection)
    }
}

impl CountrySelection {
    /// Validate the selection before reading an account or starting a request.
    ///
    /// # Errors
    /// Rejects malformed or conflicting filters.
    pub fn resolve(mut self) -> Result<Selection> {
        self.filters.country = self.code.or(self.filters.country);
        self.filters.resolve()
    }
}

impl Destination {
    /// Validate the selection before reading an account or starting a request.
    ///
    /// # Errors
    /// Rejects malformed or conflicting filters.
    pub fn resolve(self) -> Result<Selection> {
        let Self { words, mut filters } = self;
        if words.is_empty() {
            return filters.resolve();
        }

        let value = words.join(" ");
        if let Ok(code) = country_code(&value) {
            filters.country = Some(code);
        } else if value.contains('.') && !value.contains(char::is_whitespace) {
            ensure!(filters.server.is_none(), "Specify the server only once.");
            filters.server = Some(value);
        } else {
            ensure!(
                filters.city.is_none(),
                "Specify the city only once. Quote multi-word names after --city."
            );
            filters.city = Some(value);
        }
        filters.resolve()
    }
}
