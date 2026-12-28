//! Portable `DexGram` VPN account, catalog and session logic.
//!
//! The application supplies the HTTP transport and the installation identity.
//! The core never reads a profile, starts an engine or changes the host network.

mod api;
mod catalog;

use anyhow::{Result, ensure};
use zeroize::Zeroizing;

pub use api::{Access, AccountRejected, Request, Session, Transport, check_health};
pub use catalog::{
    Catalog, NoMatchingServers, Selection, Server, ServerFilter, valid_country, valid_domain,
};

/// A validated account number that is cleared on drop.
pub struct Account(Zeroizing<String>);

impl Account {
    /// Accept a formatted account number.
    ///
    /// # Errors
    /// Requires 16 ASCII digits after trimming and removing spaces and hyphens.
    pub fn parse(input: &str) -> Result<Self> {
        let number = Zeroizing::new(input.trim().replace([' ', '-'], ""));
        ensure!(
            number.len() == 16 && number.bytes().all(|c| c.is_ascii_digit()),
            "The DexGram account number must contain 16 digits."
        );
        Ok(Self(number))
    }

    /// Borrow the normalized number for authentication or private storage.
    /// Never include this value in logs or diagnostics.
    #[must_use]
    pub fn expose_number(&self) -> &str {
        &self.0
    }
}

/// A stable UUID v4 identifying one installation across connections.
pub struct DeviceFingerprint(String);

impl DeviceFingerprint {
    /// Validate an installation ID.
    ///
    /// # Errors
    /// Rejects anything other than a lowercase UUID v4, optionally followed by
    /// one newline.
    pub fn parse(raw: &str) -> Result<Self> {
        let id = raw.strip_suffix('\n').unwrap_or(raw);
        let bytes = id.as_bytes();
        ensure!(
            bytes.len() == 36
                && bytes[14] == b'4'
                && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
                && bytes.iter().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => *b == b'-',
                    _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
                }),
            "Invalid device ID. Expected a lowercase UUID v4."
        );
        Ok(Self(id.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_format_preserves_leading_zero() {
        assert_eq!(
            Account::parse("0123-4567 8901-2345\n")
                .unwrap()
                .expose_number(),
            "0123456789012345"
        );
        for bad in [
            "",
            "012345678901234",
            "01234567890123456",
            "0123a456789012345",
            "１２３４５６７８９０１２３４５６",
        ] {
            assert!(Account::parse(bad).is_err());
        }
    }

    #[test]
    fn device_id_accepts_only_a_canonical_uuid_with_an_optional_newline() {
        let id = "ffa81a79-4059-4a56-a4bc-1a66e9bd73fd";
        for input in [id.to_owned(), format!("{id}\n")] {
            assert_eq!(DeviceFingerprint::parse(&input).unwrap().as_str(), id);
        }
        for invalid in [id.to_uppercase(), format!("{id}\n\n"), format!(" {id}")] {
            assert!(DeviceFingerprint::parse(&invalid).is_err());
        }
    }
}
