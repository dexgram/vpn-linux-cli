//! Public, versioned CLI output. Only explicitly selected fields cross this boundary.
use std::io::{self, BufWriter, Write};

use anyhow::Result;
use dexgram_core::{AccountRejected, NoMatchingServers, Server};
use serde::{Deserialize, Serialize, Serializer};

use crate::trusttunnel::ProtocolChoice;

pub const VERSION: u8 = 1;

/// Version 1 remains the default, including on the private control socket.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum, Serialize, Deserialize)]
pub enum Version {
    #[value(name = "1")]
    V1,
    #[value(name = "2")]
    V2,
}

impl Version {
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::V1 => VERSION,
            Self::V2 => 2,
        }
    }
}

#[derive(clap::Args)]
pub struct Format {
    /// Print one versioned JSON response on stdout.
    #[arg(long)]
    json: bool,
    /// Select JSON v1 (default) or v2 (confirmed protocol and catalog errors).
    #[arg(long, requires = "json", value_enum)]
    json_version: Option<Version>,
}

impl Format {
    #[must_use]
    pub fn version(&self) -> Option<Version> {
        self.json
            .then_some(self.json_version.unwrap_or(Version::V1))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Storage {
    Keyring,
    File,
}

#[derive(Serialize)]
#[serde(
    tag = "account",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum Login {
    Missing {
        #[serde(skip_serializing_if = "Option::is_none")]
        protocol_preference: Option<ProtocolChoice>,
    },
    Configured {
        storage: Storage,
        protocol_preference: ProtocolChoice,
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<&'static str>,
    },
    Unavailable,
}

/// Write the same redacted v1 profile on every platform.
///
/// # Errors
/// Returns the lookup error after writing the unavailable document, or
/// reports an output failure.
pub fn profile(scope: &str, result: Result<Login>, out: impl io::Write) -> Result<()> {
    #[derive(Serialize)]
    struct Profile<'a> {
        version: u8,
        scope: &'a str,
        #[serde(flatten)]
        login: &'a Login,
    }
    let (login, outcome) = match result {
        Ok(login) => (login, Ok(())),
        Err(error) => (Login::Unavailable, Err(error)),
    };
    reply(
        outcome,
        out,
        &Profile {
            version: VERSION,
            scope,
            login: &login,
        },
    )
}

#[derive(Debug)]
pub enum NoSavedAccount {
    Personal,
    System,
}

impl std::fmt::Display for NoSavedAccount {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::Personal => {
                "No personal account saved. Run 'dexgram-vpn login' or use --account-stdin."
            }
            Self::System => "No system account saved. Run 'sudo dexgram-vpn login --system' first.",
        })
    }
}

impl std::error::Error for NoSavedAccount {}

#[derive(Serialize)]
struct ListFailure {
    version: u8,
    error: ListError,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
enum ListError {
    AccountMissing,
    AccountRejected,
    NoMatchingServers,
    Unavailable,
}

/// Print a catalog or a stable public error in the requested CLI format.
///
/// # Errors
/// Preserves lookup failures as well as output errors.
pub fn report_catalog(result: Result<Vec<Server>>, version: Option<Version>) -> Result<()> {
    match version {
        Some(version) => write_list(result, version, io::stdout().lock()),
        None => crate::write_catalog(&result?, false),
    }
}

fn write_list(result: Result<Vec<Server>>, version: Version, out: impl Write) -> Result<()> {
    match result {
        Ok(servers) => write(
            out,
            &ServerList {
                version: version.number(),
                servers: &servers,
            },
        ),
        Err(error) if version == Version::V2 => {
            let code = if error.is::<NoSavedAccount>() {
                ListError::AccountMissing
            } else if error.is::<AccountRejected>() {
                ListError::AccountRejected
            } else if error.is::<NoMatchingServers>() {
                ListError::NoMatchingServers
            } else {
                ListError::Unavailable
            };
            reply(
                Err(error),
                out,
                &ListFailure {
                    version: version.number(),
                    error: code,
                },
            )
        }
        Err(error) => Err(error),
    }
}

/// Write an error snapshot even when the underlying query failed.
///
/// # Errors
/// Preserves both the query failure and any failure writing the reply.
pub fn reply(outcome: Result<()>, out: impl Write, document: &impl Serialize) -> Result<()> {
    match (outcome, write(out, document)) {
        (Ok(()), output) => output,
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(output)) => Err(error.context(format!("{output:#}"))),
    }
}

/// Write a single JSON document followed by a newline.
///
/// # Errors
/// Reports serialization and output failures under the CLI output policy.
pub fn write(out: impl Write, document: &impl Serialize) -> Result<()> {
    crate::finish_output(write_document(out, document))
}

fn write_document(out: impl Write, document: &impl Serialize) -> io::Result<()> {
    let mut out = BufWriter::new(out);
    serde_json::to_writer(&mut out, document)?;
    writeln!(out)?;
    out.flush()
}

#[derive(Serialize)]
struct ServerList<'a> {
    version: u8,
    #[serde(serialize_with = "rows")]
    servers: &'a [Server],
}

// A core Server also contains gateway addresses for the engine. Stream the
// public projection in catalog order without duplicating the full list.
fn rows<S: Serializer>(servers: &[Server], serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Row<'a> {
        country: &'a str,
        city: &'a str,
        domain: &'a str,
        load_rate: u8,
        premium_only: bool,
    }

    serializer.collect_seq(servers.iter().map(|server| Row {
        country: &server.country,
        city: &server.city,
        domain: &server.domain,
        load_rate: server.load_rate,
        premium_only: server.premium_only,
    }))
}

pub(super) fn list(servers: &[Server]) -> Result<()> {
    write(
        io::stdout().lock(),
        &ServerList {
            version: VERSION,
            servers,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use dexgram_core::Catalog;
    use serde_json::{Value, json};

    #[test]
    fn list_projects_only_the_public_fields_into_one_document() {
        let data = json!([
            {"country":"FR","city":"A \"quoted\" city","domain":"b.test","ipv4":"192.0.2.1",
             "ipv6":"2001:db8::1","loadRate":100,"premiumOnly":true,"token":"fixture.token"},
            {"country":"CA","city":"Québec","domain":"a.test","ipv4":"192.0.2.2"}
        ]);
        let servers = Catalog::from_snapshot(&serde_json::to_vec(&data).unwrap())
            .unwrap()
            .into_servers();
        let mut bytes = Vec::new();
        write_document(
            &mut bytes,
            &ServerList {
                version: VERSION,
                servers: &servers,
            },
        )
        .unwrap();
        let document = bytes.strip_suffix(b"\n").unwrap();
        assert!(!document.contains(&b'\n'));
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({
                "version":1,"servers":[
                    {"country":"CA","city":"Québec","domain":"a.test","loadRate":0,"premiumOnly":false},
                    {"country":"FR","city":"A \"quoted\" city","domain":"b.test","loadRate":100,"premiumOnly":true}
                ]
            })
        );
    }

    #[test]
    fn json_preserves_write_errors_for_the_one_shot_output_policy() {
        struct Fail(io::ErrorKind);
        impl Write for Fail {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        // Exercise both a final buffered write and an error inside Serde.
        for size in [1, 16 * 1024] {
            for kind in [io::ErrorKind::BrokenPipe, io::ErrorKind::StorageFull] {
                let error = write_document(Fail(kind), &"x".repeat(size)).unwrap_err();
                assert_eq!(error.kind(), kind);
                assert_eq!(
                    crate::finish_output(Err(error)).is_ok(),
                    kind == io::ErrorKind::BrokenPipe
                );
            }
        }
    }
}
