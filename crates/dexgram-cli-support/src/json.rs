//! Public, versioned CLI output. Only explicitly selected fields cross this boundary.
use std::io::{self, BufWriter, Write};

use anyhow::Result;
use dexgram_core::Server;
use serde::{Serialize, Serializer};

pub const VERSION: u8 = 1;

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
