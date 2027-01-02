//! Explicit, anonymous TUN check. Local status never depends on this endpoint.
use std::io::{self, Read};
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use crate::{http, json, output, status::Status};

#[cfg(feature = "foreground")]
pub(crate) const NATIVE_SOURCE: std::net::Ipv4Addr = std::net::Ipv4Addr::new(172, 16, 219, 2);

#[cfg(feature = "foreground")]
pub(crate) fn is_utun(name: &str) -> bool {
    name.strip_prefix("utun").is_some_and(|suffix| {
        suffix
            .parse::<u32>()
            .is_ok_and(|index| index.to_string() == suffix)
    })
}

#[derive(Serialize)]
struct Address {
    version: u8,
    domain: String,
    ip: IpAddr,
}

/// Query the address observed by DexGram on a confirmed system tunnel.
///
/// # Errors
/// Returns an error if the tunnel is absent, changes, or the check fails.
pub fn run(as_json: bool, status: impl Fn() -> Result<Status>) -> Result<()> {
    let result = check(status, request);
    if !as_json {
        return output(result?.ip);
    }
    let out = io::stdout().lock();
    match result {
        Ok(address) => json::write(out, &address),
        Err(error) => json::reply(
            Err(error),
            out,
            &serde_json::json!({"version":json::VERSION,"state":"unavailable"}),
        ),
    }
}

fn check(
    status: impl Fn() -> Result<Status>,
    probe: impl FnOnce(&Status) -> Result<IpAddr>,
) -> Result<Address> {
    let before = status()?;
    let domain = before.tun_domain()?;
    let ip = probe(&before)?;
    let after = status()?;
    ensure!(
        domain == after.tun_domain()?,
        "VPN server changed during the exit IP check."
    );
    #[cfg(target_os = "macos")]
    ensure!(
        before.utun == after.utun,
        "Tunnel interface changed during the exit IP check."
    );
    Ok(Address {
        version: json::VERSION,
        domain: domain.to_owned(),
        ip,
    })
}

fn address_request(_status: &Status) -> Result<reqwest::blocking::RequestBuilder> {
    let builder = http::http_builder().timeout(Duration::from_secs(8));
    #[cfg(target_os = "linux")]
    let builder = builder.interface("dexgram0");
    #[cfg(any(target_os = "macos", windows))]
    let builder = builder.local_address(IpAddr::V4(NATIVE_SOURCE));
    #[cfg(target_os = "macos")]
    let builder = builder.interface(
        _status
            .utun
            .as_deref()
            .filter(|name| is_utun(name))
            .context("No confirmed utun interface.")?,
    );
    // The homepage can serve HTML depending on the user agent.
    Ok(builder
        .build()?
        .get("https://checkip.dexgram.app/ip")
        .header(reqwest::header::ACCEPT, "text/plain"))
}

fn request(status: &Status) -> Result<IpAddr> {
    let response = address_request(status)?
        .send()
        .context("Exit IP request failed.")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "Exit IP endpoint returned {}.",
        response.status()
    );
    parse(response)
}

fn parse(body: impl Read) -> Result<IpAddr> {
    // At most an IPv6 literal and the line ending. Never echo the body.
    const MAX_BYTES: u64 = 47;
    let mut bytes = Vec::new();
    body.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_BYTES, "Oversized exit IP reply.");
    let text = std::str::from_utf8(&bytes).context("Invalid exit IP encoding.")?;
    text.trim().parse().context("Invalid exit IP address.")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_request_explicitly_requests_a_plain_ip() -> Result<()> {
        let status = tunnel();
        #[cfg(target_os = "macos")]
        let status = {
            let mut status = status;
            status.utun = Some("utun2".into());
            status
        };
        let request = address_request(&status)?.build()?;
        assert_eq!(request.headers()[reqwest::header::ACCEPT], "text/plain");
        assert_eq!(request.url().path(), "/ip");
        Ok(())
    }

    #[test]
    fn only_a_single_bounded_address_is_accepted() {
        for ip in ["192.0.2.3", "2001:db8::1"] {
            assert_eq!(
                parse(format!("{ip}\r\n").as_bytes()).unwrap().to_string(),
                ip
            );
        }
        for invalid in [
            "",
            "192.0.2.2\n192.0.2.3",
            "<html>",
            "192.0.2.3                                                ",
        ] {
            assert!(parse(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn never_probe_without_a_confirmed_tun() {
        for status in [
            Status::disconnected(),
            Status::unavailable(),
            Status::default(),
            Status::stopping(),
        ] {
            assert!(
                check(
                    || Ok(status.clone()),
                    |_| panic!("unexpected network request")
                )
                .is_err()
            );
        }
    }
    fn tunnel() -> Status {
        Status::decode(r#"{"version":1,"state":"connected","server":{"country":"DE","city":"Berlin","domain":"de.test"},"connection":{"mode":"tun","killSwitch":true,"dns":"default","dnsWarning":false,"lanDnsOnly":false}}"#).unwrap()
    }

    #[test]
    fn only_a_stable_tun_can_report_an_address() {
        let probe = |_: &Status| Ok("192.0.2.1".parse().unwrap());
        let reply = check(|| Ok(tunnel()), probe).unwrap();
        assert_eq!(
            serde_json::to_value(reply).unwrap(),
            serde_json::json!({"version":1,"domain":"de.test","ip":"192.0.2.1"})
        );
        let first = std::cell::Cell::new(true);
        assert!(
            check(
                || Ok(if first.replace(false) {
                    tunnel()
                } else {
                    Status::disconnected()
                }),
                probe
            )
            .is_err()
        );
        let mut proxy = tunnel();
        proxy.connected_socks(1080);
        assert!(check(|| Ok(proxy.clone()), |_| panic!("unexpected SOCKS5 probe")).is_err());
    }
}
