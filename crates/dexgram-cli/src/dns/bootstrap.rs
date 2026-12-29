//! RFC 8484 bootstrap for the HTTPS API only. The resolver is reached at
//! fixed addresses, with normal hostname and certificate verification.
//! No call to the system resolver is necessary before the VPN comes up.
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, Result, bail, ensure};
use dexgram_core::valid_domain;
use reqwest::blocking::Client;

use crate::api::http_builder;
use crate::firewall::Protection;

const RESOLVER: &str = "unfiltered.adguard-dns.com";
const ADDRESSES: [&str; 4] = [
    "94.140.14.140:443",
    "94.140.14.141:443",
    "[2a10:50c0::1:ff]:443",
    "[2a10:50c0::2:ff]:443",
];
const MIME: &str = "application/dns-message";
const BAD_RESPONSE: &str = "Invalid DNS-over-HTTPS bootstrap response.";
const A: u16 = 1;
const AAAA: u16 = 28;
const CNAME: u16 = 5;
const MAX_MESSAGE: usize = u16::MAX as usize;
// Cap both work on unrelated answers and the peers granted per address family.
const MAX_ANSWERS: u16 = 128;
const MAX_PEERS_PER_FAMILY: usize = 32;
// A 255-byte name fits 127 one-byte labels and the root. Allow another
// 32 compression pointers without walking an arbitrary packet-sized chain.
const MAX_NAME_STEPS: usize = 160;

pub(crate) fn resolve(
    guard: &mut Protection,
    host: &str,
    port: u16,
    ipv4_only: bool,
) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    ensure!(
        valid_domain(host),
        "Invalid API hostname for DNS bootstrap."
    );
    let mut peers = ADDRESSES
        .iter()
        .map(|addr| addr.parse())
        .collect::<Result<Vec<SocketAddr>, _>>()?;
    peers.retain(|addr| !ipv4_only || addr.is_ipv4());
    let builder = http_builder().resolve_to_addrs(RESOLVER, &peers);
    guard.bootstrap(peers)?;
    let client = builder.build()?;
    let mut addresses = lookup(&client, host, A)?;
    if !ipv4_only {
        addresses.extend(lookup(&client, host, AAAA)?);
    }
    ensure!(
        !addresses.is_empty(),
        "DNS-over-HTTPS returned no usable API address."
    );
    Ok(addresses
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

fn lookup(client: &Client, host: &str, kind: u16) -> Result<Vec<IpAddr>> {
    let mut query = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in host.split('.') {
        query.push(u8::try_from(label.len())?);
        query.extend(label.as_bytes());
    }
    query.push(0);
    query.extend(kind.to_be_bytes());
    query.extend([0, 1]); // IN
    let response = client.post(format!("https://{RESOLVER}/dns-query"))
        .header("Accept", MIME)
        .header("Content-Type", MIME)
        .body(query)
        .send().map_err(|_| anyhow::anyhow!("Cannot reach the bootstrap DNS-over-HTTPS resolver. Check network access and system time."))?;
    ensure!(
        response.status() == 200
            && response
                .headers()
                .get("content-type")
                .is_some_and(|v| v == MIME),
        "{BAD_RESPONSE}"
    );
    let mut body = Vec::new();
    response
        .take(MAX_MESSAGE as u64 + 1)
        .read_to_end(&mut body)
        .context(BAD_RESPONSE)?;
    answers(&body, host, kind)
}

// Decode only IN A/AAAA answers and their CNAME chain. Never allow
// unsolicited records in the answer, authority or additional sections to
// expand the firewall. Bound both the packet and compression pointer work.
fn answers(data: &[u8], host: &str, kind: u16) -> Result<Vec<IpAddr>> {
    let bad = || anyhow::anyhow!(BAD_RESPONSE);
    ensure!(
        (12..=MAX_MESSAGE).contains(&data.len())
            && data[..2] == [0, 0]
            && data[2] & 0xfa == 0x80
            && data[3] & 0x0f == 0
            && data[4..6] == [0, 1],
        "{BAD_RESPONSE}"
    );
    let count = u16::from_be_bytes([data[6], data[7]]);
    ensure!(count <= MAX_ANSWERS, "{BAD_RESPONSE}");
    let mut cursor = 12;
    let question = name(data, &mut cursor)?;
    let [hi, lo] = kind.to_be_bytes();
    ensure!(
        question.eq_ignore_ascii_case(host)
            && data.get(cursor..cursor + 4) == Some(&[hi, lo, 0, 1][..]),
        "{BAD_RESPONSE}"
    );
    cursor += 4;
    let mut aliases = Vec::new();
    let mut records = Vec::new();
    for _ in 0..count {
        let owner = name(data, &mut cursor)?;
        let header = data.get(cursor..cursor + 10).ok_or_else(bad)?;
        let rr = u16::from_be_bytes([header[0], header[1]]);
        let size = usize::from(u16::from_be_bytes([header[8], header[9]]));
        cursor += 10;
        let payload = data.get(cursor..cursor + size).ok_or_else(bad)?;
        if header[2..4] == [0, 1] {
            if rr == CNAME {
                let mut end = cursor;
                let target = name(data, &mut end)?;
                ensure!(end == cursor + size, "{BAD_RESPONSE}");
                aliases.push((owner, target));
            } else if rr == kind {
                let ip = match (kind, size) {
                    (A, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(payload)?)),
                    (AAAA, 16) => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(payload)?)),
                    _ => return Err(bad()),
                };
                records.push((owner, ip));
            }
        }
        cursor += size;
    }
    let expected = canonical_name(&question, &aliases)?;
    let mut addresses = Vec::new();
    for (owner, ip) in records {
        if owner == expected && !addresses.contains(&ip) {
            ensure!(addresses.len() < MAX_PEERS_PER_FAMILY, "{BAD_RESPONSE}");
            addresses.push(ip);
        }
    }
    Ok(addresses)
}

fn canonical_name<'a>(mut host: &'a str, aliases: &'a [(String, String)]) -> Result<&'a str> {
    // More hops than CNAME records imply a cycle.
    for _ in 0..=aliases.len() {
        let Some((_, target)) = aliases.iter().find(|(owner, _)| owner == host) else {
            return Ok(host);
        };
        host = target;
    }
    bail!(BAD_RESPONSE)
}

fn name(data: &[u8], cursor: &mut usize) -> Result<String> {
    let mut pos = *cursor;
    let mut jumped = false;
    let mut result = String::new();
    for _ in 0..MAX_NAME_STEPS {
        let len = *data.get(pos).context(BAD_RESPONSE)? as usize;
        if len & 0xc0 == 0xc0 {
            let target = ((len & 63) << 8) | *data.get(pos + 1).context(BAD_RESPONSE)? as usize;
            ensure!(target >= 12 && target < pos, "{BAD_RESPONSE}");
            if !jumped {
                *cursor = pos + 2;
                jumped = true;
            }
            pos = target;
            continue;
        }
        pos += 1;
        if len == 0 {
            if !jumped {
                *cursor = pos;
            }
            ensure!(valid_domain(&result), "{BAD_RESPONSE}");
            result.make_ascii_lowercase();
            return Ok(result);
        }
        ensure!(len <= 63 && result.len() + len <= 253, "{BAD_RESPONSE}");
        let label = data.get(pos..pos + len).context(BAD_RESPONSE)?;
        ensure!(!label.contains(&b'.'), "{BAD_RESPONSE}");
        if !result.is_empty() {
            result.push('.');
        }
        result.push_str(std::str::from_utf8(label).context(BAD_RESPONSE)?);
        pos += len;
    }
    bail!(BAD_RESPONSE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(kind: u16, answers: u8) -> Vec<u8> {
        let mut data = vec![0, 0, 0x81, 0x80, 0, 1, 0, answers, 0, 0, 0, 0];
        data.extend(b"\x03api\x04test\x00");
        data.extend(kind.to_be_bytes());
        data.extend([0, 1]);
        data
    }

    fn record(data: &mut Vec<u8>, owner: &[u8], kind: u16, value: &[u8]) {
        data.extend(owner);
        data.extend(kind.to_be_bytes());
        data.extend([0, 1, 0, 0, 0, 45]);
        data.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        data.extend(value);
    }

    #[test]
    fn encrypted_bootstrap_has_fixed_dual_stack_destinations() {
        let addrs: Vec<SocketAddr> = ADDRESSES.iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(addrs.iter().filter(|a| a.is_ipv4()).count(), 2);
        assert_eq!(addrs.iter().filter(|a| a.is_ipv6()).count(), 2);
        assert!(addrs.iter().all(|a| a.port() == 443));
    }

    #[test]
    fn answer_and_name_work_limits_are_inclusive() {
        let mut data = response(A, 128);
        for _ in 0..128 {
            record(&mut data, &[0xc0, 12], A, &[192, 0, 2, 1]);
        }
        assert_eq!(answers(&data, "api.test", A).unwrap().len(), 1);
        data[7] += 1;
        record(&mut data, &[0xc0, 12], A, &[192, 0, 2, 1]);
        assert!(answers(&data, "api.test", A).is_err());

        // A label and root terminator leave room for 158 backward pointers.
        let mut data = vec![0; 12];
        data.extend_from_slice(b"\x01a\x00");
        let mut offset = 12;
        for _ in 0..158 {
            let pointer = 0xc000 | u16::try_from(offset).unwrap();
            offset = data.len();
            data.extend(pointer.to_be_bytes());
        }
        let mut cursor = offset;
        assert_eq!(name(&data, &mut cursor).unwrap(), "a");
        assert_eq!(cursor, data.len());
        data.extend((0xc000 | u16::try_from(offset).unwrap()).to_be_bytes());
        assert!(name(&data, &mut cursor).is_err());
    }

    #[test]
    fn only_the_queried_host_or_its_canonical_name_can_become_a_peer() {
        let mut data = response(A, 4);
        record(&mut data, &[0xc0, 12], 5, b"\x04real\xc0\x10");
        record(&mut data, b"\x04real\xc0\x10", A, &[192, 0, 2, 1]);
        record(&mut data, b"\x04real\xc0\x10", A, &[192, 0, 2, 1]);
        record(&mut data, b"\x04evil\xc0\x10", A, &[192, 0, 2, 2]);
        assert_eq!(
            answers(&data, "api.test", A).unwrap(),
            [IpAddr::from([192, 0, 2, 1])]
        );
        assert!(answers(&data, "api.test", AAAA).is_err());
        assert!(answers(&data, "other.test", A).is_err());
        for len in 0..data.len() {
            assert!(answers(&data[..len], "api.test", A).is_err());
        }
        let mut data = response(AAAA, 1);
        let ip = "2001:db8::7".parse::<Ipv6Addr>().unwrap();
        record(&mut data, &[0xc0, 12], AAAA, &ip.octets());
        assert_eq!(answers(&data, "api.test", AAAA).unwrap(), [IpAddr::V6(ip)]);
        assert!(
            answers(&response(AAAA, 0), "api.test", AAAA)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn unordered_aliases_keep_only_the_bounded_canonical_address_set() {
        let mut data = response(A, 35);
        let target = b"\x04real\xc0\x10";
        let alias = b"\x04next\xc0\x10";
        let mut expected = Vec::new();
        for last in 1..=32 {
            let ip = [192, 0, 2, last];
            record(&mut data, target, A, &ip);
            expected.push(IpAddr::from(ip));
        }
        record(&mut data, alias, A, &[203, 0, 113, 1]);
        record(&mut data, alias, 5, target);
        record(&mut data, &[0xc0, 12], 5, alias);
        assert_eq!(answers(&data, "API.TEST", A).unwrap(), expected);
        data[7] += 1;
        record(&mut data, target, A, &[192, 0, 2, 33]);
        assert!(answers(&data, "api.test", A).is_err());
    }

    #[test]
    fn invalid_headers_pointers_and_alias_loops_are_rejected() {
        for (index, invalid) in [
            (0, 1),
            (2, 1),
            (2, 0x83),
            (3, 0x83),
            (5, 2),
            (7, 129),
            (12, 64),
        ] {
            let mut data = response(A, 0);
            data[index] = invalid;
            assert!(answers(&data, "api.test", A).is_err());
        }
        for owner in [
            vec![0xc0, 26],
            vec![0xc0, 0],
            vec![0xc0, 250],
            vec![1, b'x', 0xc0, 26],
        ] {
            let mut data = response(A, 1);
            record(&mut data, &owner, A, &[192, 0, 2, 1]);
            assert!(answers(&data, "api.test", A).is_err());
        }
        let mut data = response(A, 1);
        record(&mut data, &[0xc0, 12], 5, &[0xc0, 12]);
        assert!(answers(&data, "api.test", A).is_err());
    }
}
