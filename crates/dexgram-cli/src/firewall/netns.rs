//! Opt-in test with real Netfilter hooks. No host routing, DNS, accounts,
//! persistent state or service files are used. Child exit destroys both
//! dummy interfaces and every test table, including on assertion failure.
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::Command;

use serde_json::Value;

use super::interface::Link;
use super::linux::Runner;
use super::*;

const CHILD: &str = "DEXGRAM_TEST_PARENT_NETNS";

fn ip(args: &str) -> Result<Vec<u8>> {
    let output = Command::new("ip").args(args.split_whitespace()).output()?;
    ensure!(
        output.status.success(),
        "ip {args} failed. {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(output.stdout)
}

fn count(nft: &Nft) -> Result<u64> {
    let output = nft.run(
        &[
            "-j",
            "-n",
            "list",
            "chain",
            "inet",
            "dexgram_probe",
            "observe",
        ],
        None,
    )?;
    let doc: Value = serde_json::from_slice(&output)?;
    doc["nftables"]
        .as_array()
        .context("Missing nftables objects.")?
        .iter()
        .filter_map(|obj| obj["rule"]["expr"].as_array())
        .flatten()
        .find_map(|expr| expr["counter"]["packets"].as_u64())
        .context("Missing packet counter.")
}

fn probe(nft: &Nft, dest: &str, tcp: bool, allowed: bool) -> Result<()> {
    let before = count(nft)?;
    let addr: SocketAddr = dest.parse()?;
    if tcp {
        // A dummy link never answers. Only the SYN crossing the firewall matters.
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(100));
    } else {
        let socket = UdpSocket::bind(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?;
        let sent = socket.send_to(b"test", addr);
        if allowed {
            assert_eq!(sent?, 4);
        }
    }
    assert_eq!(
        count(nft)? > before,
        allowed,
        "unexpected policy for {dest} (TCP={tcp})"
    );
    Ok(())
}

#[test]
#[ignore = "requires unshare, iproute2, nftables and kernel network namespaces"]
fn isolated_firewall() -> Result<()> {
    let namespace = std::fs::read_link("/proc/self/ns/net")?;
    let Some(parent) = std::env::var_os(CHILD) else {
        let mut command = Command::new("unshare");
        if !rustix::process::geteuid().is_root() {
            command.args(["--user", "--map-root-user"]);
        }
        let status = command
            .arg("--net")
            .arg("--")
            .arg(std::env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "firewall::netns::isolated_firewall",
                "--nocapture",
            ])
            .env(CHILD, namespace)
            .status()?;
        ensure!(
            status.success(),
            "Isolated network test failed. Check namespace privileges and kernel modules."
        );
        return Ok(());
    };

    // Refuse to make any change unless unshare gave us a brand-new network.
    ensure!(
        namespace.as_os_str() != parent,
        "Refusing to touch the original network."
    );
    let links: Vec<Value> = serde_json::from_slice(&ip("-j link show")?)?;
    ensure!(
        links.len() == 1 && links[0]["ifname"] == "lo",
        "Expected an empty network namespace."
    );
    let fw = firewall()?;
    ensure!(
        fw.0.run(&["list", "tables"], None)?.is_empty(),
        "Expected an empty nftables ruleset."
    );
    for cmd in [
        "link set lo up",
        "link add uplink type dummy",
        "link set uplink up",
        "address add 192.0.2.7/24 dev uplink",
        "-6 address add 2001:db8:1::7/64 dev uplink nodad",
        "route add default dev uplink",
        "-6 route add default dev uplink",
        "link add dexgram0 type dummy",
        "link set dexgram0 up",
        "address add 172.16.0.2/32 dev dexgram0",
    ] {
        ip(cmd)?;
    }

    #[derive(Deserialize)]
    struct Interface {
        ifindex: u32,
    }
    let [link]: [Interface; 1] = serde_json::from_slice(&ip("-j link show dexgram0")?)?;
    let tun = Link {
        index: link.ifindex,
        addresses: vec!["172.16.0.2".parse()?],
    };
    let peers = ["203.0.113.8:443".parse()?, "[2001:db8:2::8]:443".parse()?];
    let nft = &fw.0;
    nft.run(&["-f","-"], Some(
        "create table inet dexgram_probe\n\
         add chain inet dexgram_probe observe { type filter hook output priority 50; policy accept; }\n\
         add rule inet dexgram_probe observe meta l4proto { 6, 17 } counter\n"
    ))?;
    let v4 = "198.51.100.10:9999";
    let v6 = "[2001:db8:2::10]:9999";
    check()?;
    assert!(fw.inspect()?.is_none());
    for public in [v4, v6] {
        probe(nft, public, false, true)?;
    }
    for protocol in [crate::Protocol::Http2, crate::Protocol::Http3] {
        for phase in [
            Phase::Blocked,
            Phase::Bootstrap,
            Phase::Api,
            Phase::Connecting,
            Phase::Connected(&tun),
        ] {
            let snapshot = fw.apply(Policy {
                phase,
                allow_lan: true,
                peers: &peers,
                protocol,
            })?;
            for public in [v4, v6] {
                probe(nft, public, false, false)?;
            }
            for dest in ["203.0.113.8:443", "[2001:db8:2::8]:443"] {
                let quic = protocol == crate::Protocol::Http3
                    && matches!(phase, Phase::Connecting | Phase::Connected(_));
                probe(nft, dest, true, phase != Phase::Blocked && !quic)?;
                probe(nft, dest, false, quic)?;
            }
            probe(nft, "203.0.113.9:443", true, false)?;
            probe(nft, "192.168.10.1:53", false, false)?;
            probe(nft, "192.168.10.1:853", true, false)?;
            probe(nft, "192.168.10.1:80", false, true)?;
            probe(nft, "127.0.0.1:9999", false, true)?;
            ip("route add 198.51.100.10/32 dev dexgram0")?;
            probe(nft, v4, false, matches!(phase, Phase::Connected(_)))?;
            ip("route del 198.51.100.10/32 dev dexgram0")?;
            probe(nft, v4, false, false)?;
            fw.verify(&snapshot)?;
        }
    }
    // Losing the interface must not let a packet escape via the default route.
    ip("link del dexgram0")?;
    probe(nft, v4, false, false)?;
    fw.apply(
        KillSwitch {
            allow_lan: false,
            ..KillSwitch::default()
        }
        .blocked(),
    )?;
    probe(nft, "192.168.10.1:80", false, false)?;
    fw.remove()?;
    assert!(fw.inspect()?.is_none());
    probe(nft, v4, false, true)?;
    probe(nft, v6, false, true)?;
    Ok(())
}
