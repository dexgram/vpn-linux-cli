//! Only trust the kernel's device data, never an interface name in an engine log.
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use super::INTERFACE;
use crate::check_stop;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Link {
    pub index: u32,
    pub addresses: Vec<IpAddr>,
}

#[derive(Deserialize)]
struct Device {
    ifname: String,
    ifindex: u32,
    addr_info: Vec<Address>,
}

#[derive(Deserialize)]
struct Address {
    local: IpAddr,
}

fn parse(output: &[u8], index: u32) -> Result<Link> {
    let devices: Vec<Device> =
        serde_json::from_slice(output).context("iproute2 must support JSON address output.")?;
    let [device] = devices.as_slice() else {
        anyhow::bail!("Cannot identify a unique TUN device.")
    };
    ensure!(
        index > 1 && device.ifindex == index && device.ifname == INTERFACE,
        "Unexpected TUN device identity."
    );
    let addresses: Vec<_> = device.addr_info.iter().map(|addr| addr.local).collect();
    ensure!(
        addresses.iter().any(IpAddr::is_ipv4) && addresses.len() <= 32,
        "Cannot confirm TUN addresses."
    );
    Ok(Link { index, addresses })
}

pub(super) fn ip() -> Result<&'static Path> {
    option_env!("DEXGRAM_IP")
        .into_iter()
        .chain([
            "/usr/sbin/ip",
            "/sbin/ip",
            "/usr/bin/ip",
            "/run/current-system/sw/bin/ip",
        ])
        .map(Path::new)
        .find(|path| path.is_absolute() && path.is_file())
        .context("Cannot locate ip. Install iproute2.")
}

pub(super) fn ensure_free() -> Result<()> {
    ensure!(
        !Path::new("/sys/class/net").join(INTERFACE).try_exists()?,
        "The dexgram0 interface still exists. Stop the active TrustTunnel engine before proceeding."
    );
    Ok(())
}

pub(crate) fn preflight() -> Result<()> {
    ensure_free()?;
    ensure!(
        Path::new("/sys/class/net").is_dir(),
        "The system firewall requires sysfs."
    );
    let output = Command::new(ip()?)
        .env_clear()
        .current_dir("/")
        .args(["-j", "link", "show", "dev", "lo"])
        .output()?;
    let interfaces: Vec<serde_json::Value> =
        serde_json::from_slice(&output.stdout).context("iproute2 must support JSON output.")?;
    ensure!(
        output.status.success() && interfaces.iter().any(|link| link["ifname"] == "lo"),
        "Cannot query Linux network interfaces with iproute2."
    );
    Ok(())
}

pub(super) fn ready(stop: &AtomicBool) -> Result<Link> {
    let path = format!("/sys/class/net/{INTERFACE}");
    let start = Instant::now();
    loop {
        check_stop(stop)?;
        // Endpoint readiness can precede completion of interface setup.
        if let Ok(flags) = std::fs::read_to_string(format!("{path}/tun_flags")) {
            let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)?;
            ensure!(flags & 1 == 1, "The DexGram interface is not a TUN device.");
            let index = std::fs::read_to_string(format!("{path}/ifindex"))?
                .trim()
                .parse::<u32>()?;
            let output = Command::new(ip()?)
                .env_clear()
                .current_dir("/")
                .args(["-j", "address", "show", "dev", INTERFACE])
                .output()?;
            ensure!(
                output.status.success(),
                "Cannot read TUN addresses with iproute2."
            );
            let parsed = parse(&output.stdout, index);
            if parsed.is_ok() || start.elapsed() >= Duration::from_secs(5) {
                return parsed;
            }
        }
        ensure!(
            start.elapsed() < Duration::from_secs(5),
            "Cannot confirm the dexgram0 TUN interface."
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_data_must_match_the_expected_device() {
        let data = r#"[{"ifname":"dexgram0","ifindex":8,"addr_info":[{"local":"172.16.0.2"},{"local":"fd01::2"}]}]"#;
        assert_eq!(parse(data.as_bytes(), 8).unwrap().addresses.len(), 2);
        assert!(parse(data.as_bytes(), 9).is_err());
        assert!(parse(data.replace("dexgram0", "tun0").as_bytes(), 8).is_err());
        assert!(parse(data.replace("172.16.0.2", "invalid").as_bytes(), 8).is_err());
        assert!(parse(b"[]", 8).is_err());
    }
}
