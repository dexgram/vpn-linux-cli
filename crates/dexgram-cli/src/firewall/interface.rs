//! Only trust the kernel's device data, never an interface name in an engine log.
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;

use super::INTERFACE;
use crate::{check_stop, run_helper};

// Each query describes one device, route or rule priority, never a full dump.
const MAX_IP_BYTES: usize = 64 * 1024;
pub(super) const TUN_TIMEOUT: Duration = Duration::from_secs(5);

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

fn ip() -> Result<&'static Path> {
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

pub(super) fn query(args: &[&str], timeout: Duration, stop: Option<&AtomicBool>) -> Result<Output> {
    let mut command = Command::new(ip()?);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    run_helper(&mut command, MAX_IP_BYTES, timeout, stop).context("Cannot execute iproute2.")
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
    let output = query(&["-j", "link", "show", "dev", "lo"], TUN_TIMEOUT, None)?;
    let interfaces: Vec<serde_json::Value> =
        serde_json::from_slice(&output.stdout).context("iproute2 must support JSON output.")?;
    ensure!(
        output.status.success() && interfaces.iter().any(|link| link["ifname"] == "lo"),
        "Cannot query Linux network interfaces with iproute2."
    );
    Ok(())
}

pub(super) fn ready(stop: &AtomicBool) -> Result<Link> {
    let path = Path::new("/sys/class/net").join(INTERFACE);
    wait_for_tun(&path, stop, TUN_TIMEOUT)
}

fn wait_for_tun(path: &Path, stop: &AtomicBool, timeout: Duration) -> Result<Link> {
    let start = Instant::now();
    let flags_path = path.join("tun_flags");
    let index_path = path.join("ifindex");
    loop {
        check_stop(stop)?;
        // Endpoint readiness can precede completion of interface setup.
        match std::fs::read_to_string(&flags_path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("Cannot read the TUN flags."),
            Ok(flags) => {
                let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)?;
                ensure!(flags & 1 == 1, "The DexGram interface is not a TUN device.");
                let index = std::fs::read_to_string(&index_path)?
                    .trim()
                    .parse::<u32>()?;
                let output = query(
                    &["-j", "address", "show", "dev", INTERFACE],
                    timeout.saturating_sub(start.elapsed()),
                    Some(stop),
                )?;
                ensure!(
                    output.status.success(),
                    "Cannot read TUN addresses with iproute2."
                );
                let parsed = parse(&output.stdout, index);
                if parsed.is_ok() || start.elapsed() >= timeout {
                    return parsed;
                }
            }
        }
        ensure!(
            start.elapsed() < timeout,
            "Cannot confirm the dexgram0 TUN interface."
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_ipv4_and_excessive_addresses_cannot_mark_an_interface_ready() {
        let address = |ip| serde_json::json!({ "local": ip });
        for entries in [
            vec![],
            vec![address("fd01::2")],
            vec![address("172.16.0.2"); 33],
        ] {
            let device = serde_json::json!([{
                "ifname": "dexgram0", "ifindex": 8, "addr_info": entries,
            }]);
            assert!(parse(&serde_json::to_vec(&device).unwrap(), 8).is_err());
        }
        let stop = AtomicBool::new(true);
        assert!(ready(&stop).unwrap_err().is::<crate::StopRequested>());
    }

    #[test]
    fn only_a_missing_tun_flag_file_is_treated_as_pending() {
        let temp = crate::device::tests::StateDir::new();
        let stop = AtomicBool::new(false);
        let probe = || wait_for_tun(temp.base(), &stop, Duration::ZERO).unwrap_err();
        assert!(probe().to_string().contains("Cannot confirm"));
        let flags = temp.base().join("tun_flags");
        std::fs::write(&flags, "0x0002").unwrap();
        assert!(probe().to_string().contains("not a TUN"));
        std::fs::write(flags, [0xff]).unwrap();
        assert_eq!(
            probe()
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::InvalidData)
        );
    }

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
