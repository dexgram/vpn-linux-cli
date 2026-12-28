//! Policy routing for sockets explicitly excluded from the protected TUN.
//! Never replace a route, flush a table or change a host sysctl.
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use super::{INTERFACE, interface};

// TrustTunnel 1.3.0 consults its own table at 30801 and main for a few
// source ports at 30800. Only marked traffic should consult main first.
pub(super) const MARK: &str = "0x44475801";
const PRIORITY: &str = "30799";
const PROTOCOL: &str = "211";
const MAIN: &str = "254";

fn ip(family: &str, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new(interface::ip()?)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .args([family, "-j", "-N"])
        .args(args)
        .output()
        .context("Cannot execute iproute2 for application exclusions.")?;
    ensure!(
        output.status.success(),
        "ip {family} {} failed.",
        args.join(" ")
    );
    Ok(output.stdout)
}

fn families() -> impl Iterator<Item = &'static str> {
    std::iter::once("-4").chain(Path::new("/proc/net/if_inet6").exists().then_some("-6"))
}

// Recovery may adopt the exact rule left by a killed supervisor. Refuse
// ambiguous selectors, masks or a priority already used by another VPN.
fn owned(data: &[u8]) -> Result<bool> {
    let rules: Vec<Value> = serde_json::from_slice(data)?;
    if rules.is_empty() {
        return Ok(false);
    }
    let expected = json!({
        "priority": PRIORITY.parse::<u32>()?, "src": "all",
        "fwmark": MARK, "table": MAIN, "protocol": PROTOCOL
    });
    ensure!(
        rules == [expected],
        "Routing priority {PRIORITY} is already in use."
    );
    Ok(true)
}

fn installed(family: &str) -> Result<bool> {
    owned(&ip(family, &["rule", "show", "pref", PRIORITY])?)
}

fn change(family: &str, action: &str) -> Result<()> {
    ip(
        family,
        &[
            "rule", action, "pref", PRIORITY, "fwmark", MARK, "table", MAIN, "protocol", PROTOCOL,
        ],
    )?;
    Ok(())
}

fn remove_owned(family: &str) -> Result<()> {
    if installed(family)? {
        change(family, "del")?;
    }
    Ok(())
}

fn direct_device(data: &[u8]) -> Result<Option<String>> {
    let routes: Vec<Value> = serde_json::from_slice(data)?;
    let [route] = routes.as_slice() else {
        return Ok(None);
    };
    let Some(dev) = route["dev"].as_str() else {
        return Ok(None);
    };
    if matches!(dev, "lo" | INTERFACE) || !(route["table"].is_null() || route["table"] == MAIN) {
        return Ok(None);
    }
    ensure!(
        !dev.is_empty() && !dev.contains('/') && !matches!(dev, "." | ".."),
        "Unexpected route device."
    );
    Ok(Some(dev.to_string()))
}

// Strict kernel source validation must include the restored packet mark.
// Do not weaken reverse path filtering to make an exclusion work.
fn check_reverse_path(dev: &str) -> Result<()> {
    let setting = |name| -> Result<u8> {
        let read = |link| -> Result<u8> {
            let path = format!("/proc/sys/net/ipv4/conf/{link}/{name}");
            Ok(std::fs::read_to_string(path)?.trim().parse()?)
        };
        Ok(read("all")?.max(read(dev)?))
    };
    ensure!(
        setting("rp_filter")? != 1 || setting("src_valid_mark")? == 1,
        "Strict IPv4 reverse path filtering requires net.ipv4.conf.all.src_valid_mark=1 for application exclusions."
    );
    Ok(())
}

#[derive(Default)]
pub(super) struct Routes {
    owned: Vec<&'static str>,
}

impl Routes {
    pub fn install() -> Result<Self> {
        let mut routes = Self::default();
        for family in families() {
            if !installed(family)? {
                change(family, "add")?;
            }
            routes.owned.push(family);
        }
        routes.check()?;
        Ok(routes)
    }

    pub fn check(&self) -> Result<()> {
        let mut direct = false;
        for &family in &self.owned {
            ensure!(installed(family)?, "The DexGram exclusion rule is missing.");
            // A local route lookup sends no packets. A host without native
            // IPv6 can still use IPv4. Marked TUN fallbacks are dropped.
            let probe = if family == "-4" {
                "198.51.100.1"
            } else {
                "2001:db8::1"
            };
            if let Ok(data) = ip(family, &["route", "get", probe, "mark", MARK]) {
                if let Some(dev) = direct_device(&data)? {
                    if family == "-4" {
                        check_reverse_path(&dev)?;
                    }
                    direct = true;
                }
            }
        }
        ensure!(
            direct,
            "No direct uplink found. Check the main routing table and TrustTunnel policy routing."
        );
        Ok(())
    }

    pub fn recover() -> Result<()> {
        remove_rules(families(), remove_owned)
    }
}

fn remove_rules(
    families: impl IntoIterator<Item = &'static str>,
    mut remove: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    // IPv4 conflicts must not strand our independent IPv6 rule.
    let mut failures = Vec::new();
    for family in families {
        if let Err(error) = remove(family) {
            failures.push(format!("{family} {error:#}"));
        }
    }
    ensure!(failures.is_empty(), "{}", failures.join(", "));
    Ok(())
}

impl Drop for Routes {
    fn drop(&mut self) {
        use std::io::Write;
        if let Err(error) = remove_rules(self.owned.drain(..), remove_owned) {
            let _ = writeln!(
                std::io::stderr(),
                "Warning — cannot remove DexGram exclusion rules. {error}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_attempts_both_families_and_reports_each_failure() {
        let error =
            remove_rules(["-4", "-6"], |family| anyhow::bail!("failed on {family}")).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("failed on -4"));
        assert!(message.contains("failed on -6"));
    }

    #[test]
    fn never_adopt_another_managers_rule() {
        let rule = json!({"priority":30799, "src":"all", "fwmark":"0x44475801", "table":"254", "protocol":"211"});
        let parse = |v: Value| owned(&serde_json::to_vec(&v).unwrap());
        assert!(parse(json!([rule])).unwrap());
        assert!(!parse(json!([])).unwrap());
        assert!(parse(json!([rule, rule])).is_err());
        for key in [
            "priority", "fwmark", "protocol", "table", "src", "iif", "fwmask",
        ] {
            let mut other = rule.clone();
            other[key] = "other".into();
            assert!(parse(json!([other])).is_err(), "{key}");
        }
        assert!(owned(b"invalid").is_err());
    }

    #[test]
    fn check_the_result_of_the_marked_lookup_before_launching() {
        for route in [
            r#"[]"#,
            r#"[{"dev":"dexgram0"}]"#,
            r#"[{"dev":"lo"}]"#,
            r#"[{"dev":"eth0","table":"880"}]"#,
        ] {
            assert_eq!(direct_device(route.as_bytes()).unwrap(), None);
        }
        assert_eq!(
            direct_device(br#"[{"dev":"eth0","table":"254"}]"#)
                .unwrap()
                .as_deref(),
            Some("eth0")
        );
        assert!(direct_device(br#"[{"dev":"../all"}]"#).is_err());
    }
}
