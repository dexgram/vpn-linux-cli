//! Experimental administrator-provisioned PF anchor for the utun preview.
//! Never enable PF, edit the main ruleset, flush states or adopt another anchor.
use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Result, ensure};
use dexgram_cli_support::foreground::Phase;

#[cfg(target_os = "macos")]
mod pf;
#[cfg(target_os = "macos")]
pub use pf::{Policy, release, retained};

const LABEL: &str = "com.dexgram.VPN";
const LOOPBACK: &str = "pass out quick on lo0 all no state label \"com.dexgram.VPN\"";
const BLOCK: &str = "block drop out quick all label \"com.dexgram.VPN\"";

fn policy(peers: &[SocketAddr], phase: Phase<'_>) -> Result<String> {
    phase.validate(peers)?;
    let mut rules = format!("{LOOPBACK}\n");
    if let Phase::Tunnel(name) = phase {
        ensure!(
            dexgram_cli_support::exit_ip::is_utun(name),
            "Invalid tunnel interface."
        );
        writeln!(
            rules,
            "pass out quick on {name} all no state label \"{LABEL}\""
        )?;
    }
    let protocols: &[&str] = match phase {
        Phase::Blocked => &[],
        Phase::Authenticate => &["tcp"],
        Phase::Gateway | Phase::Tunnel(_) => &["tcp", "udp"],
    };
    for peer in peers {
        let family = match peer.ip() {
            IpAddr::V4(_) => "inet",
            IpAddr::V6(_) => "inet6",
        };
        for protocol in protocols {
            writeln!(
                rules,
                "pass out quick {family} proto {protocol} from any to {} port 443 user root no state label \"{LABEL}\"",
                peer.ip()
            )?;
        }
    }
    writeln!(rules, "{BLOCK}")?;
    Ok(rules)
}

fn delegated(info: &str, rules: &str) -> bool {
    info.lines().any(|line| line.starts_with("Status: Enabled"))
        && rules
            .lines()
            .find(|line| !line.is_empty())
            .is_some_and(|line| {
                matches!(
                    line,
                    "anchor \"com.dexgram.VPN\" quick all"
                        | "anchor \"com.dexgram.VPN\" out quick all"
                )
            })
}

fn has_anchor(list: &str) -> bool {
    list.lines().any(|line| line.trim() == LABEL)
}

#[derive(PartialEq, Eq)]
enum Exception<'a> {
    Tunnel(&'a str),
    Gateway(&'a str, IpAddr),
}

// pfctl normalizes equality operators and can print the service or user
// name instead of its number. A label alone is insufficient for ownership.
fn exception(rule: &str) -> Option<Exception<'_>> {
    let rule = rule
        .strip_prefix("pass out quick ")?
        .strip_suffix(" no state label \"com.dexgram.VPN\"")?;
    if let Some(name) = rule.strip_prefix("on ") {
        let name = name.strip_suffix(" all")?;
        return dexgram_cli_support::exit_ip::is_utun(name).then_some(Exception::Tunnel(name));
    }
    let (family, rule) = rule.split_once(" proto ")?;
    let (transport, rule) = rule.split_once(" from any to ")?;
    let (address, rule) = rule.split_once(" port ")?;
    let (port, owner) = rule.split_once(" user ")?;
    let Ok(ip) = address.parse::<IpAddr>() else {
        return None;
    };
    if !matches!(
        (family, ip),
        ("inet", IpAddr::V4(_)) | ("inet6", IpAddr::V6(_))
    ) || !matches!(transport, "tcp" | "udp")
        || !matches!(port.strip_prefix("= ").unwrap_or(port), "443" | "https")
        || !matches!(owner.strip_prefix("= ").unwrap_or(owner), "root" | "0")
    {
        return None;
    }
    Some(Exception::Gateway(transport, ip))
}

fn exceptions(rules: &str) -> Option<Vec<Exception<'_>>> {
    let mut lines = rules.lines();
    if lines.next()? != LOOPBACK || lines.next_back()? != BLOCK {
        return None;
    }
    lines.map(exception).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_delegated_first_quick_anchor_can_control_egress() {
        let anchor = "anchor \"com.dexgram.VPN\" out quick all";
        assert!(delegated("Status: Enabled for 2 days", anchor));
        assert!(!delegated("Status: Disabled", anchor));
        assert!(!delegated(
            "Status: Enabled",
            &format!("pass out quick all\n{anchor}")
        ));
        assert!(!delegated("Status: Enabled", "anchor \"com.apple/*\" all"));
        assert!(!has_anchor("  com.apple\n  com.dexgram.VPN.extra\n"));
        assert!(has_anchor("  com.apple\n  com.dexgram.VPN\n"));
        assert!(exceptions("block all").is_none());
        let broad = format!("{LOOPBACK}\npass out quick all no state label \"{LABEL}\"\n{BLOCK}");
        assert!(exceptions(&broad).is_none());
    }

    #[test]
    fn policy_limits_direct_destinations_and_checks_interface_syntax() -> Result<()> {
        let peers = ["192.0.2.1:443".parse()?, "[2001:db8::2]:443".parse()?];
        let api = policy(&peers, Phase::Authenticate)?;
        assert!(!api.contains("udp"));
        assert!(!api.contains("utun"));
        let rules = policy(&peers, Phase::Tunnel("utun12"))?;
        assert!(rules.contains("on utun12 all no state"));
        assert!(rules.contains("inet6 proto udp from any to 2001:db8::2 port 443 user root"));
        assert_eq!(rules.lines().last(), Some(BLOCK));
        let expected = exceptions(&rules).unwrap();
        let printed = rules.replace("port 443 user root", "port = https user = 0");
        assert!(exceptions(&printed).unwrap() == expected);
        assert!(exceptions(&rules.replace("user root", "user nobody")).is_none());
        assert!(exceptions(&rules.replace("192.0.2.1", "192.0.2.3")).unwrap() != expected);
        assert!(policy(&peers, Phase::Tunnel("utun12\npass all")).is_err());
        assert!(policy(&["192.0.2.1:53".parse()?], Phase::Gateway).is_err());
        let blocked = policy(&[], Phase::Blocked)?;
        assert!(exceptions(&blocked).unwrap().is_empty());
        assert!(!blocked.contains("utun") && !blocked.contains("port"));
        Ok(())
    }
}
