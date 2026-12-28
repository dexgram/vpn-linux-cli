use std::io::{self, BufRead, IsTerminal};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use dexgram_vpn::{Account, Server, ServiceConfig};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "dexgram-vpn",
    version,
    about = "DexGram VPN client for Linux",
    after_help = "Use 'dexgram-vpn connect AT' with your saved account.\nUse 'sudo dexgram-vpn connect AT' after 'sudo dexgram-vpn login --system'.\nUse 'dexgram-vpn-exclude COMMAND [ARG...]' to run an application outside a protected TUN.",
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub action: Action,

    /// Read the account number from a pipe (login, list, check or connect).
    #[arg(long, global = true)]
    pub account_stdin: bool,
}

#[derive(Subcommand)]
pub enum Action {
    /// Reserved for the unprivileged process started under sudo.
    #[command(hide = true)]
    InternalDeviceId {
        #[arg(long)]
        existing_only: bool,
    },
    #[command(hide = true)]
    InternalAccount { origin: String },
    /// Verify your account and save a personal or system profile.
    ///
    /// By default, the Linux keyring stores the number. The personal profile
    /// in ~/.config/dexgram-vpn/config.toml holds a reference to it.
    /// An absolute XDG_CONFIG_HOME replaces ~/.config.
    ///
    /// For the system service, run sudo dexgram-vpn login --system.
    Login {
        /// Skip the keyring and save the number in ~/.config/dexgram-vpn/config.toml (plain text, mode 600).
        #[arg(long)]
        file: bool,

        /// Save the number in plain text in /etc/dexgram-vpn/config.toml (root only).
        #[arg(long, conflicts_with = "file")]
        system: bool,

        /// Select a country for the service, e.g. FR. New profiles default to automatic selection.
        #[arg(long, requires = "system", value_parser = country_code, value_name = "CODE")]
        country: Option<String>,
    },
    /// Forget the personal account and keep the system profile and device ID.
    Logout,
    /// Show the connection status for the current Linux user.
    Status,
    /// Stop the current Linux user's connection.
    Disconnect,
    /// Control persistent system-wide blocking outside a TUN session (root).
    LockdownMode {
        #[command(subcommand)]
        command: Lockdown,
    },
    /// Inspect, test or release the system kill switch (root).
    Firewall {
        #[command(subcommand)]
        command: Firewall,
    },
    /// Run a persistent, non-interactive connection using the system profile.
    Service {
        /// Private service configuration file.
        #[arg(long, value_name = "FILE", default_value = ServiceConfig::PATH)]
        config: PathBuf,

        /// Validate permissions and settings offline, then exit.
        #[arg(long)]
        check_config: bool,
    },
    /// List servers by increasing load without registering a VPN device.
    #[command(visible_alias = "servers")]
    List {
        #[command(flatten)]
        selection: Selection,
        #[command(flatten)]
        profile: Profile,
    },
    /// Verify traffic, diagnose failed probes and stop the proxy.
    Check(Tunnel),
    /// Connect or switch to a country, city or server.
    ///
    /// Run 'dexgram-vpn connect AT' with a saved personal account or keyring.
    /// With a system profile, 'sudo dexgram-vpn connect AT' saves the destination
    /// and starts or restarts the service. Omit AT to use the current selection.
    /// Use --server with an exact domain from 'dexgram-vpn list'.
    Connect(Connect),
}

#[derive(Args)]
pub struct Connect {
    #[command(flatten)]
    pub tunnel: Tunnel,

    #[command(flatten)]
    pub profile: Profile,

    /// Use a system-wide TUN interface. This changes routes and DNS.
    #[arg(long, conflicts_with = "port")]
    pub tun: bool,

    /// Disable the system kill switch for this TUN session. Can expose your IP.
    #[arg(long, requires = "tun", conflicts_with = "block_lan")]
    pub no_killswitch: bool,

    /// Block private and link-local destinations outside the tunnel.
    #[arg(long, requires = "tun")]
    pub block_lan: bool,

    /// TrustTunnel DNS upstream (IP:port, tls://host or https://host/path). Repeatable.
    #[arg(long, requires = "tun", value_name = "UPSTREAM")]
    pub dns: Vec<String>,
}

#[derive(Args, Default)]
pub struct Profile {
    /// Use /etc/dexgram-vpn/config.toml (default as root when configured).
    #[arg(long, conflicts_with_all = ["personal", "account_stdin"])]
    pub system: bool,

    /// Use your personal profile or keyring even under sudo.
    #[arg(long)]
    pub personal: bool,
}

#[derive(Subcommand)]
pub enum Firewall {
    /// Show the last policy installed in the kernel.
    Status,
    /// Check nftables support without changing the rules.
    Check,
    /// Remove stale rules after a failed TUN if lockdown is off.
    Release,
    /// Install boot protection before network setup.
    #[command(hide = true)]
    EarlyBoot,
}

#[derive(Subcommand)]
pub enum Lockdown {
    /// Show the effective machine-wide preference.
    Get,
    /// Override the system profile and apply immediately when idle.
    Set { value: Switch },
    /// Remove the override and use the system profile again.
    Reset,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Switch {
    On,
    Off,
}

#[derive(Args, Default)]
pub struct Selection {
    /// Two-letter ISO country code, e.g. FR.
    #[arg(value_name = "COUNTRY", value_parser = country_code)]
    pub country: Option<String>,

    /// Alternative way to specify the country code.
    #[arg(long = "country", value_name = "COUNTRY", conflicts_with = "country", value_parser = country_code)]
    pub named_country: Option<String>,

    /// Exact city name from the catalog.
    #[arg(long, value_name = "CITY")]
    pub city: Option<String>,

    /// Use a specific server domain from the catalog and disable fallback.
    #[arg(long, value_name = "DOMAIN")]
    pub server: Option<String>,
}

#[derive(Args)]
pub struct Tunnel {
    #[command(flatten)]
    pub selection: Selection,

    /// Local SOCKS5 port (1080 for connect, a free port for check).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub port: Option<u16>,

    /// Use only IPv4 to reach the server.
    #[arg(long)]
    pub ipv4_only: bool,

    /// Path to the official trusttunnel_client executable.
    #[arg(long, value_name = "PATH")]
    pub client: Option<PathBuf>,
}

fn country_code(value: &str) -> Result<String, String> {
    if value.len() == 2 && value.bytes().all(|c| c.is_ascii_alphabetic()) {
        Ok(value.to_ascii_uppercase())
    } else {
        Err("the country code must contain two letters".into())
    }
}

pub fn account_id(from_stdin: bool) -> Result<Account> {
    let raw = if from_stdin {
        use std::io::Read;
        const MAX_ACCOUNT_LINE: u64 = 128;
        ensure!(
            !io::stdin().is_terminal(),
            "Omit --account-stdin to use the hidden prompt."
        );
        let mut line = Zeroizing::new(String::new());
        let bytes = io::stdin()
            .lock()
            .take(MAX_ACCOUNT_LINE + 1)
            .read_line(&mut line)?;
        ensure!(
            bytes as u64 <= MAX_ACCOUNT_LINE || line.ends_with('\n'),
            "Account input too long. Provide a single 16-digit account number."
        );
        line
    } else {
        Zeroizing::new(
            rpassword::prompt_password("DexGram account number (16 digits): ")
                .context("Hidden input unavailable. Use a terminal or --account-stdin.")?,
        )
    };
    Account::parse(&raw)
}

impl From<Selection> for dexgram_vpn::Selection {
    fn from(value: Selection) -> Self {
        Self {
            country: value.country.or(value.named_country),
            city: value.city,
            server: value.server,
        }
    }
}

pub fn display(servers: &[Server]) -> io::Result<()> {
    use std::io::Write;
    let mut out = io::stdout().lock();
    writeln!(out, "COUNTRY  {:<25} LOAD  SERVER", "CITY")?;
    for server in servers {
        let premium = if server.premium_only {
            "  [premium]"
        } else {
            ""
        };
        writeln!(
            out,
            "{:<7}  {:<25} {:>3}%  {}{}",
            server.country, server.city, server.load_rate, server.domain, premium
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_keeps_the_selected_profile_and_tunnel_options() {
        let args = Cli::try_parse_from([
            "dexgram-vpn",
            "connect",
            "--personal",
            "--tun",
            "--block-lan",
            "--country",
            "ca",
            "--city",
            "Québec",
            "--ipv4-only",
            "--dns",
            "tls://dns.example",
            "--dns",
            "192.0.2.1:53",
        ])
        .unwrap();
        let Action::Connect(Connect {
            tunnel,
            profile,
            tun,
            block_lan,
            no_killswitch,
            dns,
        }) = args.action
        else {
            panic!("expected connect");
        };
        assert!(profile.personal && !profile.system);
        assert!(tun && block_lan && !no_killswitch && tunnel.ipv4_only);
        assert_eq!(dns, ["tls://dns.example", "192.0.2.1:53"]);
        let selection = dexgram_vpn::Selection::from(tunnel.selection);
        assert_eq!(selection.country.as_deref(), Some("CA"));
        assert_eq!(selection.city.as_deref(), Some("Québec"));
    }

    #[test]
    fn command_shapes() {
        for args in [
            "login",
            "login --file",
            "login --file --account-stdin",
            "login --system",
            "login --system --country fr --account-stdin",
            "logout",
            "list",
            "list AT --system",
            "list --personal --server vpn.example.org",
            "connect AT",
            "connect --system --country AT",
            "connect --system --server vpn.example.org",
            "connect --personal FR --tun",
            "status",
            "disconnect",
            "service",
            "service --check-config",
            "service --config /etc/dexgram-vpn/config.toml --check-config",
            "servers fr",
            "check FR",
            "connect --country FR --tun",
            "connect FR --tun --block-lan --dns 1.1.1.1:53 --dns tls://dns.example",
            "connect FR --tun --no-killswitch",
            "firewall check",
            "firewall status",
            "firewall release",
            "lockdown-mode get",
            "lockdown-mode set on",
            "lockdown-mode set off",
            "lockdown-mode reset",
            "connect --city Paris --port 1081 --ipv4-only",
            "list --server vpn.example.org",
        ] {
            Cli::try_parse_from(std::iter::once("dexgram-vpn").chain(args.split_whitespace()))
                .unwrap();
        }
        for args in [
            "login 0123456789012345",
            "login --account-id 0123456789012345",
            "login --file --system",
            "login --country FR",
            "login --system --country France",
            "login --system --account-id 0123456789012345",
            "connect --file",
            "connect --system --personal",
            "connect --system --account-stdin",
            "list --system --account-stdin",
            "check --tun",
            "service --tun",
            "service --account-id 1234",
            "connect FR --country IT",
            "connect --tun --port 8080",
            "connect --no-killswitch",
            "connect --block-lan",
            "connect --dns 1.1.1.1:53",
            "connect --tun --no-killswitch --block-lan",
            "lockdown-mode set maybe",
            "firewall flush",
            "check --port 0",
            "list abc",
            "connect --account-id 1234",
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("dexgram-vpn").chain(args.split_whitespace()))
                    .is_err(),
                "Unexpectedly accepted {args}"
            );
        }
    }
}
