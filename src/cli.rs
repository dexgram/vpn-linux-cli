use std::io::{self, BufRead, IsTerminal};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use dexgram_vpn::{Account, Server};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "dexgram-vpn",
    version,
    about = "DexGram VPN client for Linux",
    arg_required_else_help = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub action: Action,

    /// Read a personal account from a pipe (login, list, check or connect).
    #[arg(long, global = true)]
    pub account_stdin: bool,
}

#[derive(Subcommand)]
pub enum Action {
    /// Reserved for the unprivileged process started under sudo.
    #[command(hide = true)]
    InternalDeviceId,
    #[command(hide = true)]
    InternalAccount { origin: String },
    /// Verify and save the account in the Linux keyring (secret-tool).
    Login {
        /// Store the number in plain text in a private config.toml file (mode 600).
        #[arg(long)]
        file: bool,
    },
    /// Forget the saved account and keep the device ID and active VPN connection.
    Logout,
    /// Show the connection status for the current Linux user.
    Status,
    /// Stop the current Linux user's connection.
    Disconnect,
    /// Run a persistent, non-interactive connection using the system profile.
    Service {
        /// Private service configuration file.
        #[arg(
            long,
            value_name = "FILE",
            default_value = "/etc/dexgram-vpn/config.toml"
        )]
        config: PathBuf,

        /// Validate permissions and settings offline, then exit.
        #[arg(long)]
        check_config: bool,
    },
    /// List servers by increasing load without registering a VPN device.
    #[command(visible_alias = "servers")]
    List(Selection),
    /// Verify traffic, diagnose failed probes and stop the proxy.
    Check(Tunnel),
    /// Keep the connection open until Ctrl+C.
    Connect {
        #[command(flatten)]
        tunnel: Tunnel,

        /// Use a system-wide TUN interface. This changes routes and DNS.
        #[arg(long, conflicts_with = "port")]
        tun: bool,
    },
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
        ensure!(
            !io::stdin().is_terminal(),
            "Omit --account-stdin to use the hidden prompt."
        );
        let mut line = Zeroizing::new(String::new());
        io::stdin().lock().take(128).read_line(&mut line)?;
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
    fn command_shapes() {
        for args in [
            "login",
            "login --file",
            "login --file --account-stdin",
            "logout",
            "list",
            "status",
            "disconnect",
            "service",
            "service --check-config",
            "service --config /etc/dexgram-vpn/config.toml --check-config",
            "servers fr",
            "check FR",
            "connect --country FR --tun",
            "connect --city Paris --port 1081 --ipv4-only",
            "list --server vpn.example.org",
        ] {
            Cli::try_parse_from(std::iter::once("dexgram-vpn").chain(args.split_whitespace()))
                .unwrap();
        }
        for args in [
            "login 0123456789012345",
            "login --account-id 0123456789012345",
            "connect --file",
            "check --tun",
            "service --tun",
            "service --account-id 1234",
            "connect FR --country IT",
            "connect --tun --port 8080",
            "check --port 0",
            "list abc",
            "connect --account-id 1234",
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("dexgram-vpn").chain(args.split_whitespace()))
                    .is_err()
            );
        }
    }
}
