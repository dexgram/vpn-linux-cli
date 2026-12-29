use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use dexgram_core::{NoMatchingServers, Selection, Server, valid_country};
use dexgram_vpn::{Account, ServiceConfig};
use zeroize::Zeroizing;

pub const JSON_HELP: &str = "\
Use --json after status, list or its alias servers.

  dexgram-vpn status --json
  dexgram-vpn list --json
  dexgram-vpn list FR --json
  dexgram-vpn servers --json --city \"Paris\"

Read JSON from stdout and diagnostics from stderr.
An unavailable status returns JSON and exits with code 1.";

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
    Status {
        /// Print a versioned JSON snapshot. An unavailable status returns exit code 1.
        #[arg(long)]
        json: bool,
    },
    /// List servers by increasing load without registering a VPN device.
    #[command(visible_alias = "servers")]
    List {
        #[command(flatten)]
        selection: CountrySelection,
        #[command(flatten)]
        profile: Profile,

        /// Print one versioned JSON document. Use a saved account or --account-stdin.
        #[arg(long)]
        json: bool,
    },
    /// Verify traffic, diagnose failed probes and stop the proxy.
    Check {
        #[command(flatten)]
        selection: CountrySelection,
        #[command(flatten)]
        tunnel: Tunnel,
    },
    /// Connect or switch to a country, city or server.
    ///
    /// Run 'dexgram-vpn connect AT' with a saved personal account or keyring.
    /// With a system profile, 'sudo dexgram-vpn connect AT' saves the destination
    /// and starts or restarts the service. Omit the destination to keep the
    /// current selection. Use 'dexgram-vpn list' for city names and domains.
    ///
    /// Try 'dexgram-vpn connect Paris', 'dexgram-vpn connect Silicon Valley'
    /// or 'dexgram-vpn connect vpn.example.org'. Use --city for a two-letter city name.
    Connect(Connect),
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
    /// Show JSON output examples for status, list and servers.
    #[command(after_help = JSON_HELP)]
    Json,
}

#[derive(Args)]
pub struct Connect {
    #[command(flatten)]
    pub destination: Destination,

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

#[derive(Args)]
pub struct CountrySelection {
    /// Two-letter ISO country code, e.g. FR.
    #[arg(value_name = "COUNTRY", value_parser = country_code, conflicts_with = "country")]
    code: Option<String>,

    #[command(flatten)]
    filters: Filters,
}

#[derive(Args)]
pub struct Destination {
    /// Two-letter country code (FR), city (Paris or Silicon Valley), or server domain (vpn.example.org).
    #[arg(value_name = "DESTINATION", num_args = 1.., conflicts_with = "country")]
    words: Vec<String>,

    #[command(flatten)]
    filters: Filters,
}

#[derive(Args)]
struct Filters {
    /// Alternative way to specify the country code.
    #[arg(long, value_parser = country_code)]
    country: Option<String>,

    /// Exact city name from the catalog.
    #[arg(long, value_name = "CITY")]
    city: Option<String>,

    /// Use a specific server domain from the catalog and disable fallback.
    #[arg(long, value_name = "DOMAIN")]
    server: Option<String>,
}

#[derive(Args)]
pub struct Tunnel {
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

fn country_code(value: &str) -> Result<String, &'static str> {
    if valid_country(value) {
        Ok(value.to_ascii_uppercase())
    } else {
        Err("the country code must contain two letters")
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

impl Filters {
    fn resolve(self) -> Result<Selection> {
        let selection = Selection {
            country: self.country,
            city: self.city,
            server: self.server,
        };
        selection.validate()?;
        Ok(selection)
    }
}

impl CountrySelection {
    pub fn resolve(mut self) -> Result<Selection> {
        self.filters.country = self.code.or(self.filters.country);
        self.filters.resolve()
    }
}

impl Destination {
    pub fn resolve(self) -> Result<Selection> {
        let Self { words, mut filters } = self;
        if words.is_empty() {
            return filters.resolve();
        }

        let value = words.join(" ");
        if let Ok(code) = country_code(&value) {
            filters.country = Some(code);
        } else if value.contains('.') && !value.contains(char::is_whitespace) {
            ensure!(filters.server.is_none(), "Specify the server only once.");
            filters.server = Some(value);
        } else {
            ensure!(
                filters.city.is_none(),
                "Specify the city only once. Quote multi-word names after --city."
            );
            filters.city = Some(value);
        }
        filters.resolve()
    }
}

pub fn server_list_hint(error: &anyhow::Error) -> &'static str {
    if error.is::<NoMatchingServers>() {
        " Run dexgram-vpn list to see available servers."
    } else {
        ""
    }
}

// Failure to deliver a diagnostic must not interrupt cleanup or change the exit code.
pub fn diagnostic(message: impl std::fmt::Display) {
    let _ = writeln!(io::stderr(), "{message}");
}

// A reader such as head can finish before a one-shot command does. Only
// apply this exception to stdout, never to an engine, socket or keyring error.
pub fn finish_output(result: io::Result<()>) -> Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other.context("Cannot write command output."),
    }
}

pub fn output(message: impl std::fmt::Display) -> Result<()> {
    finish_output(writeln!(io::stdout(), "{message}"))
}

pub fn display(servers: &[Server]) -> io::Result<()> {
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
    fn only_a_closed_reader_is_accepted_for_one_shot_output() {
        finish_output(Err(io::ErrorKind::BrokenPipe.into())).unwrap();
        let kind = io::ErrorKind::StorageFull;
        let error = finish_output(Err(kind.into())).unwrap_err();
        assert_eq!(error.downcast_ref::<io::Error>().unwrap().kind(), kind);
    }

    #[test]
    fn only_a_missing_match_suggests_listing_servers() {
        let error = dexgram_core::Catalog::from_snapshot(b"[]").err().unwrap();
        assert_eq!(
            format!("{error}{}", server_list_hint(&error)),
            "No matching servers. Run dexgram-vpn list to see available servers."
        );
        assert!(server_list_hint(&error.context("Switch failed")).contains("dexgram-vpn list"));
        let malformed = dexgram_core::Catalog::from_snapshot(b"not JSON")
            .err()
            .unwrap();
        assert_eq!(server_list_hint(&malformed), "");
    }

    fn parse_connect(args: &[&str]) -> Connect {
        let command = Cli::try_parse_from(
            ["dexgram-vpn", "connect"]
                .into_iter()
                .chain(args.iter().copied()),
        )
        .unwrap();
        let Action::Connect(connect) = command.action else {
            panic!("expected connect");
        };
        connect
    }

    fn connect_selection(args: &[&str]) -> Selection {
        parse_connect(args).destination.resolve().unwrap()
    }

    #[test]
    fn connect_accepts_a_catalog_domain_without_a_flag() {
        let host = "dtpt-us-dfw-04-nb7z7ji6.adguard.io";
        let selected = connect_selection(&[host]);
        assert_eq!(selected.server.as_deref(), Some(host));
        assert!(selected.country.is_none() && selected.city.is_none());
        assert!(selected == connect_selection(&["--server", host]));
    }

    #[test]
    fn connect_accepts_a_city_in_one_or_more_arguments() {
        for (args, city) in [
            (&["Paris"][..], "Paris"),
            (&["Québec"][..], "Québec"),
            (&["Silicon Valley"][..], "Silicon Valley"),
            (&["Silicon", "Valley"][..], "Silicon Valley"),
            (&["St.", "Louis", "--personal"][..], "St. Louis"),
        ] {
            let selected = connect_selection(args);
            assert_eq!(selected.city.as_deref(), Some(city));
            assert!(selected.country.is_none() && selected.server.is_none());
            assert!(selected == connect_selection(&["--city", city]));
        }
    }

    #[test]
    fn connect_retains_country_filters_and_an_empty_destination() {
        assert!(connect_selection(&[]).is_empty());
        let selected = connect_selection(&["fr", "--city", "Paris"]);
        assert_eq!(selected.country.as_deref(), Some("FR"));
        assert_eq!(selected.city.as_deref(), Some("Paris"));
        assert!(selected == connect_selection(&["--country", "fr", "--city", "Paris"]));
        assert_eq!(
            connect_selection(&["--city", "LA"]).city.as_deref(),
            Some("LA")
        );
        assert_eq!(connect_selection(&["us"]).country.as_deref(), Some("US"));
    }

    #[test]
    fn list_and_check_keep_country_and_city_filters() {
        for args in [
            &["list", "us", "--city", "Silicon Valley"][..],
            &["servers", "--country", "us", "--city", "Silicon Valley"][..],
            &["check", "us", "--city", "Silicon Valley"][..],
        ] {
            let command =
                Cli::try_parse_from(std::iter::once("dexgram-vpn").chain(args.iter().copied()))
                    .unwrap();
            let selection = match command.action {
                Action::List { selection, .. } | Action::Check { selection, .. } => {
                    selection.resolve().unwrap()
                }
                _ => panic!("expected list or check"),
            };
            assert_eq!(selection.country.as_deref(), Some("US"));
            assert_eq!(selection.city.as_deref(), Some("Silicon Valley"));
            assert!(selection.server.is_none());
        }
    }

    #[test]
    fn connect_keeps_the_selected_profile_and_tunnel_options() {
        let Connect {
            destination,
            tunnel,
            profile,
            tun,
            block_lan,
            no_killswitch,
            dns,
        } = parse_connect(&[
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
        ]);
        assert!(profile.personal && !profile.system);
        assert!(tun && block_lan && !no_killswitch && tunnel.ipv4_only);
        assert_eq!(dns, ["tls://dns.example", "192.0.2.1:53"]);
        let selection = destination.resolve().unwrap();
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
            "list --json",
            "servers --json --personal --city Québec",
            "list --system AT --json",
            "list --json --account-stdin",
            "list AT --system",
            "list --personal --server vpn.example.org",
            "connect AT",
            "connect --system --country AT",
            "connect --system --server vpn.example.org",
            "connect --personal FR --tun",
            "status",
            "status --json",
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
            "connect --country Paris",
            "check Paris",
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
