//! Shared command-line I/O. Each platform owns its command set and profiles.

#[cfg(feature = "foreground")]
pub mod foreground;
pub mod http;
pub mod json;
pub mod selection;
pub mod status;
pub mod trusttunnel;

use std::io::{self, BufRead, IsTerminal, Write};

use anyhow::{Context, Result, ensure};
use dexgram_core::{Account, NoMatchingServers, Server};
use zeroize::Zeroizing;

/// Keep an account accidentally supplied to `login` out of Clap diagnostics.
#[must_use]
pub fn parse_cli<C: clap::Parser>() -> C {
    use clap::error::ErrorKind;

    C::try_parse().unwrap_or_else(|error| {
        // Option conflicts and missing requirements name the declared flags.
        // Other errors can quote raw input, even before the login subcommand.
        if error.use_stderr()
            && !matches!(error.kind(), ErrorKind::ArgumentConflict | ErrorKind::MissingRequiredArgument)
            && std::env::args_os().skip(1).any(|arg| {
                arg == "login" || arg.as_encoded_bytes().starts_with(b"--account-stdin=")
            })
        {
            clap::Error::raw(
                error.kind(),
                "Run 'dexgram-vpn login' or 'dexgram-vpn login --account-stdin'. Never put your account number on the command line. See 'dexgram-vpn login --help' for options.\n",
            ).exit();
        }
        error.exit()
    })
}

/// Read one account from a pipe or a hidden terminal prompt.
///
/// # Errors
/// Rejects invalid or oversized input and an interactive `--account-stdin`.
pub fn account_id(from_stdin: bool) -> Result<Account> {
    if from_stdin {
        piped_account()
    } else {
        prompt_account(rpassword::ConfigBuilder::new().build())
    }
}

fn piped_account() -> Result<Account> {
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
    Account::parse(&line)
}

fn prompt_account(config: rpassword::Config) -> Result<Account> {
    let raw = Zeroizing::new(
        rpassword::prompt_password_with_config("DexGram account number (16 digits): ", config)
            .context("Hidden input unavailable. Use a terminal or --account-stdin.")?,
    );
    Account::parse(&raw)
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

/// A reader such as head can finish before a one-shot command does.
/// Only apply this exception to stdout, never to the engine or a socket.
///
/// # Errors
/// Preserves every I/O error except a broken pipe.
pub fn finish_output(result: io::Result<()>) -> Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other.context("Cannot write command output."),
    }
}

/// Print one line to stdout.
///
/// # Errors
/// Applies the same policy as [`finish_output`].
pub fn output(message: impl std::fmt::Display) -> Result<()> {
    finish_output(writeln!(io::stdout(), "{message}"))
}

/// Print the same filtered catalog in either CLI format.
///
/// # Errors
/// Reports serialization and output failures, except a closed stdout pipe.
pub fn write_catalog(servers: &[Server], json: bool) -> Result<()> {
    if json {
        json::list(servers)
    } else {
        finish_output(display(servers))
    }
}

fn display(servers: &[Server]) -> io::Result<()> {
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
}
