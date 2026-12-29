//! Join a network class, then exec the application with the caller's identity.
//! Neither the VPN service nor a root shell ever executes the application.
use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};

use anyhow::{Result, ensure};
use clap::Parser;
use dexgram_vpn::firewall::exclude;
use rustix::process::{getegid, geteuid, getgid, getuid};

#[derive(Parser, Debug)]
#[command(
    name = "dexgram-vpn-exclude",
    version,
    about = "Run a new application outside the DexGram VPN tunnel",
    after_help = "Example: dexgram-vpn-exclude curl -4 https://api.ipify.org\n\
                  Run from your local desktop or terminal without sudo.\n\
                  This exposes your direct IP to the application and its children.\n\
                  Requires Linux net_cls and a connected TUN with the system kill switch. System DNS stays protected."
)]
struct Args {
    /// Check net_cls, firewall and local routes without launching an application or testing the public IP.
    #[arg(long, conflicts_with = "command")]
    check: bool,

    /// Program and its arguments, passed through without shell expansion.
    #[arg(value_name = "COMMAND", trailing_var_arg = true, num_args = 1.., required_unless_present = "check")]
    command: Vec<OsString>,
}

fn run(args: Args) -> Result<ExitCode> {
    ensure!(
        getuid() == geteuid()
            && getgid() == getegid()
            && !(geteuid().is_root() && std::env::var_os("SUDO_UID").is_some_and(|id| id != "0")),
        "Run dexgram-vpn-exclude as your regular user without sudo."
    );
    exclude::ready()?;
    if args.check {
        let output = writeln!(
            io::stdout(),
            "Local checks passed (net_cls, nftables and policy routing). Internet access and public IP were not tested."
        );
        if let Err(error) = output
            && error.kind() != io::ErrorKind::BrokenPipe
        {
            return Err(error.into());
        }
        return Ok(ExitCode::SUCCESS);
    }
    let error = Command::new(&args.command[0])
        .args(&args.command[1..])
        .exec();
    let _ = writeln!(io::stderr(), "Cannot start {:?} — {error}", args.command[0]);
    Ok(ExitCode::from(
        if error.kind() == std::io::ErrorKind::NotFound {
            127
        } else {
            126
        },
    ))
}

fn main() -> ExitCode {
    run(Args::parse()).unwrap_or_else(|error| {
        let _ = writeln!(io::stderr(), "Error — {error:#}");
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn preserves_the_program_and_every_argument() {
        let mut input: Vec<OsString> = [
            "launch",
            "viewer",
            "--version",
            "--check",
            "-x",
            "a b",
            "$HOME",
            "",
            "--",
        ]
        .into_iter()
        .map(Into::into)
        .collect();
        input.push(OsString::from_vec(vec![0xff]));
        let args = Args::try_parse_from(&input).unwrap();
        assert_eq!(args.command, input[1..]);
    }

    #[test]
    fn check_is_mutually_exclusive_with_a_command() {
        assert!(Args::try_parse_from(["launch"]).is_err());
        assert!(Args::try_parse_from(["launch", "--check", "app"]).is_err());
        assert!(Args::try_parse_from(["launch", "--check"]).unwrap().check);
        let command = Args::try_parse_from(["launch", "--", "-app", "--help"])
            .unwrap()
            .command;
        assert_eq!(command, ["-app", "--help"]);
    }
}
