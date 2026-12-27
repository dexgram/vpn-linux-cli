//! Join a scope in the caller's session, then replace the launcher.
//! Neither the VPN service nor a root shell ever executes the application.
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, ensure};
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
                  Requires a connected TUN with the system kill switch. System DNS stays protected."
)]
struct Args {
    /// Check the exclusion path without launching an application.
    #[arg(long, conflicts_with = "command")]
    check: bool,

    // Prevent retries if the manager did not place us in the slice.
    #[arg(long, hide = true)]
    in_scope: bool,

    /// Program and its arguments, passed through without shell expansion.
    #[arg(value_name = "COMMAND", trailing_var_arg = true, num_args = 1.., required_unless_present = "check")]
    command: Vec<OsString>,
}

fn systemd_run() -> Result<&'static Path> {
    option_env!("DEXGRAM_SYSTEMD_RUN")
        .into_iter()
        .chain([
            "/run/current-system/sw/bin/systemd-run",
            "/usr/bin/systemd-run",
            "/bin/systemd-run",
        ])
        .map(Path::new)
        .find(|path| path.is_absolute() && path.is_file())
        .context("Cannot find systemd-run. Install systemd or use the Nix package.")
}

fn scope(program: &Path, launcher: &Path, args: &Args, uid: u32) -> Command {
    // --scope keeps the caller's UID, groups, terminal, environment and cwd.
    // Never fall back to the system manager for an ordinary user.
    let mut command = Command::new(program);
    command
        .args([
            if uid == 0 { "--system" } else { "--user" },
            "--no-ask-password",
            "--scope",
            "--quiet",
            "--collect",
            "--expand-environment=no",
            "--description=DexGram VPN excluded application",
        ])
        .arg(format!("--slice={}", exclude::SLICE))
        .arg("--")
        .arg(launcher)
        .arg("--in-scope");
    if args.check {
        command.arg("--check");
    } else {
        command.arg("--").args(&args.command);
    }
    command
}

fn run(args: Args) -> Result<ExitCode> {
    ensure!(
        getuid() == geteuid()
            && getgid() == getegid()
            && !(geteuid().is_root() && std::env::var_os("SUDO_UID").is_some_and(|id| id != "0")),
        "Run dexgram-vpn-exclude as your regular user without sudo."
    );
    if !exclude::ready()? {
        ensure!(
            !args.in_scope,
            "systemd did not create the DexGram exclusion scope."
        );
        let error = scope(
            systemd_run()?,
            &std::env::current_exe()?,
            &args,
            getuid().as_raw(),
        )
        .exec();
        return Err(error).context("Cannot start the systemd scope.");
    }
    if args.check {
        println!("Application exclusion is ready. No application was started.");
        return Ok(ExitCode::SUCCESS);
    }
    let error = Command::new(&args.command[0])
        .args(&args.command[1..])
        .exec();
    eprintln!("Cannot start {:?} — {error}", args.command[0]);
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
        eprintln!("Error — {error:#}");
        ExitCode::FAILURE
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn scope_round_trip_preserves_the_program_and_every_argument() {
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
        let scope = scope(Path::new("/systemd-run"), Path::new("/launch"), &args, 1000);
        let second =
            Args::try_parse_from(scope.get_args().skip_while(|arg| *arg != "/launch")).unwrap();
        assert!(second.in_scope && !second.check);
        assert_eq!(second.command, input[1..]);
        assert!(scope.get_args().any(|arg| arg == "--expand-environment=no"));
        assert!(scope.get_args().any(|arg| arg == "--user"));
        assert!(scope.get_args().any(|arg| arg == "--no-ask-password"));
        assert!(!scope.get_args().any(|arg| arg == "--system"));
    }

    #[test]
    fn check_uses_the_same_unprivileged_scope_as_a_real_launch() {
        let check = Args::try_parse_from(["launch", "--check"]).unwrap();
        for uid in [0, 1000, 1024, 65534] {
            let cmd = scope(Path::new("/systemd-run"), Path::new("/launch"), &check, uid);
            assert_eq!(cmd.get_args().any(|a| a == "--user"), uid != 0);
            assert_eq!(cmd.get_args().any(|a| a == "--system"), uid == 0);
            for flag in [
                "--no-ask-password",
                "--scope",
                "--slice=dexgramexclude.slice",
                "--check",
            ] {
                assert!(cmd.get_args().any(|a| a == flag));
            }
        }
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
