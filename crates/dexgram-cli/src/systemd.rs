//! Manage the installed service and report readiness without linking libsystemd.
use std::cell::Cell;
use std::ffi::OsStr;
use std::fmt;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use dexgram_core::Selection;
use dexgram_vpn::{Client, Mode, ProtocolChoice, ServiceConfig};

use crate::control::ServiceCatalog;
use crate::status::Status;

const UNIT: &str = "dexgram-vpn.service";
// Only the three requested state properties or a job acknowledgement.
const MAX_REPLY_BYTES: usize = 4096;
const QUERY_TIMEOUT: Duration = Duration::from_secs(30);
// The shipped unit allows 90 seconds to stop and four minutes to start.
// Allow one additional bus query interval to receive the final job status.
const JOB_TIMEOUT: Duration = Duration::from_secs(90 + 240 + 30);
// A failed profile change can require a second job to restore the previous VPN.
pub const DESKTOP_TIMEOUT: Duration = Duration::from_secs(2 * JOB_TIMEOUT.as_secs() + 60);

fn systemctl() -> Result<&'static Path> {
    option_env!("DEXGRAM_SYSTEMCTL")
        .into_iter()
        .chain([
            "/run/current-system/sw/bin/systemctl",
            "/usr/bin/systemctl",
            "/bin/systemctl",
        ])
        .map(Path::new)
        .find(|path| path.is_absolute() && path.is_file())
        .context("Cannot find systemctl. Use --personal for a foreground connection.")
}

fn run(program: &Path, args: &[&str]) -> Result<String> {
    // Neither the client's PATH nor a caller-selected bus may redirect a root command.
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .args(["--system", "--no-pager", "--no-ask-password"])
        .args(args)
        .arg(UNIT)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let timeout = if args.first() == Some(&"show") {
        QUERY_TIMEOUT
    } else {
        JOB_TIMEOUT
    };
    let output = dexgram_vpn::run_helper(&mut command, MAX_REPLY_BYTES, timeout, None)
        .context("Cannot complete systemctl. Check 'sudo systemctl status dexgram-vpn'.")?;
    ensure!(
        output.status.success(),
        "systemctl {} {UNIT} failed. Check 'sudo systemctl status dexgram-vpn'.",
        args[0]
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    Active,
    Retrying,
}

fn service_state(state: &str) -> Result<State> {
    ensure!(
        state.lines().any(|line| line == "LoadState=loaded"),
        "Install the DexGram VPN system service or use 'connect --personal'."
    );
    match state
        .lines()
        .find_map(|line| line.strip_prefix("ActiveState="))
    {
        Some("active") => Ok(State::Active),
        Some("inactive" | "failed") => Ok(State::Idle),
        // A service waiting to retry after an outage can use another server.
        // Its kill switch may prevent a separate catalog request.
        Some("activating") if state.lines().any(|line| line == "SubState=auto-restart") => {
            Ok(State::Retrying)
        }
        _ => anyhow::bail!(
            "The service is starting or stopping. Check 'sudo dexgram-vpn status' and try again."
        ),
    }
}

fn check_switch(catalog: ServiceCatalog, destination: &Selection) -> Result<()> {
    match catalog {
        ServiceCatalog::Ready(servers) => servers.check(destination),
        ServiceCatalog::Unavailable => anyhow::bail!(
            "The running service's server list is unavailable. Check 'sudo dexgram-vpn status'."
        ),
        // An older service still checks the destination during startup.
        // Only this explicit legacy reply permits deferring the check.
        ServiceCatalog::Legacy => {
            crate::cli::diagnostic(
                "No server list from the running service. It will check the destination on restart.",
            );
            Ok(())
        }
    }
}

pub fn stop() -> Result<()> {
    run(systemctl()?, &["stop"])?;
    let remaining = crate::control::status()
        .context("The service stop job finished, but the root session could not be checked.")?;
    ensure!(
        remaining.is_none(),
        "A root VPN session is still running. Check 'sudo dexgram-vpn status' and stop any foreground client separately."
    );
    crate::cli::output("System VPN service stopped.")
}

pub fn connect(destination: &Selection, tun: bool, protocol: Option<ProtocolChoice>) -> Result<()> {
    Client::check_service_env()?;
    let program = systemctl()?;
    let previous = Cell::new(State::Idle);
    let switching = !destination.is_empty() || protocol.is_some();
    ServiceConfig::apply_connection(
        destination,
        protocol,
        |config| {
            ensure!(
                !tun || config.mode == Mode::Tun,
                "The system profile uses SOCKS. Set mode = \"tun\" in {} first.",
                ServiceConfig::PATH
            );
            // Read the state under the profile lock, after any earlier switch.
            let state = service_state(&run(
                program,
                &["show", "--property=LoadState,ActiveState,SubState"],
            )?)?;
            previous.set(state);
            if state != State::Active {
                ensure!(
                    crate::control::status()?.is_none(),
                    "A foreground VPN is running as root. Stop it before starting the service."
                );
            } else if !destination.is_empty() {
                // The current tunnel may have broken DNS or no Internet access.
                // Never require a new API login through it to change servers.
                check_switch(crate::control::system_catalog()?, destination)
                    .context("The current service was left running")?;
            }
            Ok(())
        },
        || {
            // RestartKillSignal=SIGUSR1 keeps the kill switch in place across a restart.
            let action = if switching && previous.get() != State::Idle {
                "restart"
            } else {
                "start"
            };
            run(program, &[action]).map(drop)
        },
        || {
            let action = if previous.get() == State::Idle {
                "stop"
            } else {
                "restart"
            };
            run(program, &[action]).map(drop)
        },
    )?;
    // The job has committed. A failed status query must not roll it back.
    report_connection(crate::control::structured_status(), tun)
}

fn report_connection(status: Result<Status>, tun: bool) -> Result<()> {
    let status = status.context(
        "systemctl completed, but the VPN status query failed. Check 'sudo dexgram-vpn status'.",
    )?;
    status.require_connection(tun).context(
        "systemctl completed without a confirmed connection. Check 'sudo dexgram-vpn status'.",
    )?;
    crate::cli::output(status.render())
}

/// The service unit excludes configuration errors (EX_CONFIG) from restarts.
#[derive(Debug)]
pub struct ConfigError(pub PathBuf);

impl fmt::Display for ConfigError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            out,
            "Cannot load service configuration at {}",
            self.0.display()
        )
    }
}

pub fn ready() -> Result<()> {
    if let Some(socket) = std::env::var_os("NOTIFY_SOCKET") {
        notify(&socket).context("Cannot notify systemd that the VPN is ready.")?;
    }
    Ok(())
}

fn notify(socket: &OsStr) -> Result<()> {
    let addr = if let Some(name) = socket.as_bytes().strip_prefix(b"@") {
        ensure!(
            !name.is_empty(),
            "Missing abstract notification socket name."
        );
        SocketAddr::from_abstract_name(name)?
    } else {
        ensure!(
            Path::new(socket).is_absolute(),
            "Invalid systemd notification socket."
        );
        SocketAddr::from_pathname(socket)?
    };
    let sender = UnixDatagram::unbound()?;
    sender.set_write_timeout(Some(Duration::from_secs(2)))?;
    sender.send_to_addr(b"READY=1", &addr)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_completed_job_does_not_hide_a_missing_session_or_a_failed_query() {
        let failure = std::io::Error::from(std::io::ErrorKind::TimedOut);
        let error = report_connection(Err(failure.into()), true).unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::TimedOut
        );
        for status in [
            Status::disconnected(),
            Status::default(),
            Status::stopping(),
            Status::unavailable(),
            Status::legacy(),
        ] {
            assert!(report_connection(Ok(status), false).is_err());
        }
    }

    #[test]
    fn a_switch_is_checked_locally_even_when_the_api_is_unreachable() {
        let rows = br#"[{"domain":"at.test","city":"Vienna","country":"AT","ipv4":"192.0.2.1"}]"#;
        let snapshot =
            || ServiceCatalog::Ready(dexgram_core::Catalog::from_snapshot(rows).unwrap());
        let mut selection = Selection {
            country: Some("AT".into()),
            ..Default::default()
        };
        check_switch(snapshot(), &selection).unwrap();
        assert!(check_switch(ServiceCatalog::Unavailable, &selection).is_err());
        check_switch(ServiceCatalog::Legacy, &selection).unwrap();
        selection.server = Some("missing.test".into());
        assert!(check_switch(snapshot(), &selection).is_err());
    }

    #[test]
    fn the_service_must_be_loaded_and_ready_for_a_change() {
        let parse =
            |state: &str| service_state(&format!("LoadState=loaded\nActiveState={state}\n"));
        assert_eq!(parse("active").unwrap(), State::Active);
        assert_eq!(parse("failed").unwrap(), State::Idle);
        assert_eq!(parse("inactive").unwrap(), State::Idle);
        assert_eq!(
            parse("activating\nSubState=auto-restart").unwrap(),
            State::Retrying
        );
        assert!(parse("activating\nSubState=start").is_err());
        assert!(parse("deactivating").is_err());
        assert!(service_state("LoadState=not-found\nActiveState=inactive").is_err());
        assert!(service_state("LoadState=loaded").is_err());
    }

    #[test]
    fn rejects_relative_or_empty_socket_names() {
        for name in ["", "@", "other"] {
            assert!(notify(OsStr::new(name)).is_err());
        }
    }

    #[test]
    #[ignore = "requires local Unix sockets"]
    fn only_sends_readiness_to_the_manager() {
        let name = format!("dexgram-test-ready-{}", std::process::id());
        let addr = SocketAddr::from_abstract_name(&name).unwrap();
        let receiver = UnixDatagram::bind_addr(&addr).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        notify(OsStr::new(&format!("@{name}"))).unwrap();
        let mut buf = [0; 64];
        let count = receiver.recv(&mut buf).unwrap();
        assert_eq!(&buf[..count], b"READY=1");
    }
}
