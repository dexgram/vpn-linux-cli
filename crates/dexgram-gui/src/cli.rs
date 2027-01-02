//! The UI only invokes named CLI operations. Never render diagnostics or pass
//! an account, program path or shell fragment through a server selection.
use std::io::Write;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use dexgram_core::Account;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;

use crate::model::{
    self, Failure, Lockdown, NATIVE, Profile, Protocol, Rules, Scope, Server, Status,
};

// Match the desktop control budgets. A catalog login may include a keyring
// prompt (60s) and three HTTPS requests (up to 20s each).
const SHORT_LIMIT: u64 = 8192;
const CATALOG_LIMIT: u64 = 8 * 1024 * 1024;
const LOCAL_TIMEOUT: Duration = Duration::from_secs(16);
const CATALOG_TIMEOUT: Duration = Duration::from_secs(135);
const SYSTEM_TIMEOUT: Duration = Duration::from_secs(13 * 60 + 5);

const INSTALLED_CLI: [&str; 3] = [
    "/run/current-system/sw/bin/dexgram-vpn",
    "/usr/bin/dexgram-vpn",
    "/usr/local/bin/dexgram-vpn",
];

// Only a missing candidate permits trying another installation.
fn find_program<P: AsRef<Path>>(
    paths: impl IntoIterator<Item = P>,
    missing: Failure,
) -> Result<P, Failure> {
    for path in paths {
        match path.as_ref().metadata() {
            Ok(metadata) if metadata.is_file() => return Ok(path),
            Ok(_) => return Err(Failure::Launch(std::io::ErrorKind::InvalidInput)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Windows reports ERROR_PATH_NOT_FOUND even when a regular
                // file occupies the parent directory. Do not try a fallback.
                #[cfg(windows)]
                if let Some(parent) = path.as_ref().parent() {
                    match parent.metadata() {
                        Ok(meta) if !meta.is_dir() => {
                            return Err(Failure::Launch(std::io::ErrorKind::NotADirectory));
                        }
                        Ok(_) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(Failure::Launch(error.kind())),
                    }
                }
            }
            Err(error) => return Err(Failure::Launch(error.kind())),
        }
    }
    Err(missing)
}

fn executable() -> Result<PathBuf, Failure> {
    let mut sibling = std::env::current_exe().map_err(|error| Failure::Launch(error.kind()))?;
    sibling.set_file_name("dexgram-vpn");
    if NATIVE {
        sibling.set_extension(std::env::consts::EXE_EXTENSION);
        return find_program([sibling], Failure::NotInstalled);
    }
    find_program(
        std::iter::once(sibling).chain(INSTALLED_CLI.into_iter().map(PathBuf::from)),
        Failure::NotInstalled,
    )
}

fn command(program: impl AsRef<Path>) -> Command {
    let mut command = Command::new(program.as_ref());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

async fn query(args: &[&str], limit: u64, budget: Duration) -> Result<(bool, Vec<u8>), Failure> {
    let mut command = command(executable()?);
    command.args(args);
    read_output(command, limit, budget).await
}

fn launch_error(error: std::io::Error) -> Failure {
    match error.kind() {
        std::io::ErrorKind::NotFound => Failure::NotInstalled,
        kind => Failure::Launch(kind),
    }
}

async fn stop_child(mut child: tokio::process::Child, cause: Failure) -> Failure {
    if let Err(error) = child.kill().await {
        // Keep diagnostics free of command arguments and child output.
        eprintln!(
            "CLI operation failed ({cause:?}). Process cleanup failed ({:?}).",
            error.kind()
        );
        return Failure::Cleanup;
    }
    cause
}

async fn read_output(
    mut command: Command,
    limit: u64,
    budget: Duration,
) -> Result<(bool, Vec<u8>), Failure> {
    command.stdout(Stdio::piped());
    let mut child = command.spawn().map_err(launch_error)?;
    let read = async {
        let pipe = child.stdout.take().ok_or(Failure::Unavailable)?;
        let mut bytes = Vec::new();
        pipe.take(limit + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| Failure::Unavailable)?;
        if bytes.len() as u64 > limit {
            return Err(Failure::InvalidResponse);
        }
        let status = child.wait().await.map_err(|_| Failure::Unavailable)?;
        Ok((status.success(), bytes))
    };
    let error = match timeout(budget, read).await {
        Ok(Ok(response)) => return Ok(response),
        Ok(Err(error)) => error,
        Err(_) => Failure::Timeout,
    };
    Err(stop_child(child, error).await)
}

pub async fn status(scope: Scope) -> Status {
    let mut args = vec!["status", "--json", "--json-version", "2"];
    if !NATIVE && scope == Scope::System {
        args.push("--system");
    }
    status_reply(query(&args, SHORT_LIMIT, LOCAL_TIMEOUT).await)
}

fn status_reply(reply: Result<(bool, Vec<u8>), Failure>) -> Status {
    match reply {
        Ok((success, bytes)) => Status::decode(success, &bytes),
        Err(error) => Status::Unavailable { cause: Some(error) },
    }
}

pub async fn exit_ip(domain: String) -> Result<std::net::IpAddr, Failure> {
    #[derive(serde::Deserialize)]
    struct Address {
        domain: String,
        ip: std::net::IpAddr,
    }
    // Two desktop status reads bracket the eight-second HTTPS request.
    let budget = LOCAL_TIMEOUT * 2 + Duration::from_secs(8);
    let (success, bytes) = query(
        if NATIVE {
            &["exit-ip", "--json"]
        } else {
            &["exit-ip", "--system", "--json"]
        },
        SHORT_LIMIT,
        budget,
    )
    .await?;
    if !success {
        return Err(Failure::Unavailable);
    }
    let reply: Address = model::document(1, &bytes)?;
    if reply.domain != domain {
        return Err(Failure::InvalidResponse);
    }
    Ok(reply.ip)
}

pub async fn profile(scope: Scope) -> Result<Profile, Failure> {
    let linux_args = ["profile", scope.flag(), "--json"];
    let (success, bytes) = query(
        if NATIVE {
            &["profile", "--json"]
        } else {
            &linux_args
        },
        SHORT_LIMIT,
        LOCAL_TIMEOUT,
    )
    .await?;
    if success {
        Ok(Profile::decode(scope.account(), &bytes))
    } else {
        Err(Failure::Unavailable)
    }
}

pub async fn servers(scope: Scope) -> Result<Vec<Server>, Failure> {
    let linux_args = ["list", scope.flag(), "--json", "--json-version", "2"];
    let (success, bytes) = query(
        if NATIVE {
            &["list", "--json", "--json-version", "2"]
        } else {
            &linux_args
        },
        CATALOG_LIMIT,
        CATALOG_TIMEOUT,
    )
    .await?;
    model::catalog(success, &bytes)
}

pub async fn rules() -> Result<Rules, Failure> {
    let (success, bytes) = query(
        &["firewall", "status", "--json"],
        SHORT_LIMIT,
        LOCAL_TIMEOUT,
    )
    .await?;
    if !success {
        return Err(Failure::Unavailable);
    }
    model::document(1, &bytes)
}

pub async fn lockdown() -> Result<Lockdown, Failure> {
    let (success, bytes) = query(
        &["lockdown-mode", "get", "--json"],
        SHORT_LIMIT,
        LOCAL_TIMEOUT,
    )
    .await?;
    if !success {
        return Err(Failure::Unavailable);
    }
    model::document(1, &bytes)
}

#[derive(PartialEq, Eq)]
pub enum Target {
    Country(String),
    Server(String),
}

pub enum Action {
    Connect {
        target: Option<Target>,
        protocol: Option<Protocol>,
        port: Option<NonZeroU16>,
    },
    ReplaceTunnel {
        current: String,
        target: Target,
        protocol: Option<Protocol>,
    },
    Disconnect,
    Login(Account),
    ForgetPersonal,
}

fn connect_program(scope: Scope) -> Result<Command, Failure> {
    let cli = executable()?;
    if NATIVE {
        let mut child = command(cli);
        // The native foreground CLI owns its lease until an explicit disconnect.
        // Its null streams and lifetime must be independent of the window.
        if scope == Scope::Personal {
            child.kill_on_drop(false);
        }
        return Ok(child);
    }
    match scope {
        Scope::System => Ok(command(cli)),
        Scope::Personal => {
            // The user manager owns the proxy even after the window closes.
            // --wait observes failures. The proxy inherits only null streams.
            let runner = find_program(
                [
                    "/run/current-system/sw/bin/systemd-run",
                    "/usr/bin/systemd-run",
                ],
                Failure::NotInstalled,
            )?;
            let mut runner = command(runner);
            runner
                .args([
                    "--user",
                    "--quiet",
                    "--collect",
                    "--wait",
                    "--pipe",
                    "--service-type=exec",
                    "--expand-environment=no",
                    "--",
                ])
                .arg(cli);
            Ok(runner)
        }
    }
}

fn connect(
    mut command: Command,
    scope: Scope,
    target: Option<Target>,
    protocol: Option<Protocol>,
    port: Option<NonZeroU16>,
) -> Result<Command, Failure> {
    command.arg("connect");
    if NATIVE {
        command.arg(match scope {
            Scope::Personal => "--socks5",
            Scope::System => "--require-service",
        });
    } else {
        command.arg(scope.flag());
    }
    match (scope, port) {
        (Scope::System, Some(_)) => return Err(Failure::Authorization),
        (Scope::System, None) => {
            command.arg("--tun");
        }
        (Scope::Personal, Some(port)) => {
            command.arg("--port").arg(port.to_string());
        }
        (Scope::Personal, None) => {}
    }
    if let Some(target) = target {
        match target {
            Target::Country(code) => command.arg("--country").arg(code),
            Target::Server(domain) => command.arg("--server").arg(domain),
        };
    }
    if let Some(protocol) = protocol {
        command.args(["--protocol", protocol.name()]);
    }
    Ok(command)
}

fn login(scope: Scope, account: Account) -> Result<Command, Failure> {
    let program = match scope {
        Scope::Personal => command(executable()?),
        Scope::System => {
            // Never elevate a sibling in a writable checkout or a PATH entry.
            let agent = find_program(
                ["/run/wrappers/bin/pkexec", "/usr/bin/pkexec"],
                Failure::Authorization,
            )?;
            let mut privileged = command(agent);
            privileged
                .arg("--disable-internal-agent")
                .arg(find_program(INSTALLED_CLI, Failure::NotInstalled)?);
            privileged
        }
    };
    pipe_account(program, scope, account)
}

fn pipe_account(mut command: Command, scope: Scope, account: Account) -> Result<Command, Failure> {
    let (read, mut write) = std::io::pipe().map_err(|_| Failure::Unavailable)?;
    writeln!(write, "{}", account.expose_number()).map_err(|_| Failure::Unavailable)?;
    drop(write);
    command
        .args(["login", "--account-stdin"])
        .stdin(Stdio::from(read));
    if !NATIVE && scope == Scope::System {
        command.arg("--system");
    }
    Ok(command)
}

pub async fn act(scope: Scope, action: Action) -> Result<(), Failure> {
    let budget = match (scope, &action) {
        (Scope::Personal, Action::Connect { .. }) => None,
        (
            Scope::System,
            Action::Connect { .. } | Action::ReplaceTunnel { .. } | Action::Disconnect,
        ) => Some(SYSTEM_TIMEOUT),
        _ => Some(CATALOG_TIMEOUT),
    };
    let mut command = match action {
        Action::Connect {
            target,
            protocol,
            port,
        } => connect(connect_program(scope)?, scope, target, protocol, port)?,
        Action::ReplaceTunnel {
            current,
            target,
            protocol,
        } => {
            if !NATIVE || scope != Scope::System {
                return Err(Failure::Authorization);
            }
            let mut command =
                connect(connect_program(scope)?, scope, Some(target), protocol, None)?;
            command.arg("--replace-server").arg(current);
            command
        }
        Action::Disconnect => {
            let mut command = command(executable()?);
            command.arg("disconnect");
            if !NATIVE && scope == Scope::System {
                command.arg("--system");
            }
            command
        }
        Action::Login(account) => login(scope.account(), account)?,
        Action::ForgetPersonal => {
            if scope.account() != Scope::Personal {
                return Err(Failure::Authorization);
            }
            let mut command = command(executable()?);
            command.arg("logout");
            command
        }
    };
    let mut child = command.spawn().map_err(launch_error)?;
    let status = if let Some(deadline) = budget {
        match timeout(deadline, child.wait()).await {
            Ok(result) => result,
            Err(_) => {
                return Err(stop_child(child, Failure::Timeout).await);
            }
        }
    } else {
        child.wait().await
    }
    .map_err(|_| Failure::Unavailable)?;
    outcome(status)
}

fn outcome(status: ExitStatus) -> Result<(), Failure> {
    match status.code() {
        Some(0) => Ok(()),
        Some(126 | 127) if !NATIVE => Err(Failure::Authorization),
        _ => Err(Failure::Unavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_status_poll_keeps_its_local_cause() {
        for error in [
            Failure::Launch(std::io::ErrorKind::PermissionDenied),
            Failure::NotInstalled,
            Failure::Timeout,
            Failure::Cleanup,
        ] {
            let status = status_reply(Err(error));
            assert!(!status.active());
            assert_eq!(status.failure(), Some(error));
        }
    }

    #[test]
    fn an_inspection_error_does_not_select_another_program() -> std::io::Result<()> {
        let program = std::env::current_exe()?;
        let invalid = program.join("dexgram-vpn");
        assert_eq!(
            find_program([invalid, program], Failure::NotInstalled),
            Err(Failure::Launch(std::io::ErrorKind::NotADirectory))
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn fixture(script: &'static str) -> Command {
        let mut child = command("/bin/sh");
        child.args(["-c", script, "fixture"]);
        child
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn native_modes_are_explicit_and_never_use_linux_profiles() {
        for (scope, expected) in [
            (
                Scope::System,
                &[
                    "connect",
                    "--require-service",
                    "--tun",
                    "--country",
                    "FR",
                    "--protocol",
                    "auto",
                ][..],
            ),
            (
                Scope::Personal,
                &[
                    "connect",
                    "--socks5",
                    "--country",
                    "FR",
                    "--protocol",
                    "auto",
                ][..],
            ),
        ] {
            let cmd = connect(
                command("dexgram-vpn"),
                scope,
                Some(Target::Country("FR".into())),
                Some(Protocol::Auto),
                None,
            )
            .unwrap();
            assert_eq!(cmd.as_std().get_args().collect::<Vec<_>>(), expected);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_proxy_restart_keeps_its_port_while_a_live_switch_only_sends_the_destination() {
        let proxy = |protocol, port| {
            let cmd = connect(
                command("dexgram-vpn"),
                Scope::Personal,
                Some(Target::Server("ca.test".into())),
                protocol,
                port,
            )
            .unwrap();
            cmd.as_std()
                .get_args()
                .map(std::ffi::OsStr::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            proxy(Some(Protocol::Http2), NonZeroU16::new(1081)),
            [
                "connect",
                "--personal",
                "--port",
                "1081",
                "--server",
                "ca.test",
                "--protocol",
                "http2"
            ]
        );
        assert_eq!(
            proxy(None, None),
            ["connect", "--personal", "--server", "ca.test"]
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn queries_check_the_exit_code_and_only_capture_bounded_stdout() {
        let _spawns = crate::TEST_PROCESS_SPAWNS.read().await;
        let child = fixture("echo note >&2; echo '{}'; exit 1");
        let reply = read_output(child, 3, LOCAL_TIMEOUT).await.unwrap();
        assert_eq!(reply, (false, b"{}\n".to_vec()));
        assert_eq!(
            read_output(fixture("echo '{}'"), 2, LOCAL_TIMEOUT).await,
            Err(Failure::InvalidResponse)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn a_child_waiting_for_more_input_cannot_stall_a_query() {
        let _spawns = crate::TEST_PROCESS_SPAWNS.read().await;
        let mut child = fixture("read -r line");
        child.stdin(Stdio::piped());
        assert_eq!(
            read_output(child, SHORT_LIMIT, Duration::from_millis(100)).await,
            Err(Failure::Timeout)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn the_account_is_one_line_on_stdin_and_never_an_argument() {
        let _spawns = crate::TEST_PROCESS_SPAWNS.read().await;
        for scope in [Scope::System, Scope::Personal] {
            let child = fixture(
                r#"
                IFS= read -r value || exit 1
                [ "${#value}" = 16 ] || exit 1
                case "$value" in *[!0-9]*) exit 1 ;; esac
                if IFS= read -r extra; then exit 1; fi
            "#,
            );
            let account = Account::parse("0123456789012345").unwrap();
            let child = pipe_account(child, scope, account).unwrap();
            let mut args = child.as_std().get_args().skip(3);
            assert_eq!(args.next(), Some("login".as_ref()));
            assert_eq!(args.next(), Some("--account-stdin".as_ref()));
            if !NATIVE && scope == Scope::System {
                assert_eq!(args.next(), Some("--system".as_ref()));
            }
            assert!(args.next().is_none());
            let (success, output) = read_output(child, SHORT_LIMIT, LOCAL_TIMEOUT)
                .await
                .unwrap();
            assert!(success);
            assert!(output.is_empty());
        }
    }
}
