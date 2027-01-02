//! The UI only invokes named CLI operations. Never render diagnostics or pass
//! an account, program path or shell fragment through a server selection.
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use dexgram_core::Account;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::timeout;

use crate::model::{self, Failure, Lockdown, Profile, Protocol, Rules, Scope, Server, Status};

// Match the desktop control budgets. A catalog login may include a keyring
// prompt (60s) and three HTTPS requests (up to 20s each).
const SHORT_LIMIT: u64 = 8192;
const CATALOG_LIMIT: u64 = 8 * 1024 * 1024;
const LOCAL_TIMEOUT: Duration = Duration::from_secs(16);
const CATALOG_TIMEOUT: Duration = Duration::from_secs(135);
const SYSTEM_TIMEOUT: Duration = Duration::from_secs(13 * 60 + 5);

fn installed() -> Result<PathBuf, Failure> {
    [
        "/run/current-system/sw/bin/dexgram-vpn",
        "/usr/bin/dexgram-vpn",
        "/usr/local/bin/dexgram-vpn",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
    .ok_or(Failure::NotInstalled)
}

fn executable() -> Result<PathBuf, Failure> {
    let sibling = std::env::current_exe()
        .map_err(|_| Failure::NotInstalled)?
        .with_file_name("dexgram-vpn");
    if sibling.is_file() {
        Ok(sibling)
    } else {
        installed()
    }
}

fn command(program: impl AsRef<Path>) -> Command {
    let mut command = Command::new(program.as_ref());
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
    if scope == Scope::System {
        args.push("--system");
    }
    match query(&args, SHORT_LIMIT, LOCAL_TIMEOUT).await {
        Ok((success, bytes)) => Status::decode(success, &bytes),
        Err(_) => Status::Unavailable,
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
    let (success, bytes) = query(&["exit-ip", "--system", "--json"], SHORT_LIMIT, budget).await?;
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
    let (success, bytes) = query(
        &["profile", scope.flag(), "--json"],
        SHORT_LIMIT,
        LOCAL_TIMEOUT,
    )
    .await?;
    if success {
        Ok(Profile::decode(scope, &bytes))
    } else {
        Err(Failure::Unavailable)
    }
}

pub async fn servers(scope: Scope) -> Result<Vec<Server>, Failure> {
    let (success, bytes) = query(
        &["list", scope.flag(), "--json", "--json-version", "2"],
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

pub enum Target {
    Country(String),
    Server(String),
}

pub enum Action {
    Connect {
        target: Option<Target>,
        protocol: Option<Protocol>,
    },
    Disconnect,
    Login(Account),
    ForgetPersonal,
}

fn connect(
    scope: Scope,
    target: Option<Target>,
    protocol: Option<Protocol>,
) -> Result<Command, Failure> {
    let cli = executable()?;
    let mut command = match scope {
        Scope::System => command(cli),
        Scope::Personal => {
            // The user manager owns the proxy even after the window closes.
            // --wait observes failures. The proxy inherits only null streams.
            let runner = [
                "/run/current-system/sw/bin/systemd-run",
                "/usr/bin/systemd-run",
            ]
            .into_iter()
            .map(Path::new)
            .find(|path| path.is_file())
            .ok_or(Failure::NotInstalled)?;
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
            runner
        }
    };
    command.args(["connect", scope.flag()]);
    if scope == Scope::System {
        command.arg("--tun");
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
            let agent = ["/run/wrappers/bin/pkexec", "/usr/bin/pkexec"]
                .into_iter()
                .map(Path::new)
                .find(|path| path.is_file())
                .ok_or(Failure::Authorization)?;
            let mut privileged = command(agent);
            privileged.arg("--disable-internal-agent").arg(installed()?);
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
    if scope == Scope::System {
        command.arg("--system");
    }
    Ok(command)
}

pub async fn act(scope: Scope, action: Action) -> Result<(), Failure> {
    let budget = match (scope, &action) {
        (Scope::Personal, Action::Connect { .. }) => None,
        (Scope::System, Action::Connect { .. } | Action::Disconnect) => Some(SYSTEM_TIMEOUT),
        _ => Some(CATALOG_TIMEOUT),
    };
    let mut command = match action {
        Action::Connect { target, protocol } => connect(scope, target, protocol)?,
        Action::Disconnect => {
            let mut command = command(executable()?);
            command.arg("disconnect");
            if scope == Scope::System {
                command.arg("--system");
            }
            command
        }
        Action::Login(account) => login(scope, account)?,
        Action::ForgetPersonal => {
            if scope != Scope::Personal {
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
        Some(126 | 127) => Err(Failure::Authorization),
        _ => Err(Failure::Unavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(script: &'static str) -> Command {
        let mut child = command("/bin/sh");
        child.args(["-c", script, "fixture"]);
        child
    }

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
            if scope == Scope::System {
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
