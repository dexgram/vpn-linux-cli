use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use rustix::process::{Pid, Signal, geteuid, kill_process};

use crate::api::Access;
use crate::config::{Mode, memory_file};
use crate::diagnostic::Diagnostic;
use crate::{Event, check_stop};

const CLIENT: &str = "trusttunnel_client";
const POLL: Duration = Duration::from_millis(100);
const STARTUP: Duration = Duration::from_secs(40);

fn executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|f| f.is_file() && f.permissions().mode() & 0o111 != 0)
}

fn find_client(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        ensure!(
            executable(path),
            "The file specified by --client is missing or not executable."
        );
        return Ok(path.canonicalize()?);
    }
    // Installed packages and portable archives share a prefix for bin/ and libexec/.
    if let Some(prefix) = env::current_exe()?.parent().and_then(Path::parent) {
        let bundled = prefix.join("libexec/dexgram-vpn/trusttunnel_client");
        if executable(&bundled) {
            return Ok(bundled);
        }
    }
    let path = env::var_os("PATH").unwrap_or_default();
    let home =
        env::var_os("HOME").map(|dir| PathBuf::from(dir).join(".local/opt/trusttunnel_client"));
    env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .chain([PathBuf::from("/opt/trusttunnel_client")])
        .chain(home)
        .map(|dir| dir.join(CLIENT))
        .find(|path| executable(path))
        .context("Cannot find trusttunnel_client. From source, use nix-shell or ./scripts/fetch-engine. You can also specify --client PATH.")
}

pub struct Prepared {
    client: PathBuf,
    mode: Mode,
    ipv4_only: bool,
    port_guard: Option<TcpListener>,
}

impl Prepared {
    pub fn new(client: Option<&Path>, mode: Mode, ipv4_only: bool) -> Result<Self> {
        let client = find_client(client)?;
        ensure!(
            Path::new("/proc/self/fd").is_dir(),
            "The Linux client requires /proc."
        );
        let (mode, port_guard) = match mode {
            Mode::Tun => {
                ensure!(
                    Path::new("/dev/net/tun").exists(),
                    "TUN is unavailable on this machine. Check /dev/net/tun."
                );
                ensure!(geteuid().is_root(), "TUN mode requires root privileges.");
                (Mode::Tun, None)
            }
            Mode::Socks(port) | Mode::Check(port) => {
                let guard = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).context(
                    "Local SOCKS5 port unavailable. Check permissions or choose another port with --port.",
                )?;
                let port = guard.local_addr()?.port();
                let assigned = if matches!(mode, Mode::Check(_)) {
                    Mode::Check(port)
                } else {
                    Mode::Socks(port)
                };
                (assigned, Some(guard))
            }
        };
        Ok(Self {
            client,
            mode,
            ipv4_only,
            port_guard,
        })
    }

    pub(crate) fn run(
        mut self,
        access: Access,
        stop: &AtomicBool,
        probe: impl FnOnce(u16) -> Result<()>,
        mut notify: impl FnMut(Event<'_>),
    ) -> Result<()> {
        let mut child = self.open(
            access,
            stop,
            &mut notify,
            |client, file| Running::start(Command::new(client), file),
            gateway_tcp,
        )?;
        let result = child.supervise(self.mode, stop, probe, &mut notify);
        child.shutdown()?;
        // The engine may report the reason just after the probe fails.
        // Both log readers have now finished processing its output.
        if result.is_err() && !stop.load(Ordering::Relaxed) {
            if let Some(reason) = child.diagnostic.lock().unwrap().reason() {
                bail!("TrustTunnel — {reason}.");
            }
        }
        if result.is_ok() && matches!(self.mode, Mode::Check(_)) {
            notify(Event::Checked);
        }
        result
    }

    // Keep credentials only during setup. Both connection attempts
    // share a single /v1/vpn/token call and the same local port.
    fn open(
        &mut self,
        mut access: Access,
        stop: &AtomicBool,
        mut notify: impl FnMut(Event<'_>),
        mut start: impl FnMut(&Path, File) -> Result<Running>,
        mut tcp: impl FnMut(SocketAddr) -> &'static str,
    ) -> Result<Running> {
        loop {
            check_stop(stop)?;
            let file = memory_file(&access, self.mode, self.ipv4_only)?;
            notify(Event::Connecting(&access.server));
            // Release the port reserved during authentication.
            drop(self.port_guard.take());
            let mut child = start(&self.client, file)?;
            let Err(error) = child.wait_connected(stop) else {
                return Ok(child);
            };
            child.shutdown()?;
            check_stop(stop)?;
            let (retryable, reason) = {
                let state = child.diagnostic.lock().unwrap();
                (state.can_retry(), state.reason())
            };
            let Some(reason) = reason else {
                return Err(error);
            };
            if retryable && matches!(self.mode, Mode::Check(_)) {
                for address in access.server.sockets(self.ipv4_only) {
                    check_stop(stop)?;
                    notify(Event::Gateway {
                        ipv6: address.is_ipv6(),
                        result: tcp(address),
                    });
                }
            }
            check_stop(stop)?;
            if retryable && self.mode != Mode::Tun {
                if let Some(next) = access.alternate.take() {
                    notify(Event::Retrying(&reason));
                    access.server = next;
                    continue;
                }
            }
            if retryable && matches!(self.mode, Mode::Socks(_)) {
                bail!(
                    "TrustTunnel — {reason}. For details, run dexgram-vpn check --server {}.",
                    access.server.domain
                );
            }
            bail!("TrustTunnel — {reason}.");
        }
    }
}

// Like Android's GatewayCheck, open and close a TCP connection to the
// catalog address without DNS, application data or credentials. Only
// run this extra check after a failed TrustTunnel probe.
fn gateway_tcp(address: SocketAddr) -> &'static str {
    use std::io::ErrorKind;
    match TcpStream::connect_timeout(&address, Duration::from_millis(2500)) {
        Ok(_) => "connected",
        Err(error) => match error.kind() {
            ErrorKind::TimedOut => "timed out after 2.5 seconds",
            ErrorKind::ConnectionRefused => "connection refused",
            ErrorKind::ConnectionReset => "connection reset",
            ErrorKind::NetworkUnreachable => "network unreachable",
            ErrorKind::HostUnreachable => "no route to host",
            ErrorKind::AddrNotAvailable => "address unavailable",
            ErrorKind::PermissionDenied => "connection blocked by the system",
            _ => "connection failed",
        },
    }
}

fn watch(
    stream: impl Read + Send + 'static,
    state: Arc<Mutex<Diagnostic>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.by_ref().take(16384).read_until(b'\n', &mut line) {
                Err(_) | Ok(0) => break,
                Ok(_) => state
                    .lock()
                    .unwrap()
                    .observe(&String::from_utf8_lossy(&line)),
            }
        }
    })
}

struct Running {
    child: Child,
    diagnostic: Arc<Mutex<Diagnostic>>,
    readers: Vec<thread::JoinHandle<()>>,
}

impl Running {
    fn start(mut command: Command, file: File) -> Result<Self> {
        let mut child = command
            .args(["--config", "/proc/self/fd/0"])
            .env_remove("SSLKEYLOGFILE")
            .env_remove("NOTIFY_SOCKET")
            .process_group(0)
            .stdin(file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Cannot start trusttunnel_client.")?;
        let diagnostic = Arc::new(Mutex::new(Diagnostic::default()));
        let readers = vec![
            watch(child.stdout.take().unwrap(), Arc::clone(&diagnostic)),
            watch(child.stderr.take().unwrap(), Arc::clone(&diagnostic)),
        ];
        Ok(Self {
            child,
            diagnostic,
            readers,
        })
    }

    fn join_readers(&mut self) {
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }

    fn ensure_running(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            self.join_readers();
            if let Some(reason) = self.diagnostic.lock().unwrap().reason() {
                bail!("TrustTunnel — {reason}.");
            }
            bail!("TrustTunnel exited unexpectedly ({status}).");
        }
        Ok(())
    }

    fn wait_connected(&mut self, stop: &AtomicBool) -> Result<()> {
        let start = Instant::now();
        // The official client starts vpn_connect asynchronously.
        // vpn_listen can open the port before VPN_SS_CONNECTED.
        while !stop.load(Ordering::Relaxed) {
            self.ensure_running()?;
            if self.diagnostic.lock().unwrap().connected {
                break;
            }
            if start.elapsed() >= STARTUP {
                bail!("TrustTunnel — connection unconfirmed after 40 seconds.");
            }
            thread::sleep(POLL);
        }
        check_stop(stop)?;
        self.ensure_running()
    }

    fn supervise(
        &mut self,
        mode: Mode,
        stop: &AtomicBool,
        probe: impl FnOnce(u16) -> Result<()>,
        mut notify: impl FnMut(Event<'_>),
    ) -> Result<()> {
        check_stop(stop)?;
        if let Mode::Socks(port) | Mode::Check(port) = mode {
            notify(Event::Verifying(port));
            let result = probe(port);
            self.ensure_running()?;
            check_stop(stop)?;
            if let Err(error) = result {
                if let Some(reason) = self.diagnostic.lock().unwrap().reason() {
                    bail!("TrustTunnel — {reason}.");
                }
                return Err(error.context("The /health check failed through the TrustTunnel proxy"));
            }
            if matches!(mode, Mode::Check(_)) {
                return Ok(());
            }
        }
        notify(Event::Connected(mode));
        while !stop.load(Ordering::Relaxed) {
            self.ensure_running()?;
            thread::sleep(POLL);
        }
        Ok(())
    }

    fn shutdown(&mut self) -> Result<()> {
        if self.child.try_wait()?.is_none() {
            // SIGTERM lets the client restore routes and DNS in TUN mode.
            let _ = kill_process(Pid::from_child(&self.child), Signal::Term);
            let limit = Instant::now() + Duration::from_secs(8);
            while self.child.try_wait()?.is_none() {
                if Instant::now() >= limit {
                    self.child.kill()?;
                    self.child.wait()?;
                    bail!(
                        "TrustTunnel was forcibly stopped. Check routing and DNS if you used TUN mode."
                    );
                }
                thread::sleep(POLL);
            }
        }
        self.join_readers();
        Ok(())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::test_access;

    fn launch(script: &str) -> Running {
        let file = memory_file(&test_access(), Mode::Socks(19876), false).unwrap();
        launch_with(script, file)
    }

    fn launch_with(script: &str, file: File) -> Running {
        let mut command = Command::new("sh");
        command.args(["-c", script, "stub"]);
        Running::start(command, file).unwrap()
    }

    fn for_test(mode: Mode) -> Prepared {
        Prepared {
            client: "stub".into(),
            mode,
            ipv4_only: false,
            port_guard: None,
        }
    }

    fn two_servers() -> Access {
        let mut access = test_access();
        access.alternate = Some(
            serde_json::from_value(serde_json::json!({
                "country":"FR", "city":"Lyon", "domain":"lyon.test", "ipv4":"192.0.2.2"
            }))
            .unwrap(),
        );
        access
    }

    const READY: &str = r#"
        test "$1" = "--config" && test "$2" = "/proc/self/fd/0" || exit 3
        while IFS= read -r line; do
            case "$line" in
                *user-example*) user=yes ;;
                *127.0.0.1:19876*) socks=yes ;;
            esac
        done < "$2"
        test "$user:$socks" = yes:yes || exit 4
        echo 'Successfully connected to endpoint' >&2
        exec sleep 30
    "#;

    const FAILED_PING: &str = r#"
        echo 'Failed to ping location' >&2
        echo 'Error: 10 Number of connection attempts exceeded' >&2
        exit 0
    "#;

    #[test]
    fn a_failed_gateway_can_be_replaced_before_health_without_new_credentials() {
        let mut cities = Vec::new();
        let mut checked = Vec::new();
        let mut attempts = 0;
        let mut retries = 0;
        let stop = AtomicBool::new(false);
        let mut child = for_test(Mode::Check(19876))
            .open(
                two_servers(),
                &stop,
                |event| match event {
                    Event::Connecting(s) => cities.push(s.city.clone()),
                    Event::Gateway { ipv6, result } => {
                        assert_eq!(ipv6, result == "no route");
                    }
                    Event::Retrying(detail) => {
                        assert!(detail.contains("probe"));
                        retries += 1;
                    }
                    _ => panic!("Unexpected early check"),
                },
                |_, mut file| {
                    use std::io::Seek;
                    let mut text = String::new();
                    file.read_to_string(&mut text)?;
                    file.rewind()?;
                    let doc = text.parse::<toml::Table>().unwrap();
                    let endpoint = &doc["endpoint"];
                    assert_eq!(endpoint["username"].as_str(), Some("user-example"));
                    assert_eq!(endpoint["skip_verification"].as_bool(), Some(false));
                    assert_eq!(
                        doc["listener"]["socks"]["address"].as_str(),
                        Some("127.0.0.1:19876")
                    );
                    attempts += 1;
                    if attempts == 1 {
                        assert_eq!(endpoint["hostname"].as_str(), Some("paris.test"));
                        Ok(launch_with(FAILED_PING, file))
                    } else {
                        assert_eq!(endpoint["hostname"].as_str(), Some("lyon.test"));
                        Ok(launch_with(READY, file))
                    }
                },
                |addr| {
                    checked.push(addr.to_string());
                    if addr.is_ipv6() { "no route" } else { "open" }
                },
            )
            .unwrap();
        assert_eq!(cities, ["Paris", "Lyon"]);
        assert_eq!(checked, ["192.0.2.1:443", "[2001:db8::1]:443"]);
        assert_eq!((attempts, retries), (2, 1));
        child
            .supervise(
                Mode::Check(19876),
                &stop,
                |_| Ok(()),
                |event| {
                    assert!(matches!(event, Event::Verifying(19876)));
                },
            )
            .unwrap();
        child.shutdown().unwrap();
    }

    #[test]
    fn connect_uses_the_second_server_without_an_extra_tcp_check() {
        let mode = Mode::Socks(19876);
        let stop = AtomicBool::new(false);
        let mut order = vec![];
        let mut launches = 0;
        let mut child = for_test(mode)
            .open(
                two_servers(),
                &stop,
                |event| match event {
                    Event::Connecting(s) => order.push(s.domain.clone()),
                    Event::Retrying(_) => order.push("retry".into()),
                    _ => panic!("Unexpected event while connecting"),
                },
                |_, file| {
                    launches += 1;
                    Ok(launch_with(
                        if launches == 1 { FAILED_PING } else { READY },
                        file,
                    ))
                },
                |_| panic!("Only check should perform an extra TCP test"),
            )
            .unwrap();
        let mut calls = 0;
        child
            .supervise(
                mode,
                &stop,
                |port| {
                    assert_eq!(port, 19876);
                    calls += 1;
                    Ok(())
                },
                |event| match event {
                    Event::Verifying(19876) => order.push("health".into()),
                    Event::Connected(Mode::Socks(19876)) => {
                        order.push("ready".into());
                        stop.store(true, Ordering::Relaxed);
                    }
                    _ => panic!("Unexpected event after connecting"),
                },
            )
            .unwrap();
        child.shutdown().unwrap();
        assert_eq!(
            order,
            ["paris.test", "retry", "lyon.test", "health", "ready"]
        );
        assert_eq!((launches, calls), (2, 1));
    }

    #[test]
    fn ipv4_only_limits_both_attempts_and_tcp_checks() {
        let mut prepared = for_test(Mode::Check(19876));
        prepared.ipv4_only = true;
        let mut checks = vec![];
        let error = prepared
            .open(
                two_servers(),
                &AtomicBool::new(false),
                |_| {},
                |_, file| Ok(launch_with(FAILED_PING, file)),
                |addr| {
                    checks.push(addr.to_string());
                    "timed out"
                },
            )
            .err()
            .unwrap();
        assert!(error.to_string().contains("probe"));
        assert_eq!(checks, ["192.0.2.1:443", "192.0.2.2:443"]);
    }

    #[test]
    fn no_other_gateway_after_rejection_cancellation_or_in_tun_mode() {
        for (mode, line, expected) in [
            (Mode::Check(19876), "Error: 5", "authentication"),
            (Mode::Socks(19876), "Error: 7", "certificate"),
            (
                Mode::Check(19876),
                "Failed to parse config",
                "configuration",
            ),
            (Mode::Tun, "Failed to ping location", "probe"),
        ] {
            let mut attempts = 0;
            let error = for_test(mode)
                .open(
                    two_servers(),
                    &AtomicBool::new(false),
                    |event| assert!(matches!(event, Event::Connecting(_))),
                    |_, file| {
                        attempts += 1;
                        Ok(launch_with(
                            &format!("echo '{line} private'; {FAILED_PING}"),
                            file,
                        ))
                    },
                    |_| panic!("Unexpected TCP check"),
                )
                .err()
                .unwrap();
            assert_eq!(attempts, 1);
            assert!(error.to_string().contains(expected));
            assert!(!error.to_string().contains("private"));
        }
        let stop = AtomicBool::new(false);
        let error = for_test(Mode::Check(19876))
            .open(
                two_servers(),
                &stop,
                |event| {
                    if matches!(event, Event::Gateway { .. }) {
                        stop.store(true, Ordering::Relaxed);
                    }
                },
                |_, file| Ok(launch_with(FAILED_PING, file)),
                |addr| {
                    assert!(addr.is_ipv4());
                    "open"
                },
            )
            .err()
            .unwrap();
        assert!(error.is::<crate::StopRequested>());
    }

    #[test]
    #[ignore = "requires the official trusttunnel_client executable"]
    fn official_client_parses_memory_file() {
        let path = env::var_os("TRUSTTUNNEL_TEST_CLIENT").map(PathBuf::from);
        let client = find_client(path.as_deref()).unwrap();
        for mode in [Mode::Check(19876), Mode::Tun] {
            let file = memory_file(&test_access(), mode, false).unwrap();
            let result = Command::new(&client)
                .args(["--export-deeplink", "--config", "/proc/self/fd/0"])
                .stdin(file)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "The engine rejected the test configuration"
            );
            assert!(String::from_utf8_lossy(&result.stdout).contains("tt://"));
        }
    }

    #[test]
    fn check_uses_the_expected_proxy_and_stops_the_process() {
        let mut child = launch(READY);
        child.wait_connected(&AtomicBool::new(false)).unwrap();
        let mut called = false;
        let verifying = AtomicBool::new(false);
        child
            .supervise(
                Mode::Check(19876),
                &AtomicBool::new(false),
                |port| {
                    assert_eq!(port, 19876);
                    assert!(verifying.load(Ordering::Relaxed));
                    called = true;
                    Ok(())
                },
                |event| {
                    assert!(matches!(event, Event::Verifying(19876)));
                    verifying.store(true, Ordering::Relaxed);
                },
            )
            .unwrap();
        assert!(called);
        child.shutdown().unwrap();
        assert!(child.child.try_wait().unwrap().is_some());
    }

    #[test]
    fn connected_message_is_insufficient_when_proxy_fails() {
        let mut child = launch(READY);
        child.wait_connected(&AtomicBool::new(false)).unwrap();
        let error = child
            .supervise(
                Mode::Check(19876),
                &AtomicBool::new(false),
                |_| bail!("probe failed"),
                |event| assert!(matches!(event, Event::Verifying(19876))),
            )
            .unwrap_err();
        assert!(error.to_string().contains("/health"));
    }

    #[test]
    fn only_a_confirmed_endpoint_is_ready_for_the_probe() {
        let mut state = Diagnostic::default();
        state.observe("Started SOCKS listener at 127.0.0.1:1080");
        assert!(!state.connected);
        state.observe("Successfully connected to endpoint");
        assert!(state.connected);
        state.observe("Waiting recovery: to next=5000ms error=1");
        assert!(!state.connected);
        state.observe("Error: 5 private-data");
        assert!(!state.connected);
        assert!(state.reason().unwrap().contains("authentication"));
        assert!(!state.reason().unwrap().contains("private-data"));
    }

    #[test]
    fn early_exit_is_an_error_even_with_exit_code_zero() {
        for (line, reason) in [
            ("407 Proxy Authentication Required", "407"),
            ("Error: 5", "authentication"),
            ("Error: 6", "probe"),
            ("Error: 7", "certificate"),
            ("Failed to verify certificate", "certificate"),
            ("Failed to parse config", "configuration"),
            ("", "unexpected"),
        ] {
            let mut child = launch(&format!("echo '{line} private-password'; exit 0"));
            let error = child.wait_connected(&AtomicBool::new(false)).unwrap_err();
            let msg = format!("{error:#}");
            assert!(msg.contains(reason), "{msg}");
            assert!(!msg.contains("private-password"));
        }
    }

    #[test]
    fn service_tun_starts_without_a_proxy_and_handles_sigterm() {
        use crate::ServiceConfig;
        use crate::device::tests::StateDir;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let state = StateDir::new();
        let path = state.base().join("config.toml");
        let example = include_str!("../examples/config.toml.example")
            .replace("REPLACE_WITH_16_DIGITS", "0123456789012345");
        fs::write(&path, example).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let config = ServiceConfig::load(&path).unwrap();
        let mut prepared = for_test(config.mode);
        let stop = AtomicBool::new(false);
        let mut started = false;
        let mut child = prepared
            .open(
                test_access(),
                &stop,
                |event| assert!(matches!(event, Event::Connecting(_))),
                |_, mut file| {
                    use std::io::Seek;
                    let mut text = String::new();
                    file.read_to_string(&mut text)?;
                    file.rewind()?;
                    assert!(!text.contains("0123456789012345"));
                    let doc = text.parse::<toml::Table>()?;
                    assert!(doc["listener"].get("socks").is_none());
                    assert_eq!(
                        doc["listener"]["tun"]["change_system_dns"].as_bool(),
                        Some(true)
                    );
                    Ok(launch_with(
                        r#"
                        test "$1" = "--config" && test "$2" = "/proc/self/fd/0" || exit 3
                        test -z "${NOTIFY_SOCKET-}" || exit 4
                        trap 'exit 0' TERM
                        echo 'Successfully connected to endpoint' >&2
                        while :; do sleep 0.1; done
                    "#,
                        file,
                    ))
                },
                |_| panic!("TUN must not run a direct gateway probe"),
            )
            .unwrap();
        child
            .supervise(
                config.mode,
                &stop,
                |_| panic!("TUN must not run a SOCKS check"),
                |event| {
                    assert!(matches!(event, Event::Connected(Mode::Tun)));
                    started = true;
                    stop.store(true, Ordering::Relaxed);
                },
            )
            .unwrap();
        assert!(started);
        child.shutdown().unwrap();
        assert!(child.child.wait().unwrap().success());
    }

    #[test]
    fn connect_ends_on_stop_signal() {
        let mut child = launch(READY);
        child.wait_connected(&AtomicBool::new(false)).unwrap();
        let stop = AtomicBool::new(false);
        child
            .supervise(
                Mode::Socks(19876),
                &stop,
                |_| Ok(()),
                |event| {
                    if matches!(event, Event::Connected(Mode::Socks(19876))) {
                        stop.store(true, Ordering::Relaxed);
                    }
                },
            )
            .unwrap();
        child.shutdown().unwrap();
    }
}
