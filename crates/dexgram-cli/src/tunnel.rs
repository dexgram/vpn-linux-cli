use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use dexgram_core::Access;
use rustix::event::{PollFd, PollFlags, poll};
use rustix::process::{Pid, Signal, geteuid, kill_process};

use crate::config::{Mode, memory_file};
use crate::diagnostic::{Connection, Diagnostic};
use crate::firewall::Protection;
use crate::{DnsSettings, Event, KillSwitch, check_stop, with_cleanup};
use crate::{Protocol, ProtocolChoice};

const CLIENT: &str = "trusttunnel_client";
const POLL: Duration = Duration::from_millis(100);
const MAX_LOG_LINE: u64 = 16 * 1024;
const STARTUP: Duration = Duration::from_secs(40);

#[derive(Debug)]
struct ProbeFailed;

impl std::fmt::Display for ProbeFailed {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("TrustTunnel gateway probe failed.")
    }
}

#[derive(Debug)]
struct GatewayTimeout;

impl std::fmt::Display for GatewayTimeout {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("TrustTunnel — connection unconfirmed after 40 seconds.")
    }
}

#[derive(Debug)]
struct ProxyCheckFailed;

impl std::fmt::Display for ProxyCheckFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The /health check failed through the TrustTunnel proxy")
    }
}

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
    if let Some(client) = option_env!("DEXGRAM_TRUSTTUNNEL").map(Path::new)
        && client.is_absolute()
        && executable(client)
    {
        return Ok(client.to_owned());
    }
    unbundled_client(geteuid().is_root(), |key| env::var_os(key))
}

fn unbundled_client(
    privileged: bool,
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf> {
    // Neither sudo nor the service may discover an engine through user settings.
    let (path, home) = if privileged {
        (None, None)
    } else {
        (var("PATH"), var("HOME"))
    };
    let local = home
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(".local/opt/trusttunnel_client"));
    path.iter().flat_map(env::split_paths)
        .filter(|dir| dir.is_absolute())
        .chain([PathBuf::from("/opt/trusttunnel_client")])
        .chain(local)
        .map(|dir| dir.join(CLIENT))
        .find(|path| executable(path))
        .context("Cannot find trusttunnel_client. From source, use nix-shell or ./scripts/fetch-engine. You can also specify --client PATH.")
}

pub struct Prepared {
    client: PathBuf,
    mode: Mode,
    pub(crate) ipv4_only: bool,
    pub protocol: ProtocolChoice,
    port_guard: Option<TcpListener>,
    killswitch: KillSwitch,
    dns: DnsSettings,
    preserve: Arc<AtomicBool>,
    handoff: Option<Arc<AtomicBool>>,
}

impl Prepared {
    /// Check engine prerequisites and reserve the local port for SOCKS or check
    /// mode.
    ///
    /// # Errors
    /// Fails if the engine or Linux facilities are missing, the port is busy or
    /// the TUN cannot be used with the current privileges.
    pub fn new(client: Option<&Path>, mode: Mode, ipv4_only: bool) -> Result<Self> {
        let client = find_client(client)?;
        ensure!(
            Path::new("/proc/self/fd").is_dir(),
            "The Linux client requires /proc."
        );
        let (mode, port_guard) = match mode {
            Mode::Tun => {
                ensure!(
                    Path::new("/dev/net/tun")
                        .try_exists()
                        .context("Cannot inspect /dev/net/tun.")?,
                    "TUN is unavailable on this machine. Check /dev/net/tun."
                );
                ensure!(geteuid().is_root(), "TUN mode requires root privileges.");
                crate::firewall::check_interface()?;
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
            protocol: ProtocolChoice::default(),
            port_guard,
            killswitch: KillSwitch::default(),
            dns: DnsSettings::default(),
            preserve: Arc::default(),
            handoff: None,
        })
    }

    /// Configure the system firewall and tunnel resolvers before connecting.
    ///
    /// # Errors
    /// Rejects non-TUN modes, lockdown without a kill switch and invalid DNS
    /// settings.
    pub fn with_tun_settings(mut self, killswitch: KillSwitch, dns: DnsSettings) -> Result<Self> {
        ensure!(
            self.mode == Mode::Tun,
            "System protection and DNS settings require TUN mode."
        );
        killswitch.validate()?;
        dns.validate()?;
        self.killswitch = killswitch;
        self.dns = dns;
        Ok(self)
    }

    pub fn protection(&self) -> Option<KillSwitch> {
        (self.mode == Mode::Tun).then_some(self.killswitch)
    }

    pub fn uses_custom_dns(&self) -> bool {
        !self.dns.upstreams.is_empty()
    }

    /// Set this flag before requesting a restart or aborting startup.
    pub fn preserve_on_stop(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.preserve)
    }

    /// Set this flag after verifying the next destination to stop only the
    /// active engine. A protected tunnel stays blocked between destinations.
    pub fn handoff_request(&mut self) -> Arc<AtomicBool> {
        Arc::clone(self.handoff.get_or_insert_with(Arc::default))
    }

    pub(crate) fn run(
        mut self,
        access: Access,
        stop: &AtomicBool,
        probe: impl FnMut(u16) -> Result<()>,
        mut notify: impl FnMut(Event<'_>),
        mut protection: Option<&mut Protection>,
    ) -> Result<()> {
        let mut child = self.open(
            access,
            stop,
            protection.as_deref_mut(),
            &mut notify,
            |client, file, protocol| Running::start(Command::new(client), file, protocol),
            gateway_tcp,
        )?;
        let result = child.supervise(&self, stop, protection.as_deref_mut(), probe, &mut notify);
        // Retire the connected snapshot before any blocking cleanup.
        if result
            .as_ref()
            .is_err_and(|error| !error.is::<crate::StopRequested>())
        {
            notify(Event::Failed);
        }
        // Close direct paths before waiting for the engine to restore routes.
        let withdrawn = protection.map_or(Ok(()), Protection::withdraw_exclusions);
        let shutdown = child.shutdown();
        let mut result = with_cleanup(with_cleanup(result, withdrawn), shutdown);
        // The engine may report the reason just after the probe fails.
        // Both log readers have now finished processing its output.
        if result
            .as_ref()
            .is_err_and(anyhow::Error::is::<ProxyCheckFailed>)
        {
            match child.diagnostic() {
                Ok(state) => {
                    if let Some(reason) = state.reason() {
                        result = result.context(format!("TrustTunnel — {reason}."));
                    }
                }
                Err(error) => return with_cleanup(result, Err(error)),
            }
        }
        if result.is_ok() && matches!(self.mode, Mode::Check(_)) {
            notify(Event::Checked);
        }
        result
    }

    // Keep credentials only during setup. All connection attempts
    // share a single /v1/vpn/token call and the same local port.
    fn open(
        &mut self,
        mut access: Access,
        stop: &AtomicBool,
        mut protection: Option<&mut Protection>,
        mut notify: impl FnMut(Event<'_>),
        mut start: impl FnMut(&Path, File, Protocol) -> Result<Running>,
        mut tcp: impl FnMut(SocketAddr) -> &'static str,
    ) -> Result<Running> {
        let mut protocol = self.protocol.first();
        loop {
            check_stop(stop)?;
            if let Some(guard) = protection.as_deref_mut() {
                guard.verify()?;
                guard.connecting(access.server().sockets(self.ipv4_only).collect(), protocol)?;
            }
            let file = memory_file(
                &access,
                self.mode,
                self.ipv4_only,
                &self.dns.upstreams,
                protocol,
            )?;
            notify(Event::Connecting(access.server()));
            // Release the port reserved during authentication.
            drop(self.port_guard.take());
            let mut child = start(&self.client, file, protocol)?;
            let Err(error) = child.wait_for_endpoint(
                stop,
                protection.as_deref_mut(),
                Instant::now(),
                self.protocol.fallback(protocol).is_some(),
            ) else {
                return Ok(child);
            };
            if let Err(failure) = child.shutdown() {
                return with_cleanup(Err(error), Err(failure));
            }
            // Only initial probe failures can justify another attempt. A crash,
            // lost log reader or failed cleanup must veto even a logged code 6.
            if !error.is::<ProbeFailed>() && !error.is::<GatewayTimeout>() {
                return Err(error);
            }
            check_stop(stop)?;
            let (retryable, timeout, reason) = {
                let state = child.diagnostic()?;
                (
                    state.can_retry(),
                    error.is::<GatewayTimeout>() && state.pending_probe(),
                    state.reason(),
                )
            };
            if (retryable || timeout)
                && let Some(next) = self.protocol.fallback(protocol)
            {
                protocol = next;
                notify(Event::Trying(next));
                continue;
            }
            let Some(reason) = reason else {
                return Err(error);
            };
            if retryable && protocol == Protocol::Http2 && matches!(self.mode, Mode::Check(_)) {
                for address in access.server().sockets(self.ipv4_only) {
                    check_stop(stop)?;
                    notify(Event::Gateway {
                        ipv6: address.is_ipv6(),
                        result: tcp(address),
                    });
                }
            }
            check_stop(stop)?;
            if retryable && self.mode != Mode::Tun && access.switch_to_alternate() {
                notify(Event::Retrying(&reason));
                if protocol != self.protocol.first() {
                    protocol = self.protocol.first();
                    notify(Event::Trying(protocol));
                }
                continue;
            }
            if retryable && matches!(self.mode, Mode::Socks(_)) {
                bail!(
                    "TrustTunnel — {reason}. For details, run dexgram-vpn check --server {} --protocol {}.",
                    access.server().domain,
                    self.protocol.name()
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

fn lock_diagnostic(state: &Mutex<Diagnostic>) -> Result<MutexGuard<'_, Diagnostic>> {
    state
        .lock()
        .map_err(|_| anyhow::anyhow!("TrustTunnel diagnostics unavailable."))
}

#[derive(Debug)]
struct ReaderFailed;

impl std::fmt::Display for ReaderFailed {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("TrustTunnel log reader failed.")
    }
}

// A descendant can inherit the engine's output pipe. Wake readers when the
// direct child has been reaped so a stray writer cannot delay TUN cleanup.
struct LogPipe<R> {
    stream: R,
    exited: io::PipeReader,
}

impl<R: Read + AsFd> Read for LogPipe<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut fds = [
            PollFd::new(&self.exited, PollFlags::IN),
            PollFd::new(&self.stream, PollFlags::IN),
        ];
        rustix::io::retry_on_intr(|| poll(&mut fds, -1))?;
        // HUP on the log pipe means only finite buffered data remains.
        // Drain it to retain the last complete diagnostic before EOF.
        if fds[0].revents().contains(PollFlags::HUP) && !fds[1].revents().contains(PollFlags::HUP) {
            // A concurrent fork may hold a copy of the writer until exec.
            // Wait at most one supervision interval for HUP. Ignore IN here
            // so buffered output cannot cause a busy loop or extend the wait.
            let mut end = [PollFd::new(&self.stream, PollFlags::empty())];
            let start = Instant::now();
            rustix::io::retry_on_intr(|| {
                let remaining = POLL.saturating_sub(start.elapsed());
                poll(
                    &mut end,
                    i32::try_from(remaining.as_millis()).unwrap_or(i32::MAX),
                )
            })?;
            if !end[0].revents().contains(PollFlags::HUP) {
                return Err(io::Error::other(
                    "Log pipe still open after TrustTunnel exited.",
                ));
            }
        }
        self.stream.read(buf)
    }
}

fn watch(
    stream: impl Read + Send + 'static,
    state: Arc<Mutex<Diagnostic>>,
) -> Result<thread::JoinHandle<Result<()>>> {
    thread::Builder::new()
        .spawn(move || {
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            loop {
                line.clear();
                let bytes = reader
                    .by_ref()
                    .take(MAX_LOG_LINE + 1)
                    .read_until(b'\n', &mut line)
                    .context("Cannot read TrustTunnel output.")?;
                // Never interpret a fragment as an independent connection event.
                if bytes as u64 > MAX_LOG_LINE {
                    if !line.ends_with(b"\n") {
                        reader
                            .skip_until(b'\n')
                            .context("Cannot read TrustTunnel output.")?;
                    }
                    continue;
                }
                if !line.ends_with(b"\n") {
                    return Ok(());
                }
                let text = String::from_utf8_lossy(&line);
                lock_diagnostic(&state)?.observe(&text);
            }
        })
        .context("Cannot start the TrustTunnel log reader.")
}

struct Running {
    child: Child,
    diagnostic: Arc<Mutex<Diagnostic>>,
    readers: Vec<thread::JoinHandle<Result<()>>>,
    exit_signal: Option<io::PipeWriter>,
    closed: bool,
}

impl Running {
    fn start(mut command: Command, file: File, protocol: Protocol) -> Result<Self> {
        let child = command
            .args(["--config", "/proc/self/fd/0"])
            .env_remove("SSLKEYLOGFILE")
            .env_remove("NOTIFY_SOCKET")
            .process_group(0)
            .stdin(file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Cannot start trusttunnel_client.")?;
        Self::attach(child, protocol)
    }

    fn attach(child: Child, protocol: Protocol) -> Result<Self> {
        // Own the child before starting either reader so a partial start is reaped.
        let mut running = Self {
            child,
            diagnostic: Arc::new(Mutex::new(Diagnostic::new(protocol))),
            readers: Vec::with_capacity(2),
            exit_signal: None,
            closed: false,
        };
        let stdout = running
            .child
            .stdout
            .take()
            .context("Missing TrustTunnel stdout.")?;
        let stderr = running
            .child
            .stderr
            .take()
            .context("Missing TrustTunnel stderr.")?;
        let (exited, signal) = io::pipe()?;
        running.exit_signal = Some(signal);
        let stdout = LogPipe {
            stream: stdout,
            exited: exited.try_clone()?,
        };
        let stderr = LogPipe {
            stream: stderr,
            exited,
        };
        running
            .readers
            .push(watch(stdout, Arc::clone(&running.diagnostic))?);
        running
            .readers
            .push(watch(stderr, Arc::clone(&running.diagnostic))?);
        Ok(running)
    }

    fn diagnostic(&self) -> Result<MutexGuard<'_, Diagnostic>> {
        lock_diagnostic(&self.diagnostic)
    }

    fn join_readers(&mut self, exited: bool) -> Result<()> {
        if exited {
            drop(self.exit_signal.take());
        }
        let mut result = Ok(());
        while let Some(index) = self
            .readers
            .iter()
            .position(|job| exited || job.is_finished())
        {
            let reader = self.readers.swap_remove(index);
            // Both streams can fail independently during shutdown.
            result = with_cleanup(
                result,
                reader
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("TrustTunnel log reader panicked."))),
            );
        }
        result.context(ReaderFailed)
    }

    fn ensure_running(&mut self) -> Result<()> {
        let Some(status) = self.child.try_wait()? else {
            return self.join_readers(false);
        };
        self.finish(status, false)?;
        let state = self.diagnostic()?;
        if state.can_retry() {
            return Err(anyhow::anyhow!(ProbeFailed));
        }
        if let Some(reason) = state.reason() {
            bail!("TrustTunnel — {reason}.");
        }
        bail!("TrustTunnel exited unexpectedly ({status}).")
    }

    #[cfg(test)]
    fn wait_connected(
        &mut self,
        stop: &AtomicBool,
        protection: Option<&mut Protection>,
    ) -> Result<()> {
        self.wait_for_endpoint(stop, protection, Instant::now(), false)
    }

    fn wait_for_endpoint(
        &mut self,
        stop: &AtomicBool,
        mut protection: Option<&mut Protection>,
        start: Instant,
        retry_transport: bool,
    ) -> Result<()> {
        // The official client starts vpn_connect asynchronously.
        // vpn_listen can open the port before VPN_SS_CONNECTED.
        while !stop.load(Ordering::Relaxed) {
            self.ensure_running()?;
            if let Some(guard) = protection.as_deref_mut() {
                guard
                    .verify()
                    .context("Cannot verify system tunnel protection.")?;
            }
            if start.elapsed() >= STARTUP {
                return Err(anyhow::anyhow!(GatewayTimeout));
            }
            {
                let state = self.diagnostic()?;
                if state.connected {
                    break;
                }
                if retry_transport && state.can_retry() {
                    return Err(anyhow::anyhow!(ProbeFailed));
                }
            }
            thread::sleep(POLL);
        }
        check_stop(stop)?;
        self.ensure_running()
    }

    fn confirm_connection(
        &mut self,
        prepared: &Prepared,
        stop: &AtomicBool,
        mut protection: Option<&mut Protection>,
        probe: &mut impl FnMut(u16) -> Result<()>,
        notify: &mut impl FnMut(Event<'_>),
    ) -> Result<Connection> {
        let mode = prepared.mode;
        let start = Instant::now();
        loop {
            check_stop(stop)?;
            let connection = self.diagnostic()?.connection();
            if let Some(link) = connection {
                // In QUIC mode the stock engine can select TCP internally.
                // A generic readiness message alone cannot prove HTTP/3.
                if let Some(transport) = link.transport {
                    ensure!(
                        prepared.protocol == ProtocolChoice::Auto
                            || prepared.protocol.first() == transport,
                        "TrustTunnel selected {} instead of {}. Stopping the tunnel.",
                        transport.name(),
                        prepared.protocol.name()
                    );
                } else {
                    ensure!(
                        prepared.protocol != ProtocolChoice::Http3,
                        "TrustTunnel did not confirm http3. Stopping the tunnel."
                    );
                }
                if let Mode::Socks(port) | Mode::Check(port) = mode {
                    notify(Event::Verifying(port));
                    check_stop(stop)?;
                    let result = probe(port);
                    check_stop(stop)?;
                    result.context(ProxyCheckFailed)?;
                } else if let Some(guard) = protection.as_deref_mut() {
                    guard.link(true, stop)?;
                }
                check_stop(stop)?;
                self.ensure_running()?;
                if self.diagnostic()?.connection() == connection {
                    if let Some(transport) = link.transport {
                        notify(Event::Transport(transport));
                    }
                    return Ok(link);
                }
            }
            ensure!(
                mode == Mode::Tun,
                "TrustTunnel lost the connection during verification."
            );
            // Installing the TUN routes can itself trigger an engine recovery.
            // Close the stale interface exception before waiting for a new link.
            if let Some(guard) = protection.as_deref_mut() {
                guard.link(false, stop)?;
            }
            notify(Event::Recovering);
            self.wait_for_endpoint(stop, protection.as_deref_mut(), start, false)?;
        }
    }

    fn supervise(
        &mut self,
        prepared: &Prepared,
        stop: &AtomicBool,
        mut protection: Option<&mut Protection>,
        mut probe: impl FnMut(u16) -> Result<()>,
        mut notify: impl FnMut(Event<'_>),
    ) -> Result<()> {
        let mode = prepared.mode;
        let mut confirmed = Some(self.confirm_connection(
            prepared,
            stop,
            protection.as_deref_mut(),
            &mut probe,
            &mut notify,
        )?);
        if matches!(mode, Mode::Check(_)) {
            return Ok(());
        }
        notify(Event::Connected(mode));
        let mut warned = false;
        while !stop.load(Ordering::Relaxed)
            && !prepared
                .handoff
                .as_ref()
                .is_some_and(|request| request.load(Ordering::Acquire))
        {
            self.ensure_running()?;
            if let Some(guard) = protection.as_deref_mut() {
                guard.verify()?;
            }
            let (current, dns_issue) = {
                let state = self.diagnostic()?;
                (state.connection(), state.dns_issue)
            };
            if current != confirmed {
                if confirmed.take().is_some() {
                    if let Some(guard) = protection.as_deref_mut() {
                        guard.link(false, stop)?;
                    }
                    notify(Event::Recovering);
                }
                if current.is_some() {
                    confirmed = Some(self.confirm_connection(
                        prepared,
                        stop,
                        protection.as_deref_mut(),
                        &mut probe,
                        &mut notify,
                    )?);
                    notify(Event::Connected(mode));
                }
            }
            if mode == Mode::Tun && dns_issue && confirmed.is_some() && !warned {
                notify(Event::DnsWarning);
                warned = true;
            }
            thread::sleep(POLL);
        }
        Ok(())
    }

    // Called exactly once after reaping the child, including an early exit.
    fn finish(&mut self, status: ExitStatus, sent_term: bool) -> Result<()> {
        self.closed = true;
        self.join_readers(true)
            .with_context(|| format!("TrustTunnel exited unexpectedly ({status})."))?;
        if status.success()
            || (sent_term && status.signal().and_then(Signal::from_raw) == Some(Signal::Term))
        {
            return Ok(());
        }
        let state = self.diagnostic()?;
        // A failed initial connect can return 1 before we request shutdown.
        // Never interpret a failed SIGTERM handler as an ordinary probe failure.
        if !sent_term && status.code() == Some(1) && state.can_retry() {
            return Ok(());
        }
        let error = anyhow::anyhow!("TrustTunnel exited unexpectedly ({status}).");
        match state.reason() {
            Some(reason) => Err(error.context(format!("TrustTunnel — {reason}."))),
            None => Err(error),
        }
    }

    fn shutdown(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        if let Some(status) = self.child.try_wait()? {
            return self.finish(status, false);
        }
        // SIGTERM lets the client restore routes and DNS in TUN mode.
        let signal = match kill_process(Pid::from_child(&self.child), Signal::Term) {
            Ok(()) => Ok(true),
            Err(rustix::io::Errno::SRCH) => Ok(false),
            Err(error) => Err(error).context("Cannot send SIGTERM to TrustTunnel."),
        };
        // A failed wait or forced stop must not hide an earlier signal error.
        let stopped = self.wait_for_exit(matches!(signal, Ok(true)));
        with_cleanup(signal.map(drop), stopped)
    }

    fn wait_for_exit(&mut self, sent_term: bool) -> Result<()> {
        let limit = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(status) = self
                .child
                .try_wait()
                .context("Cannot check TrustTunnel exit.")?
            {
                return self.finish(status, sent_term);
            }
            if Instant::now() >= limit {
                self.child.kill().context("Cannot stop TrustTunnel.")?;
                self.child.wait().context("Cannot reap TrustTunnel.")?;
                self.closed = true;
                return with_cleanup(
                    Err(anyhow::anyhow!(
                        "TrustTunnel was forcibly stopped. Check routing and DNS if you used TUN mode."
                    )),
                    self.join_readers(true),
                );
            }
            thread::sleep(POLL);
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            crate::warn(format_args!("TrustTunnel cleanup failed. {error:#}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{offline_backend, test_access};

    fn launch(script: &str) -> Running {
        let file = memory_file(
            &test_access(),
            Mode::Socks(19876),
            false,
            &[],
            Protocol::Http2,
        )
        .unwrap();
        launch_with(script, file)
    }

    fn launch_with(script: &str, file: File) -> Running {
        let mut command = Command::new("sh");
        command.args(["-c", script, "stub"]);
        Running::start(command, file, Protocol::Http2).unwrap()
    }

    fn for_test(mode: Mode) -> Prepared {
        Prepared {
            client: "stub".into(),
            mode,
            ipv4_only: false,
            protocol: ProtocolChoice::Http2,
            port_guard: None,
            killswitch: KillSwitch::default(),
            dns: DnsSettings::default(),
            preserve: Arc::default(),
            handoff: None,
        }
    }

    #[test]
    fn only_unprivileged_lookup_uses_the_callers_search_path() {
        use crate::device::tests::StateDir;
        let state = StateDir::new();
        let path = state.base().join(CLIENT);
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let found = unbundled_client(false, |key| (key == "PATH").then(|| state.base().into()));
        assert_eq!(found.unwrap(), path);
        let system = unbundled_client(true, |key| panic!("root consulted {key}"));
        if let Ok(client) = system {
            assert_eq!(client, Path::new("/opt/trusttunnel_client").join(CLIENT));
        }
        assert_eq!(
            find_client(Some(&path)).unwrap(),
            path.canonicalize().unwrap()
        );
    }

    #[test]
    fn connect_rejects_malformed_filters_before_login() {
        let invalid = crate::Selection {
            city: Some("   ".into()),
            ..crate::Selection::default()
        };
        let error = offline_backend()
            .connect_with_device(
                crate::Account::parse("0123456789012345").unwrap(),
                &invalid,
                for_test(Mode::Check(0)),
                || panic!("unexpected device lookup"),
                &AtomicBool::new(false),
                |_| panic!("unexpected tunnel event"),
            )
            .unwrap_err();
        assert_eq!(error.to_string(), "Invalid city name.");
    }

    const READY: &str = include_str!("../tests/fixtures/ready.sh");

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
        let mut prepared = for_test(Mode::Check(19876));
        let mut child = prepared
            .open(
                test_access(),
                &stop,
                None,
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
                |_, mut file, _| {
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
                &prepared,
                &stop,
                None,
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
        let mut prepared = for_test(mode);
        let mut child = prepared
            .open(
                test_access(),
                &stop,
                None,
                |event| match event {
                    Event::Connecting(s) => order.push(s.domain.clone()),
                    Event::Retrying(_) => order.push("retry".into()),
                    _ => panic!("Unexpected event while connecting"),
                },
                |_, file, _| {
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
                &prepared,
                &stop,
                None,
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
    fn auto_tries_tcp_on_the_same_gateway_before_changing_servers() -> Result<()> {
        for mode in [Mode::Tun, Mode::Socks(19876), Mode::Check(19876)] {
            let mut prepared = for_test(mode);
            prepared.protocol = ProtocolChoice::Auto;
            let mut attempts = Vec::new();
            let mut changes = Vec::new();
            let error = prepared
                .open(
                    test_access(),
                    &AtomicBool::new(false),
                    None,
                    |event| {
                        if let Event::Trying(protocol) = event {
                            changes.push(protocol);
                        }
                    },
                    |_, mut file, protocol| {
                        let mut text = String::new();
                        file.read_to_string(&mut text)?;
                        let doc = text.parse::<toml::Table>()?;
                        let endpoint = &doc["endpoint"];
                        assert_eq!(
                            endpoint["upstream_protocol"].as_str(),
                            Some(protocol.name())
                        );
                        assert_eq!(endpoint["skip_verification"].as_bool(), Some(false));
                        attempts
                            .push((endpoint["hostname"].as_str().unwrap().to_owned(), protocol));
                        std::io::Seek::rewind(&mut file)?;
                        Ok(launch_with(FAILED_PING, file))
                    },
                    |_| "closed",
                )
                .err()
                .unwrap();
            assert!(error.to_string().contains("probe"));
            let mut expected = vec![
                ("paris.test".to_owned(), Protocol::Http3),
                ("paris.test".to_owned(), Protocol::Http2),
            ];
            if mode != Mode::Tun {
                expected.extend([
                    ("lyon.test".to_owned(), Protocol::Http3),
                    ("lyon.test".to_owned(), Protocol::Http2),
                ]);
            }
            assert_eq!(attempts, expected);
            assert_eq!(
                changes,
                expected.iter().skip(1).map(|a| a.1).collect::<Vec<_>>()
            );
        }
        Ok(())
    }

    #[test]
    fn auto_stops_on_rejection_or_cancellation_before_tcp() {
        for code in [5, 7, 8, 11] {
            let mut prepared = for_test(Mode::Tun);
            prepared.protocol = ProtocolChoice::Auto;
            let result = prepared.open(
                test_access(),
                &AtomicBool::new(false),
                None,
                |_| {},
                |_, file, protocol| {
                    assert_eq!(protocol, Protocol::Http3);
                    Ok(launch_with(
                        &format!("echo 'Error: {code}'; {FAILED_PING}"),
                        file,
                    ))
                },
                |_| panic!("unexpected TCP diagnostic"),
            );
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains(&format!("code {code}"))
            );
        }
        let stop = AtomicBool::new(false);
        let mut prepared = for_test(Mode::Tun);
        prepared.protocol = ProtocolChoice::Auto;
        let result = prepared.open(
            test_access(),
            &stop,
            None,
            |event| {
                if matches!(event, Event::Trying(Protocol::Http2)) {
                    stop.store(true, Ordering::Release);
                }
            },
            |_, file, protocol| {
                assert_eq!(protocol, Protocol::Http3);
                Ok(launch_with(FAILED_PING, file))
            },
            |_| panic!("unexpected TCP diagnostic"),
        );
        assert!(result.err().unwrap().is::<crate::StopRequested>());
    }

    #[test]
    fn a_forced_quic_session_rejects_the_official_engines_tcp_selection() {
        let mut prepared = for_test(Mode::Check(19876));
        prepared.protocol = ProtocolChoice::Http3;
        let mut child = launch(&format!(
            "echo 'Selected endpoint: tcp://test.invalid' >&2\n{READY}"
        ));
        let stop = AtomicBool::new(false);
        child.wait_connected(&stop, None).unwrap();
        let error = child
            .supervise(
                &prepared,
                &stop,
                None,
                |_| panic!("unexpected proxy check"),
                |_| {},
            )
            .unwrap_err();
        assert!(error.to_string().contains("http2 instead of http3"));
        child.shutdown().unwrap();
    }

    #[test]
    fn forced_quic_requires_evidence_on_every_connection() -> Result<()> {
        let mut prepared = for_test(Mode::Tun);
        prepared.protocol = ProtocolChoice::Http3;
        let mut child = launch(READY);
        let stop = AtomicBool::new(false);
        child.wait_connected(&stop, None)?;
        let error = child
            .supervise(&prepared, &stop, None, |_| panic!(), |_| panic!())
            .unwrap_err();
        assert!(error.to_string().contains("did not confirm http3"));

        let state = Arc::clone(&child.diagnostic);
        state
            .lock()
            .unwrap()
            .observe("Selected endpoint: udp://gateway.test");
        let mut connected = 0;
        let error = child
            .supervise(
                &prepared,
                &stop,
                None,
                |_| panic!(),
                |event| {
                    if matches!(event, Event::Connected(_)) {
                        connected += 1;
                        let mut state = state.lock().unwrap();
                        state.observe("Error: 10");
                        state.observe("Successfully connected to endpoint");
                    }
                },
            )
            .unwrap_err();
        assert!(error.to_string().contains("did not confirm http3"));
        assert_eq!(connected, 1);
        child.shutdown()
    }

    #[test]
    fn a_changed_transport_invalidates_an_in_flight_proxy_probe() -> Result<()> {
        let mut child = launch(READY);
        let stop = AtomicBool::new(false);
        child.wait_connected(&stop, None)?;
        let state = Arc::clone(&child.diagnostic);
        let error = child
            .supervise(
                &for_test(Mode::Check(19876)),
                &stop,
                None,
                |_| {
                    state
                        .lock()
                        .unwrap()
                        .observe("Selected endpoint: udp://gateway.test");
                    Ok(())
                },
                |event| assert!(matches!(event, Event::Verifying(_))),
            )
            .unwrap_err();
        assert!(error.to_string().contains("during verification"));
        child.shutdown()
    }

    #[test]
    fn quic_retries_keep_http3_and_skip_tcp_diagnostics() {
        let mut prepared = for_test(Mode::Check(19876));
        prepared.protocol = ProtocolChoice::Http3;
        let mut attempts = 0;
        let error = prepared
            .open(
                test_access(),
                &AtomicBool::new(false),
                None,
                |_| {},
                |_, mut file, _| {
                    let mut text = String::new();
                    file.read_to_string(&mut text)?;
                    let doc = text.parse::<toml::Table>()?;
                    assert_eq!(doc["endpoint"]["upstream_protocol"].as_str(), Some("http3"));
                    std::io::Seek::rewind(&mut file)?;
                    attempts += 1;
                    Ok(launch_with(FAILED_PING, file))
                },
                |_| panic!("unexpected TCP probe"),
            )
            .err()
            .unwrap();
        assert!(error.to_string().contains("probe"));
        assert_eq!(attempts, 2);
    }

    #[test]
    fn ipv4_only_limits_both_attempts_and_tcp_checks() {
        let mut prepared = for_test(Mode::Check(19876));
        prepared.ipv4_only = true;
        let mut checks = vec![];
        let error = prepared
            .open(
                test_access(),
                &AtomicBool::new(false),
                None,
                |_| {},
                |_, file, _| Ok(launch_with(FAILED_PING, file)),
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
                    test_access(),
                    &AtomicBool::new(false),
                    None,
                    |event| assert!(matches!(event, Event::Connecting(_))),
                    |_, file, _| {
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
                test_access(),
                &stop,
                None,
                |event| {
                    if matches!(event, Event::Gateway { .. }) {
                        stop.store(true, Ordering::Relaxed);
                    }
                },
                |_, file, _| Ok(launch_with(FAILED_PING, file)),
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
        // Cargo runs this test from target/<profile>/deps, one level below the CLI.
        let path = env::var_os("TRUSTTUNNEL_TEST_CLIENT")
            .map(PathBuf::from)
            .or_else(|| {
                let bundled = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../target/libexec/dexgram-vpn")
                    .join(CLIENT);
                bundled.is_file().then_some(bundled)
            });
        let client = find_client(path.as_deref()).unwrap();
        for protocol in [Protocol::Http2, Protocol::Http3] {
            for (mode, dns) in [
                (Mode::Check(19876), vec![]),
                (Mode::Tun, vec![]),
                (Mode::Tun, vec!["tls://dns.example".into()]),
            ] {
                let file = memory_file(&test_access(), mode, false, &dns, protocol).unwrap();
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
    }

    #[test]
    fn check_uses_the_expected_proxy_and_stops_the_process() {
        let mut child = launch(READY);
        child.wait_connected(&AtomicBool::new(false), None).unwrap();
        let mut called = false;
        let verifying = AtomicBool::new(false);
        child
            .supervise(
                &for_test(Mode::Check(19876)),
                &AtomicBool::new(false),
                None,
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
    fn a_supervision_failure_is_published_without_requesting_a_disconnect() -> Result<()> {
        let mut prepared = for_test(Mode::Socks(19876));
        // A parallel fork can retain a writable descriptor until exec and
        // make a freshly written executable fail with ETXTBSY.
        prepared.client = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ready.sh");
        let stop = AtomicBool::new(false);
        let mut events = Vec::new();
        let result = prepared.run(
            test_access(),
            &stop,
            |_| bail!("probe failed"),
            |event| match event {
                Event::Connecting(_) => events.push("connecting"),
                Event::Verifying(19876) => events.push("verifying"),
                Event::Failed => events.push("failed"),
                _ => events.push("unexpected"),
            },
            None,
        );
        assert!(
            result
                .as_ref()
                .is_err_and(anyhow::Error::is::<ProxyCheckFailed>),
            "{result:?}"
        );
        assert_eq!(events, ["connecting", "verifying", "failed"]);
        assert!(!stop.load(Ordering::Acquire));
        Ok(())
    }

    #[test]
    fn connected_message_is_insufficient_when_proxy_fails() {
        let mut child = launch(READY);
        child.wait_connected(&AtomicBool::new(false), None).unwrap();
        let error = child
            .supervise(
                &for_test(Mode::Check(19876)),
                &AtomicBool::new(false),
                None,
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
    fn a_log_record_must_be_complete_and_fit_with_its_newline() {
        let marker = b"Successfully connected to endpoint";
        for (length, newline, expected) in [
            (marker.len(), false, false),
            (MAX_LOG_LINE as usize - 1, true, true),
            (MAX_LOG_LINE as usize, true, false),
        ] {
            let mut line = vec![b' '; length - marker.len()];
            line.extend_from_slice(marker);
            if newline {
                line.push(b'\n');
            }
            let state = Arc::new(Mutex::new(Diagnostic::default()));
            watch(std::io::Cursor::new(line), Arc::clone(&state))
                .unwrap()
                .join()
                .unwrap()
                .unwrap();
            assert_eq!(state.lock().unwrap().connected, expected);
        }
    }

    #[test]
    fn a_fragment_of_a_long_log_line_cannot_confirm_a_connection() {
        let mut log = vec![b'x'; 16 * 1024];
        log.extend_from_slice(
            b"Successfully connected to endpoint\nSystem DNS servers are not set\n",
        );
        let state = Arc::new(Mutex::new(Diagnostic::default()));
        watch(std::io::Cursor::new(log), Arc::clone(&state))
            .unwrap()
            .join()
            .unwrap()
            .unwrap();
        let state = state.lock().unwrap();
        assert!(!state.connected);
        assert!(state.dns_issue);
    }

    #[test]
    fn an_inherited_log_writer_cannot_block_cleanup_after_engine_exit() {
        use std::os::fd::OwnedFd;
        use std::process::ChildStderr;

        // Hold one copy of the engine's stderr without leaving a child behind.
        let (reader, writer) = std::io::pipe().unwrap();
        let mut child = Command::new("sh")
            .args(["-c", "exit 11"])
            .stdout(Stdio::piped())
            .stderr(writer.try_clone().unwrap())
            .spawn()
            .unwrap();
        child.stderr = Some(ChildStderr::from(OwnedFd::from(reader)));
        let mut engine = Running::attach(child, Protocol::Http2).unwrap();
        engine.child.wait().unwrap();

        let (send, receive) = std::sync::mpsc::channel();
        let result = thread::scope(|scope| {
            scope.spawn(|| send.send(engine.ensure_running()).unwrap());
            let result = receive.recv_timeout(Duration::from_secs(3));
            drop(writer);
            result
        });
        let error = result.expect("waited for an unrelated writer").unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("exited unexpectedly"));
        assert!(message.contains("open after"));
        assert!(engine.readers.is_empty());
        engine.shutdown().unwrap();
    }

    #[test]
    fn a_failed_reader_prevents_retries_based_on_incomplete_diagnostics() {
        let mut attempts = 0;
        let result = for_test(Mode::Check(19876)).open(
            test_access(),
            &AtomicBool::new(false),
            None,
            |_| {},
            |_, file, _| {
                attempts += 1;
                let mut child = launch_with(FAILED_PING, file);
                child.child.wait()?;
                child
                    .readers
                    .push(watch(File::open(".")?, Arc::clone(&child.diagnostic))?);
                Ok(child)
            },
            |_| panic!("Incomplete diagnostics must not trigger a TCP check"),
        );
        assert!(result.err().unwrap().is::<ReaderFailed>());
        assert_eq!(attempts, 1);
    }

    #[test]
    fn a_reader_failure_is_reported_when_the_engine_exits() {
        let mut child = launch("exit 0");
        let directory = File::open(".").unwrap();
        child
            .readers
            .push(watch(directory, Arc::clone(&child.diagnostic)).unwrap());
        child.child.wait().unwrap();
        let error = child.ensure_running().unwrap_err();
        assert!(format!("{error:#}").contains("read TrustTunnel output"));
        assert!(format!("{error:#}").contains("exited unexpectedly"));
        assert!(child.readers.is_empty());
    }

    #[test]
    fn only_a_clean_initial_probe_failure_can_trigger_another_attempt() {
        for exit in ["exit 23", "kill -KILL $$", "kill -TERM $$"] {
            let mut prepared = for_test(Mode::Tun);
            prepared.protocol = ProtocolChoice::Auto;
            let mut attempts = 0;
            let result = prepared.open(
                test_access(),
                &AtomicBool::new(false),
                None,
                |_| {},
                |_, file, _| {
                    attempts += 1;
                    let mut child = launch_with(&format!("echo 'Error: 6'; {exit}"), file);
                    child.child.wait()?;
                    Ok(child)
                },
                |_| panic!("unexpected TCP diagnostic"),
            );
            let error = result.err().unwrap();
            let message = format!("{error:#}");
            assert!(message.contains("exited unexpectedly"), "{message}");
            assert!(message.contains("probe"), "{message}");
            assert_eq!(attempts, 1);
        }
    }

    #[test]
    fn a_failed_sigterm_handler_is_reported_once_and_blocks_retries() -> Result<()> {
        let mut prepared = for_test(Mode::Tun);
        prepared.protocol = ProtocolChoice::Auto;
        let mut attempts = 0;
        let result = prepared.open(
            test_access(),
            &AtomicBool::new(false),
            None,
            |_| {},
            |_, file, _| {
                attempts += 1;
                Ok(launch_with(
                    "trap 'exit 1' TERM; echo 'Error: 6'; while :; do sleep 0.1; done",
                    file,
                ))
            },
            |_| panic!("unexpected TCP diagnostic"),
        );
        let message = format!("{:#}", result.err().unwrap());
        assert!(message.contains("exit status: 1"), "{message}");
        assert_eq!(attempts, 1);

        let mut child = launch(
            "trap 'exit 42' TERM; echo 'Successfully connected to endpoint'; while :; do sleep 0.1; done",
        );
        child.wait_connected(&AtomicBool::new(false), None)?;
        assert!(child.shutdown().unwrap_err().to_string().contains("42"));
        child.shutdown()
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
            let error = child
                .wait_connected(&AtomicBool::new(false), None)
                .unwrap_err();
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
        let example = include_str!("../../../examples/config.toml.example")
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
                None,
                |event| assert!(matches!(event, Event::Connecting(_))),
                |_, mut file, _| {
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
                &prepared,
                &stop,
                None,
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
    fn a_proxy_probe_is_valid_only_for_the_connection_it_started_on() {
        for mode in [Mode::Check(19876), Mode::Socks(19876)] {
            for reconnect in [false, true] {
                let mut child = launch(READY);
                let stop = AtomicBool::new(false);
                child.wait_connected(&stop, None).unwrap();
                let state = Arc::clone(&child.diagnostic);
                let mut published = false;
                let result = child.supervise(
                    &for_test(mode),
                    &stop,
                    None,
                    |_| {
                        let mut state = state.lock().unwrap();
                        state.observe("Waiting recovery: network change");
                        if reconnect {
                            state.observe("Successfully connected to endpoint");
                        }
                        Ok(())
                    },
                    |event| {
                        if matches!(event, Event::Connected(_) | Event::Checked) {
                            published = true;
                            stop.store(true, Ordering::Relaxed);
                        }
                    },
                );
                child.shutdown().unwrap();
                assert!(result.is_err() && !published);
            }
        }
    }

    #[test]
    fn socks_rechecks_traffic_before_reporting_recovery() {
        for allow in [true, false] {
            let mut child = launch("echo 'Successfully connected to endpoint' >&2; exec sleep 4");
            let stop = AtomicBool::new(false);
            child.wait_connected(&stop, None).unwrap();
            let state = Arc::clone(&child.diagnostic);
            let mut probes = 0;
            let mut events = Vec::new();
            let result = child.supervise(
                &for_test(Mode::Socks(19876)),
                &stop,
                None,
                |port| {
                    assert_eq!(port, 19876);
                    probes += 1;
                    ensure!(probes == 1 || allow, "new proxy unavailable");
                    Ok(())
                },
                |event| match event {
                    Event::Verifying(19876) => events.push("verifying"),
                    Event::Connected(Mode::Socks(19876)) => {
                        if events.len() == 1 {
                            let mut state = state.lock().unwrap();
                            state.observe("System DNS servers are not set");
                            state.observe("Waiting recovery: connection lost");
                        } else {
                            stop.store(true, Ordering::Relaxed);
                        }
                        events.push("connected");
                    }
                    Event::Recovering => {
                        events.push("recovering");
                        state
                            .lock()
                            .unwrap()
                            .observe("Successfully connected to endpoint");
                    }
                    _ => panic!("unexpected SOCKS event"),
                },
            );
            child.shutdown().unwrap();
            assert_eq!(probes, 2);
            let mut expected = vec!["verifying", "connected", "recovering", "verifying"];
            if allow {
                result.unwrap();
                expected.push("connected");
            } else {
                assert!(format!("{:#}", result.unwrap_err()).contains("new proxy unavailable"));
            }
            assert_eq!(events, expected);
        }
    }

    #[test]
    fn tun_can_recover_between_the_first_engine_event_and_interface_confirmation() {
        let mut child = launch(READY);
        let stop = AtomicBool::new(false);
        child.wait_connected(&stop, None).unwrap();
        let state = Arc::clone(&child.diagnostic);
        state
            .lock()
            .unwrap()
            .observe("Waiting recovery: network change");
        let mut events = Vec::new();
        child
            .supervise(
                &for_test(Mode::Tun),
                &stop,
                None,
                |_| panic!("unexpected proxy check"),
                |event| match event {
                    Event::Recovering => {
                        events.push("recovering");
                        state
                            .lock()
                            .unwrap()
                            .observe("Successfully connected to endpoint");
                    }
                    Event::Connected(Mode::Tun) => {
                        events.push("connected");
                        stop.store(true, Ordering::Relaxed);
                    }
                    _ => panic!("unexpected TUN event"),
                },
            )
            .unwrap();
        child.shutdown().unwrap();
        assert_eq!(events, ["recovering", "connected"]);
    }

    #[test]
    fn tun_reports_dns_issues_and_recovers_without_a_second_probe() {
        let mut child = launch(
            "echo 'System DNS servers are not set' >&2; echo 'Successfully connected to endpoint' >&2; exec sleep 4",
        );
        let stop = AtomicBool::new(false);
        child.wait_connected(&stop, None).unwrap();
        let state = Arc::clone(&child.diagnostic);
        let mut events = Vec::new();
        child
            .supervise(
                &for_test(Mode::Tun),
                &stop,
                None,
                |_| panic!("unexpected proxy check"),
                |event| match event {
                    Event::Connected(Mode::Tun) => {
                        if !events.is_empty() {
                            stop.store(true, Ordering::Relaxed);
                        }
                        events.push("connected");
                    }
                    Event::DnsWarning => {
                        events.push("dns");
                        state
                            .lock()
                            .unwrap()
                            .observe("Waiting recovery: network change");
                    }
                    Event::Recovering => {
                        events.push("recovering");
                        state
                            .lock()
                            .unwrap()
                            .observe("Successfully connected to endpoint");
                    }
                    _ => panic!("unexpected TUN event"),
                },
            )
            .unwrap();
        child.shutdown().unwrap();
        assert_eq!(events, ["connected", "dns", "recovering", "connected"]);
    }

    #[test]
    fn a_handoff_ends_supervision_without_a_user_stop() -> Result<()> {
        let mut prepared = for_test(Mode::Tun);
        let handoff = prepared.handoff_request();
        let stop = AtomicBool::new(false);
        let mut child = launch("echo 'Successfully connected to endpoint' >&2; exec sleep 4");
        child.wait_connected(&stop, None)?;
        child.supervise(
            &prepared,
            &stop,
            None,
            |_| bail!("Unexpected proxy probe in TUN mode."),
            |event| {
                assert!(matches!(event, Event::Connected(Mode::Tun)));
                handoff.store(true, Ordering::Release);
            },
        )?;
        assert!(handoff.load(Ordering::Acquire));
        assert!(!stop.load(Ordering::Acquire));
        child.shutdown()?;
        assert!(child.child.try_wait()?.is_some());
        Ok(())
    }

    #[test]
    fn connect_ends_on_stop_signal() {
        let mut child = launch(READY);
        child.wait_connected(&AtomicBool::new(false), None).unwrap();
        let stop = AtomicBool::new(false);
        child
            .supervise(
                &for_test(Mode::Socks(19876)),
                &stop,
                None,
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
