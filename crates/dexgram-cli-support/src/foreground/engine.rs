//! Bounded protocol for the DexGram build of TrustTunnelClient.
//! Configuration is sent once. Keeping stdin open ties the engine to its owner.
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use zeroize::Zeroizing;

use super::engine_io::{self, Input, Output};
use crate::with_cleanup;

const MAX_EVENT_BYTES: usize = 64;
const MAX_PENDING_EVENTS: usize = 32;
const IO_POLL: Duration = Duration::from_millis(25);
pub(super) const NO_GATEWAY: u8 = 6;
const MAX_CONFIG: usize = 4 * 1024 * 1024;
const HANDSHAKE: Duration = Duration::from_secs(5);
const PROTOCOL_ERROR: &str =
    "Invalid TrustTunnel response. Use the engine bundled with DexGram VPN.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Protocol {
    Socks,
    Tun,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct TunInterface {
    pub source: Ipv4Addr,
    pub name: String,
}

impl TunInterface {
    fn parse(payload: &[u8]) -> Result<Self> {
        let (source, name) = std::str::from_utf8(payload)
            .ok()
            .and_then(|text| text.split_once(' '))
            .context(PROTOCOL_ERROR)?;
        // Only accept the address assigned by the pinned TrustTunnel build.
        // An arbitrary local source would let a direct probe appear successful.
        let source: Ipv4Addr = source.parse().ok().context(PROTOCOL_ERROR)?;
        let utun = name.strip_prefix("utun").is_some_and(|suffix| {
            suffix
                .parse::<u32>()
                .is_ok_and(|index| index.to_string() == suffix)
        });
        ensure!(
            source == Ipv4Addr::new(172, 16, 219, 2) && (name == "WINTUN" || utun),
            "{PROTOCOL_ERROR}"
        );
        Ok(Self {
            source,
            name: name.into(),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Event {
    Ready(Protocol),
    Accepted,
    Waiting,
    Connected,
    Interface(TunInterface),
    Stopped(u8),
}

pub(super) fn stopped(code: u8) -> anyhow::Error {
    let reason = match code {
        2 => "configuration rejected",
        3 => "local address already in use",
        5 => "VPN authentication failed",
        NO_GATEWAY => "no reachable gateway",
        7 => "server certificate rejected",
        8 => "server certificate not yet valid, check the system clock",
        10 => "initial connection failed",
        11 => "fatal gateway connection error",
        _ => "connection interrupted",
    };
    anyhow::anyhow!("TrustTunnel — {reason} (code {code}).")
}

fn parse(line: &[u8]) -> Result<Event> {
    let line = line.strip_suffix(b"\n").context(PROTOCOL_ERROR)?;
    match line.strip_suffix(b"\r").unwrap_or(line) {
        b"DGTT/2" => Ok(Event::Ready(Protocol::Socks)),
        b"DGTT/2 TUN" => Ok(Event::Ready(Protocol::Tun)),
        b"ADMIN" if cfg!(target_os = "macos") => {
            bail!("Run sudo -v in this terminal before starting utun.")
        }
        b"ADMIN" => {
            bail!("Wintun requires an elevated PowerShell. Run PowerShell as administrator.")
        }
        b"BUSY" => {
            bail!("The DexGram system tunnel is busy. Check existing sessions and adapters.")
        }
        b"DRIVER" => bail!("Cannot load wintun.dll. Restore the complete Windows x64 bundle."),
        b"UNSUPPORTED" => {
            bail!("The bundled engine does not support a system tunnel on this platform.")
        }
        b"TUN_FAILED" => bail!(
            "TrustTunnel could not start the system tunnel. Check for conflicting VPNs or routes."
        ),
        b"DNS_FAILED" => bail!("TrustTunnel could not set up system DNS. Stopping the tunnel."),
        [b'T', b'U', b'N', b' ', payload @ ..] => {
            TunInterface::parse(payload).map(Event::Interface)
        }
        b"ACCEPTED" => Ok(Event::Accepted),
        b"CONNECTED" => Ok(Event::Connected),
        b"WAIT" => Ok(Event::Waiting),
        [b'S', b'T', b'O', b'P', b' ', code @ ..]
            if !code.is_empty() && code.iter().all(u8::is_ascii_digit) =>
        {
            let code = std::str::from_utf8(code)?
                .parse()
                .map_err(|_| anyhow!(PROTOCOL_ERROR))?;
            Ok(Event::Stopped(code))
        }
        _ => bail!(PROTOCOL_ERROR),
    }
}

// Only a failure before the first CONNECTED may carry credentials to a
// second attempt. Decide whether to retry after draining the shutdown events.
pub(super) enum Attempt<T> {
    Finished,
    NoGateway(T),
    TimedOut(T),
}

fn final_result<T>(mut result: Result<Attempt<T>>, pending: Vec<Event>) -> Result<Attempt<T>> {
    for event in pending {
        let cause = match event {
            Event::Stopped(0) => continue,
            Event::Stopped(NO_GATEWAY) => match result {
                Ok(Attempt::NoGateway(value) | Attempt::TimedOut(value)) => {
                    result = Ok(Attempt::NoGateway(value));
                    continue;
                }
                _ => stopped(NO_GATEWAY),
            },
            Event::Stopped(code) => stopped(code),
            Event::Connected
                if matches!(result, Ok(Attempt::NoGateway(_) | Attempt::TimedOut(_))) =>
            {
                anyhow!("TrustTunnel connected during shutdown. Refusing to retry.")
            }
            Event::Ready(_) | Event::Accepted => anyhow!(PROTOCOL_ERROR),
            Event::Connected | Event::Waiting | Event::Interface(_) => continue,
        };
        result = Err(match result {
            Ok(_) => cause,
            Err(error) => error.context(cause),
        });
    }
    result
}

struct Events<R> {
    input: BufReader<R>,
    line: Vec<u8>,
}

impl<R: Read> Events<R> {
    fn new(input: R) -> Self {
        Self {
            input: BufReader::with_capacity(MAX_EVENT_BYTES * MAX_PENDING_EVENTS, input),
            line: Vec::with_capacity(MAX_EVENT_BYTES),
        }
    }

    // Retain a partial record across poll intervals, never across EOF.
    fn poll(&mut self) -> Result<Poll<Option<Event>>> {
        let remaining = u64::try_from(MAX_EVENT_BYTES - self.line.len())?;
        let read = self
            .input
            .by_ref()
            .take(remaining)
            .read_until(b'\n', &mut self.line);
        match read {
            Ok(0) if self.line.is_empty() => return Ok(Poll::Ready(None)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(Poll::Pending),
            Err(error) => return Err(error).context("Cannot read TrustTunnel status."),
            Ok(_) => {}
        }
        let event = parse(&self.line);
        self.line.clear();
        event.map(|event| Poll::Ready(Some(event)))
    }

    fn drain(&mut self, pending: &mut Vec<Event>) -> Result<bool> {
        loop {
            match self.poll()? {
                Poll::Pending => return Ok(false),
                Poll::Ready(None) => return Ok(true),
                Poll::Ready(Some(event)) => {
                    if pending.len() >= MAX_PENDING_EVENTS {
                        let overflow = "TrustTunnel status overflow during shutdown.";
                        if let Event::Stopped(code) = event
                            && code != 0
                        {
                            return Err(stopped(code).context(overflow));
                        }
                        bail!(overflow);
                    }
                    pending.push(event);
                }
            }
        }
    }
}

fn send_config(input: &mut Input, config: &str, deadline: Instant) -> Result<()> {
    ensure!(
        (1..=MAX_CONFIG).contains(&config.len()),
        "Invalid TrustTunnel configuration size."
    );
    let size = u32::try_from(config.len())?.to_be_bytes();
    for mut bytes in std::iter::once(size.as_slice()).chain(config.as_bytes().chunks(8192)) {
        while !bytes.is_empty() {
            ensure!(
                Instant::now() < deadline,
                "TrustTunnel configuration timed out."
            );
            match input.write(bytes) {
                Ok(0) => bail!("TrustTunnel closed the configuration pipe."),
                Ok(count) => bytes = bytes.get(count..).context(PROTOCOL_ERROR)?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    #[cfg(unix)]
                    engine_io::wait_writable(input, deadline)?;
                    #[cfg(windows)]
                    thread::sleep(IO_POLL.min(deadline.saturating_duration_since(Instant::now())));
                }
                Err(error) => {
                    return Err(error).context("Cannot send the TrustTunnel configuration.");
                }
            }
        }
    }
    Ok(())
}

pub(super) struct Engine {
    child: Child,
    protocol: Protocol,
    input: Option<Input>,
    events: Events<Output>,
    configured: bool,
    closed: bool,
}

impl Engine {
    pub(super) fn start(mut command: Command, protocol: Protocol) -> Result<Self> {
        let (input, output) = engine_io::attach(&mut command)
            .context("Cannot create the private TrustTunnel pipes.")?;
        let child = command
            .arg(match protocol {
                Protocol::Socks => "--dexgram-stdin",
                Protocol::Tun => "--dexgram-tun",
            })
            .stderr(Stdio::null())
            .spawn()
            .context("Cannot start the bundled TrustTunnel client.")?;
        // Command owns copies of the child's pipe ends until it is dropped.
        drop(command);
        let mut engine = Self {
            child,
            protocol,
            input: Some(input),
            events: Events::new(output),
            configured: false,
            closed: false,
        };
        if let Err(error) = engine.handshake() {
            return with_cleanup(Err(error), engine.close());
        }
        Ok(engine)
    }

    pub(super) fn run<T>(
        mut self,
        execute: impl FnOnce(&mut Self) -> Result<Attempt<T>>,
    ) -> Result<Attempt<T>> {
        let result = execute(&mut self);
        self.finish(result)
    }

    // Terminal failures can arrive during an HTTP request or after closing
    // stdin. Preserve both the last event and any independent cleanup error.
    fn finish<T>(&mut self, result: Result<Attempt<T>>) -> Result<Attempt<T>> {
        let mut pending = Vec::new();
        let cleanup = self.shutdown(&mut pending);
        with_cleanup(final_result(result, pending), cleanup)
    }

    fn close(&mut self) -> Result<()> {
        self.finish(Ok(Attempt::<()>::Finished)).map(drop)
    }

    fn handshake(&mut self) -> Result<()> {
        ensure!(
            self.next(HANDSHAKE)? == Some(Event::Ready(self.protocol)),
            "{PROTOCOL_ERROR}"
        );
        self.ensure_running()
    }

    pub(super) fn configure(&mut self, config: Zeroizing<String>) -> Result<()> {
        let input = self
            .input
            .as_mut()
            .context("Missing TrustTunnel input pipe.")?;
        let deadline = Instant::now() + HANDSHAKE;
        send_config(input, &config, deadline)?;
        drop(config);
        ensure!(
            self.next(deadline.saturating_duration_since(Instant::now()))? == Some(Event::Accepted),
            "TrustTunnel did not accept the configuration in time."
        );
        self.configured = true;
        Ok(())
    }

    pub(super) fn ensure_running(&mut self) -> Result<()> {
        ensure!(
            self.child.try_wait()?.is_none(),
            "TrustTunnel exited unexpectedly."
        );
        Ok(())
    }

    pub(super) fn next(&mut self, timeout: Duration) -> Result<Option<Event>> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.events.poll()? {
                Poll::Ready(Some(event)) => return Ok(Some(event)),
                Poll::Ready(None) => break,
                Poll::Pending => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Ok(None);
                    }
                    // Ordinary supervision already has its own poll interval.
                    thread::sleep(if self.configured {
                        remaining
                    } else {
                        remaining.min(IO_POLL)
                    });
                }
            }
        }
        if self.configured {
            bail!("TrustTunnel stopped reporting its state.");
        }
        #[cfg(target_os = "macos")]
        if self.protocol == Protocol::Tun {
            bail!(
                "Cannot start the utun engine. Run sudo -v in this terminal and use the complete DexGram bundle."
            );
        }
        bail!("TrustTunnel initialization failed. Use the engine bundled with DexGram VPN.")
    }

    fn shutdown(&mut self, pending: &mut Vec<Event>) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        drop(self.input.take());
        let deadline = Instant::now()
            + Duration::from_secs(match self.protocol {
                Protocol::Socks => 3,
                // Leave time for route and DNS restoration before forcing an exit.
                Protocol::Tun => 10,
            });
        let mut drained = Ok(false);
        let exit = loop {
            // Report pipe failures even if waiting for the child also fails.
            let status = match self.child.try_wait() {
                Ok(status) => status,
                Err(error) => break Err(error).context("Cannot check TrustTunnel exit."),
            };
            if let Some(status) = status {
                self.closed = true;
                break if self.configured && !status.success() {
                    Err(anyhow!("TrustTunnel exited with {status}."))
                } else {
                    Ok(())
                };
            }
            if matches!(drained, Ok(false)) {
                drained = self.events.drain(pending);
            }
            if Instant::now() >= deadline {
                break self.force_stop();
            }
            thread::sleep(IO_POLL);
        };
        if self.closed && matches!(drained, Ok(false)) {
            drained = self.events.drain(pending);
            if matches!(drained, Ok(false)) {
                // A concurrent fork may briefly retain the descriptor until exec.
                thread::sleep(IO_POLL.min(deadline.saturating_duration_since(Instant::now())));
                drained = self.events.drain(pending);
            }
        }
        let output = drained.and_then(|eof| {
            ensure!(
                !self.closed || eof,
                "TrustTunnel status pipe still open after exit."
            );
            Ok(())
        });
        with_cleanup(exit, output)
    }

    fn force_stop(&mut self) -> Result<()> {
        self.child.kill().context("Cannot stop TrustTunnel.")?;
        self.child.wait().context("Cannot reap TrustTunnel.")?;
        self.closed = true;
        bail!("TrustTunnel did not stop in time and was forcibly stopped.")
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if !self.closed
            && let Err(error) = self.close()
        {
            crate::diagnostic(format_args!("TrustTunnel cleanup failed. {error:#}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_control_messages_are_accepted() -> Result<()> {
        assert_eq!(parse(b"DGTT/2\r\n")?, Event::Ready(Protocol::Socks));
        assert_eq!(parse(b"DGTT/2 TUN\n")?, Event::Ready(Protocol::Tun));
        assert_eq!(parse(b"STOP 6\n")?, Event::Stopped(6));
        for line in [
            "",
            "CONNECTED",
            "DGTT/1\n",
            "DGTT/1 TUN\n",
            "DGTT/3\n",
            "CONNECTED secret\n",
            "STOP +6\n",
            "STOP 256\n",
            "TUN 127.0.0.1 utun1\n",
            "TUN 172.16.219.2 eth0\n",
            "TUN 172.16.219.2 utun\n",
            "TUN 172.16.219.2 utun00\n",
            "TUN 172.16.219.2 utun+1\n",
            "TUN 172.16.219.2 WINTUN private-value\n",
        ] {
            let error = parse(line.as_bytes()).unwrap_err();
            assert_eq!(error.to_string(), PROTOCOL_ERROR);
        }
        Ok(())
    }

    #[test]
    fn only_known_tunnel_sources_and_interfaces_are_accepted() -> Result<()> {
        for name in ["utun0", "utun16", "WINTUN"] {
            assert_eq!(
                parse(format!("TUN 172.16.219.2 {name}\r\n").as_bytes())?,
                Event::Interface(TunInterface {
                    source: Ipv4Addr::new(172, 16, 219, 2),
                    name: name.into()
                })
            );
        }
        for failure in [
            "ADMIN",
            "BUSY",
            "DRIVER",
            "UNSUPPORTED",
            "TUN_FAILED",
            "DNS_FAILED",
        ] {
            let error = parse(format!("{failure}\n").as_bytes()).unwrap_err();
            assert_ne!(error.to_string(), PROTOCOL_ERROR);
        }
        Ok(())
    }

    #[test]
    fn engine_output_is_bounded_and_never_appears_in_an_error() {
        let secret = "private-value".repeat(4096);
        let mut events = Events::new(secret.as_bytes());
        assert_eq!(events.poll().unwrap_err().to_string(), PROTOCOL_ERROR);
    }

    #[test]
    fn late_probe_failure_is_retryable_but_hard_failures_are_terminal() {
        let retry = final_result(Ok(Attempt::TimedOut(7)), vec![Event::Stopped(NO_GATEWAY)]);
        assert!(matches!(retry, Ok(Attempt::NoGateway(7))));
        for event in [
            Event::Stopped(5),
            Event::Stopped(7),
            Event::Connected,
            Event::Accepted,
        ] {
            let result = final_result(
                Ok(Attempt::TimedOut(7)),
                vec![Event::Stopped(NO_GATEWAY), event],
            );
            assert!(result.is_err());
        }
        assert!(final_result(Ok(Attempt::<()>::Finished), vec![Event::Stopped(6)]).is_err());
    }

    #[test]
    fn a_partial_frame_survives_would_block_but_never_eof() -> Result<()> {
        struct Fragments {
            next: std::vec::IntoIter<io::Result<&'static [u8]>>,
        }
        impl Read for Fragments {
            fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
                match self.next.next() {
                    Some(part) => part?.read(data),
                    None => Ok(0),
                }
            }
        }
        let mut events = Events::new(Fragments {
            next: vec![
                Ok(b"ST".as_slice()),
                Err(io::ErrorKind::WouldBlock.into()),
                Ok(b"OP 6\nCONNEC"),
            ]
            .into_iter(),
        });
        assert!(events.poll()?.is_pending());
        assert_eq!(events.poll()?, Poll::Ready(Some(Event::Stopped(6))));
        assert_eq!(events.poll().unwrap_err().to_string(), PROTOCOL_ERROR);
        Ok(())
    }

    #[test]
    fn inherited_handles_cannot_block_writes_or_cleanup() -> Result<()> {
        use std::sync::mpsc;
        // Hold both child handles in Command, even after the direct child
        // exits. Release them on timeout so a regression cannot hang the suite.
        let mut holder = Command::new("unused");
        let (mut input, output) = engine_io::attach(&mut holder)?;
        let mut child = Command::new(std::env::current_exe()?)
            .arg("--list")
            .stdout(Stdio::null())
            .spawn()?;
        assert!(child.wait()?.success());
        let (send, receive) = mpsc::sync_channel(1);
        let work = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(100);
            let write = send_config(&mut input, &"x".repeat(MAX_CONFIG), deadline);
            let mut engine = Engine {
                child,
                protocol: Protocol::Socks,
                input: Some(input),
                events: Events::new(output),
                configured: true,
                closed: false,
            };
            let cleanup = engine.close();
            send.send((write, cleanup)).unwrap();
        });
        let result = receive.recv_timeout(Duration::from_secs(3));
        drop(holder);
        work.join().unwrap();
        let (write, cleanup) = result?;
        assert!(write.unwrap_err().to_string().contains("timed out"));
        assert!(format!("{:#}", cleanup.unwrap_err()).contains("still open"));
        Ok(())
    }

    #[test]
    fn pending_events_are_bounded_and_an_overflow_is_fatal() -> Result<()> {
        let mut data = "WAIT\n".repeat(MAX_PENDING_EVENTS);
        let mut pending = Vec::new();
        assert!(Events::new(data.as_bytes()).drain(&mut pending)?);
        assert_eq!(pending.len(), MAX_PENDING_EVENTS);
        data.push_str("STOP 5\n");
        let error = Events::new(data.as_bytes())
            .drain(&mut Vec::new())
            .unwrap_err();
        assert!(error.to_string().contains("overflow"));
        assert!(format!("{error:#}").contains("authentication failed"));
        Ok(())
    }
}
