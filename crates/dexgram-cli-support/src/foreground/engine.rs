//! Bounded protocol for the DexGram build of TrustTunnelClient.
//! Configuration is sent once. Keeping stdin open ties the engine to its owner.
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use zeroize::Zeroizing;

use super::with_cleanup;

const MAX_CONFIG: usize = 4 * 1024 * 1024;
const HANDSHAKE: Duration = Duration::from_secs(5);
const PROTOCOL_ERROR: &str =
    "Invalid TrustTunnel response. Use the engine bundled with DexGram VPN.";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Event {
    Ready,
    Accepted,
    Waiting,
    Connected,
    Stopped(u8),
}

pub(super) fn stopped(code: u8) -> anyhow::Error {
    let reason = match code {
        2 => "configuration rejected",
        3 => "local address already in use",
        5 => "VPN authentication failed",
        6 => "no reachable gateway",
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
        b"DGTT/1" => Ok(Event::Ready),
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

fn read_events(output: impl Read, send: mpsc::SyncSender<Result<Event>>) {
    let mut reader = BufReader::new(output);
    loop {
        let mut line = Vec::new();
        let event = match reader.by_ref().take(32).read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) => parse(&line),
            Err(error) => Err(error).context("Cannot read TrustTunnel status."),
        };
        let invalid = event.is_err();
        // An unresponsive supervisor or a malformed stream must never block cleanup.
        if send.try_send(event).is_err() || invalid {
            break;
        }
    }
}

fn send_config(mut input: ChildStdin, config: Zeroizing<String>) -> Result<ChildStdin> {
    ensure!(
        (1..=MAX_CONFIG).contains(&config.len()),
        "Invalid TrustTunnel configuration size."
    );
    let size = u32::try_from(config.len())?;
    input.write_all(&size.to_be_bytes())?;
    input.write_all(config.as_bytes())?;
    Ok(input)
}

pub(super) struct Engine {
    child: Child,
    reader: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<Result<ChildStdin>>>,
    events: Receiver<Result<Event>>,
    configured: bool,
    closed: bool,
}

impl Engine {
    pub(super) fn run<T>(
        mut command: Command,
        execute: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let child = command
            .arg("--dexgram-stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("Cannot start the bundled TrustTunnel client.")?;
        let (send, events) = mpsc::sync_channel(32);
        let mut engine = Self {
            child,
            events,
            writer: None,
            reader: None,
            configured: false,
            closed: false,
        };
        let result = engine.handshake(send).and_then(|()| execute(&mut engine));
        let cleanup = engine.shutdown();
        with_cleanup(engine.final_result(result), cleanup)
    }

    // The engine can reject authentication during a health request. Its
    // terminal event may arrive after the HTTP response. The reader has now
    // finished, so check the remaining events before reporting success.
    fn final_result<T>(&self, result: Result<T>) -> Result<T> {
        for event in self.events.try_iter() {
            let cause = match event {
                Ok(Event::Stopped(0)) => continue,
                Ok(Event::Stopped(code)) => stopped(code),
                Ok(_) => continue,
                Err(error) => error,
            };
            return match result {
                Ok(_) => Err(cause),
                Err(error) => Err(error.context(cause)),
            };
        }
        result
    }

    fn handshake(&mut self, send: mpsc::SyncSender<Result<Event>>) -> Result<()> {
        let output = self
            .child
            .stdout
            .take()
            .context("Missing TrustTunnel status pipe.")?;
        self.reader = Some(
            thread::Builder::new()
                .name("trusttunnel-status".into())
                .spawn(move || read_events(output, send))?,
        );
        ensure!(
            self.next(HANDSHAKE)? == Some(Event::Ready),
            "{PROTOCOL_ERROR}"
        );
        self.ensure_running()
    }

    pub(super) fn configure(&mut self, config: Zeroizing<String>) -> Result<()> {
        let input = self
            .child
            .stdin
            .take()
            .context("Missing TrustTunnel input pipe.")?;
        // A stopped engine can fill the pipe. A separate worker lets us enforce
        // the deadline and kill the reader before joining a blocked write.
        self.writer = Some(
            thread::Builder::new()
                .name("trusttunnel-input".into())
                .spawn(move || send_config(input, config))?,
        );
        ensure!(
            self.next(HANDSHAKE)? == Some(Event::Accepted),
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

    pub(super) fn next(&self, timeout: Duration) -> Result<Option<Event>> {
        match self.events.recv_timeout(timeout) {
            Ok(event) => event.map(Some),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => {
                if self.configured {
                    bail!("TrustTunnel stopped reporting its state.");
                }
                bail!(
                    "TrustTunnel initialization failed. Use the engine bundled with DexGram VPN."
                );
            }
        }
    }

    fn close_input(&mut self) -> Result<()> {
        drop(self.child.stdin.take());
        if let Some(writer) = self.writer.take() {
            let input = writer
                .join()
                .map_err(|_| anyhow!("TrustTunnel input worker failed."))?
                .context("Cannot send the TrustTunnel configuration.")?;
            drop(input);
        }
        Ok(())
    }

    fn shutdown(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut input = Ok(());
        let exit = loop {
            if self.child.stdin.is_some()
                || self.writer.as_ref().is_some_and(JoinHandle::is_finished)
            {
                input = self.close_input();
            }
            if let Some(status) = self.child.try_wait()? {
                break if self.configured && !status.success() {
                    Err(anyhow!("TrustTunnel exited with {status}."))
                } else {
                    Ok(())
                };
            }
            if Instant::now() >= deadline {
                self.child.kill().context("Cannot stop TrustTunnel.")?;
                self.child.wait().context("Cannot reap TrustTunnel.")?;
                break Err(anyhow!(
                    "TrustTunnel did not stop in time and was forcibly stopped."
                ));
            }
            thread::sleep(Duration::from_millis(25));
        };
        self.closed = true;
        let input = with_cleanup(input, self.close_input());
        let reader = match self.reader.take() {
            Some(worker) => worker
                .join()
                .map_err(|_| anyhow!("TrustTunnel status worker failed.")),
            None => Ok(()),
        };
        with_cleanup(exit, with_cleanup(input, reader))
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            crate::diagnostic(format_args!("TrustTunnel cleanup failed. {error:#}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_complete_control_messages_are_accepted() -> Result<()> {
        assert_eq!(parse(b"DGTT/1\r\n")?, Event::Ready);
        assert_eq!(parse(b"STOP 6\n")?, Event::Stopped(6));
        for line in [
            "",
            "CONNECTED",
            "DGTT/2\n",
            "CONNECTED secret\n",
            "STOP +6\n",
            "STOP 256\n",
        ] {
            let error = parse(line.as_bytes()).unwrap_err();
            assert_eq!(error.to_string(), PROTOCOL_ERROR);
        }
        Ok(())
    }

    #[test]
    fn engine_output_is_bounded_and_never_appears_in_an_error() {
        let (send, receive) = mpsc::sync_channel(1);
        read_events("private-value".repeat(4096).as_bytes(), send);
        assert_eq!(
            receive.recv().unwrap().unwrap_err().to_string(),
            PROTOCOL_ERROR
        );
        assert!(receive.recv().is_err());
    }
}
