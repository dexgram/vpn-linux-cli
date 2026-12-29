//! Bounded I/O for short-lived Linux helpers. `TrustTunnel` has a separate
//! supervisor because its readiness and graceful shutdown are protocol events.

use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Output};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, kill_process_group};
use zeroize::Zeroizing;

use crate::{check_stop, with_cleanup};

// Bound diagnostic output separately from a command's structured response.
const MAX_STDERR_BYTES: usize = 64 * 1024;
// Poll cancellation at the same cadence as the tunnel supervisor. A helper
// that closes its pipes before exit must still be reaped by the deadline.
const CANCEL_POLL: Duration = Duration::from_millis(100);
const EXIT_POLL: Duration = Duration::from_millis(10);

/// Run a Linux helper with bounded output and wait for its exit status.
///
/// Configure stdin and both output streams on the command before calling.
/// Only piped outputs are collected. A cancellable command runs in its own
/// process group so cancellation also stops a nested keyring lookup.
///
/// # Errors
/// Returns an error on spawn, I/O, timeout, cancellation or excess output.
/// An interrupted command may already have changed system state. Never
/// replay a write automatically. Check the returned status on success.
pub fn run_helper(
    command: &mut Command,
    max_stdout_bytes: usize,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<Output> {
    let mut stdout = Vec::new();
    let (status, stderr) = run_into(command, &mut stdout, max_stdout_bytes, timeout, stop)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

// The keyring supplies its own preallocated zeroizing buffer.
pub(super) fn run_into(
    command: &mut Command,
    stdout: &mut Vec<u8>,
    limit: usize,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<(ExitStatus, Vec<u8>)> {
    if let Some(stop) = stop {
        check_stop(stop)?;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    drop(child.stdin.take());
    let result = collect(&mut child, stdout, limit, timeout, stop);
    if result.is_ok() {
        return result;
    }
    // collect never reaps on error. Keep ownership of the PID until wait.
    let killed = if stop.is_some() {
        match kill_process_group(Pid::from_child(&child), Signal::Kill) {
            Ok(()) | Err(Errno::SRCH) => Ok(()),
            Err(error) => with_cleanup(
                Err(anyhow::Error::from(error).context("Cannot stop the helper process group.")),
                child.kill().context("Cannot stop the helper."),
            ),
        }
    } else {
        child.kill().context("Cannot stop the helper.")
    };
    let reaped = child.wait().map(drop).context("Cannot reap the helper.");
    with_cleanup(with_cleanup(result, killed), reaped)
}

fn collect(
    child: &mut Child,
    stdout: &mut Vec<u8>,
    limit: usize,
    timeout: Duration,
    stop: Option<&AtomicBool>,
) -> Result<(ExitStatus, Vec<u8>)> {
    let start = Instant::now();
    let mut stderr = Vec::new();
    loop {
        if let Some(stop) = stop {
            check_stop(stop)?;
        }
        let remaining = timeout
            .checked_sub(start.elapsed())
            .with_context(|| io::Error::new(io::ErrorKind::TimedOut, "The helper timed out."))?;
        if child.stdout.is_none() && child.stderr.is_none() {
            if let Some(status) = child.try_wait()? {
                return Ok((status, stderr));
            }
            std::thread::sleep(remaining.min(EXIT_POLL));
            continue;
        }

        // Wait on both pipes together. A helper may fill stderr before it
        // finishes writing stdout, or leave a pipe open in a descendant.
        let wait = if stop.is_some() {
            remaining.min(CANCEL_POLL)
        } else {
            remaining
        };
        let (read_out, read_err) = match ready_pipes(child, wait) {
            Ok(ready) => ready,
            Err(Errno::INTR) => continue,
            Err(error) => return Err(error.into()),
        };
        if read_out {
            read_chunk(&mut child.stdout, stdout, limit)?;
        }
        if read_err {
            read_chunk(&mut child.stderr, &mut stderr, MAX_STDERR_BYTES)?;
        }
    }
}

fn ready_pipes(child: &Child, wait: Duration) -> rustix::io::Result<(bool, bool)> {
    let millis = i32::try_from(wait.as_millis()).unwrap_or(i32::MAX).max(1);
    let stdout = child
        .stdout
        .as_ref()
        .map(|fd| PollFd::new(fd, PollFlags::IN));
    let stderr = child
        .stderr
        .as_ref()
        .map(|fd| PollFd::new(fd, PollFlags::IN));
    match (stdout, stderr) {
        (Some(out), Some(err)) => {
            let mut fds = [out, err];
            poll(&mut fds, millis)?;
            // A hangup also needs a read to drain buffered data or observe EOF.
            Ok((!fds[0].revents().is_empty(), !fds[1].revents().is_empty()))
        }
        (Some(out), None) => Ok((poll(&mut [out], millis)? > 0, false)),
        (None, Some(err)) => Ok((false, poll(&mut [err], millis)? > 0)),
        (None, None) => Ok((false, false)),
    }
}

fn read_chunk(stream: &mut Option<impl Read>, output: &mut Vec<u8>, limit: usize) -> Result<()> {
    let mut bytes = Zeroizing::new([0u8; 8192]);
    let remaining = limit.saturating_sub(output.len());
    let size = bytes.len().min(remaining.saturating_add(1));
    let pipe = stream.as_mut().context("Missing helper output pipe.")?;
    match pipe.read(&mut bytes[..size]) {
        Ok(0) => *stream = None,
        Ok(count) => {
            ensure!(
                count <= remaining,
                "Helper output exceeded the {limit}-byte limit."
            );
            output.extend_from_slice(&bytes[..count]);
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    fn helper(script: &str) -> Command {
        let mut command = Command::new("sh");
        command
            .args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    #[test]
    fn complete_output_and_status_are_returned_at_the_byte_limits() {
        let mut cmd = helper("head -c 65536 /dev/zero >&2; printf abcd; exit 17");
        let output = run_helper(&mut cmd, 4, Duration::from_secs(5), None).unwrap();
        assert_eq!(output.stdout, b"abcd");
        assert_eq!(output.stderr.len(), 65536);
        assert_eq!(output.status.code(), Some(17));
    }

    #[test]
    fn an_overflow_on_either_stream_stops_the_writer_without_logging_data() {
        for script in [
            "printf private; exec sleep 30",
            "head -c 65537 /dev/zero >&2; exec sleep 30",
        ] {
            let error =
                run_helper(&mut helper(script), 4, Duration::from_secs(5), None).unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("limit") && !message.contains("private"));
        }
    }

    #[test]
    fn deadlines_cover_both_open_and_already_closed_pipes() {
        for script in ["exec sleep 30", "exec 1>&- 2>&-; exec sleep 30"] {
            let error =
                run_helper(&mut helper(script), 0, Duration::from_millis(100), None).unwrap_err();
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::TimedOut
            );
        }
    }

    #[test]
    fn cancellation_stops_and_reaps_the_running_helper() {
        let stop = AtomicBool::new(false);
        let (reader, writer) = io::pipe().unwrap();
        let mut command = helper("printf r; exec sleep 30");
        command.stdout(writer);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let mut reader = reader;
                let mut ready = [0];
                reader.read_exact(&mut ready).unwrap();
                assert_eq!(ready, [b'r']);
                stop.store(true, std::sync::atomic::Ordering::Release);
            });
            let result = run_helper(&mut command, 0, Duration::from_secs(5), Some(&stop));
            // Release the parent's writer even if the child could not start.
            drop(command);
            assert!(result.unwrap_err().is::<crate::StopRequested>());
            worker.join().unwrap();
            let mut missing = Command::new("/missing/dexgram-helper");
            let error =
                run_helper(&mut missing, 0, Duration::from_secs(5), Some(&stop)).unwrap_err();
            assert!(error.is::<crate::StopRequested>());
        });
    }
}
