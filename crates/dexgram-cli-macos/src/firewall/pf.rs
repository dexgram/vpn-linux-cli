use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use dexgram_cli_support::{
    foreground::{Phase, Protection},
    with_cleanup,
};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

use super::{LABEL, delegated, exceptions, has_anchor, policy};

#[derive(Default)]
pub struct Policy {
    expected: String,
}

// Bound both inspection of an administrator's rules and the generated input.
// Each command has a deadline. The worker performs the recurring inspection.
const MAX_BYTES: usize = 64 * 1024;

fn pfctl(args: &[&str], input: &str) -> Result<String> {
    ensure!(input.len() <= MAX_BYTES, "Oversized PF policy.");
    let mut child = Command::new("/sbin/pfctl")
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Cannot start pfctl.")?;
    let mut exchange = || -> Result<String> {
        let mut writer = child.stdin.take().context("Missing PF input.")?;
        let mut reader = child.stdout.take().context("Missing PF output.")?;
        fcntl_setfl(&writer, fcntl_getfl(&writer)? | OFlags::NONBLOCK)?;
        fcntl_setfl(&reader, fcntl_getfl(&reader)? | OFlags::NONBLOCK)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut pending = input.as_bytes();
        while !pending.is_empty() {
            ensure!(Instant::now() < deadline, "Timed out writing PF rules.");
            match writer.write(pending) {
                Ok(0) => anyhow::bail!("The PF input pipe closed."),
                Ok(count) => pending = &pending[count..],
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(error) => return Err(error.into()),
            }
        }
        drop(writer);
        let mut output = Vec::new();
        let mut chunk = [0; 4096];
        loop {
            ensure!(Instant::now() < deadline, "Timed out reading PF state.");
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => {
                    ensure!(output.len() + count <= MAX_BYTES, "Oversized PF response.");
                    output.extend_from_slice(&chunk[..count]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(error) => return Err(error.into()),
            }
        }
        loop {
            if let Some(status) = child.try_wait()? {
                ensure!(
                    status.success(),
                    "pfctl failed ({status}). Check the delegated DexGram anchor."
                );
                return String::from_utf8(output).context("Invalid PF response.");
            }
            ensure!(Instant::now() < deadline, "pfctl did not exit.");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    let result = exchange();
    if result.is_err() {
        let status = match child.try_wait() {
            Ok(Some(_)) => return result,
            Ok(None) => Ok(()),
            Err(error) => Err(error).context("Cannot check pfctl status."),
        };
        let stop = with_cleanup(status, child.kill().context("Cannot stop pfctl."));
        let wait = child.wait().map(drop).context("Cannot reap pfctl.");
        return with_cleanup(result, with_cleanup(stop, wait));
    }
    result
}

fn inspect() -> Result<String> {
    let rules = pfctl(&["-a", LABEL, "-sr"], "")?;
    ensure!(
        rules.is_empty() || exceptions(&rules).is_some(),
        "Refusing to replace another owner's PF rules."
    );
    Ok(rules)
}

fn require_delegation() -> Result<()> {
    ensure!(
        delegated(&pfctl(&["-si"], "")?, &pfctl(&["-sr"], "")?),
        "The macOS alpha requires enabled PF and a dedicated first quick DexGram anchor."
    );
    Ok(())
}

fn preview(rules: &str) -> Result<()> {
    // Check the local PF grammar and its printed form before changing any
    // rules. An unsupported representation could prevent safe removal.
    let normalized = pfctl(
        &["-n", "-v", "-o", "none", "-a", LABEL, "-R", "-f", "-"],
        rules,
    )?;
    let expected = exceptions(rules).context("Invalid generated VPN rules.")?;
    ensure!(
        exceptions(&normalized).as_ref() == Some(&expected),
        "This PF version does not support the expected DexGram rules."
    );
    Ok(())
}

impl Protection for Policy {
    fn replace(&mut self, peers: &[SocketAddr], phase: Phase<'_>) -> Result<()> {
        let rules = policy(peers, phase)?;
        require_delegation()?;
        preview(&rules)?;
        inspect()?;
        pfctl(&["-o", "none", "-a", LABEL, "-R", "-f", "-"], &rules)?;
        self.expected = rules;
        Ok(())
    }

    fn verify(&self) -> Result<()> {
        require_delegation()?;
        let expected = exceptions(&self.expected).context("Missing expected PF policy.")?;
        ensure!(
            exceptions(&inspect()?).as_ref() == Some(&expected),
            "Cannot confirm the DexGram PF rules."
        );
        Ok(())
    }
}

pub fn retained() -> Result<bool> {
    // A query for a nonexistent ruleset can fail with EINVAL. Absence is
    // normal on a clean Mac. Propagate failures to enumerate anchors.
    if !has_anchor(&pfctl(&["-s", "Anchors"], "")?) {
        return Ok(false);
    }
    Ok(!inspect()?.is_empty())
}

pub fn release() -> Result<()> {
    if retained()? {
        pfctl(&["-a", LABEL, "-R", "-f", "-"], "")?;
        ensure!(!retained()?, "DexGram PF filters remain installed.");
    }
    Ok(())
}

#[test]
fn macos_parses_every_phase_without_loading_rules() -> Result<()> {
    let peers = ["192.0.2.1:443".parse()?, "[2001:db8::2]:443".parse()?];
    for phase in [
        Phase::Authenticate,
        Phase::Gateway,
        Phase::Tunnel("utun12"),
        Phase::Blocked,
    ] {
        let destinations = if matches!(phase, Phase::Blocked) {
            &[][..]
        } else {
            &peers
        };
        let rules = policy(destinations, phase)?;
        preview(&rules)?;
    }
    Ok(())
}
