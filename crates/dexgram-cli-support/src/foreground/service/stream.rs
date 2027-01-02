//! Length-delimited service frames for the macOS Unix socket. A single
//! deadline covers both the header and the payload, even on partial reads.
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use zeroize::Zeroizing;

use super::protocol::{LOCAL_TIMEOUT, Messages};

pub struct Stream(pub UnixStream);

fn remaining(deadline: Instant) -> Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    ensure!(!left.is_zero(), "VPN service frame timed out.");
    Ok(left)
}

impl Stream {
    fn read(&mut self, mut data: &mut [u8], deadline: Instant) -> Result<()> {
        while !data.is_empty() {
            self.0.set_read_timeout(Some(remaining(deadline)?))?;
            let count = self.0.read(data)?;
            ensure!(count != 0, "Incomplete VPN service frame.");
            data = &mut data[count..];
        }
        Ok(())
    }
}

impl Messages for Stream {
    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        let deadline = Instant::now() + LOCAL_TIMEOUT;
        let length = u32::try_from(bytes.len())?.to_be_bytes();
        for mut part in [&length[..], bytes] {
            while !part.is_empty() {
                self.0.set_write_timeout(Some(remaining(deadline)?))?;
                let count = self.0.write(part)?;
                ensure!(count != 0, "VPN service socket closed.");
                part = &part[count..];
            }
        }
        Ok(())
    }

    fn receive(&mut self, limit: usize, timeout: Duration) -> Result<Zeroizing<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        let mut header = [0; 4];
        self.read(&mut header, deadline)?;
        let size = usize::try_from(u32::from_be_bytes(header))?;
        ensure!(
            (1..=limit).contains(&size),
            "Invalid VPN service frame length."
        );
        let mut bytes = Zeroizing::new(vec![0; size]);
        self.read(&mut bytes, deadline)?;
        Ok(bytes)
    }
}

#[test]
fn adjacent_frames_are_independent_and_truncation_is_rejected() -> Result<()> {
    let (input, output) = UnixStream::pair()?;
    let mut sender = Stream(input);
    let mut peer = Stream(output);
    sender.send(b"OK")?;
    sender.send(b"IDLE")?;
    sender.0.write_all(&[0, 0, 0, 2, 1])?;
    drop(sender);
    assert_eq!(peer.receive(2, LOCAL_TIMEOUT)?.as_slice(), b"OK");
    assert_eq!(peer.receive(4, LOCAL_TIMEOUT)?.as_slice(), b"IDLE");
    assert!(peer.receive(2, LOCAL_TIMEOUT).is_err());
    let (mut input, output) = UnixStream::pair()?;
    input.write_all(&u32::MAX.to_be_bytes())?;
    assert!(
        Stream(output)
            .receive(16, LOCAL_TIMEOUT)
            .unwrap_err()
            .to_string()
            .contains("length")
    );
    Ok(())
}
