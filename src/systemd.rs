//! Send a readiness notification without a runtime dependency on libsystemd.
use std::ffi::OsStr;
use std::fmt;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};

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
