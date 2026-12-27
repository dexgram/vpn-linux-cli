//! A separate, reply-only rendezvous for the application launcher. It can
//! neither read the private VPN control socket nor send commands to root.
use std::fs;
use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rustix::net::sockopt::get_socket_peercred;

use super::{Phase, Policy, Protection, Runner, interface::Link, routing::Routes};

// A dash in a systemd slice name would introduce another ancestor.
pub const SLICE: &str = "dexgramexclude.slice";
const CGROUP: &str = "/sys/fs/cgroup";
const READY: &str = "ready";

fn address() -> std::io::Result<SocketAddr> {
    SocketAddr::from_abstract_name(b"dexgram-vpn.exclude.v1")
}

fn in_scope(cgroups: &str) -> bool {
    cgroups.lines().any(|line| {
        line.strip_prefix("0::/")
            .and_then(|path| path.split_once('/'))
            .is_some_and(|(slice, path)| {
                slice == SLICE
                    && path
                        .split('/')
                        .next()
                        .is_some_and(|unit| unit.ends_with(".scope"))
            })
    })
}

/// Check the root supervisor before requesting systemd authorization.
/// Once in the scope, wait for the routing and firewall readback.
pub fn ready() -> Result<bool> {
    ensure!(
        Path::new(CGROUP).join("cgroup.controllers").is_file(),
        "Excluding an application requires cgroup v2."
    );
    let stream = match UnixStream::connect_addr(&address()?) {
        Ok(stream) => stream,
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            anyhow::bail!(
                "Connect a protected TUN with the updated DexGram VPN client before excluding applications."
            )
        }
        Err(error) => {
            return Err(error).context("Cannot contact the DexGram application exclusion service");
        }
    };
    ensure!(
        get_socket_peercred(&stream)?.uid.is_root(),
        "Untrusted application exclusion socket."
    );
    if !in_scope(&fs::read_to_string("/proc/self/cgroup")?) {
        return Ok(false);
    }
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    confirm(stream)?;
    Ok(true)
}

fn confirm(stream: impl Read) -> Result<()> {
    let mut reply = String::new();
    stream
        .take(1024)
        .read_to_string(&mut reply)
        .context("The VPN did not confirm the exclusion.")?;
    ensure!(
        !reply.is_empty() && reply.len() < 1024 && !reply.chars().any(char::is_control),
        "The VPN did not confirm the exclusion."
    );
    ensure!(reply == READY, "{reply}");
    Ok(())
}

pub(super) fn slice_id() -> Option<u64> {
    Some(fs::metadata(Path::new(CGROUP).join(SLICE)).ok()?.ino())
}

fn populated_slice() -> Option<u64> {
    let events = fs::read_to_string(Path::new(CGROUP).join(SLICE).join("cgroup.events")).ok()?;
    slice_id().filter(|_| events.lines().any(|line| line == "populated 1"))
}

pub(super) struct Exclusions {
    link: Link,
    listener: UnixListener,
    active: Option<(u64, Routes)>,
}

impl Exclusions {
    pub fn listen(link: Link) -> Result<Self> {
        let listener = UnixListener::bind_addr(&address()?)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            link,
            listener,
            active: None,
        })
    }

    // At most one request per supervisor iteration. Do not read even a
    // single byte from the peer, move a PID or accept a caller-provided name.
    pub fn request(&self) -> Option<UnixStream> {
        let (stream, _) = self.listener.accept().ok()?;
        let pid = get_socket_peercred(&stream).ok()?.pid.as_raw_nonzero();
        let cgroups = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        stream.set_nonblocking(true).ok()?;
        in_scope(&cgroups).then_some(stream)
    }
}

impl<R: Runner> Protection<R> {
    pub(super) fn listen_for_exclusions(&mut self, link: Link) -> Result<()> {
        if !Path::new(CGROUP).join("cgroup.controllers").is_file() {
            return Ok(());
        }
        match Exclusions::listen(link) {
            Ok(session) => self.exclusions = Some(session),
            Err(error) => {
                eprintln!("Warning — application exclusions unavailable. {error}");
                return Ok(());
            }
        }
        // Existing scopes can outlive a network outage or a server switch.
        self.sync_exclusions(None, true)
    }

    pub(super) fn sync_exclusions(
        &mut self,
        request: Option<UnixStream>,
        reconnect: bool,
    ) -> Result<()> {
        let Some(session) = self.exclusions.as_mut() else {
            return Ok(());
        };
        if !reconnect && request.is_none() && session.active.is_none() {
            return Ok(());
        }
        let policy = |phase| Policy {
            phase,
            allow_lan: self.allow_lan,
            peers: &self.server,
        };
        let slice = populated_slice();
        // nft resolves a cgroup path to an ID at load time. Never reuse
        // that rule when systemd has recreated the slice under the same name.
        if session
            .active
            .as_ref()
            .is_some_and(|(id, _)| Some(*id) != slice)
        {
            self.expected = self.nft.apply(policy(Phase::Connected(&session.link)))?;
            session.active = None;
        }
        if request.is_none() && (!reconnect || slice.is_none()) {
            return Ok(());
        }
        let result = if let Some((_, routes)) = &session.active {
            routes.check()
        } else {
            let split = || policy(Phase::Excluding(&session.link));
            let prepare = || -> Result<_> {
                let id = slice.context("The application scope has disappeared.")?;
                self.nft.check(split()).context("Application exclusions require nftables socket cgroupv2, conntrack and NAT support.")?;
                let routes = Routes::install()?;
                ensure!(
                    populated_slice() == Some(id),
                    "The application scope changed during setup."
                );
                Ok((id, routes))
            };
            match prepare() {
                Ok(active) => {
                    // A failed readback after commit is a firewall integrity
                    // error. Propagate it to the normal fail-closed teardown.
                    self.expected = self.nft.apply(split())?;
                    session.active = Some(active);
                    Ok(())
                }
                Err(error) => Err(error),
            }
        };
        if let Some(mut stream) = request {
            let reply = result.map_or_else(|e| format!("{e:#}"), |_| READY.to_owned());
            let _ = stream.write_all(reply.as_bytes());
        } else if let Err(error) = result {
            eprintln!("Warning — cannot restore application exclusions. {error:#}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_positive_reply_allows_the_application_to_start() {
        for reply in [
            "",
            "read",
            "ready\n",
            "permission denied",
            "ready",
            "ready now",
        ] {
            assert_eq!(confirm(reply.as_bytes()).is_ok(), reply == "ready");
        }
        assert!(confirm(&[b'a'; 1024][..]).is_err());
        assert!(confirm(&[0xff][..]).is_err());
    }

    #[test]
    fn only_a_scope_in_the_exact_system_slice_qualifies() {
        assert!(in_scope(
            "4:net_cls:/\n0::/dexgramexclude.slice/run-123.scope\n"
        ));
        assert!(in_scope("0::/dexgramexclude.slice/child.scope/group"));
        for path in [
            "0::/user.slice/user-1000.slice/dexgramexclude.slice/other.scope",
            "0::/dexgramexclude.slice/something.service",
            "0::/dexgramexclude.slice2/other.scope",
            "0::/dexgramexclude.slice",
            "1:cpu:/dexgramexclude.slice/other.scope",
        ] {
            assert!(!in_scope(path));
        }
    }
}
