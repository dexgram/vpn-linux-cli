//! A separate, reply-only rendezvous for the application launcher. It can
//! neither read the private VPN control socket nor send commands to root.
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rustix::net::sockopt::get_socket_peercred;

use super::{Phase, Policy, Protection, Runner, interface::Link, login, routing::Routes};
use crate::private::PrivateDir;

// A dash in a systemd slice name would introduce another ancestor.
pub const SLICE: &str = "dexgramexclude.slice";
const CGROUP: &str = "/sys/fs/cgroup";
const READY: &str = "ready";
const REGISTRY: &str = "exclusions";

// Each approved socket owner maps to the kernel ID of its current slice.
pub(super) type Slices = BTreeMap<u32, u64>;

fn address() -> std::io::Result<SocketAddr> {
    SocketAddr::from_abstract_name(b"dexgram-vpn.exclude.v2")
}

pub(super) fn slice_path(uid: u32) -> String {
    if uid == 0 {
        return SLICE.to_owned();
    }
    format!("user.slice/user-{uid}.slice/user@{uid}.service/{SLICE}")
}

fn in_scope(cgroups: &str, uid: u32) -> bool {
    let prefix = format!("0::/{}/", slice_path(uid));
    cgroups.lines().any(|line| {
        line.strip_prefix(&prefix)
            .and_then(|path| path.split('/').next())
            .and_then(|unit| unit.strip_suffix(".scope"))
            .is_some_and(|name| !name.is_empty())
    })
}

/// Check the root supervisor before starting a transient scope.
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
    if !in_scope(
        &fs::read_to_string("/proc/self/cgroup")?,
        rustix::process::getuid().as_raw(),
    ) {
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

fn populated_slice(uid: u32) -> Option<u64> {
    let path = Path::new(CGROUP).join(slice_path(uid));
    let id = fs::metadata(&path).ok()?.ino();
    let events = fs::read_to_string(path.join("cgroup.events")).ok()?;
    events
        .lines()
        .any(|line| line == "populated 1")
        .then_some(id)
}

// This root-only file lives under /run and shares the TUN session lease.
// Never discover new exclusions by scanning user-controlled cgroup names.
fn restore(dir: &PrivateDir, eligible: impl Fn(u32, u64) -> bool) -> Result<Slices> {
    let Some(data) = dir.read(REGISTRY, 32 * 1024)? else {
        return Ok(Slices::new());
    };
    let mut slices: Slices = serde_json::from_str(&data)?;
    let previous = slices.len();
    slices.retain(|&uid, id| eligible(uid, *id));
    if slices.len() != previous {
        // A later reconnect must not resurrect a previously retired grant.
        remember(dir, &slices)?;
    }
    Ok(slices)
}

fn remember(dir: &PrivateDir, slices: &Slices) -> Result<()> {
    dir.publish(REGISTRY, &serde_json::to_vec(slices)?, true)?;
    Ok(())
}

pub(super) struct Exclusions {
    link: Link,
    listener: UnixListener,
    routes: Option<Routes>,
}

impl Exclusions {
    pub fn listen(link: Link) -> Result<Self> {
        let listener = UnixListener::bind_addr(&address()?)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            link,
            listener,
            routes: None,
        })
    }

    // At most one request per supervisor iteration. Do not read even a
    // single byte from the peer, move a PID or accept a caller-provided name.
    pub fn request(&self) -> Option<(UnixStream, u32)> {
        let (mut stream, _) = self.listener.accept().ok()?;
        let peer = get_socket_peercred(&stream).ok()?;
        let uid = peer.uid.as_raw();
        let pid = peer.pid.as_raw_nonzero();
        let cgroups = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        stream.set_nonblocking(true).ok()?;
        if !in_scope(&cgroups, uid) {
            return None;
        }
        if let Err(error) = login::authorize(uid) {
            let _ = stream.write_all(error.to_string().as_bytes());
            return None;
        }
        Some((stream, uid))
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
        request: Option<(UnixStream, u32)>,
        reconnect: bool,
    ) -> Result<()> {
        if !reconnect && request.is_none() && self.expected.slices.is_empty() {
            return Ok(());
        }
        let result = self.update_slices(request.as_ref().map(|(_, uid)| *uid), reconnect);
        if let Err(error) = &result {
            // A rejected transaction must leave the previous policy intact.
            // A failed readback after commit is a firewall integrity error.
            self.nft
                .verify(&self.expected)
                .context("Cannot verify the firewall after an exclusion failed.")?;
            if request.is_none() {
                eprintln!("Warning — cannot update application exclusions. {error:#}");
            }
        }
        if let Some((mut stream, _)) = request {
            let reply = result.map_or_else(|e| format!("{e:#}"), |_| READY.to_owned());
            let _ = stream.write_all(reply.as_bytes());
        }
        Ok(())
    }

    fn update_slices(&mut self, request: Option<u32>, reconnect: bool) -> Result<()> {
        let Some(session) = self.exclusions.as_mut() else {
            return Ok(());
        };
        let mut slices = if reconnect {
            restore(&self.lease, |uid, id| {
                populated_slice(uid) == Some(id) && login::authorize(uid).is_ok()
            })?
        } else {
            let mut active = self.expected.slices.clone();
            active.retain(|&uid, id| populated_slice(uid) == Some(*id));
            active
        };
        if let Some(uid) = request {
            let id = populated_slice(uid).context("The application scope has disappeared.")?;
            slices.insert(uid, id);
            if let Some(routes) = &session.routes {
                routes.check()?;
            }
        }
        if slices == self.expected.slices {
            return Ok(());
        }
        let policy = |phase| Policy {
            phase,
            allow_lan: self.allow_lan,
            peers: &self.server,
        };
        if slices.is_empty() {
            self.expected = self.nft.apply(policy(Phase::Connected(&session.link)))?;
            session.routes = None;
        } else {
            let split = || policy(Phase::Excluding(&session.link, &slices));
            self.nft.check(split()).context("Application exclusions require nftables socket cgroupv2, conntrack and NAT support.")?;
            let new_routes = session.routes.is_none().then(Routes::install).transpose()?;
            // nft resolves paths at load time. Reject an empty or recreated
            // slice, including one that disappeared during the route checks.
            let unchanged = || {
                slices
                    .iter()
                    .all(|(&uid, &id)| populated_slice(uid) == Some(id))
            };
            ensure!(unchanged(), "The application scope changed during setup.");
            let next = self.nft.apply(split())?;
            if !unchanged() {
                // A slice disappeared during the transaction. Revoke the
                // direct path before reporting the failure to the launcher.
                self.expected = self.nft.apply(policy(Phase::Connected(&session.link)))?;
                session.routes = None;
                anyhow::bail!("The application scope changed during setup. Try again.");
            }
            self.expected = next;
            if let Some(routes) = new_routes {
                session.routes = Some(routes);
            }
        }
        if let Err(error) = remember(&self.lease, &slices) {
            eprintln!("Warning — cannot save application exclusions for reconnect. {error:#}");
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
    fn only_a_scope_in_the_peers_own_slice_qualifies() {
        let system = "4:net_cls:/\n0::/dexgramexclude.slice/run-123.scope\n";
        assert!(in_scope(system, 0));
        assert!(!in_scope(system, 1000));
        let user = "0::/user.slice/user-1000.slice/user@1000.service/dexgramexclude.slice";
        for suffix in ["run-p123.scope", "other.scope/child"] {
            let cgroup = format!("{user}/{suffix}\n");
            assert!(in_scope(&cgroup, 1000));
            assert!(!in_scope(&cgroup, 1001));
            assert!(!in_scope(&cgroup, 0));
        }
        for suffix in [
            "",
            "/",
            "/.scope",
            "/app.service",
            "/app.slice/a.scope",
            "2/app.scope",
        ] {
            assert!(!in_scope(&format!("{user}{suffix}"), 1000));
        }
        for path in [
            "0::/user.slice/user-1000.slice/dexgramexclude.slice/other.scope",
            "0::/user.slice/user-1000.slice/user@1001.service/dexgramexclude.slice/other.scope",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-123.scope",
            "0::/dexgramexclude.slice/something.service",
            "0::/dexgramexclude.slice2/other.scope",
            "0::/dexgramexclude.slice",
            "1:cpu:/dexgramexclude.slice/other.scope",
        ] {
            assert!(!in_scope(path, 0));
            assert!(!in_scope(path, 1000));
        }
    }

    #[test]
    fn restore_only_authorized_live_slices_with_the_same_id() {
        let temp = crate::device::tests::StateDir::new();
        let dir = PrivateDir::open(temp.base(), true).unwrap().unwrap();
        let live = Slices::from([(1000, 7), (1001, 21), (1003, 42)]);
        let eligible = |uid, id| live.get(&uid) == Some(&id);
        assert!(restore(&dir, eligible).unwrap().is_empty());
        // 1001 was recreated under its old name, 1002 exited and 1003
        // created its own similarly named slice without a launch request.
        remember(&dir, &Slices::from([(1000, 7), (1001, 20), (1002, 42)])).unwrap();
        assert_eq!(restore(&dir, eligible).unwrap(), Slices::from([(1000, 7)]));
        assert_eq!(
            restore(&dir, |_, _| true).unwrap(),
            Slices::from([(1000, 7)])
        );
        remember(&dir, &Slices::new()).unwrap();
        assert!(restore(&dir, eligible).unwrap().is_empty());
        dir.publish(REGISTRY, b"bad", true).unwrap();
        assert!(restore(&dir, eligible).is_err());
    }
}
