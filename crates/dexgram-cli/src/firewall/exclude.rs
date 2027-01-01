//! Reply-only rendezvous. The supervisor gets the launcher's identity
//! from the kernel. A client cannot supply a command, a PID or an account.
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rustix::fs::{AtFlags, Mode, OFlags, openat, statat};
use rustix::io::Errno;
use rustix::net::{RecvFlags, recv, sockopt::get_socket_peercred};

use super::{
    Phase, Policy, Protection, Runner,
    interface::Link,
    login,
    net_cls::{self, Classifier},
    routing::Routes,
};
use crate::private::PrivateDir;

const READY: &str = "ready";
// The one-KiB reader reserves a byte to distinguish oversized diagnostics.
const MAX_REPLY_BYTES: u64 = 1023;
const REGISTRY: &str = "network-classes";
const MAX_REGISTRY_BYTES: u64 = 32 * 1024;

// The kernel ID prevents reuse of an old grant after a group is recreated.
pub(super) type Classes = BTreeMap<u32, u64>;

fn address() -> std::io::Result<SocketAddr> {
    SocketAddr::from_abstract_name(b"dexgram-vpn.exclude.v3")
}

/// Check the actual class membership after the supervisor has installed and
/// read back the firewall, before exec opens any application sockets.
///
/// # Errors
/// Fails if the controller, supervisor, local authorization or class membership
/// cannot be confirmed. The caller must abort the launch on error.
pub fn ready() -> Result<()> {
    net_cls::check_kernel()?;
    let stream = match UnixStream::connect_addr(&address()?) {
        Ok(stream) => stream,
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            anyhow::bail!(
                "Connect a protected TUN and make sure the launcher and running DexGram VPN service are both up to date."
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
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    confirm(stream)?;
    let uid = rustix::process::getuid().as_raw();
    ensure!(
        net_cls::joined(&fs::read_to_string("/proc/self/cgroup")?, uid),
        "The kernel did not confirm net_cls membership. No application was started."
    );
    Ok(())
}

fn confirm(stream: impl Read) -> Result<()> {
    let mut reply = String::new();
    stream
        .take(MAX_REPLY_BYTES + 1)
        .read_to_string(&mut reply)
        .context("The VPN did not confirm the exclusion.")?;
    ensure!(
        !reply.is_empty()
            && reply.len() as u64 <= MAX_REPLY_BYTES
            && !reply.chars().any(char::is_control),
        "The VPN did not confirm the exclusion."
    );
    ensure!(reply == READY, "{reply}");
    Ok(())
}

pub(super) struct Peer {
    stream: UnixStream,
    proc_dir: File,
    uid: u32,
    pid: i32,
}

impl Peer {
    fn new(stream: UnixStream) -> Result<Self> {
        stream.set_nonblocking(true)?;
        let cred = get_socket_peercred(&stream)?;
        let pid = cred.pid.as_raw_nonzero().get();
        ensure!(pid > 1, "Invalid exclusion peer.");
        // A directory descriptor stays bound to this task even if its PID
        // is later recycled. Recheck it around the cgroup.procs write.
        let proc_dir = File::open(format!("/proc/{pid}"))?;
        Ok(Self {
            stream,
            proc_dir,
            uid: cred.uid.as_raw(),
            pid,
        })
    }

    pub(super) fn uid(&self) -> u32 {
        self.uid
    }
    pub(super) fn pid(&self) -> i32 {
        self.pid
    }

    fn read(&self, name: &str) -> Result<String> {
        let fd = openat(
            &self.proc_dir,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        let mut data = String::new();
        File::from(fd).read_to_string(&mut data)?;
        Ok(data)
    }

    pub(super) fn verify(&self) -> Result<String> {
        let launcher = std::env::current_exe()?.with_file_name("dexgram-vpn-exclude");
        let expected =
            fs::metadata(launcher).context("Install dexgram-vpn-exclude alongside dexgram-vpn.")?;
        let actual = statat(&self.proc_dir, "exe", AtFlags::empty())?;
        ensure!(
            expected.dev() == actual.st_dev && expected.ino() == actual.st_ino,
            "The launcher does not match the running service. Update both and restart the VPN."
        );
        ensure!(
            same_user(&self.read("status")?, self.uid),
            "The identity of the exclusion launcher changed."
        );
        let groups = self.read("cgroup")?;
        // Never enroll an already closed peer or a client sending a payload.
        ensure!(
            matches!(
                recv(
                    &self.stream,
                    &mut [0],
                    RecvFlags::DONTWAIT | RecvFlags::PEEK
                ),
                Err(Errno::AGAIN)
            ),
            "The exclusion launcher is no longer waiting."
        );
        Ok(groups)
    }
}

fn same_user(status: &str, uid: u32) -> bool {
    let Some(ids) = status.lines().find_map(|line| line.strip_prefix("Uid:")) else {
        return false;
    };
    ids.split_ascii_whitespace()
        .map(|value| value.parse::<u32>().ok())
        .eq([Some(uid); 4])
}

fn saved(dir: &PrivateDir) -> Result<Classes> {
    let Some(data) = dir.read(REGISTRY, MAX_REGISTRY_BYTES)? else {
        return Ok(Classes::new());
    };
    Ok(serde_json::from_str(&data)?)
}

fn remember(dir: &PrivateDir, classes: &Classes) -> Result<()> {
    let data = serde_json::to_vec(classes)?;
    ensure!(
        data.len() as u64 <= MAX_REGISTRY_BYTES,
        "Network class registry too large."
    );
    dir.publish(REGISTRY, &data, true)?;
    Ok(())
}

// Only restore previously granted classes that still have members and
// the same kernel ID. Retire stale grants before installing any routes.
fn revalidate(
    dir: &PrivateDir,
    classes: &mut Classes,
    reconnect: bool,
    populated: impl Fn(u32) -> Option<u64>,
    authorize: impl Fn(u32) -> Result<()>,
) -> Result<()> {
    let previous = classes.len();
    classes
        .retain(|&uid, id| populated(uid) == Some(*id) && (!reconnect || authorize(uid).is_ok()));
    if reconnect && classes.len() != previous {
        remember(dir, classes)?;
    }
    Ok(())
}

pub(super) struct Exclusions {
    link: Link,
    listener: UnixListener,
    active: Classes,
    routes: Option<Routes>,
    classifier: Option<Classifier>,
}

impl Exclusions {
    fn listen(link: Link) -> Result<Self> {
        let listener = UnixListener::bind_addr(&address()?)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            link,
            listener,
            active: Classes::new(),
            routes: None,
            classifier: None,
        })
    }

    pub fn request(&self) -> Option<Peer> {
        use std::io::ErrorKind;
        let stream = match self.listener.accept() {
            Ok((stream, _)) => stream,
            Err(error)
                if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
            {
                return None;
            }
            Err(error) => {
                crate::warn(format_args!("cannot accept an exclusion request. {error}"));
                return None;
            }
        };
        // Ignore clients that disappear before they can be identified.
        // A lost reply always prevents the launcher from starting the app.
        let mut peer = Peer::new(stream).ok()?;
        if let Err(error) = peer.verify().and_then(|_| login::authorize(peer.uid)) {
            let _ = peer.stream.write_all(error.to_string().as_bytes());
            return None;
        }
        Some(peer)
    }
}

impl<R: Runner> Protection<R> {
    pub(super) fn close_exclusions(&mut self) -> Result<()> {
        let Some(mut session) = self.exclusions.take() else {
            return Ok(());
        };
        let routes = session.routes.as_mut().map_or(Ok(()), Routes::close);
        let classifier = session
            .classifier
            .as_mut()
            .map_or(Ok(()), Classifier::close);
        crate::with_cleanup(routes, classifier)
    }

    pub(super) fn listen_for_exclusions(&mut self, link: Link) -> Result<()> {
        match Exclusions::listen(link) {
            Ok(session) => self.exclusions = Some(session),
            Err(error) => {
                crate::warn(format_args!("application exclusions unavailable. {error}"));
                return Ok(());
            }
        }
        self.sync_exclusions(None, true)
    }

    pub(super) fn sync_exclusions(&mut self, request: Option<Peer>, reconnect: bool) -> Result<()> {
        let Some(session) = self.exclusions.as_ref() else {
            return Ok(());
        };
        if !reconnect && request.is_none() && session.active.is_empty() {
            return Ok(());
        }
        let result = self.update_classes(request.as_ref(), reconnect);
        if let Err(error) = &result {
            // A rejected transaction must leave the previous policy intact.
            // A failed readback after commit is a firewall integrity error.
            if let Err(verification) = self.nft.verify(&self.expected) {
                let recovery = self.integrity_failure(
                    verification.context("Cannot verify the firewall after an exclusion failed."),
                );
                return crate::with_cleanup(result, recovery);
            }
            if request.is_none() {
                crate::warn(format_args!(
                    "cannot update application exclusions. {error:#}"
                ));
            }
        }
        if let Some(mut peer) = request {
            let reply = result.map_or_else(|e| format!("{e:#}"), |_| READY.to_owned());
            let _ = peer.stream.write_all(reply.as_bytes());
        }
        Ok(())
    }

    fn update_classes(&mut self, request: Option<&Peer>, reconnect: bool) -> Result<()> {
        let session = self
            .exclusions
            .as_mut()
            .context("Application exclusions are unavailable.")?;
        let mut classes = if reconnect {
            saved(&self.lease)?
        } else {
            session.active.clone()
        };
        // No mount or kernel dependency for a normal VPN connection.
        if request.is_none() && classes.is_empty() {
            return Ok(());
        }
        let classifier = match &mut session.classifier {
            Some(classifier) => classifier,
            slot @ None => slot.insert(Classifier::open()?),
        };
        revalidate(
            &self.lease,
            &mut classes,
            reconnect,
            |uid| {
                classifier.populated(uid).unwrap_or_else(|error| {
                    // An unreadable grant must be revoked as well.
                    crate::warn(format_args!(
                        "cannot inspect network class {uid}. {error:#}"
                    ));
                    None
                })
            },
            login::authorize,
        )?;
        if let Some(peer) = request {
            if let Some(routes) = &session.routes {
                routes.check()?;
            }
            classes.insert(peer.uid, classifier.enroll(peer)?);
        }
        if classes == session.active {
            return Ok(());
        }
        let policy = |phase| Policy {
            phase,
            allow_lan: self.allow_lan,
            peers: &self.peers,
            protocol: self.protocol,
        };
        if classes.is_empty() {
            self.expected = self.nft.apply(policy(Phase::Connected(&session.link)))?;
            if let Some(mut routes) = session.routes.take() {
                routes.close()?;
            }
        } else {
            let split = || policy(Phase::Excluding(&session.link, &classes));
            self.nft.check(split()).context("Application exclusions require nftables meta cgroup (net_cls), conntrack and NAT support.")?;
            let new_routes = session.routes.is_none().then(Routes::install).transpose()?;
            for (&uid, &id) in &classes {
                ensure!(
                    classifier.populated(uid)? == Some(id),
                    "The network class changed during setup. Try again."
                );
            }
            self.expected = self.nft.apply(split())?;
            if let Some(routes) = new_routes {
                session.routes = Some(routes);
            }
        }
        for &uid in session.active.keys() {
            if !classes.contains_key(&uid) {
                if let Err(error) = classifier.remove_empty(uid) {
                    crate::warn(format_args!("cannot remove network class {uid}. {error}"));
                }
            }
        }
        session.active = classes;
        if let Err(error) = remember(&self.lease, &session.active) {
            crate::warn(format_args!(
                "cannot save application exclusions for reconnect. {error:#}"
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_exclusion_errors_do_not_report_a_partial_message() {
        let text = "x".repeat(1023);
        assert_eq!(confirm(text.as_bytes()).unwrap_err().to_string(), text);
        let long = format!("{text}x");
        assert_eq!(
            confirm(long.as_bytes()).unwrap_err().to_string(),
            "The VPN did not confirm the exclusion."
        );
    }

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
    fn require_consistent_real_effective_saved_and_filesystem_uids() {
        assert!(same_user("Tgid:\t7\nUid:\t1000\t1000\t1000\t1000\n", 1000));
        for invalid in [
            "",
            "Uid: 0 0 0 0",
            "Uid: 1000 0 1000 1000",
            "Uid: 1000 1000",
            "Uid: 1000 1000 1000 0",
            "Uid: 1000 1000 999 1000",
        ] {
            assert!(!same_user(invalid, 1000));
        }
    }

    #[test]
    fn registry_contains_only_uids_and_kernel_ids() {
        let temp = crate::device::tests::StateDir::new();
        let dir = PrivateDir::open(temp.base(), true).unwrap().unwrap();
        let live = Classes::from([(1000, 7), (1001, 21), (1003, 42)]);
        assert!(saved(&dir).unwrap().is_empty());
        remember(&dir, &live).unwrap();
        assert_eq!(saved(&dir).unwrap(), live);
        remember(&dir, &Classes::new()).unwrap();
        assert!(saved(&dir).unwrap().is_empty());
        dir.publish(REGISTRY, b"bad", true).unwrap();
        assert!(saved(&dir).is_err());
    }

    #[test]
    fn an_oversized_registry_cannot_replace_the_last_readable_grant() {
        let temp = crate::device::tests::StateDir::new();
        let dir = PrivateDir::open(temp.base(), true).unwrap().unwrap();
        let previous = Classes::from([(1000, 7)]);
        remember(&dir, &previous).unwrap();
        let oversized = (0..4096).map(|uid| (uid, u64::MAX)).collect();
        assert!(remember(&dir, &oversized).is_err());
        assert_eq!(saved(&dir).unwrap(), previous);
    }

    #[test]
    fn reconnect_retires_changed_empty_and_unauthorized_classes() {
        let temp = crate::device::tests::StateDir::new();
        let dir = PrivateDir::open(temp.base(), true).unwrap().unwrap();
        let mut classes = Classes::from([(1000, 7), (1001, 21), (1002, 42), (1003, 55)]);
        remember(&dir, &classes).unwrap();
        // 1001 was recreated, 1002 exited, 1003 logged out and 1004 never
        // requested exclusion. Only 1000 should get a direct path back.
        let live = Classes::from([(1000, 7), (1001, 22), (1003, 55), (1004, 99)]);
        revalidate(
            &dir,
            &mut classes,
            true,
            |uid| live.get(&uid).copied(),
            |uid| {
                ensure!(uid != 1003, "logged out");
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(classes, Classes::from([(1000, 7)]));
        assert_eq!(saved(&dir).unwrap(), classes);

        // Periodic cleanup must not run loginctl or persist changes before
        // the firewall transaction has succeeded.
        revalidate(
            &dir,
            &mut classes,
            false,
            |_| None,
            |_| panic!("unexpected login check"),
        )
        .unwrap();
        assert!(classes.is_empty());
        assert_eq!(saved(&dir).unwrap(), Classes::from([(1000, 7)]));
    }
}
