//! A network class is independent of systemd's cgroup v2 hierarchy.
//! The kernel inherits it across fork and exec, even when a desktop app
//! moves its processes to a new systemd scope after the launcher exits.
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use rustix::fs::statfs;
use rustix::mount::{MountFlags, UnmountFlags, mount, unmount};

const MOUNT: &str = "/run/dexgram-vpn/net_cls";
const REQUIRED: &str = "Application exclusions require the Linux net_cls controller (CONFIG_CGROUP_NET_CLASSID=y, cgroup v1 net_cls enabled). The VPN can still run without it.";

// Separate from the policy-routing mark. No group or class names come
// from a caller. The UID is also checked on the actual socket by nft.
pub(super) fn class_id(uid: u32) -> u32 {
    // Reserve class zero for unclassified traffic. Map its one possible
    // collision to the value for Linux's invalid UID (-1).
    const BASE: u32 = 0x44470000;
    if uid == BASE { !BASE } else { BASE ^ uid }
}

pub(super) fn check_kernel() -> Result<()> {
    check_controller(Path::new("/proc"))
}

fn check_controller(proc: &Path) -> Result<()> {
    let controllers = fs::read_to_string(proc.join("cgroups")).context(REQUIRED)?;
    // The enabled column alone may not reflect a cgroup_no_v1 boot
    // restriction. The supervisor still tests the actual controller.
    let boot = fs::read_to_string(proc.join("cmdline"))
        .context("Cannot read /proc/cmdline to check net_cls boot restrictions.")?;
    require_controller(&controllers, &boot)
}

fn require_controller(controllers: &str, boot: &str) -> Result<()> {
    for arg in boot.split_ascii_whitespace().take_while(|arg| *arg != "--") {
        let Some((key, value)) = arg.split_once('=') else {
            continue;
        };
        if matches!(key, "cgroup_no_v1" | "cgroup_disable")
            && value
                .trim_matches('"')
                .split(',')
                .any(|item| item == "net_cls" || (key == "cgroup_no_v1" && item == "all"))
        {
            anyhow::bail!("The kernel boot option {key} disables net_cls. {REQUIRED}");
        }
    }
    ensure!(enabled(controllers), "{REQUIRED}");
    Ok(())
}

fn enabled(controllers: &str) -> bool {
    controllers.lines().any(|line| {
        let mut fields = line.split_ascii_whitespace();
        fields.next() == Some("net_cls")
            && fields.next().is_some_and(|s| s.parse::<u32>().is_ok())
            && fields.next().is_some_and(|s| s.parse::<u32>().is_ok())
            && fields.next() == Some("1")
            && fields.next().is_none()
    })
}

fn existing_mount(mounts: &str) -> Result<Option<PathBuf>> {
    for line in mounts.lines() {
        let Some((meta, fs)) = line.split_once(" - ") else {
            continue;
        };
        let mut fields = meta.split_ascii_whitespace();
        let root = fields.nth(3);
        let path = fields.next();
        let mut info = fs.split_ascii_whitespace();
        let is_cgroup = info.next() == Some("cgroup");
        let options = info.nth(1).unwrap_or_default();
        if is_cgroup && options.split(',').any(|v| v == "net_cls") {
            let path = path.context("Missing net_cls mount point.")?;
            ensure!(
                root == Some("/") && path.starts_with('/') && !path.contains('\\'),
                "The net_cls hierarchy is not fully accessible."
            );
            return Ok(Some(PathBuf::from(path)));
        }
        ensure!(
            path != Some(MOUNT),
            "The private net_cls mount point is occupied."
        );
    }
    Ok(None)
}

fn group_name(uid: u32) -> String {
    format!("dexgram-vpn-exclude-{uid}")
}

pub(super) fn membership(cgroups: &str) -> Option<&str> {
    cgroups.lines().find_map(|line| {
        let mut fields = line.splitn(3, ':');
        let hierarchy = fields.next()?;
        let controllers = fields.next()?;
        let path = fields.next()?;
        (hierarchy != "0" && controllers.split(',').any(|c| c == "net_cls")).then_some(path)
    })
}

pub(super) fn joined(cgroups: &str, uid: u32) -> bool {
    membership(cgroups).and_then(|path| path.strip_prefix('/')) == Some(group_name(uid).as_str())
}

pub(super) struct Classifier {
    root: PathBuf,
    mounted_here: bool,
}

impl Classifier {
    // Called lazily under the exclusive TUN lease. Use an existing controller
    // if available. A new mount is private to the root-owned runtime directory.
    pub(super) fn open() -> Result<Self> {
        check_kernel()?;
        let classifier = match existing_mount(&fs::read_to_string("/proc/self/mountinfo")?)? {
            Some(root) => Self {
                root,
                mounted_here: false,
            },
            None => {
                let root = PathBuf::from(MOUNT);
                create_directory(&root)?;
                ensure!(
                    fs::read_dir(&root)?.next().is_none(),
                    "The private net_cls directory is not empty."
                );
                mount(
                    "none", &root, "cgroup",
                    MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
                    "net_cls",
                ).context("Cannot mount net_cls. Check that the kernel allows the cgroup v1 net_cls controller and that the VPN service can mount it.")?;
                Self {
                    root,
                    mounted_here: true,
                }
            }
        };
        // CGROUP_SUPER_MAGIC from linux/magic.h. Never create control
        // files if a bind mount has hidden the actual cgroup filesystem.
        ensure!(
            statfs(&classifier.root)?.f_type == 0x27e0eb
                && classifier.root.join("net_cls.classid").is_file(),
            "The mounted filesystem does not expose a usable net_cls controller."
        );
        Ok(classifier)
    }

    fn path(&self, uid: u32) -> PathBuf {
        self.root.join(group_name(uid))
    }

    fn class(&self, uid: u32) -> io::Result<u32> {
        fs::read_to_string(self.path(uid).join("net_cls.classid"))?
            .trim()
            .parse()
            .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
    }

    pub(super) fn populated(&self, uid: u32) -> io::Result<Option<u64>> {
        let path = self.path(uid);
        let info = match fs::symlink_metadata(&path) {
            Ok(info) => info,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !info.is_dir() || info.uid() != 0 || self.class(uid)? != class_id(uid) {
            return Ok(None);
        }
        let mut members = fs::File::open(path.join("cgroup.procs"))?;
        Ok((members.read(&mut [0])? != 0).then_some(info.ino()))
    }

    // Only the authenticated launcher may be enrolled. Never take a PID
    // from a message or command line, or displace another classifier's job.
    pub(super) fn enroll(&self, peer: &super::exclude::Peer) -> Result<u64> {
        let uid = peer.uid();
        let path = self.path(uid);
        let created = create_directory(&path).context(
            "The VPN service needs a writable net_cls controller to create a network class.",
        )?;
        let result = self.attach_peer(peer, &path, created);
        if created && result.is_err() {
            return crate::with_cleanup(
                result,
                remove_group(&path).context("Cannot remove a new network class."),
            );
        }
        result
    }

    pub(super) fn close(&mut self) -> Result<()> {
        if std::mem::take(&mut self.mounted_here) {
            unmount(&self.root, UnmountFlags::empty())
                .context("Cannot unmount the private network classifier.")?;
        }
        Ok(())
    }

    fn attach_peer(&self, peer: &super::exclude::Peer, path: &Path, created: bool) -> Result<u64> {
        let uid = peer.uid();
        if created {
            fs::OpenOptions::new()
                .write(true)
                .open(path.join("net_cls.classid"))
                .and_then(|mut file| file.write_all(class_id(uid).to_string().as_bytes()))
                .context("Cannot assign the net_cls network class.")?;
        }
        ensure!(
            self.class(uid)? == class_id(uid),
            "The network class is already in use."
        );
        let mut procs = fs::OpenOptions::new()
            .write(true)
            .open(path.join("cgroup.procs"))
            .context("The VPN service needs write access to net_cls cgroup.procs.")?;
        attach(&mut procs, uid, peer.pid(), || peer.verify())?;
        self.populated(uid)?
            .context("The network class disappeared.")
    }

    pub(super) fn remove_empty(&self, uid: u32) -> io::Result<()> {
        match self.class(uid) {
            Ok(id) if id == class_id(uid) => remove_group(&self.path(uid)),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

fn remove_group(path: &Path) -> io::Result<()> {
    // Linux rejects rmdir if a new process joined since the last check.
    match fs::remove_dir(path) {
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::ResourceBusy) => {
            Ok(())
        }
        result => result,
    }
}

fn attach(
    mut procs: impl Write,
    uid: u32,
    pid: i32,
    verify: impl Fn() -> Result<String>,
) -> Result<()> {
    let pid = pid.to_string();
    let groups = verify()?;
    if !joined(&groups, uid) {
        ensure!(
            membership(&groups) == Some("/"),
            "The launcher is outside the root net_cls group. Cannot replace another network class."
        );
        procs
            .write_all(pid.as_bytes())
            .context("Cannot attach the launcher to net_cls.")?;
    }
    ensure!(
        joined(&verify()?, uid),
        "The launcher did not enter its network class."
    );
    Ok(())
}

fn create_directory(path: &Path) -> Result<bool> {
    let created = match fs::create_dir(path) {
        Ok(()) => true,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.into()),
    };
    let info = fs::symlink_metadata(path)?;
    ensure!(
        info.is_dir() && info.uid() == 0 && info.mode() & 0o022 == 0,
        "Unsafe net_cls directory."
    );
    Ok(created)
}

impl Drop for Classifier {
    fn drop(&mut self) {
        if let Err(error) = self.close() {
            crate::warn(format_args!("{error:#}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn missing_and_replaced_groups_cannot_restore_a_grant() {
        let tmp = crate::device::tests::StateDir::new();
        let classifier = Classifier {
            root: tmp.base().to_path_buf(),
            mounted_here: false,
        };
        assert!(classifier.populated(1000).unwrap().is_none());
        fs::write(classifier.path(1000), b"not a cgroup").unwrap();
        assert!(classifier.populated(1000).unwrap().is_none());
        assert!(classifier.remove_empty(1000).is_err());
        assert!(classifier.path(1000).is_file());

        let broken = Classifier {
            root: classifier.path(1000),
            mounted_here: false,
        };
        let error = broken.populated(1000).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotADirectory);
    }

    #[test]
    fn unreadable_boot_options_cannot_confirm_controller_support() {
        let state = crate::device::tests::StateDir::new();
        fs::write(state.base().join("cgroups"), "net_cls 0 1 1\n").unwrap();
        let error = check_controller(state.base()).unwrap_err();
        assert!(error.to_string().contains("cmdline"));
        assert_eq!(
            error.downcast_ref::<io::Error>().unwrap().kind(),
            ErrorKind::NotFound
        );
        fs::write(state.base().join("cmdline"), "").unwrap();
        check_controller(state.base()).unwrap();
    }

    #[test]
    fn detect_disabled_boot_controller_even_when_proc_reports_it_enabled() {
        let enabled = "net_cls 0 1 1";
        for boot in [
            "",
            "cgroup_no_v1=named",
            "cgroup_disable=memory",
            "foo=cgroup_no_v1=all",
            "-- cgroup_no_v1=net_cls",
        ] {
            require_controller(enabled, boot).unwrap();
        }
        for boot in [
            "cgroup_no_v1=all",
            "root=/dev/null cgroup_no_v1=cpu,net_cls",
            "cgroup_disable=net_cls",
            "cgroup_no_v1=\"all\"",
        ] {
            let error = require_controller(enabled, boot).unwrap_err().to_string();
            assert!(error.contains("net_cls") && error.contains("boot option"));
        }
        for absent in ["", "memory 0 1 1", "net_cls 0 1 0", "net_cls bad data 1"] {
            assert!(
                require_controller(absent, "")
                    .unwrap_err()
                    .to_string()
                    .contains("CONFIG_CGROUP_NET_CLASSID")
            );
        }
    }

    #[test]
    fn each_owner_has_a_distinct_nonzero_network_class() {
        let ids = [0, 1000, 1001, 0x44470000, 0x44470001, u32::MAX - 1];
        let values = ids.map(class_id);
        assert!(!values.contains(&0));
        assert_eq!(
            values
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            ids.len()
        );
    }

    #[test]
    fn enrollment_checks_membership_and_never_takes_over_another_classifier() {
        let root = "7:net_cls:/\n0::/user.slice/test.scope";
        let enrolled = "7:net_cls:/dexgram-vpn-exclude-1000";
        let mut writes = Vec::new();
        let assigned = Cell::new(false);
        attach(&mut writes, 1000, 42, || {
            Ok(if assigned.replace(true) {
                enrolled
            } else {
                root
            }
            .to_owned())
        })
        .unwrap();
        assert_eq!(writes, b"42");
        writes.clear();
        attach(&mut writes, 1000, 42, || Ok(enrolled.to_owned())).unwrap();
        for other in [
            "0::/user.slice",
            "1:net_cls:/another-vpn",
            "1:net_cls:/dexgram-vpn-exclude-1001",
        ] {
            assert!(attach(&mut writes, 1000, 42, || Ok(other.to_owned())).is_err());
        }
        assert!(attach(&mut writes, 1000, 42, || anyhow::bail!("stale peer")).is_err());
        assert!(writes.is_empty());
        assert!(attach(&mut writes, 1000, 42, || Ok(root.to_owned())).is_err());
    }

    #[test]
    fn identify_only_an_enabled_classifier_and_an_actual_controller_mount() {
        assert!(enabled(
            "#subsys_name hierarchy num_cgroups enabled\nnet_cls\t0\t1\t1\n"
        ));
        assert!(!enabled("net_cls 0 1 0\nnet_cls_fake 0 1 1\n"));
        assert!(!enabled("net_cls 0 1 1 extra"));
        assert!(!enabled("net_cls 0 1"));
        assert!(!enabled("net_cls 0 invalid 1"));
        let mount = "99 41 0:34 / /sys/fs/cgroup/net_cls rw - cgroup none rw,net_cls";
        assert_eq!(
            existing_mount(mount).unwrap(),
            Some("/sys/fs/cgroup/net_cls".into())
        );
        assert!(
            existing_mount(&mount.replace(" - cgroup ", " - tmpfs "))
                .unwrap()
                .is_none()
        );
        assert!(existing_mount(&mount.replace(" / /sys", " /other /sys")).is_err());
        assert!(existing_mount(&format!("1 2 0:2 / {MOUNT} rw - tmpfs none rw")).is_err());
    }

    #[test]
    fn a_new_systemd_scope_does_not_change_the_network_class() {
        for path in [
            "dexgramexclude.slice/run-33.scope",
            "app.slice/random-323.scope",
            "app.slice/another.scope/child",
        ] {
            let groups = format!(
                "4:net_cls:/dexgram-vpn-exclude-1000\n0::/user.slice/user-1000.slice/user@1000.service/{path}\n"
            );
            assert!(joined(&groups, 1000));
            assert!(!joined(&groups, 100));
            assert!(!joined(&groups, 1001));
        }
        assert_eq!(membership("0::/\n1:net_cls,net_prio:/"), Some("/"));
        assert_eq!(membership("0::/net_cls\n1:other_net_cls:/"), None);
        assert!(!joined("1:net_cls:/dexgram-vpn-exclude-1000/other", 1000));
    }
}
