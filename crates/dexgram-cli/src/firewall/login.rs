//! Authorize an ordinary account only while it has a local, active login.
//! The user manager itself (which may linger after logout) is not a login.
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};

// Only the session IDs and four selected properties of one user are needed.
const MAX_SESSION_BYTES: usize = 64 * 1024;
// Bound each of the two logind calls within the launcher's eight seconds.
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

fn loginctl() -> Result<&'static Path> {
    option_env!("DEXGRAM_LOGINCTL")
        .into_iter()
        .chain([
            "/run/current-system/sw/bin/loginctl",
            "/usr/bin/loginctl",
            "/bin/loginctl",
        ])
        .map(Path::new)
        .find(|path| path.is_absolute() && path.is_file())
        .context("Local authorization requires systemd-logind and loginctl.")
}

fn query(args: &[&str]) -> Result<String> {
    let mut command = Command::new(loginctl()?);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("SYSTEMD_BUS_TIMEOUT", "2s")
        .current_dir("/")
        .args(["--no-pager", "--no-ask-password"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let output = crate::run_helper(&mut command, MAX_SESSION_BYTES, QUERY_TIMEOUT, None)
        .context("Cannot check local sessions with loginctl")?;
    ensure!(
        output.status.success(),
        "Cannot verify the local login with systemd-logind."
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn active_local(uid: u32, sessions: &str) -> bool {
    let user = format!("User={uid}");
    sessions.split("\n\n").any(|block| {
        let has = |value: &str| block.lines().any(|line| line == value);
        has(&user)
            && has("Active=yes")
            && has("Remote=no")
            && [
                "Class=user",
                "Class=user-early",
                "Class=user-light",
                "Class=user-early-light",
            ]
            .iter()
            .any(|class| has(class))
    })
}

/// Require an active local session for an unprivileged socket peer.
///
/// # Errors
/// Denies access if logind cannot establish the session.
pub fn authorize(uid: u32) -> Result<()> {
    authorize_with(uid, query)
}

fn authorize_with(uid: u32, query: impl Fn(&[&str]) -> Result<String>) -> Result<()> {
    if uid == 0 {
        return Ok(());
    }
    let sessions = query(&[
        "show-user",
        "--property=Sessions",
        "--value",
        &uid.to_string(),
    ])?;
    let mut args = vec![
        "show-session",
        "-p",
        "User",
        "-p",
        "Class",
        "-p",
        "Active",
        "-p",
        "Remote",
        "--",
    ];
    ensure!(
        !sessions.trim_ascii().is_empty(),
        "No session found. Log in locally first."
    );
    args.extend(sessions.split_ascii_whitespace());
    ensure!(
        active_local(uid, &query(&args)?),
        "An active local user session is required."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_queries_are_scoped_to_the_peer_and_fail_closed() {
        let local = "User=1000\nRemote=no\nClass=user\nActive=yes\n";
        authorize_with(1000, |args| match args {
            ["show-user", "--property=Sessions", "--value", "1000"] => Ok("1 c2\n".into()),
            [
                "show-session",
                "-p",
                "User",
                "-p",
                "Class",
                "-p",
                "Active",
                "-p",
                "Remote",
                "--",
                "1",
                "c2",
            ] => Ok(format!(
                "User=1000\nRemote=no\nClass=manager\nActive=yes\n\n{local}"
            )),
            _ => panic!("unexpected loginctl arguments {args:?}"),
        })
        .unwrap();
        assert!(authorize_with(1000, |_| Ok(String::new())).is_err());
        assert!(
            authorize_with(1000, |args| {
                assert_eq!(args[0], "show-user");
                Ok(" \t\n".into())
            })
            .is_err()
        );
        assert!(authorize_with(1000, |_| anyhow::bail!("logind unavailable")).is_err());
        authorize_with(0, |_| panic!("root has its own system slice")).unwrap();
    }

    #[test]
    fn one_session_must_satisfy_all_the_checks() {
        let local = "User=1000\nRemote=no\nClass=user\nActive=yes\n";
        assert!(active_local(1000, local));
        assert!(active_local(1000, &format!("Class=manager\n\n{local}")));
        assert!(!active_local(1001, local));
        for invalid in [
            local.replace("Remote=no", "Remote=yes"),
            local.replace("Class=user", "Class=manager"),
            local.replace("Class=user", "Class=background"),
            local.replace("Active=yes", "Active=no"),
            local.replace("User=1000", "User=10000"),
            local.replace("Remote=no", ""),
            "User=1000\nActive=yes\nRemote=yes\nClass=user\n\nUser=1001\nRemote=no\nClass=user\nActive=yes".to_owned(),
        ] {
            assert!(!active_local(1000, &invalid));
        }
    }
}
