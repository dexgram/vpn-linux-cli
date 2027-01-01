//! System protection for TUN mode. A process exit must never implicitly
//! reopen the network. Only a deliberate, successful stop can remove rules.
pub mod exclude;
mod interface;
#[cfg(test)]
mod lifecycle;
mod linux;
mod login;
mod net_cls;
#[cfg(all(test, feature = "netns-test"))]
mod netns;
mod policy;
mod routing;
mod state;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::{StopRequested, private::LockedDir, with_cleanup};
pub(crate) use interface::preflight as check_interface;
use linux::{Firewall, Nft, Runner, Snapshot};
pub use login::authorize as authorize_local_user;
pub(crate) use policy::INTERFACE;
use policy::{Phase, Policy};
use state::State;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KillSwitch {
    pub enabled: bool,
    pub lockdown: bool,
    pub allow_lan: bool,
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self {
            enabled: true,
            lockdown: false,
            allow_lan: true,
        }
    }
}

impl KillSwitch {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.enabled || !self.lockdown,
            "Lockdown requires the system kill switch."
        );
        Ok(())
    }

    fn blocked(&self) -> Policy<'static> {
        Policy {
            phase: Phase::Blocked,
            allow_lan: self.allow_lan,
            peers: &[],
            protocol: crate::Protocol::Http2,
        }
    }
}

fn firewall() -> Result<Firewall<Nft>> {
    state::root()?;
    Ok(Firewall(Nft::locate()?))
}

// Only call while holding the exclusive TUN lease. A SIGKILL can leave
// both our nft table and its two dedicated policy rules behind.
fn idle_firewall(settings: KillSwitch) -> Result<Firewall<Nft>> {
    let nft = firewall()?;
    recover_exclusions(&nft, settings, routing::Routes::recover)?;
    Ok(nft)
}

fn recover_exclusions<R: Runner>(
    nft: &Firewall<R>,
    settings: KillSwitch,
    recover: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if nft.inspect()?.is_some_and(|snapshot| snapshot.exclusions())
        && let Err(error) = recover()
    {
        // Never keep a stale direct exit just because one policy rule is
        // unavailable or now belongs to another routing manager.
        let result = Err(error.context("Cannot remove previous application exclusion routes."));
        return match nft.apply(settings.blocked()) {
            Ok(_) => {
                result.context("Internet blocked. Check the exclusion routes before reconnecting.")
            }
            Err(error) => with_cleanup(
                result,
                Err(error.context(
                    "Cannot confirm the blocking policy. Check 'sudo dexgram-vpn firewall status'.",
                )),
            ),
        };
    }
    Ok(())
}

/// Validate a complete representative dual-stack ruleset in nft check mode.
/// No rules are committed. The interface index is a numeric test value.
///
/// # Errors
/// Requires root and a working `nft` that accepts the generated rules.
pub fn check() -> Result<()> {
    let nft = firewall()?;
    let peers = ["192.0.2.1:443".parse()?, "[2001:db8::1]:443".parse()?];
    for protocol in [crate::Protocol::Http2, crate::Protocol::Http3] {
        nft.check(Policy {
            phase: Phase::Connected(&interface::Link {
                index: 1,
                addresses: peers.iter().map(|a: &SocketAddr| a.ip()).collect(),
            }),
            allow_lan: true,
            peers: &peers,
            protocol,
        })?;
    }
    Ok(())
}

/// The last kernel policy is distinct from the user preference and from
/// the engine's connection state, particularly after a process crash.
///
/// # Errors
/// Returns `Ok(None)` for an absent table. Inspection failures and ownership
/// conflicts are errors.
pub fn status() -> Result<Option<String>> {
    Ok(installed_policy()?.map(|snapshot| {
        if snapshot.exclusions {
            format!("{} · application exclusions active", snapshot.policy)
        } else {
            snapshot.policy
        }
    }))
}

/// Only public metadata, never nftables rules or peer addresses.
#[derive(Serialize)]
pub struct InstalledPolicy {
    policy: String,
    exclusions: bool,
}

/// Inspect the kernel table independently of the connection and preferences.
///
/// # Errors
/// Rejects inspection errors and tables without a recognized ownership marker.
pub fn installed_policy() -> Result<Option<InstalledPolicy>> {
    Ok(firewall()?.inspect()?.map(|snapshot| InstalledPolicy {
        exclusions: snapshot.exclusions(),
        policy: snapshot.label,
    }))
}

/// Use the persistent override when present, otherwise the service default.
///
/// # Errors
/// Fails on insufficient privileges or if the stored override cannot be locked
/// or decoded.
pub fn lockdown(default: KillSwitch) -> Result<bool> {
    Ok(State::lock()?.preference()?.unwrap_or(default.lockdown))
}

/// Persist a machine-wide override. None restores the system profile's value.
/// Never tear down a live session's policy, even when switching lockdown off.
///
/// # Errors
/// Fails on conflicting protection settings or a failed state or firewall
/// update. An applied policy can outlive a failed preference write.
pub fn set_lockdown(default: KillSwitch, preference: Option<bool>) -> Result<bool> {
    update_lockdown(State::lock()?, default, preference, |idle| {
        if !idle {
            return firewall();
        }
        if !preference.unwrap_or(default.lockdown) {
            interface::ensure_free()?;
        }
        idle_firewall(default)
    })
}

fn update_lockdown<R: Runner>(
    state: State,
    default: KillSwitch,
    preference: Option<bool>,
    open_firewall: impl FnOnce(bool) -> Result<Firewall<R>>,
) -> Result<bool> {
    let enabled = preference.unwrap_or(default.lockdown);
    // Keep a single lease through the idle checks and the policy change.
    let lease = state.lease()?;
    let nft = open_firewall(lease.is_some())?;
    if enabled {
        ensure!(
            default.enabled,
            "Enable the system kill switch before turning on lockdown."
        );
        if lease.is_some() {
            nft.apply(default.blocked())?;
        } else {
            ensure!(
                nft.inspect()?.is_some(),
                "The active TUN is not protected. Stop it before enabling lockdown."
            );
        }
    }
    let saved = state.store(preference);
    if enabled && lease.is_some() {
        saved.context("Internet blocked. Cannot confirm the saved lockdown preference.")?;
    } else {
        saved?;
    }
    if !enabled && lease.is_some() {
        nft.remove().context(
            "Saved preference updated. Effective lockdown is off, but firewall removal is unconfirmed. Check 'sudo dexgram-vpn firewall status'."
        )?;
    }
    Ok(enabled)
}

/// Run from the early systemd unit. SOCKS-only installations without an
/// explicit lockdown preference have no nftables dependency.
///
/// # Errors
/// Reports lock and policy errors. A damaged preference triggers a blocking
/// policy when idle before the error is returned.
pub fn early_boot(tun: Option<KillSwitch>) -> Result<()> {
    restore_on_boot(State::lock()?, tun, firewall)
}

fn restore_on_boot<R: Runner>(
    state: State,
    tun: Option<KillSwitch>,
    open_firewall: impl FnOnce() -> Result<Firewall<R>>,
) -> Result<()> {
    let settings = tun.unwrap_or_default();
    let preference = state.preference();
    // A damaged override may have been "on". Apply the restrictive policy
    // before returning the error, even without a configured TUN service.
    let locked = match &preference {
        Ok(value) => value.unwrap_or(settings.lockdown),
        Err(_) => true,
    };
    if (tun.is_some() && settings.enabled) || locked {
        let restore = state.lease().and_then(|lease| {
            if let Some(_lease) = lease {
                open_firewall()?.apply(settings.blocked())?;
            }
            Ok(())
        });
        return with_cleanup(preference.map(drop), restore);
    }
    Ok(())
}

/// Explicit recovery after a failed or forcibly stopped TUN. This command
/// never disables lockdown or removes rules from an active session.
///
/// # Errors
/// Fails if the host is locked down, a tunnel is in use or safe removal cannot
/// be confirmed.
pub fn release(default: KillSwitch) -> Result<()> {
    let state = State::lock()?;
    let _lease = state
        .lease()?
        .context("A TUN session is running. Disconnect it first.")?;
    ensure!(
        !state.preference()?.unwrap_or(default.lockdown),
        "Lockdown is enabled. Run 'sudo dexgram-vpn lockdown-mode set off' to disable it."
    );
    interface::ensure_free()?;
    idle_firewall(default)?.remove()
}

pub(crate) struct Protection<R = Nft> {
    nft: Firewall<R>,
    allow_lan: bool,
    expected: Snapshot,
    checked: Instant,
    peers: Vec<SocketAddr>,
    protocol: crate::Protocol,
    exclusions: Option<exclude::Exclusions>,
    // Drop the routing rules before releasing the runtime directory lock.
    lease: LockedDir,
}

impl<R: Runner> Protection<R> {
    fn install(&mut self, phase: Phase<'_>) -> Result<()> {
        self.expected = self.nft.apply(Policy {
            phase,
            peers: &self.peers,
            protocol: self.protocol,
            allow_lan: self.allow_lan,
        })?;
        self.checked = Instant::now();
        Ok(())
    }

    pub fn bootstrap(&mut self, peers: Vec<SocketAddr>) -> Result<()> {
        self.peers = peers;
        self.install(Phase::Bootstrap)
    }

    pub fn api(&mut self, peers: Vec<SocketAddr>) -> Result<()> {
        self.peers = peers;
        self.install(Phase::Api)
    }

    pub fn connecting(&mut self, peers: Vec<SocketAddr>, protocol: crate::Protocol) -> Result<()> {
        self.protocol = protocol;
        self.peers = peers;
        self.install(Phase::Connecting)
    }

    pub fn link(&mut self, connected: bool, stop: &AtomicBool) -> Result<()> {
        if connected {
            let link = interface::ready(stop)?;
            self.install(Phase::Connected(&link))?;
            self.listen_for_exclusions(link)
        } else {
            let result = self.install(Phase::Connecting);
            with_cleanup(result, self.close_exclusions())
        }
    }

    pub fn withdraw_exclusions(&mut self) -> Result<()> {
        let result = if self.expected.exclusions() {
            self.install(Phase::Connecting)
        } else {
            Ok(())
        };
        with_cleanup(result, self.close_exclusions())
    }

    fn integrity_failure(&mut self, error: anyhow::Error) -> Result<()> {
        // Close exits before waiting for TrustTunnel to shut down.
        self.peers.clear();
        let restore = self
            .install(Phase::Blocked)
            .context("Cannot restore the changed firewall policy.");
        let result = Err(error.context("Firewall integrity check failed. Stopping the tunnel."));
        with_cleanup(with_cleanup(result, restore), self.close_exclusions())
    }

    pub fn verify(&mut self) -> Result<()> {
        let request = self
            .exclusions
            .as_ref()
            .and_then(exclude::Exclusions::request);
        if request.is_some() || self.checked.elapsed() >= Duration::from_secs(2) {
            self.checked = Instant::now();
            if let Err(error) = self.nft.verify(&self.expected) {
                return self.integrity_failure(error);
            }
            self.sync_exclusions(request, false)?;
        }
        Ok(())
    }
}

fn clean_stop(result: &Result<()>, stop: &AtomicBool, preserve: &AtomicBool) -> bool {
    // A handoff alone leaves stop unset. Only a deliberate stop may reopen traffic.
    stop.load(Ordering::Acquire)
        && !preserve.load(Ordering::Relaxed)
        && (result.is_ok() || result.as_ref().is_err_and(|e| e.is::<StopRequested>()))
}

pub(crate) fn with_protection(
    settings: Option<KillSwitch>,
    stop: &AtomicBool,
    preserve: &AtomicBool,
    start: impl FnOnce(Option<&mut Protection>) -> Result<()>,
) -> Result<()> {
    let Some(settings) = settings else {
        return start(None);
    };
    tun_session(
        settings,
        stop,
        preserve,
        State::lock,
        || idle_firewall(settings),
        start,
    )
}

fn tun_session<R: Runner>(
    settings: KillSwitch,
    stop: &AtomicBool,
    preserve: &AtomicBool,
    lock: impl Fn() -> Result<State>,
    open_firewall: impl FnOnce() -> Result<Firewall<R>>,
    start: impl FnOnce(Option<&mut Protection<R>>) -> Result<()>,
) -> Result<()> {
    settings.validate()?;
    let state = lock()?;
    let lease = state.lease()?.context("Another TUN session is running.")?;
    if !settings.enabled {
        ensure!(
            !state.preference()?.unwrap_or(settings.lockdown),
            "Lockdown is enabled. The system kill switch cannot be bypassed."
        );
        drop(state);
        return start(None);
    }
    let nft = open_firewall()?;
    let expected = nft
        .apply(settings.blocked())
        .context("Cannot confirm TUN protection. Check 'sudo dexgram-vpn firewall status'.")?;
    state.preference()?;
    drop(state);
    let mut protection = Protection {
        nft,
        expected,
        allow_lan: settings.allow_lan,
        peers: Vec::new(),
        protocol: crate::Protocol::Http2,
        exclusions: None,
        checked: Instant::now(),
        lease,
    };
    let result = start(Some(&mut protection));
    // Hold the state lock through the lease release when available. A failure
    // to lock must still remove all handshake and interface exceptions.
    let state;
    let preference = match lock() {
        Ok(locked) => {
            state = locked;
            state.preference()
        }
        Err(error) => Err(error.context("Cannot lock the lockdown preference.")),
    };
    let release = clean_stop(&result, stop, preserve)
        && matches!(preference, Ok(value) if !value.unwrap_or(settings.lockdown));
    let policy = if release {
        protection.nft.remove().context(
            "Failed to remove the system kill switch. Check 'sudo dexgram-vpn firewall status'.",
        )
    } else {
        protection.nft.apply(settings.blocked()).map(drop).context(
            "Cannot confirm the blocking policy. Check 'sudo dexgram-vpn firewall status'.",
        )
    };
    // Remove routing rules and drop the lease while the state is still locked.
    // A concurrent lockdown command must see the final, idle state.
    drop(protection);
    let result = with_cleanup(
        result,
        preference
            .map(drop)
            .context("Cannot confirm the lockdown preference."),
    );
    if !release && policy.is_ok() {
        result.context("Internet blocked by the kill switch. Reconnect or run 'sudo dexgram-vpn firewall release'.")
    } else {
        with_cleanup(result, policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clean_user_stop_can_release_the_policy() {
        let yes = AtomicBool::new(true);
        let no = AtomicBool::new(false);
        assert!(clean_stop(&Ok(()), &yes, &no));
        assert!(clean_stop(&Err(StopRequested.into()), &yes, &no));
        assert!(!clean_stop(&Ok(()), &no, &no));
        assert!(!clean_stop(&Ok(()), &yes, &yes));
        assert!(!clean_stop(
            &Err(anyhow::anyhow!("engine crash")),
            &yes,
            &no
        ));
    }

    #[test]
    fn a_proxy_never_opens_the_system_firewall() {
        let stop = AtomicBool::new(false);
        with_protection(None, &stop, &stop, |guard| {
            assert!(guard.is_none());
            Ok(())
        })
        .unwrap();
    }
}
