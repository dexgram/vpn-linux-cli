//! Exercise the real session and preference locks with a simulated kernel.
use std::cell::{Cell, RefCell};

use serde_json::json;

use super::*;
use crate::device::tests::StateDir;

struct Host {
    persistent: StateDir,
    runtime: StateDir,
    rules: RefCell<Option<String>>,
    reject: Cell<bool>,
}

impl Host {
    fn new() -> Self {
        Self {
            persistent: StateDir::new(),
            runtime: StateDir::new(),
            rules: RefCell::default(),
            reject: Cell::new(false),
        }
    }

    fn lock(&self) -> Result<State> {
        State::open(self.persistent.base(), self.runtime.base())
    }

    fn session(
        &self,
        stop: &AtomicBool,
        preserve: bool,
        run: impl FnOnce(&mut Protection<&Host>) -> Result<()>,
    ) -> Result<()> {
        tun_session(
            KillSwitch::default(),
            stop,
            &AtomicBool::new(preserve),
            || self.lock(),
            || Ok(Firewall(self)),
            |guard| run(guard.unwrap()),
        )
    }

    fn phase(&self) -> Option<String> {
        Firewall(self).inspect().unwrap().map(|s| s.label)
    }

    fn set(&self, value: bool) {
        update_lockdown(
            self.lock().unwrap(),
            KillSwitch::default(),
            Some(value),
            |_| Ok(Firewall(self)),
        )
        .unwrap();
    }
}

impl Runner for &Host {
    fn run(&self, args: &[&str], input: Option<&str>) -> Result<Vec<u8>> {
        let mut objects = Vec::new();
        match args {
            ["-f", "-"] => {
                ensure!(!self.reject.replace(false), "simulated failure");
                let batch = input.unwrap();
                *self.rules.borrow_mut() =
                    batch.contains("create table").then(|| batch.to_string());
            }
            ["-j", "list", "tables"] => {
                if self.rules.borrow().is_some() {
                    objects.push(json!({"table":{"name":"dexgram_vpn", "family":"inet"}}));
                }
            }
            ["-j", "-n", "list", "table", "inet", "dexgram_vpn"] => {
                let current = self.rules.borrow();
                let batch = current.as_ref().context("missing table")?;
                for line in batch.lines() {
                    let words: Vec<_> = line.split_whitespace().collect();
                    if line.starts_with("add chain") {
                        let name = words[4];
                        if words.len() == 5 {
                            objects.push(json!({"chain":{"name":name}}));
                        } else {
                            objects.push(json!({"chain":{"name":name,"hook":name,"type":"filter","policy":"drop"}}));
                        }
                    } else if line.starts_with("add rule") {
                        objects.push(json!({"rule":{"chain":words[4],"expr":line}}));
                    }
                }
            }
            _ => panic!("unexpected command"),
        }
        Ok(serde_json::to_vec(&json!({"nftables": objects}))?)
    }
}

#[test]
fn setup_fails_before_network_or_credentials_when_protection_is_unavailable() {
    let host = Host::new();
    host.reject.set(true);
    let result = host.session(&AtomicBool::new(false), false, |_| {
        panic!("unexpected login")
    });
    assert!(result.is_err());
    assert!(host.phase().is_none());
}

#[test]
fn exceptions_rotate_and_an_engine_error_returns_to_blocked() {
    let host = Host::new();
    let result = host.session(&AtomicBool::new(false), false, |guard| {
        assert_eq!(host.phase().as_deref(), Some("blocked"));
        guard.bootstrap(vec!["192.0.2.1:443".parse()?])?;
        assert_eq!(host.phase().as_deref(), Some("bootstrap"));
        guard.api(vec!["192.0.2.2:443".parse()?])?;
        assert!(!host.rules.borrow().as_ref().unwrap().contains("192.0.2.1"));
        guard.connecting(vec!["192.0.2.3:443".parse()?], crate::Protocol::Http3)?;
        {
            let rules = host.rules.borrow();
            let current = rules.as_ref().unwrap();
            assert!(current.contains("192.0.2.3 udp dport 443"));
            assert!(!current.contains("192.0.2.3 tcp dport 443"));
        }
        guard.connecting(vec!["192.0.2.3:443".parse()?], crate::Protocol::Http2)?;
        assert!(!host.rules.borrow().as_ref().unwrap().contains("192.0.2.2"));
        guard.link(false, &AtomicBool::new(false))?;
        assert_eq!(host.phase().as_deref(), Some("connecting"));
        {
            let rules = host.rules.borrow();
            let current = rules.as_ref().unwrap();
            assert!(current.contains("192.0.2.3 tcp dport 443"));
            assert!(!current.contains("192.0.2.3 udp dport 443"));
            assert!(!current.contains("192.0.2.2"));
            assert!(!current.contains("192.0.2.1"));
        }
        assert!(
            host.session(&AtomicBool::new(false), false, |_| panic!(
                "concurrent login"
            ))
            .is_err()
        );
        anyhow::bail!("engine failed")
    });
    assert!(format!("{:#}", result.unwrap_err()).contains("firewall release"));
    assert_eq!(host.phase().as_deref(), Some("blocked"));
    assert!(!host.rules.borrow().as_ref().unwrap().contains("skuid"));
}

#[test]
fn lockdown_changes_never_remove_live_rules_and_apply_on_clean_stop() {
    let host = Host::new();
    for enabled in [true, false] {
        let stop = AtomicBool::new(false);
        host.session(&stop, false, |guard| {
            guard.connecting(vec!["192.0.2.3:443".parse()?], crate::Protocol::Http2)?;
            host.set(enabled);
            assert_eq!(host.phase().as_deref(), Some("connecting"));
            stop.store(true, Ordering::Relaxed);
            Ok(())
        })
        .unwrap();
        assert_eq!(host.phase().as_deref(), enabled.then_some("blocked"));
    }
    host.set(true);
    assert_eq!(host.phase().as_deref(), Some("blocked"));
    host.set(false);
    assert!(host.phase().is_none());
}

#[test]
fn enabling_lockdown_rejects_an_actual_unprotected_session_until_it_stops() {
    let host = Host::new();
    let stop = AtomicBool::new(false);
    tun_session(
        KillSwitch {
            enabled: false,
            ..KillSwitch::default()
        },
        &stop,
        &stop,
        || host.lock(),
        || Ok(Firewall(&host)),
        |guard| {
            assert!(guard.is_none());
            let err = update_lockdown(host.lock()?, KillSwitch::default(), Some(true), |idle| {
                assert!(!idle);
                Ok(Firewall(&host))
            })
            .unwrap_err();
            assert!(err.to_string().contains("The active TUN is not protected"));
            assert_eq!(host.lock()?.preference()?, None);
            assert!(host.phase().is_none());
            Ok(())
        },
    )
    .unwrap();
    host.set(true);
    assert_eq!(host.phase().as_deref(), Some("blocked"));
}

#[test]
fn a_restart_or_external_flush_never_requests_a_clean_release() {
    let host = Host::new();
    let stop = AtomicBool::new(false);
    host.session(&stop, true, |_| {
        stop.store(true, Ordering::Relaxed);
        Ok(())
    })
    .unwrap();
    assert_eq!(host.phase().as_deref(), Some("blocked"));
    let result = host.session(&AtomicBool::new(false), false, |guard| {
        host.rules.replace(None);
        guard.checked -= Duration::from_secs(3);
        guard.verify()
    });
    assert!(format!("{:#}", result.unwrap_err()).contains("integrity"));
    assert_eq!(host.phase().as_deref(), Some("blocked"));
}

#[test]
fn a_disabled_session_cannot_bypass_a_saved_lockdown() {
    let host = Host::new();
    host.set(true);
    let stop = AtomicBool::new(false);
    let result = tun_session(
        KillSwitch {
            enabled: false,
            ..KillSwitch::default()
        },
        &stop,
        &stop,
        || host.lock(),
        || Ok(Firewall(&host)),
        |_| panic!("lockdown bypass"),
    );
    assert!(result.is_err());
    assert_eq!(host.phase().as_deref(), Some("blocked"));
}

#[test]
fn boot_blocks_before_a_tun_or_for_a_saved_lockdown_only() {
    let host = Host::new();
    let boot = |tun| restore_on_boot(host.lock().unwrap(), tun, || Ok(Firewall(&host)));
    boot(None).unwrap();
    assert!(host.phase().is_none());
    boot(Some(KillSwitch::default())).unwrap();
    assert_eq!(host.phase().as_deref(), Some("blocked"));
    host.set(false);
    boot(None).unwrap();
    assert!(host.phase().is_none());
    host.set(true);
    host.rules.replace(None); // reboot
    boot(None).unwrap();
    assert_eq!(host.phase().as_deref(), Some("blocked"));
}

#[test]
fn corrupt_lockdown_keeps_boot_and_teardown_blocked_without_peers() {
    let host = Host::new();
    host.set(true);
    let stop = AtomicBool::new(false);
    let result = host.session(&stop, false, |guard| {
        guard.connecting(vec!["192.0.2.3:443".parse()?], crate::Protocol::Http2)?;
        std::fs::write(host.persistent.base().join("dexgram-vpn/lockdown"), "bad")?;
        stop.store(true, Ordering::Relaxed);
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(host.phase().as_deref(), Some("blocked"));
    assert!(!host.rules.borrow().as_ref().unwrap().contains("skuid"));
    host.rules.replace(None);
    assert!(restore_on_boot(host.lock().unwrap(), None, || Ok(Firewall(&host))).is_err());
    assert_eq!(host.phase().as_deref(), Some("blocked"));
    host.set(false);
    assert!(host.phase().is_none());
}

#[test]
fn teardown_reports_both_the_engine_failure_and_the_rejected_block() {
    let host = Host::new();
    let error = host
        .session(&AtomicBool::new(false), false, |guard| {
            guard.connecting(vec!["192.0.2.3:443".parse()?], crate::Protocol::Http2)?;
            host.reject.set(true);
            anyhow::bail!("engine failed")
        })
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("engine failed") && message.contains("simulated failure"),
        "{message}"
    );
    assert!(!message.contains("Internet blocked"));
    assert_eq!(host.phase().as_deref(), Some("connecting"));
    assert!(host.lock().unwrap().lease().unwrap().is_some());
}

#[test]
fn teardown_preserves_an_engine_failure_when_the_lock_is_unavailable() {
    let host = Host::new();
    let first = Cell::new(true);
    let error = tun_session(
        KillSwitch::default(),
        &AtomicBool::new(false),
        &AtomicBool::new(false),
        || {
            ensure!(first.replace(false), "lock failed");
            host.lock()
        },
        || Ok(Firewall(&host)),
        |guard| {
            guard
                .unwrap()
                .connecting(vec!["192.0.2.3:443".parse()?], crate::Protocol::Http2)?;
            anyhow::bail!("engine failed")
        },
    )
    .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("engine failed") && message.contains("lock failed"),
        "{message}"
    );
    assert!(message.contains("Internet blocked"));
    assert_eq!(host.phase().as_deref(), Some("blocked"));
}

#[test]
fn a_failed_release_during_cancellation_is_not_a_clean_stop() {
    let host = Host::new();
    let stop = AtomicBool::new(false);
    let error = host
        .session(&stop, false, |_| {
            host.reject.set(true);
            stop.store(true, Ordering::Relaxed);
            Err(StopRequested.into())
        })
        .unwrap_err();
    assert!(!error.is::<StopRequested>());
    let message = format!("{error:#}");
    assert!(
        message.contains("Connection interrupted") && message.contains("simulated failure"),
        "{message}"
    );
}

#[test]
fn failed_removal_reports_the_saved_lockdown_preference() {
    let host = Host::new();
    host.set(true);
    host.reject.set(true);
    let error = update_lockdown(
        host.lock().unwrap(),
        KillSwitch::default(),
        Some(false),
        |_| Ok(Firewall(&host)),
    )
    .unwrap_err();
    assert_eq!(host.phase().as_deref(), Some("blocked"));
    assert_eq!(host.lock().unwrap().preference().unwrap(), Some(false));
    let message = format!("{error:#}");
    assert!(
        message.contains("simulated failure")
            && message.contains("lockdown is off")
            && message.contains("firewall status"),
        "{message}"
    );
}

#[test]
fn failed_stale_route_cleanup_blocks_the_old_exits_and_reports_both_failures() {
    let host = Host::new();
    let nft = Firewall(&host);
    let settings = KillSwitch::default();
    let link = interface::Link {
        index: 3,
        addresses: vec!["172.16.0.2".parse().unwrap()],
    };
    let classes = exclude::Classes::from([(1000, 7)]);
    let stale = Policy {
        phase: Phase::Excluding(&link, &classes),
        ..settings.blocked()
    };
    for rejected in [false, true] {
        host.rules.replace(Some(stale.batch(false)));
        host.reject.set(rejected);
        let error =
            recover_exclusions(&nft, settings, || anyhow::bail!("route conflict")).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("route conflict"));
        assert_eq!(message.contains("simulated failure"), rejected);
        if !rejected {
            assert_eq!(host.phase().as_deref(), Some("blocked"));
            recover_exclusions(&nft, settings, || panic!("no stale exclusions")).unwrap();
        }
    }
}

#[test]
fn failed_integrity_recovery_keeps_the_cause_and_attempts_final_blocking() {
    let host = Host::new();
    let error = host
        .session(&AtomicBool::new(false), false, |guard| {
            host.rules.replace(None);
            host.reject.set(true);
            guard.checked -= Duration::from_secs(3);
            guard.verify()
        })
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("missing table") && message.contains("simulated failure"),
        "{message}"
    );
    assert_eq!(host.phase().as_deref(), Some("blocked"));
}

#[test]
fn teardown_blocks_even_if_the_preference_lock_becomes_unavailable() {
    let host = Host::new();
    let first = Cell::new(true);
    let stop = AtomicBool::new(false);
    let error = tun_session(
        KillSwitch::default(),
        &stop,
        &AtomicBool::new(false),
        || {
            ensure!(first.replace(false), "preference lock unavailable");
            host.lock()
        },
        || Ok(Firewall(&host)),
        |guard| {
            guard
                .unwrap()
                .connecting(vec!["192.0.2.3:443".parse()?], crate::Protocol::Http2)?;
            assert_eq!(host.phase().as_deref(), Some("connecting"));
            stop.store(true, Ordering::Relaxed);
            Ok(())
        },
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("preference lock unavailable"));
    assert_eq!(host.phase().as_deref(), Some("blocked"));
    assert!(!host.rules.borrow().as_ref().unwrap().contains("skuid"));
    assert!(host.lock().unwrap().lease().unwrap().is_some());
}
