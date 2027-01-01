//! nft(8) owns the Netlink encoding and version negotiation. Each update
//! is one atomic batch. Never flush the host ruleset or edit another table.
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::policy::{OWNER, Phase, Policy, TABLE};
use crate::{config::sealed_input, run_helper};

// A table listing or the complete DexGram table, never the host ruleset.
const MAX_NFT_BYTES: usize = 8 * 1024 * 1024;
// Leave time for independent withdrawal, engine shutdown and final blocking
// within the service's 90-second stop window.
const NFT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) trait Runner {
    fn run(&self, args: &[&str], input: Option<&str>) -> Result<Vec<u8>>;
}

pub(crate) struct Nft(&'static Path);

impl Nft {
    pub fn locate() -> Result<Self> {
        // Privileged operations must not look up nft via a caller's PATH.
        let executable = option_env!("DEXGRAM_NFT")
            .into_iter()
            .chain(["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/run/current-system/sw/bin/nft"])
            .map(Path::new)
            .find(|path| path.is_absolute() && path.is_file())
            .context("Cannot find nft. Install nftables or use the Nix package. TUN protection requires nft.")?;
        Ok(Self(executable))
    }
}

impl Runner for Nft {
    fn run(&self, args: &[&str], input: Option<&str>) -> Result<Vec<u8>> {
        let stdin = match input {
            Some(data) => Stdio::from(sealed_input(data.as_bytes())?),
            None => Stdio::null(),
        };
        let mut command = Command::new(self.0);
        command
            .env_clear()
            .env("LC_ALL", "C")
            .current_dir("/")
            .args(args)
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = run_helper(&mut command, MAX_NFT_BYTES, NFT_TIMEOUT, None)
            .context("Cannot execute nft.")?;
        if !output.status.success() {
            // Do not echo generated rules or any other firewall contents to the journal.
            let error = String::from_utf8_lossy(&output.stderr);
            let line = error.lines().next().unwrap_or("unknown error");
            bail!(
                "nft failed ({}). {}",
                output.status,
                line.chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect::<String>()
            );
        }
        Ok(output.stdout)
    }
}

#[derive(Debug, PartialEq)]
pub(super) struct Snapshot {
    pub label: String,
    entries: Vec<Value>,
}

impl Snapshot {
    pub fn exclusions(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| entry["chain"]["name"] == "split_route")
    }

    fn has_hook(&self, name: &str, kind: &str, hook: &str, policy: &str) -> bool {
        self.entries.iter().any(|entry| {
            let chain = &entry["chain"];
            chain["hook"] == hook
                && chain["policy"] == policy
                && chain["name"] == name
                && chain["type"] == kind
        })
    }
}

fn entries(output: &[u8]) -> Result<Vec<Value>> {
    #[derive(Deserialize)]
    struct Output {
        nftables: Vec<Value>,
    }

    let Output { mut nftables } = serde_json::from_slice(output)
        .map_err(|_| anyhow::anyhow!("nft must support JSON output."))?;
    nftables.retain(|entry| entry.get("metainfo").is_none());
    Ok(nftables)
}

pub(super) struct Firewall<R>(pub R);

impl<R: Runner> Firewall<R> {
    fn table(&self) -> Result<Snapshot> {
        let entries = entries(
            &self
                .0
                .run(&["-j", "-n", "list", "table", "inet", "dexgram_vpn"], None)?,
        )?;
        let chains = || entries.iter().filter_map(|v| v.get("chain"));
        let phase = chains()
            .filter_map(|chain| chain["name"].as_str())
            .find_map(|name| name.strip_prefix(OWNER)?.strip_prefix('_'))
            .filter(|phase| {
                matches!(
                    *phase,
                    "blocked" | "bootstrap" | "api" | "connecting" | "connected"
                )
            })
            .context("Refusing to modify an unrecognized inet dexgram_vpn table.")?
            .to_owned();
        Ok(Snapshot {
            label: phase,
            entries,
        })
    }

    pub fn inspect(&self) -> Result<Option<Snapshot>> {
        let tables = entries(&self.0.run(&["-j", "list", "tables"], None)?)?;
        let mut exists = false;
        for entry in tables {
            let table = &entry["table"];
            let (Some(family), Some(name)) = (table["family"].as_str(), table["name"].as_str())
            else {
                bail!("Unexpected nft table listing.");
            };
            exists |= family == "inet" && name == "dexgram_vpn";
        }
        exists.then(|| self.table()).transpose()
    }

    pub fn check(&self, policy: Policy<'_>) -> Result<()> {
        let replace = self.inspect()?.is_some();
        self.0
            .run(&["-c", "-f", "-"], Some(&policy.batch(replace)))?;
        Ok(())
    }

    pub fn apply(&self, policy: Policy<'_>) -> Result<Snapshot> {
        let batch = policy.batch(self.inspect()?.is_some());
        self.0
            .run(&["-f", "-"], Some(&batch))
            .context("Cannot apply the DexGram firewall policy.")?;
        let current = self.table()?;
        ensure!(
            current.label == policy.phase.label(),
            "Unexpected firewall state after applying rules."
        );
        for hook in ["input", "output", "forward"] {
            ensure!(
                current.has_hook(hook, "filter", hook, "drop"),
                "Missing default-drop firewall chain."
            );
        }
        if matches!(policy.phase, Phase::Excluding(..)) {
            ensure!(
                current.has_hook("split_route", "route", "output", "accept")
                    && current.has_hook("split_reply", "filter", "prerouting", "accept")
                    && current.has_hook("split_egress", "filter", "postrouting", "accept")
                    && current.has_hook("split_nat", "nat", "postrouting", "accept"),
                "Missing application exclusion hooks."
            );
        }
        let rules = current
            .entries
            .iter()
            .filter(|entry| entry.get("rule").is_some())
            .count();
        ensure!(
            rules == batch.matches("add rule ").count(),
            "Incomplete DexGram firewall rules."
        );
        Ok(current)
    }

    pub fn verify(&self, expected: &Snapshot) -> Result<()> {
        ensure!(
            &self.table()? == expected,
            "The DexGram firewall policy was changed externally."
        );
        Ok(())
    }

    pub fn remove(&self) -> Result<()> {
        if self.inspect()?.is_some() {
            self.0
                .run(&["-f", "-"], Some(&format!("delete table {TABLE}\n")))?;
            ensure!(
                self.inspect()?.is_none(),
                "DexGram firewall rules are still present."
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    const LIST: &[&str] = &["-j", "list", "tables"];
    const READ: &[&str] = &["-j", "-n", "list", "table", "inet", "dexgram_vpn"];
    const WRITE: &[&str] = &["-f", "-"];

    struct Step(&'static [&'static str], Option<String>, Option<Value>);
    struct Script(RefCell<VecDeque<Step>>);

    impl Runner for Script {
        fn run(&self, args: &[&str], input: Option<&str>) -> Result<Vec<u8>> {
            let Step(expected, batch, output) = self
                .0
                .borrow_mut()
                .pop_front()
                .expect("unexpected nft invocation");
            assert_eq!(args, expected);
            assert_eq!(input, batch.as_deref());
            Ok(serde_json::to_vec(
                &output.context("simulated nft rejection")?,
            )?)
        }
    }

    fn script(steps: Vec<Step>) -> Firewall<Script> {
        Firewall(Script(RefCell::new(steps.into())))
    }

    fn absent() -> Step {
        Step(
            LIST,
            None,
            Some(
                json!({"nftables":[{"table":{"family":"inet","name":"other"}}, {"table":{"family":"ip","name":"dexgram_vpn"}}]}),
            ),
        )
    }

    fn present() -> Step {
        Step(
            LIST,
            None,
            Some(json!({"nftables":[{"table":{"family":"inet","name":"dexgram_vpn"}}]})),
        )
    }

    fn rules(label: &str) -> Value {
        let mut objects = vec![
            json!({"metainfo":{"version":"1.0.0"}}),
            json!({"table":{"name":"dexgram_vpn", "family":"inet"}}),
            json!({"chain":{"name":label}}),
            json!({"chain":{"name":"output", "hook":"output", "policy":"drop", "type":"filter"}}),
            json!({"chain":{"name":"forward", "hook":"forward", "policy":"drop", "type":"filter"}}),
            json!({"chain":{"name":"input","hook":"input","policy":"drop","type":"filter"}}),
        ];
        for handle in 1..=11 {
            objects.push(json!({"rule":{"chain":"output","handle":handle}}));
        }
        json!({"nftables": objects})
    }

    fn blocked() -> Policy<'static> {
        Policy {
            phase: Phase::Blocked,
            allow_lan: false,
            peers: &[],
            protocol: crate::Protocol::Http2,
        }
    }

    #[test]
    fn one_atomic_replacement_then_readback_and_scoped_removal() {
        let current = rules("dexgram_v1_blocked");
        let read = || Step(READ, None, Some(current.clone()));
        let nft = script(vec![
            present(),
            Step(READ, None, Some(rules("dexgram_v1_connected"))),
            Step(WRITE, Some(blocked().batch(true)), Some(Value::Null)),
            read(),
            read(),
            present(),
            read(),
            Step(
                WRITE,
                Some("delete table inet dexgram_vpn\n".into()),
                Some(Value::Null),
            ),
            absent(),
            absent(),
        ]);
        let expected = nft.apply(blocked()).unwrap();
        nft.verify(&expected).unwrap();
        nft.remove().unwrap();
        nft.remove().unwrap();
        assert!(nft.0.0.borrow().is_empty());
    }

    #[test]
    fn dry_run_never_commits_or_creates_an_actual_table() {
        let nft = script(vec![
            absent(),
            Step(
                &["-c", "-f", "-"],
                Some(blocked().batch(false)),
                Some(Value::Null),
            ),
        ]);
        nft.check(blocked()).unwrap();
        assert!(nft.0.0.borrow().is_empty());
    }

    #[test]
    fn foreign_table_and_invalid_json_are_never_treated_as_an_empty_ruleset() {
        for label in [
            "other",
            "dexgram_v1",
            "dexgram_v1_unknown",
            "dexgram_v2_connected",
        ] {
            let steps = || vec![present(), Step(READ, None, Some(rules(label)))];
            assert!(script(steps()).remove().is_err());
            assert!(script(steps()).apply(blocked()).is_err());
        }
        assert!(entries(b"").is_err());
        for malformed in [
            json!({}),
            json!({"nftables":[null]}),
            json!({"nftables":[{"table":{}}]}),
        ] {
            let nft = script(vec![Step(LIST, None, Some(malformed))]);
            assert!(nft.inspect().is_err());
        }
        assert!(entries(br#"{"nftables":false}"#).is_err());
        assert!(
            script(vec![Step(LIST, None, None)])
                .apply(blocked())
                .is_err()
        );
    }

    #[test]
    fn rejected_or_incomplete_transactions_never_announce_protection() {
        let write = || Step(WRITE, Some(blocked().batch(false)), Some(Value::Null));
        let mut bad_hook = rules("dexgram_v1_blocked");
        bad_hook["nftables"][4]["chain"]["policy"] = json!("accept");
        let mut missing = rules("dexgram_v1_blocked");
        missing["nftables"].as_array_mut().unwrap().pop();
        for output in [
            None,
            Some(rules("dexgram_v1_api")),
            Some(bad_hook),
            Some(missing),
        ] {
            let nft = script(vec![absent(), write(), Step(READ, None, output)]);
            assert!(nft.apply(blocked()).is_err());
        }
        let nft = script(vec![
            present(),
            Step(READ, None, Some(rules("dexgram_v1_blocked"))),
            Step(WRITE, Some(blocked().batch(true)), None),
        ]);
        assert!(nft.apply(blocked()).is_err());
        assert!(nft.0.0.borrow().is_empty()); // no retry with relaxed rules
    }

    #[test]
    fn exclusion_readback_requires_a_postrouting_filter_separate_from_nat() {
        let link = crate::firewall::interface::Link {
            index: 12,
            addresses: vec!["172.16.0.2".parse().unwrap()],
        };
        let classes = crate::firewall::exclude::Classes::from([(1000, 42)]);
        let policy = || Policy {
            phase: Phase::Excluding(&link, &classes),
            allow_lan: false,
            peers: &[],
            protocol: crate::Protocol::Http2,
        };
        let batch = policy().batch(false);
        let mut table = rules("dexgram_v1_connected");
        let objects = table["nftables"].as_array_mut().unwrap();
        objects.retain(|entry| entry.get("rule").is_none());
        objects
            .extend((0..batch.matches("add rule ").count()).map(|i| json!({"rule":{"handle":i}})));
        for (name, kind, hook) in [
            ("split_route", "route", "output"),
            ("split_reply", "filter", "prerouting"),
            ("split_nat", "nat", "postrouting"),
        ] {
            objects
                .push(json!({"chain":{"name":name, "hook":hook, "type":kind, "policy":"accept"}}));
        }
        let apply = |output| {
            script(vec![
                absent(),
                Step(WRITE, Some(batch.clone()), Some(Value::Null)),
                Step(READ, None, Some(output)),
            ])
            .apply(policy())
        };
        assert!(apply(table.clone()).is_err());
        for hook in ["output", "postrouting"] {
            let mut observed = table.clone();
            observed["nftables"].as_array_mut().unwrap().push(json!({
                "chain":{"name":"split_egress", "hook":hook, "type":"filter", "policy":"accept"}
            }));
            assert_eq!(apply(observed).is_ok(), hook == "postrouting");
        }
    }

    #[test]
    fn integrity_check_detects_modified_rules_even_with_the_same_marker() {
        let current = rules("dexgram_v1_blocked");
        let mut changed = current.clone();
        changed["nftables"][6]["rule"]["handle"] = json!(999);
        let nft = script(vec![
            Step(READ, None, Some(current)),
            Step(READ, None, Some(changed)),
        ]);
        let expected = nft.table().unwrap();
        assert!(nft.verify(&expected).is_err());
    }
}
