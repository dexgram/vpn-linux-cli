//! nft(8) owns the Netlink encoding and version negotiation. Each update
//! is one atomic batch. Never flush the host ruleset or edit another table.
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use super::exclude::{Slices, slice_path};
use super::policy::{OWNER, Phase, Policy, TABLE};

pub(crate) trait Runner {
    fn run(&self, args: &[&str], input: Option<&str>) -> Result<Vec<u8>>;
}

pub(crate) struct Nft(PathBuf);

impl Nft {
    pub fn locate() -> Result<Self> {
        // Privileged operations must not look up nft via a caller's PATH.
        let executable = option_env!("DEXGRAM_NFT")
            .into_iter()
            .chain(["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/run/current-system/sw/bin/nft"])
            .map(Path::new)
            .find(|path| path.is_absolute() && path.is_file())
            .context("Cannot find nft. Install nftables or use the Nix package. TUN protection requires nft.")?;
        Ok(Self(executable.to_owned()))
    }
}

impl Runner for Nft {
    fn run(&self, args: &[&str], input: Option<&str>) -> Result<Vec<u8>> {
        let mut child = Command::new(&self.0)
            .env_clear()
            .env("LC_ALL", "C")
            .current_dir("/")
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("Cannot execute nft.")?;
        let write = match input {
            Some(data) => child
                .stdin
                .take()
                .context("Missing nft input stream.")?
                .write_all(data.as_bytes()),
            None => Ok(()),
        };
        let output = child.wait_with_output().context("Cannot wait for nft.")?;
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
        write.context("Cannot send the complete policy to nft.")?;
        Ok(output.stdout)
    }
}

#[derive(Debug, PartialEq)]
pub(super) struct Snapshot {
    pub label: String,
    entries: Vec<Value>,
    pub slices: Slices,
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

// Some nft versions render a cgroup by path until systemd removes it,
// then by inode number. Compare the same kernel ID in both cases.
fn resolve_slices(entries: &mut [Value], slices: &Slices) {
    if slices.is_empty() {
        return;
    }
    let paths = slices
        .iter()
        .map(|(&uid, &id)| (slice_path(uid), id))
        .collect::<std::collections::BTreeMap<_, _>>();
    for expr in entries
        .iter_mut()
        .filter_map(|entry| entry.get_mut("rule")?.get_mut("expr")?.as_array_mut())
        .flatten()
    {
        if expr["match"]["left"]["socket"]["key"] != "cgroupv2" {
            continue;
        }
        let value = &expr["match"]["right"];
        let id = value
            .as_str()
            .and_then(|path| paths.get(path).copied())
            .or_else(|| value.as_u64());
        if let Some(id) = id {
            expr["match"]["right"] = Value::String(id.to_string());
        }
    }
}

fn entries(output: &[u8]) -> Result<Vec<Value>> {
    let mut doc: Value = serde_json::from_slice(output).context("nft must support JSON output.")?;
    let entries = doc["nftables"]
        .as_array_mut()
        .context("Unexpected nft JSON output.")?;
    Ok(entries
        .drain(..)
        .filter(|v| v.get("metainfo").is_none())
        .collect())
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
            slices: Slices::new(),
        })
    }

    pub fn inspect(&self) -> Result<Option<Snapshot>> {
        let tables = entries(&self.0.run(&["-j", "list", "tables"], None)?)?;
        let exists = tables
            .iter()
            .filter_map(|v| v.get("table"))
            .any(|t| t["family"] == "inet" && t["name"] == "dexgram_vpn");
        if exists {
            Ok(Some(self.table()?))
        } else {
            Ok(None)
        }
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
        let mut current = self.table()?;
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
        if let Phase::Excluding(_, slices) = policy.phase {
            ensure!(
                current.has_hook("split_route", "route", "output", "accept")
                    && current.has_hook("split_reply", "filter", "prerouting", "accept")
                    && current.has_hook("split_nat", "nat", "postrouting", "accept"),
                "Missing application exclusion hooks."
            );
            resolve_slices(&mut current.entries, slices);
            current.slices.clone_from(slices);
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
        let mut current = self.table()?;
        resolve_slices(&mut current.entries, &expected.slices);
        ensure!(
            current.label == expected.label && current.entries == expected.entries,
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

    #[test]
    fn only_normalize_the_known_cgroup_comparison() {
        let user = slice_path(1000);
        let other = slice_path(1001);
        let mut rules = [json!({"rule":{"expr":[
            {"match":{"left":{"socket":{"key":"cgroupv2"}},"right":user}},
            {"match":{"left":{"socket":{"key":"cgroupv2"}},"right":other}},
            {"match":{"left":{"meta":{"key":"oifname"}},"right":user}},
            {"match":{"left":{"socket":{"key":"cgroupv2"}},"right":slice_path(0)}},
            {"match":{"left":{"socket":{"key":"cgroupv2"}},"right":42}}
        ]}})];
        resolve_slices(&mut rules, &Slices::from([(0, 40), (1000, 42)]));
        let expr = &rules[0]["rule"]["expr"];
        assert_eq!(expr[0]["match"]["right"], "42");
        assert_eq!(expr[1]["match"]["right"], other);
        assert_eq!(expr[2]["match"]["right"], user);
        assert_eq!(expr[3]["match"]["right"], "40");
        assert_eq!(expr[4]["match"]["right"], "42");
    }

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
        }
    }

    #[test]
    fn cgroup_removal_preserves_integrity_but_a_different_id_or_uid_does_not() {
        let read = |uid: u32, right: Value| {
            let mut table = rules("dexgram_v1_connected");
            table["nftables"][6]["rule"]["expr"] = json!([
                {"match":{"left":{"meta":{"key":"skuid"}},"right":uid}},
                {"match":{"left":{"socket":{"key":"cgroupv2","level":4}},"right":right}}
            ]);
            Step(READ, None, Some(table))
        };
        let nft = script(vec![
            read(1000, json!(slice_path(1000))),
            read(1000, json!(slice_path(1000))),
            read(1000, json!(42)),
            read(1000, json!("42")),
            read(1000, json!(43)),
            read(1000, json!(slice_path(1001))),
            read(1001, json!(42)),
        ]);
        let mut expected = nft.table().unwrap();
        expected.slices.insert(1000, 42);
        resolve_slices(&mut expected.entries, &expected.slices);
        for _ in 0..3 {
            nft.verify(&expected).unwrap();
        }
        for _ in 0..3 {
            assert!(nft.verify(&expected).is_err());
        }
        assert!(nft.0.0.borrow().is_empty());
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
