//! Static WFP objects belong to the service, not to the TrustTunnel process.
//! Replace the entire DexGram policy in one transaction, including retries.
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use dexgram_cli_support::foreground::{Phase, Protection};
use wfp::{
    ActionType, AppIdConditionBuilder, FilterBuilder, FilterEngine, FilterEngineBuilder,
    FilterEnumerator, FilterWeight, Guid, InterfaceConditionBuilder, IpAddressConditionBuilder,
    Layer, LoopbackConditionBuilder, PortConditionBuilder, ProtocolConditionBuilder,
    ProviderBuilder, SubLayerBuilder, SubLayerEnumerator, Transaction,
};

const PROVIDER: Guid = Guid::from_u128(0xd135bff4_2233_4a4c_a2d2_72eea844f40c);
const SUBLAYER: Guid = Guid::from_u128(0x94c377eb_468e_41b5_88c0_a46003b7d562);
const NAME: &str = "DexGram VPN kill switch";
const SUBLAYER_WEIGHT: u16 = 100;

// A WFP filter is immutable. Remember the IDs returned by FwpmFilterAdd
// so replacing or deleting even one rule invalidates a connected snapshot.
#[derive(Default)]
pub(super) struct Policy {
    expected: BTreeSet<u64>,
}

fn engine() -> Result<FilterEngine> {
    FilterEngineBuilder::default()
        .transaction_timeout(Duration::from_secs(2))
        .open()
        .context("Cannot open the Windows Filtering Platform.")
}

fn installed(transaction: &Transaction<'_>) -> Result<Option<BTreeSet<u64>>> {
    let mut layers = SubLayerEnumerator::new(transaction)?;
    while let Some(layer) = layers.next() {
        let layer = layer?;
        if layer.guid() != SUBLAYER {
            continue;
        }
        ensure!(
            layer.provider() == Some(PROVIDER)
                && layer.name().as_deref() == Some(OsStr::new(NAME))
                && layer.weight() == SUBLAYER_WEIGHT
                && !layer.persistent(),
            "Unexpected WFP sublayer owner."
        );
        let mut filters = FilterEnumerator::new(transaction)?;
        let mut owned = BTreeSet::new();
        while let Some(filter) = filters.next() {
            let filter = filter?;
            if filter.provider() == Some(PROVIDER) {
                ensure!(
                    filter.name().as_deref() == Some(OsStr::new(NAME)),
                    "Unrecognized WFP filter."
                );
                owned.insert(filter.id());
            }
        }
        return Ok(Some(owned));
    }
    Ok(None)
}

fn inspect() -> Result<Option<BTreeSet<u64>>> {
    let mut session = engine()?;
    let transaction = Transaction::new(&mut session)?;
    let policy = installed(&transaction)?;
    transaction.abort()?;
    Ok(policy)
}

pub(super) fn retained() -> Result<bool> {
    Ok(inspect()?.is_some())
}

fn remove_filters(transaction: &Transaction<'_>, owned: BTreeSet<u64>) -> Result<()> {
    for id in owned {
        wfp::delete_filter(transaction, id)?;
    }
    Ok(())
}

pub(super) fn release() -> Result<()> {
    let mut session = engine()?;
    let transaction = Transaction::new(&mut session)?;
    let Some(owned) = installed(&transaction)? else {
        transaction.abort()?;
        return Ok(());
    };
    remove_filters(&transaction, owned)?;
    wfp::delete_sublayer(&transaction, SUBLAYER)?;
    wfp::delete_provider(&transaction, PROVIDER)?;
    transaction
        .commit()
        .context("Cannot release the DexGram kill switch. Retry disconnect.")?;
    ensure!(!retained()?, "DexGram filters are still installed.");
    Ok(())
}

fn install(
    transaction: &Transaction<'_>,
    peers: &[SocketAddr],
    phase: Phase<'_>,
    application: Option<&Path>,
) -> Result<BTreeSet<u64>> {
    phase.validate(peers)?;
    ensure!(
        application.is_none() == matches!(phase, Phase::Blocked),
        "Unexpected application exception in the VPN policy."
    );
    if let Some(previous) = installed(transaction)? {
        remove_filters(transaction, previous)?;
    } else {
        ProviderBuilder::default()
            .name(NAME)
            .guid(PROVIDER)
            .add(transaction)?;
        SubLayerBuilder::default()
            .name(NAME)
            .provider(PROVIDER)
            .guid(SUBLAYER)
            .weight(SUBLAYER_WEIGHT)
            .add(transaction)?;
    }
    let mut filters = BTreeSet::new();
    // ALE restricts new direct connections to the installed application.
    // Transport layers also cover flows opened before the route change.
    for (layer, ipv6, authorize) in [
        (Layer::ConnectV4, false, true),
        (Layer::ConnectV6, true, true),
        (Layer::OutboundTransportV4, false, false),
        (Layer::OutboundTransportV6, true, false),
    ] {
        let rule = || {
            FilterBuilder::default()
                .name(NAME)
                .provider(PROVIDER)
                .sublayer(SUBLAYER)
                .layer(layer)
        };
        filters.insert(
            rule()
                .action(ActionType::Block)
                .weight(FilterWeight::Exact(1))
                .add(transaction)?,
        );
        let permit = || {
            rule()
                .action(ActionType::Permit)
                .weight(FilterWeight::Exact(2))
        };
        filters.insert(
            permit()
                .condition(LoopbackConditionBuilder::new().build())
                .add(transaction)?,
        );
        let Some(application) = application else {
            continue;
        };
        if matches!(phase, Phase::Tunnel(_)) {
            filters.insert(
                permit()
                    .condition(
                        InterfaceConditionBuilder::local()
                            .alias("DexGram VPN")?
                            .build(),
                    )
                    .add(transaction)?,
            );
        }
        for gateway in peers.iter().filter(|addr| addr.is_ipv6() == ipv6) {
            let udp = (!matches!(phase, Phase::Authenticate)).then(ProtocolConditionBuilder::udp);
            for protocol in std::iter::once(ProtocolConditionBuilder::tcp()).chain(udp) {
                let address = IpAddressConditionBuilder::remote();
                let address = match gateway.ip() {
                    IpAddr::V4(ip) => address.host_v4(ip),
                    IpAddr::V6(ip) => address.host_v6(ip),
                };
                let mut allow = permit()
                    .condition(address.build())
                    .condition(protocol.build())
                    .condition(PortConditionBuilder::remote().equal(gateway.port()).build());
                if authorize {
                    allow =
                        allow.condition(AppIdConditionBuilder::new().equal(application)?.build());
                }
                filters.insert(allow.add(transaction)?);
            }
        }
    }
    Ok(filters)
}

impl Protection for Policy {
    fn replace(&mut self, peers: &[SocketAddr], phase: Phase<'_>) -> Result<()> {
        if let Phase::Tunnel(name) = phase {
            ensure!(name == "WINTUN", "Unexpected Windows VPN interface.");
        }
        let application = match phase {
            Phase::Authenticate => Some(super::bundle::directory()?.join(super::bundle::EXE)),
            Phase::Gateway | Phase::Tunnel(_) => {
                Some(super::bundle::directory()?.join("trusttunnel_client.exe"))
            }
            Phase::Blocked => None,
        };
        let mut session = engine()?;
        let transaction = Transaction::new(&mut session)?;
        let filters = install(&transaction, peers, phase, application.as_deref())
            .context("Cannot install the Windows kill switch.")?;
        transaction
            .commit()
            .context("Cannot commit the DexGram firewall policy.")?;
        self.expected = filters;
        Ok(())
    }

    fn verify(&self) -> Result<()> {
        ensure!(
            !self.expected.is_empty() && inspect()?.as_ref() == Some(&self.expected),
            "The Windows VPN firewall rules changed."
        );
        Ok(())
    }
}

#[test]
#[ignore = "requires an elevated Windows test runner with WFP"]
fn windows_accepts_ipv4_and_ipv6_rules_in_aborted_transactions() -> Result<()> {
    let test_binary = std::env::current_exe()?;
    let gateways = ["192.0.2.1:443".parse()?, "[2001:db8::2]:443".parse()?];
    let mut session = engine()?;
    for (phase, rule_count) in [
        (Phase::Blocked, 8),
        (Phase::Authenticate, 12),
        (Phase::Gateway, 16),
    ] {
        let transaction = Transaction::new(&mut session)?;
        let check = || -> Result<()> {
            ensure!(
                installed(&transaction)?.is_none(),
                "VPN filters already present."
            );
            let blocked = matches!(phase, Phase::Blocked);
            let peers = if blocked { &[][..] } else { &gateways };
            let application = (!blocked).then_some(test_binary.as_path());
            let filters = install(&transaction, peers, phase, application)?;
            ensure!(
                filters.len() == rule_count,
                "Unexpected number of WFP rules."
            );
            Ok(())
        };
        let result = check();
        dexgram_cli_support::with_cleanup(
            result,
            transaction.abort().context("WFP rollback failed."),
        )?;
        ensure!(!retained()?, "An aborted transaction left VPN filters.");
    }
    Ok(())
}
