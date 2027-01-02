//! Windows service integration. Keep the protocol and lifecycle testable
//! without requiring a driver or touching the host network.
#[cfg(windows)]
use dexgram_cli_support::foreground::service::{protocol, worker};
#[cfg(test)]
mod tests;

#[cfg(windows)]
mod bundle;
#[cfg(windows)]
mod client;
#[cfg(windows)]
mod firewall;
#[cfg(windows)]
mod host;
#[cfg(windows)]
mod manager;
#[cfg(windows)]
mod pipe;

#[cfg(windows)]
pub(super) use client::{check_service_idle, run};
#[cfg(windows)]
pub(super) use manager::uninstall_and_clear_user;

#[cfg(windows)]
const NAME: &str = "DexGramVPN";
