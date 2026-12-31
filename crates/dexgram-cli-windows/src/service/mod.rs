//! Windows service integration. Keep the protocol and lifecycle testable
//! without requiring a driver or touching the host network.
mod protocol;
#[cfg(test)]
mod tests;
mod worker;

#[cfg(windows)]
mod bundle;
#[cfg(windows)]
mod client;
#[cfg(windows)]
mod host;
#[cfg(windows)]
mod manager;
#[cfg(windows)]
mod pipe;

#[cfg(windows)]
use anyhow::Result;
#[cfg(windows)]
pub(super) use client::{check_service_idle, run};
#[cfg(windows)]
pub(super) use manager::uninstall_and_clear_user;

#[cfg(windows)]
const NAME: &str = "DexGramVPN";

const PREVIOUS_FAILURE: &str = "The previous service session failed. Run 'dexgram-vpn disconnect' to see the error and clear the session.";

#[cfg(windows)]
fn rollback(error: anyhow::Error, cleanup: Result<()>) -> Result<()> {
    match cleanup {
        Ok(()) => Err(error),
        Err(cleanup) => Err(error.context(format!("Cleanup also failed. {cleanup:#}"))),
    }
}
