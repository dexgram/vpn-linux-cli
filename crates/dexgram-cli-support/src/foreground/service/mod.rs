//! Bounded local service protocol. The OS transport must authenticate its
//! peer before handing a channel to the controller.
#[cfg(any(windows, target_os = "macos"))]
pub mod client;
pub mod protocol;
#[cfg(unix)]
pub mod stream;
pub mod worker;

pub const PREVIOUS_FAILURE: &str = "The previous service session failed. Run 'dexgram-vpn disconnect' to see the error and clear the session.";

#[cfg(test)]
mod tests;
