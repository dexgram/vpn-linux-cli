//! One bounded request per local pipe. The account is a separate fixed-size
//! frame, so neither the request parser nor its diagnostics ever see it.
use std::time::Duration;

use crate::server_list_hint;
use crate::status::{MAX_REPLY_BYTES, Status};
use crate::trusttunnel::ProtocolChoice;
use anyhow::{Context, Result, anyhow, ensure};
use dexgram_core::{Account, DeviceFingerprint, Selection, valid_domain};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

// Allow a selection twice the size of a status, including JSON escaping.
const MAX_REQUEST: usize = 2 * MAX_REPLY_BYTES;
pub const LOCAL_TIMEOUT: Duration = Duration::from_secs(3);
// The personal CLI may need to create and sync the ID on a slow volume.
// Only the startup worker waits on this step. Status and stop stay responsive.
const DEVICE_TIMEOUT: Duration = Duration::from_secs(15);
// Per phase: login and catalog before the ID, then token, logout, config,
// gateway, traffic check and cleanup. A second attempt can add 60 seconds
// for handshake, config, gateway and cleanup (5 + 5 + 40 + 10).
const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);
const INVALID: &str = "Invalid DexGram service message.";
const ACK: &[u8] = b"OK";
const DEVICE: &[u8] = b"DEVICE";

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Intent {
    #[default]
    Connect,
    Protected,
    Replace(String),
}

impl Intent {
    pub(super) fn check(&self, current: &Status) -> Result<()> {
        ensure!(!current.is_unavailable(), "{}", super::PREVIOUS_FAILURE);
        match self {
            Self::Replace(domain) => ensure!(
                valid_domain(domain)
                    && current
                        .protected_domain()
                        .is_some_and(|active| active.eq_ignore_ascii_case(domain)),
                "The protected VPN gateway changed or is unavailable. Refresh status."
            ),
            Self::Connect | Self::Protected => ensure!(
                current.is_disconnected(),
                "A service tunnel is already active. Run 'dexgram-vpn disconnect' first."
            ),
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum Request {
    Status,
    Disconnect,
    Connect {
        selection: Selection,
        ipv4_only: bool,
        #[serde(default)]
        protocol: ProtocolChoice,
        #[serde(default)]
        intent: Intent,
    },
}

pub struct Channel<S>(pub S);

#[derive(Clone, Copy)]
enum Expected {
    Snapshot,
    VerifiedConnection,
    ProtectedConnection,
}

/// A message is one Windows pipe packet or one framed Unix socket write.
pub trait Messages {
    /// # Errors
    /// Reports an incomplete write, a timeout or a disconnected peer.
    fn send(&mut self, bytes: &[u8]) -> Result<()>;

    /// # Errors
    /// Rejects a truncated, oversized or late frame before exposing its contents.
    fn receive(&mut self, limit: usize, timeout: Duration) -> Result<Zeroizing<Vec<u8>>>;
}

impl<S: Messages> Channel<S> {
    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!((1..=MAX_REQUEST).contains(&bytes.len()), "{INVALID}");
        self.0.send(bytes)
    }

    /// # Errors
    /// Rejects invalid requests before reading a separate account frame.
    pub fn receive_request(&mut self) -> Result<Request> {
        let bytes = self.0.receive(MAX_REQUEST, LOCAL_TIMEOUT)?;
        // A parser error can echo arbitrary input, including account digits.
        let request = serde_json::from_slice(&bytes).map_err(|_| anyhow!("{INVALID}"))?;
        if let Request::Connect { selection, .. } = &request {
            selection.validate()?;
        }
        Ok(request)
    }

    pub(super) fn receive_account(&mut self) -> Result<Account> {
        let bytes = self.0.receive(16, LOCAL_TIMEOUT)?;
        ensure!(
            bytes.len() == 16 && bytes.iter().all(u8::is_ascii_digit),
            "{INVALID}"
        );
        Account::parse(std::str::from_utf8(&bytes)?)
    }

    pub(super) fn request_device(&mut self) -> Result<DeviceFingerprint> {
        self.send(DEVICE)?;
        let bytes = self
            .0
            .receive(36, DEVICE_TIMEOUT)
            .context("Cannot receive the personal installation ID.")?;
        DeviceFingerprint::parse(std::str::from_utf8(&bytes)?)
    }

    fn finish(&mut self, reply: &[u8]) -> Result<()> {
        self.send(reply)?;
        // Do not hand off the tunnel if the caller vanished during startup.
        ensure!(
            self.0.receive(ACK.len(), LOCAL_TIMEOUT)?.as_slice() == ACK,
            "{INVALID}"
        );
        Ok(())
    }

    /// # Errors
    /// Reports an invalid snapshot, a lost reply or a missing acknowledgement.
    pub fn reply(&mut self, status: Status) -> Result<()> {
        if status.is_disconnected() {
            // Disconnected is local knowledge and deliberately not decoded
            // from an arbitrary engine status document.
            return self.finish(b"IDLE");
        }
        self.finish(&status.encode()?)
    }

    pub(super) fn fail(&mut self, error: &anyhow::Error) -> Result<()> {
        let message = format!("ERROR {error:#}{}", server_list_hint(error));
        if message.len() <= MAX_REPLY_BYTES {
            self.finish(message.as_bytes())
        } else {
            self.finish(b"ERROR The VPN service failed. Check the bundle and try again.")
        }
    }

    fn response(&mut self, bytes: &[u8], expected: Expected) -> Result<Status> {
        let reply = match bytes {
            b"IDLE" => Ok(Status::disconnected()),
            _ if bytes.starts_with(b"ERROR ") => {
                let message = std::str::from_utf8(&bytes[b"ERROR ".len()..])?;
                Err(anyhow!("VPN service: {message}"))
            }
            _ => Ok(Status::decode_managed_tun(std::str::from_utf8(bytes)?).context(INVALID)?),
        };
        // An acknowledgement transfers ownership of a verified connection.
        // Never send one for a malformed or premature success reply.
        if !matches!(expected, Expected::Snapshot)
            && let Ok(status) = &reply
        {
            ensure!(
                status.connected(),
                "The VPN service did not verify the connection."
            );
            ensure!(
                !matches!(expected, Expected::ProtectedConnection)
                    || status.protected_domain().is_some(),
                "The VPN service did not confirm system traffic protection."
            );
        }
        match (reply, self.send(ACK)) {
            (result, Ok(())) => result,
            (Ok(_), Err(error)) => Err(error.context("Cannot acknowledge the service reply.")),
            (Err(error), Err(ack)) => {
                Err(error.context(format!("Cannot acknowledge the service failure ({ack:#}).")))
            }
        }
    }

    /// # Errors
    /// Rejects connect requests and propagates transport or service errors.
    /// A stop may already have started if the reply is lost.
    pub fn query(&mut self, request: &Request) -> Result<Status> {
        ensure!(!matches!(request, Request::Connect { .. }), "{INVALID}");
        self.send(&serde_json::to_vec(request)?)?;
        let reply = self.0.receive(MAX_REPLY_BYTES, LOCAL_TIMEOUT)?;
        self.response(&reply, Expected::Snapshot)
    }

    /// # Errors
    /// Reports failed startup or handoff. A replacement may have stopped
    /// the old engine and retained blocking filters before the error.
    pub fn connect(
        &mut self,
        intent: Intent,
        selection: Selection,
        ipv4_only: bool,
        protocol: ProtocolChoice,
        account: Account,
        device: impl FnOnce() -> Result<DeviceFingerprint>,
    ) -> Result<Status> {
        let expected = match intent {
            Intent::Connect => Expected::VerifiedConnection,
            Intent::Protected | Intent::Replace(_) => Expected::ProtectedConnection,
        };
        self.send(&serde_json::to_vec(&Request::Connect {
            selection,
            ipv4_only,
            protocol,
            intent,
        })?)?;
        self.send(account.expose_number().as_bytes())?;
        drop(account);
        let first = self.0.receive(MAX_REPLY_BYTES, STARTUP_TIMEOUT)?;
        ensure!(
            first.as_slice() == DEVICE || first.starts_with(b"ERROR "),
            "{INVALID}"
        );
        if first.as_slice() != DEVICE {
            return self.response(&first, expected);
        }
        self.send(device()?.as_str().as_bytes())?;
        let reply = self.0.receive(MAX_REPLY_BYTES, STARTUP_TIMEOUT)?;
        self.response(&reply, expected)
    }
}
