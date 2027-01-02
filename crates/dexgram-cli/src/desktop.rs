//! One systemd-accepted connection per request. The socket's group grants
//! access to the operations below, never to the root control socket itself.
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use dexgram_cli_support::json::{self, Version};
use dexgram_core::Selection;
use dexgram_vpn::{Client, ProtocolChoice, firewall};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect_unix, socket_with,
    sockopt::get_socket_peercred,
};
use rustix::process::geteuid;
use serde::{Deserialize, Serialize};

use crate::{cli, firewall_cli, report, systemd};

const SOCKET: &str = "/run/dexgram-vpn-desktop.sock";
// One control destination plus the command envelope. The reply is bounded
// separately so a status lookup never has to buffer an entire catalog.
const MAX_REQUEST: u64 = 4096;
const MAX_SHORT_REPLY: u64 = 8192;
const MAX_CATALOG_REPLY: u64 = 8 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
// The final byte belongs to the requesting CLI. A delivered denial is a
// completed socket transaction, even though the client's command failed.
const SUCCESS: u8 = 0;
const FAILURE: u8 = 1;
const LOGIN_REQUIRED: u8 = 2;

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "camelCase", deny_unknown_fields)]
pub enum Request {
    Status {
        version: Option<Version>,
    },
    Profile {
        json: bool,
    },
    List {
        selection: Selection,
        version: Option<Version>,
    },
    Firewall {},
    Lockdown {},
    Connect {
        selection: Selection,
        tun: bool,
        protocol: Option<ProtocolChoice>,
    },
    Disconnect {},
}

// Only status crosses the privileged boundary. HTTPS stays in the calling CLI.
pub fn system_status() -> Result<dexgram_cli_support::status::Status> {
    let (bytes, success) = Request::Status {
        version: Some(Version::V1),
    }
    .exchange()?;
    ensure!(success, "System VPN status unavailable.");
    dexgram_cli_support::status::Status::decode(std::str::from_utf8(&bytes)?)
}

impl Request {
    pub fn run(self) -> Result<()> {
        if geteuid().is_root() {
            return self.execute();
        }
        match self.exchange() {
            Ok((output, success)) => {
                cli::finish_output(io::stdout().lock().write_all(&output))?;
                ensure!(
                    success,
                    "System command failed. Check the VPN service and its profile."
                );
                Ok(())
            }
            Err(error) => self.unavailable(error),
        }
    }

    fn unavailable(&self, error: anyhow::Error) -> Result<()> {
        match self {
            Self::Status {
                version: Some(version),
            } => dexgram_cli_support::status::write_json_version(
                Err(error),
                *version,
                io::stdout().lock(),
            ),
            Self::List { version, .. } => json::report_catalog(Err(error), *version),
            Self::Profile { json: true } => report::profile_unavailable(error),
            Self::Firewall {} | Self::Lockdown {} => report::unavailable(error),
            _ => Err(error),
        }
    }

    fn exchange(&self) -> Result<(Vec<u8>, bool)> {
        if matches!(
            self,
            Self::List { .. } | Self::Profile { .. } | Self::Connect { .. }
        ) {
            Client::check_service_env()?;
        }
        let request = serde_json::to_vec(self)?;
        ensure!(
            request.len() as u64 <= MAX_REQUEST,
            "System request too long."
        );
        // A full systemd accept queue can block connect before a stream's
        // read/write timeouts apply. Fail the request instead of retrying it.
        let socket = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        connect_unix(&socket, &SocketAddrUnix::new(SOCKET)?).context(
            "Cannot access the DexGram desktop socket. Check group membership and dexgram-vpn-desktop.socket, or use sudo."
        )?;
        ensure!(
            get_socket_peercred(&socket)?.uid.is_root(),
            "Untrusted system VPN peer."
        );
        let socket = UnixStream::from(socket);
        socket.set_nonblocking(false)?;
        self.transact(socket, &request)
    }

    fn transact(&self, mut socket: UnixStream, request: &[u8]) -> Result<(Vec<u8>, bool)> {
        socket.set_write_timeout(Some(IO_TIMEOUT))?;
        socket.set_read_timeout(Some(match self {
            Self::Connect { .. } | Self::Disconnect {} => systemd::DESKTOP_TIMEOUT,
            Self::List { .. } => Duration::from_secs(90),
            // Includes two bounded nft calls or a query to the running VPN.
            _ => Duration::from_secs(15),
        }))?;
        socket.write_all(request)?;
        socket.shutdown(Shutdown::Write)?;
        let limit = if matches!(self, Self::List { .. }) {
            MAX_CATALOG_REPLY
        } else {
            MAX_SHORT_REPLY
        };
        read_reply(socket, limit)
    }

    fn execute(self) -> Result<()> {
        match self {
            Self::Status { version } => crate::show_connection(version),
            Self::Profile { json } => report::profile(true, json),
            Self::List { selection, version } => {
                let result = selection
                    .validate()
                    .and_then(|()| crate::system_list(&selection));
                json::report_catalog(result, version)
            }
            Self::Firewall {} => report::firewall_status(),
            Self::Lockdown {} => firewall_cli::lockdown(cli::Lockdown::Get { json: true }),
            Self::Connect {
                selection,
                tun,
                protocol,
            } => {
                selection.validate()?;
                systemd::connect(&selection, tun, protocol)
            }
            Self::Disconnect {} => systemd::stop(),
        }
    }
}

// Commands write normal CLI output to the socket, followed by one binary
// result code. Losing the worker before that final byte is always a failure.
fn read_reply(stream: impl Read, limit: u64) -> Result<(Vec<u8>, bool)> {
    let mut body = Vec::new();
    stream.take(limit + 2).read_to_end(&mut body)?;
    ensure!(
        body.len() as u64 <= limit + 1,
        "Oversized system VPN response."
    );
    let success = match body.pop() {
        Some(SUCCESS) => true,
        Some(FAILURE) => false,
        Some(LOGIN_REQUIRED) if body.is_empty() => anyhow::bail!(
            "Cannot verify an active local user session. Log in locally and check systemd-logind."
        ),
        _ => anyhow::bail!("Incomplete system VPN response."),
    };
    Ok((body, success))
}

fn read_request(stream: impl Read) -> Result<Request> {
    let mut body = Vec::new();
    stream.take(MAX_REQUEST + 1).read_to_end(&mut body)?;
    ensure!(
        body.len() as u64 <= MAX_REQUEST,
        "Oversized desktop request."
    );
    serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("Invalid desktop request."))
}

/// systemd enforces group membership at connect time. Reject an unexpected
/// listener and require an active local login for changes to system routing.
pub fn serve() -> Result<()> {
    ensure!(geteuid().is_root(), "The desktop worker must run as root.");
    let socket = UnixStream::from(rustix::io::dup(io::stdin())?);
    let metadata = std::fs::symlink_metadata(SOCKET)?;
    ensure!(
        socket.local_addr()?.as_pathname() == Some(Path::new(SOCKET))
            && metadata.file_type().is_socket()
            && metadata.uid() == 0
            && metadata.mode() & 0o777 == 0o660,
        "Invalid desktop control socket."
    );
    let peer = get_socket_peercred(&socket)?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    let request = read_request(&socket)?;
    let changes_routes = matches!(request, Request::Connect { .. } | Request::Disconnect {});
    let result = if changes_routes && firewall::authorize_local_user(peer.uid.as_raw()).is_err() {
        LOGIN_REQUIRED
    } else {
        // Keep private root diagnostics out of the reply. The query has
        // already written its public document, including any public error.
        match request.execute() {
            Ok(()) => SUCCESS,
            Err(_) => FAILURE,
        }
    };
    let mut out = io::stdout().lock();
    out.write_all(&[result])?;
    out.flush()
        .context("Cannot deliver the desktop command result.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_requests_are_bounded_and_do_not_accept_privileged_overrides() {
        for request in [
            r#"{"operation":"firewall","release":true}"#,
            r#"{"operation":"profile","json":true,"path":"/tmp/other"}"#,
            r#"{"operation":"connect","selection":{},"tun":true,"client":"/tmp/other"}"#,
            r#"{"operation":"connect","selection":{"dns":[]},"tun":true}"#,
            r#"{"operation":"login","account":"private-value"}"#,
            r#"{"operation":"disconnect","operation":"status"}"#,
            r#"{"operation":"status"}{}"#,
        ] {
            let err = read_request(request.as_bytes()).err().unwrap();
            assert!(!format!("{err:#}").contains("private-value"));
        }
        let mut padded = br#"{"operation":"disconnect"}"#.to_vec();
        padded.resize(MAX_REQUEST as usize, b' ');
        assert!(matches!(
            read_request(&padded[..]),
            Ok(Request::Disconnect {})
        ));
        padded.push(b' ');
        assert!(read_request(&padded[..]).is_err());
    }

    #[test]
    fn an_interrupted_or_oversized_reply_cannot_confirm_a_change() {
        assert!(read_reply(&b""[..], 5).is_err());
        assert!(read_reply(&b"done\n"[..], 5).is_err());
        assert!(read_reply(&b"large\n\0"[..], 5).is_err());
        assert_eq!(
            read_reply(&b"done\n\0"[..], 5).unwrap(),
            (b"done\n".to_vec(), true)
        );
        assert_eq!(
            read_reply(&b"{}\n\x01"[..], 5).unwrap(),
            (b"{}\n".to_vec(), false)
        );
    }

    #[test]
    fn a_denied_control_request_is_distinct_from_a_partial_reply() {
        let denied = read_reply(&[2][..], 5).unwrap_err();
        assert!(denied.to_string().contains("active local"));
        let unexpected = read_reply(&b"done\n\x02"[..], 5).unwrap_err();
        assert!(unexpected.to_string().contains("Incomplete"));
    }

    #[test]
    #[ignore = "requires local Unix sockets"]
    fn a_system_query_waits_for_the_worker_result_after_the_document() -> Result<()> {
        let (client, mut worker) = UnixStream::pair()?;
        let request = Request::Status {
            version: Some(Version::V2),
        };
        let payload = serde_json::to_vec(&request)?;
        let thread = std::thread::spawn(move || -> Result<()> {
            worker.set_read_timeout(Some(IO_TIMEOUT))?;
            assert!(matches!(
                read_request(&worker)?,
                Request::Status {
                    version: Some(Version::V2)
                }
            ));
            worker
                .write_all(b"{\"version\":2,\"state\":\"unavailable\",\"reason\":\"control\"}\n")?;
            worker.write_all(&[1])?;
            Ok(())
        });
        let result = request.transact(client, &payload);
        thread.join().unwrap()?;
        let (output, success) = result?;
        assert!(!success);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&output)?["state"],
            "unavailable"
        );
        Ok(())
    }
}
