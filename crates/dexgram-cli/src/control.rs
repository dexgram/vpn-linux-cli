//! Only the current user can control the tunnel. An abstract Unix socket
//! disappears on last close, even after a crash.
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use dexgram_core::{Catalog, Selection};
use rustix::{net::sockopt::get_socket_peercred, process::geteuid};

use crate::SessionShutdown;
use crate::status::{ConnectionStatus, MAX_REPLY_BYTES, Status};

const STATUS: u8 = b'S';
// A single new opcode lets older peers reject this read without trailing data.
const JSON_STATUS: u8 = b'J';
const DISCONNECT: u8 = b'D';
const CATALOG: u8 = b'L';
const SWITCH: u8 = b'C';
const SWITCH_TUN: u8 = b'T';
const ACCEPTED: &str = "Switching destination. Run 'dexgram-vpn status' to check the connection.";
const MAX_SELECTION: u64 = 2048;
const MAX_CATALOG: u64 = 8 * 1024 * 1024;
const UNAVAILABLE: &str = "No system catalog.";
const UNKNOWN_COMMAND: &str = "Unknown command.";

pub type SwitchHandler = Arc<dyn Fn(Selection, bool) -> Result<()> + Send + Sync>;

fn address() -> std::io::Result<SocketAddr> {
    #[cfg(test)]
    let name = format!("dexgram-vpn.test.{}", std::process::id());
    #[cfg(not(test))]
    let name = format!("dexgram-vpn.v1.{}", geteuid().as_raw());
    SocketAddr::from_abstract_name(name)
}

fn check_peer(stream: &UnixStream, timeout: Duration) -> Result<()> {
    ensure!(
        get_socket_peercred(stream)?.uid == geteuid(),
        "The peer belongs to a different Linux user."
    );
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(())
}

pub fn status() -> Result<Option<String>> {
    exchange(STATUS, &[])
}

pub fn structured_status() -> Result<Status> {
    decode_status(exchange(JSON_STATUS, &[])?.as_deref())
}

// Only an absent listener means disconnected. A legacy service cannot
// supply reliable state from its human-readable reply.
fn decode_status(reply: Option<&str>) -> Result<Status> {
    match reply {
        None => Ok(Status::disconnected()),
        Some(UNKNOWN_COMMAND) => Ok(Status::legacy()),
        Some(text) => Status::decode(text),
    }
}

pub fn disconnect() -> Result<Option<String>> {
    exchange(DISCONNECT, &[])
}

/// One byte, with no trailing payload, also works with older services:
/// they can reply "Unknown command." without resetting the connection.
pub fn system_catalog() -> Result<ServiceCatalog> {
    let response = exchange(CATALOG, &[])?;
    decode_catalog(response.as_deref())
}

pub enum ServiceCatalog {
    Ready(Catalog),
    Legacy,
    Unavailable,
}

fn decode_catalog(response: Option<&str>) -> Result<ServiceCatalog> {
    match response {
        None | Some(UNAVAILABLE) => Ok(ServiceCatalog::Unavailable),
        Some(UNKNOWN_COMMAND) => Ok(ServiceCatalog::Legacy),
        Some(text) => Catalog::from_snapshot(text.as_bytes()).map(ServiceCatalog::Ready),
    }
}

/// Only location filters cross the socket. The running process owns the
/// account lookup, engine path, proxy port, firewall and DNS settings.
pub fn switch(selection: &Selection, tun: bool) -> Result<Option<String>> {
    if selection.is_empty() {
        if !tun {
            return status();
        }
        // Only an absent listener permits starting a new foreground tunnel.
        let Some(reply) = exchange(JSON_STATUS, &[])? else {
            return Ok(None);
        };
        let current = decode_status(Some(&reply))?;
        current.require_connection(tun)?;
        return Ok(Some(current.render()));
    }
    selection.validate()?;
    let payload = serde_json::to_vec(selection)?;
    ensure!(
        payload.len() as u64 <= MAX_SELECTION,
        "Destination too long."
    );
    let answer = exchange(if tun { SWITCH_TUN } else { SWITCH }, &payload)
        .context("Cannot contact the running VPN to change its destination.")?;
    if let Some(message) = &answer {
        ensure!(
            message != UNKNOWN_COMMAND,
            "Restart the foreground connection with the updated CLI to enable switching."
        );
        ensure!(message == ACCEPTED, "{message}");
    }
    Ok(answer)
}

fn exchange(action: u8, payload: &[u8]) -> Result<Option<String>> {
    let mut stream = match UnixStream::connect_addr(&address()?) {
        Ok(stream) => stream,
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => return Ok(None),
        Err(e) => return Err(e).context("Cannot reach the local client"),
    };
    check_peer(&stream, Duration::from_secs(2))?;
    stream.write_all(&[action])?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
        stream.shutdown(Shutdown::Write)?;
        // The keyring may need to unlock before the old tunnel stops.
        stream.set_read_timeout(Some(Duration::from_secs(75)))?;
    }
    read_response(action, stream).map(Some)
}

fn read_response(action: u8, stream: impl Read) -> Result<String> {
    let limit = if action == CATALOG {
        MAX_CATALOG
    } else {
        MAX_REPLY_BYTES as u64
    };
    let mut response = String::new();
    stream.take(limit + 1).read_to_string(&mut response)?;
    ensure!(
        !response.is_empty()
            && response.len() as u64 <= limit
            && !response.chars().any(char::is_control),
        "Invalid control response."
    );
    Ok(response)
}

fn snapshot(status: &Mutex<ConnectionStatus>, shutdown: &SessionShutdown) -> Status {
    // A switch commits under this lock. Check the flags after acquiring it.
    let current = match status.lock() {
        _ if shutdown.stopping() => return Status::stopping(),
        Ok(status) => status.snapshot(),
        Err(_) => return Status::unavailable(),
    };
    // Read resolver settings outside the lock on each status request.
    current.with_dns_advisory(dexgram_vpn::system_dns_is_lan_only)
}

fn reply(action: u8, status: &Mutex<ConnectionStatus>, shutdown: &SessionShutdown) -> String {
    match action {
        DISCONNECT => {
            shutdown.stop.store(true, Ordering::Release);
            "Disconnect requested.".into()
        }
        STATUS => snapshot(status, shutdown).render(),
        _ => UNKNOWN_COMMAND.into(),
    }
}

fn read_selection(reader: impl Read) -> Result<Selection> {
    let mut json = Vec::new();
    reader.take(MAX_SELECTION + 1).read_to_end(&mut json)?;
    ensure!(json.len() as u64 <= MAX_SELECTION, "Destination too long.");
    let selection: Selection =
        serde_json::from_slice(&json).map_err(|_| anyhow::anyhow!("Invalid destination."))?;
    ensure!(!selection.is_empty(), "Missing destination.");
    selection.validate()?;
    Ok(selection)
}

fn serve(
    mut stream: impl Read + Write + Send + 'static,
    status: &Mutex<ConnectionStatus>,
    shutdown: &SessionShutdown,
    switch: Option<&SwitchHandler>,
    catalog: Option<&OnceLock<Catalog>>,
    pending: &mut Option<thread::JoinHandle<()>>,
) -> Result<()> {
    let mut action = [0];
    stream.read_exact(&mut action)?;
    if action[0] == JSON_STATUS {
        stream.write_all(&snapshot(status, shutdown).encode()?)?;
        return Ok(());
    }
    if action[0] == CATALOG {
        if let Some(servers) = catalog.and_then(OnceLock::get) {
            let data = serde_json::to_vec(servers)?;
            ensure!(data.len() as u64 <= MAX_CATALOG, "Server list too large.");
            stream.write_all(&data)?;
        } else {
            stream.write_all(UNAVAILABLE.as_bytes())?;
        }
        return Ok(());
    }
    if matches!(action[0], SWITCH | SWITCH_TUN) {
        let Ok(selection) = read_selection(&mut stream) else {
            stream.write_all(b"Invalid destination.")?;
            return Ok(());
        };
        let Some(handler) = switch else {
            stream.write_all(
                b"Use 'sudo dexgram-vpn connect' for the service or disconnect this session first.",
            )?;
            return Ok(());
        };
        reap_switch(pending);
        if shutdown.stopping() || pending.is_some() {
            stream.write_all(b"A connection change is already in progress.")?;
            return Ok(());
        }
        // The keyring can take time. Keep status and disconnect available.
        let handler = Arc::clone(handler);
        *pending = Some(
            thread::Builder::new()
                .spawn(move || {
                    let result = handler(selection, action[0] == SWITCH_TUN);
                    let message = match result {
                        Ok(()) => ACCEPTED.to_owned(),
                        Err(error) => format!("{error}{}", crate::cli::server_list_hint(&error)),
                    };
                    if let Err(error) = stream.write_all(message.as_bytes()) {
                        crate::cli::diagnostic(format_args!(
                            "Warning — cannot deliver the switch response. {error}"
                        ));
                    }
                })
                .context("Cannot start a destination switch.")?,
        );
        return Ok(());
    }
    stream.write_all(reply(action[0], status, shutdown).as_bytes())?;
    Ok(())
}

fn peer_disconnected(error: &anyhow::Error) -> bool {
    error.downcast_ref::<std::io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            ErrorKind::BrokenPipe
                | ErrorKind::ConnectionReset
                | ErrorKind::UnexpectedEof
                | ErrorKind::WouldBlock
                | ErrorKind::TimedOut
        )
    })
}

fn reap_switch(pending: &mut Option<thread::JoinHandle<()>>) {
    if let Some(job) = pending.take_if(|job| job.is_finished()) {
        join_switch(job);
    }
}

fn join_switch(job: thread::JoinHandle<()>) {
    if job.join().is_err() {
        crate::cli::diagnostic("Warning — destination switch worker panicked.");
    }
}

pub struct Control {
    status: Arc<Mutex<ConnectionStatus>>,
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

pub fn bind() -> Result<UnixListener> {
    let listener = UnixListener::bind_addr(&address()?)
        .context("Cannot bind the control socket. Run dexgram-vpn status")?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

impl Control {
    pub fn start(
        shutdown: SessionShutdown,
        status: Arc<Mutex<ConnectionStatus>>,
        switch: Option<(&UnixListener, SwitchHandler)>,
        catalog: Option<Arc<OnceLock<Catalog>>>,
    ) -> Result<Self> {
        // The foreground owner retains the bound socket and queued requests
        // while the old worker exits and the new tunnel starts.
        let (listener, switch) = match switch {
            Some((socket, handler)) => (socket.try_clone()?, Some(handler)),
            None => (bind()?, None),
        };
        let done = Arc::new(AtomicBool::new(false));
        let shared_status = Arc::clone(&status);
        let closed = Arc::clone(&done);
        let worker = thread::Builder::new()
            .spawn(move || {
                let mut pending = None;
                while !closed.load(Ordering::Acquire) {
                    reap_switch(&mut pending);
                    let stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            thread::park_timeout(Duration::from_millis(80));
                            continue;
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(error) => {
                            crate::cli::diagnostic(format_args!(
                                "Warning — the VPN control socket is unavailable. {error}"
                            ));
                            break;
                        }
                    };
                    // Never serve (or log a request from) an unverified peer.
                    if check_peer(&stream, Duration::from_millis(250)).is_err() {
                        continue;
                    }
                    if let Err(error) = serve(
                        stream,
                        &shared_status,
                        &shutdown,
                        switch.as_ref(),
                        catalog.as_deref(),
                        &mut pending,
                    ) {
                        if !peer_disconnected(&error) {
                            crate::cli::diagnostic(format_args!(
                                "Warning — control request failed. {error}"
                            ));
                        }
                    }
                }
                // Cancel a pending keyring lookup before joining its owner.
                // A failed accept alone is not a request to release the TUN.
                if let Some(job) = pending {
                    if closed.load(Ordering::Acquire) && !shutdown.switching() {
                        shutdown.stop.store(true, Ordering::Release);
                    }
                    join_switch(job);
                }
            })
            .context("Cannot start the VPN control socket worker.")?;
        Ok(Self {
            status,
            done,
            worker: Some(worker),
        })
    }

    pub fn update(&self, event: &dexgram_vpn::Event<'_>) {
        match self.status.lock() {
            Ok(mut current) => current.observe(event),
            // A new destination replaces the interrupted snapshot in full.
            Err(mut interrupted) if matches!(event, dexgram_vpn::Event::Connecting(_)) => {
                interrupted.get_mut().observe(event);
                self.status.clear_poison();
            }
            Err(_) => {}
        }
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            if worker.join().is_err() {
                crate::cli::diagnostic("Warning — VPN control socket worker panicked.");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn switch_requests_only_accept_bounded_location_fields() {
        for invalid in [
            r#"{}"#,
            r#"{"country":"not-a-code"}"#,
            r#"{"server":"https://vpn.test"}"#,
            r#"{"country":"AT","client":"/tmp/engine"}"#,
            r#"{"country":"AT","account_id":"0123456789012345"}"#,
            r#"{"city":"Vienna\n"}"#,
        ] {
            assert!(read_selection(invalid.as_bytes()).is_err());
        }
        let long = Selection {
            city: Some("x".repeat(2048)),
            ..Default::default()
        };
        assert!(read_selection(serde_json::to_vec(&long).unwrap().as_slice()).is_err());
    }

    struct Stream(Cursor<Vec<u8>>, Arc<Mutex<Vec<u8>>>);
    impl Read for Stream {
        fn read(&mut self, data: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(data)
        }
    }
    impl Write for Stream {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.1.lock().unwrap().write(data)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn test_catalog() -> Catalog {
        let rows: Vec<_> = (0..40)
            .map(|id| {
                serde_json::json!({
                    "country": "AT", "domain": format!("at-{id}.test"),
                    "city": "Vienna", "ipv4": "192.0.2.1",
                    "token": "private-token", "account_id": "0123456789012345"
                })
            })
            .collect();
        Catalog::from_snapshot(&serde_json::to_vec(&rows).unwrap()).unwrap()
    }

    #[test]
    fn text_status_reports_the_selected_protocol_after_recovery() {
        let servers = test_catalog().into_servers();
        for protocol in [dexgram_vpn::Protocol::Http2, dexgram_vpn::Protocol::Http3] {
            let status = Mutex::new(ConnectionStatus::default());
            let shutdown = SessionShutdown::default();
            for event in [
                crate::Event::Connecting(&servers[0]),
                crate::Event::Transport(protocol),
                crate::Event::Connected(crate::Mode::Socks(1080)),
                crate::Event::Recovering,
                crate::Event::Transport(protocol),
                crate::Event::Connected(crate::Mode::Socks(1080)),
            ] {
                status.lock().unwrap().observe(&event);
                assert_eq!(
                    reply(STATUS, &status, &shutdown).ends_with(protocol.name()),
                    matches!(event, crate::Event::Connected(_))
                );
            }
        }
    }

    #[test]
    fn status_never_infers_a_protocol_from_an_attempt_or_previous_connection() {
        use crate::{Event, Mode};
        use dexgram_vpn::Protocol;
        let servers = test_catalog().into_servers();
        let mut status = ConnectionStatus::default();
        for event in [
            Event::Trying(Protocol::Http2),
            Event::Connecting(&servers[0]),
            Event::Connected(Mode::Tun),
        ] {
            status.observe(&event);
        }
        assert!(!status.snapshot().render().contains("http2"));
        status.observe(&Event::Recovering);
        status.observe(&Event::Transport(Protocol::Http3));
        status.observe(&Event::Connected(Mode::Tun));
        assert!(status.snapshot().render().ends_with("http3"));
        status.observe(&Event::Recovering);
        status.observe(&Event::Connected(Mode::Tun));
        assert!(!status.snapshot().render().contains("http3"));
    }

    #[test]
    fn text_status_tracks_the_engine_and_retains_the_original_messages() {
        use crate::{Event, Mode};

        let channel = Control {
            status: Arc::new(Mutex::new(ConnectionStatus::new(
                Some(dexgram_vpn::KillSwitch::default()),
                false,
            ))),
            done: Arc::default(),
            worker: None,
        };
        let servers = test_catalog().into_servers();
        for (event, expected, connected) in [
            (
                Event::Connecting(&servers[0]),
                "Connecting to Vienna (AT) · at-0.test…",
                false,
            ),
            (
                Event::Verifying(1080),
                "Verifying traffic through Vienna (AT) · at-0.test…",
                false,
            ),
            (
                Event::Connected(Mode::Socks(1080)),
                "Connected to Vienna (AT) · at-0.test · socks5h://127.0.0.1:1080",
                true,
            ),
            (
                Event::Recovering,
                "Reconnecting to Vienna (AT) · at-0.test…",
                false,
            ),
            (
                Event::Connected(Mode::Tun),
                "Connected to Vienna (AT) · at-0.test · TUN · system kill switch on · DNS TrustTunnel default",
                true,
            ),
            (
                Event::DnsWarning,
                "Connected to Vienna (AT) · at-0.test · TUN · system kill switch on · DNS TrustTunnel default (system DNS setup unconfirmed)",
                true,
            ),
        ] {
            channel.update(&event);
            assert_eq!(channel.status.lock().unwrap().connected(), connected);
            let snapshot = channel.status.lock().unwrap().snapshot();
            assert_eq!(snapshot.with_dns_advisory(|| false).render(), expected);
        }
    }

    #[test]
    fn absence_legacy_and_invalid_status_replies_are_distinct() {
        use serde_json::{Value, json};
        for (reply, expected, success) in [
            (None, json!({"version":1,"state":"disconnected"}), true),
            (
                Some("Unknown command."),
                json!({"version":1,"state":"unavailable","reason":"legacy"}),
                false,
            ),
            (
                Some("Disconnected."),
                json!({"version":1,"state":"unavailable","reason":"control"}),
                false,
            ),
            (
                Some("private-value"),
                json!({"version":1,"state":"unavailable","reason":"control"}),
                false,
            ),
            (
                Some(r#"{"version":1,"state":"unavailable","reason":"internal"}"#),
                json!({"version":1,"state":"unavailable","reason":"internal"}),
                false,
            ),
        ] {
            let mut output = Vec::new();
            let result = crate::status::write_json(decode_status(reply), &mut output);
            assert_eq!(result.is_ok(), success);
            if let Err(error) = result {
                assert!(!format!("{error:#}").contains("private-value"));
            }
            assert_eq!(output.last(), Some(&b'\n'));
            assert_eq!(serde_json::from_slice::<Value>(&output).unwrap(), expected);
        }
    }

    #[test]
    fn a_structured_query_returns_one_document_without_stopping_or_switching() {
        let shutdown = SessionShutdown::default();
        let output = Arc::new(Mutex::new(Vec::new()));
        let handler: SwitchHandler = Arc::new(|_, _| panic!("unexpected switch"));
        serve(
            Stream(Cursor::new(vec![b'J']), Arc::clone(&output)),
            &Mutex::default(),
            &shutdown,
            Some(&handler),
            None,
            &mut None,
        )
        .unwrap();
        assert!(!shutdown.stop.load(Ordering::Acquire));
        let actual: serde_json::Value = serde_json::from_slice(&output.lock().unwrap()).unwrap();
        assert_eq!(
            actual,
            serde_json::json!({"version":1,"state":"connecting"})
        );
    }

    #[test]
    fn status_keeps_the_selected_domain_even_when_the_city_is_too_long() {
        let city = "象".repeat(1024);
        let data = serde_json::json!([{
            "country":"NL", "city":city, "domain":"long.test", "ipv4":"192.0.2.5"
        }]);
        let servers = Catalog::from_snapshot(&serde_json::to_vec(&data).unwrap())
            .unwrap()
            .into_servers();
        let channel = Control {
            status: Arc::new(Mutex::new(ConnectionStatus::new(
                Some(dexgram_vpn::KillSwitch::default()),
                false,
            ))),
            done: Arc::default(),
            worker: None,
        };
        use crate::{Event, Mode};
        for event in [
            Event::Connecting(&servers[0]),
            Event::Verifying(1080),
            Event::Connected(Mode::Socks(1080)),
            Event::Recovering,
            Event::Connected(Mode::Tun),
            Event::DnsWarning,
        ] {
            channel.update(&event);
            let line = channel
                .status
                .lock()
                .unwrap()
                .snapshot()
                .with_dns_advisory(|| true)
                .render();
            assert_eq!(read_response(STATUS, line.as_bytes()).unwrap(), line);
            assert!(line.contains("NL") && line.contains("long.test"));
            if matches!(event, Event::DnsWarning) {
                assert!(line.contains("system DNS setup unconfirmed") && line.contains("LAN DNS"));
            }
        }
        assert_eq!(servers[0].city, city);
    }

    #[test]
    fn short_control_responses_have_a_byte_limit() {
        for action in [STATUS, JSON_STATUS] {
            let mut text = "é".repeat(1024);
            assert_eq!(read_response(action, text.as_bytes()).unwrap(), text);
            text.push('x');
            assert!(read_response(action, text.as_bytes()).is_err());
            assert!(read_response(action, b"{}\n".as_slice()).is_err());
            assert!(read_response(action, b"\xff".as_slice()).is_err());
        }
    }

    #[test]
    fn a_local_catalog_request_does_not_stop_the_service_or_transfer_credentials() {
        let catalog = OnceLock::from(test_catalog());
        let shutdown = SessionShutdown::default();
        let output = Arc::new(Mutex::new(Vec::new()));
        serve(
            Stream(Cursor::new(vec![CATALOG]), Arc::clone(&output)),
            &Mutex::default(),
            &shutdown,
            None,
            Some(&catalog),
            &mut None,
        )
        .unwrap();
        assert!(!shutdown.stop.load(Ordering::Acquire));
        let bytes = output.lock().unwrap();
        assert!(bytes.len() > 2048);
        assert!(read_response(STATUS, bytes.as_slice()).is_err());
        let text = read_response(CATALOG, bytes.as_slice()).unwrap();
        drop(bytes);
        assert!(!text.contains("private-token") && !text.contains("0123456789012345"));
        let ServiceCatalog::Ready(servers) = decode_catalog(Some(&text)).unwrap() else {
            panic!()
        };
        assert_eq!(servers.into_servers().len(), 40);
    }

    #[test]
    fn malformed_or_missing_catalogs_are_distinct_from_the_legacy_reply() {
        assert!(matches!(
            decode_catalog(Some("Unknown command.")),
            Ok(ServiceCatalog::Legacy)
        ));
        for reply in [Some(UNAVAILABLE), None] {
            assert!(matches!(
                decode_catalog(reply),
                Ok(ServiceCatalog::Unavailable)
            ));
        }
        assert!(decode_catalog(Some("invalid")).is_err());
        assert!(read_response(CATALOG, std::io::repeat(b' ')).is_err());
        assert!(read_response(CATALOG, b"[]\n".as_slice()).is_err());
        assert!(read_response(CATALOG, std::io::empty()).is_err());
    }

    #[test]
    fn a_malformed_switch_returns_a_safe_error_without_calling_the_handler() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut bytes = vec![SWITCH];
        bytes.extend_from_slice(br#"{"account_id":"private-value"}"#);
        let handler: SwitchHandler = Arc::new(|_, _| panic!("unexpected switch"));
        let mut pending = None;
        serve(
            Stream(Cursor::new(bytes), Arc::clone(&output)),
            &Mutex::default(),
            &SessionShutdown::default(),
            Some(&handler),
            None,
            &mut pending,
        )
        .unwrap();
        assert!(pending.is_none());
        assert_eq!(&*output.lock().unwrap(), b"Invalid destination.");
    }

    #[test]
    fn only_a_fresh_destination_restores_an_interrupted_snapshot() {
        let channel = Control {
            status: Arc::default(),
            done: Arc::default(),
            worker: None,
        };
        let servers = test_catalog().into_servers();
        channel.update(&crate::Event::Connecting(&servers[0]));
        let interrupted = std::panic::catch_unwind(|| {
            let _guard = channel.status.lock().unwrap();
            panic!("interrupted status update");
        });
        assert!(interrupted.is_err());
        channel.update(&crate::Event::Connected(crate::Mode::Socks(1080)));
        let shutdown = SessionShutdown::default();
        assert_eq!(
            reply(STATUS, &channel.status, &shutdown),
            "Status unavailable."
        );
        channel.update(&crate::Event::Connecting(&servers[1]));
        let current = snapshot(&channel.status, &shutdown);
        assert_eq!(
            serde_json::to_value(current).unwrap()["server"]["domain"],
            servers[1].domain
        );
    }

    #[test]
    fn a_failed_status_writer_does_not_take_down_disconnect() {
        let message = Mutex::new(ConnectionStatus::default());
        let interrupted = std::panic::catch_unwind(|| {
            let _guard = message.lock().unwrap();
            panic!("interrupted status update");
        });
        assert!(interrupted.is_err());
        let shutdown = SessionShutdown::default();
        assert_eq!(reply(STATUS, &message, &shutdown), "Status unavailable.");
        assert_eq!(
            serde_json::to_value(snapshot(&message, &shutdown)).unwrap(),
            serde_json::json!({"version":1,"state":"unavailable","reason":"internal"})
        );
        assert_eq!(
            reply(DISCONNECT, &message, &shutdown),
            "Disconnect requested."
        );
        assert!(shutdown.stop.load(Ordering::Acquire));
    }

    #[test]
    fn switch_protocol_only_forwards_the_destination_to_the_running_client() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut bytes = vec![SWITCH_TUN];
        bytes.extend_from_slice(br#"{"server":"vienna.test"}"#);
        let handler: SwitchHandler = Arc::new(|selection, tun| {
            assert!(tun);
            assert_eq!(selection.server.as_deref(), Some("vienna.test"));
            assert!(selection.city.is_none() && selection.country.is_none());
            Ok(())
        });
        let mut worker = None;
        serve(
            Stream(Cursor::new(bytes), Arc::clone(&output)),
            &Mutex::default(),
            &SessionShutdown::default(),
            Some(&handler),
            None,
            &mut worker,
        )
        .unwrap();
        worker.unwrap().join().unwrap();
        assert_eq!(&*output.lock().unwrap(), ACCEPTED.as_bytes());
    }

    #[test]
    #[ignore = "requires local Unix sockets"]
    fn control_round_trip() {
        use crate::{Event, Mode};
        use serde_json::json;

        let query = || serde_json::to_value(structured_status().unwrap()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let handler: SwitchHandler = Arc::new(|selection, tun| {
            assert_eq!(selection.country.as_deref(), Some("AT"));
            assert!(!tun);
            Ok(())
        });
        let socket = bind().unwrap();
        let control = Control::start(
            SessionShutdown {
                stop: Arc::clone(&stop),
                handoff: None,
            },
            Arc::default(),
            Some((&socket, Arc::clone(&handler))),
            None,
        )
        .unwrap();
        assert!(matches!(
            system_catalog().unwrap(),
            ServiceCatalog::Unavailable
        ));
        let servers = test_catalog().into_servers();
        let server = json!({"country":"AT","domain":"at-0.test","city":"Vienna"});
        control.update(&Event::Connecting(&servers[0]));
        assert_eq!(
            status().unwrap().as_deref(),
            Some("Connecting to Vienna (AT) · at-0.test…")
        );
        assert_eq!(
            query(),
            json!({"version":1,"state":"connecting","server":server})
        );
        control.update(&Event::Verifying(1080));
        assert_eq!(
            query(),
            json!({"version":1,"state":"verifying","port":1080,"server":server})
        );
        control.update(&Event::Connected(Mode::Socks(1080)));
        assert_eq!(
            query(),
            json!({"version":1,"state":"connected","server":server,
            "connection":{"mode":"socks5","port":1080}})
        );
        let current = Selection::default();
        assert_eq!(switch(&current, false).unwrap(), status().unwrap());
        let mismatch = switch(&current, true).unwrap_err();
        assert!(mismatch.to_string().contains("SOCKS proxy"));
        let destination = Selection {
            country: Some("AT".into()),
            ..Default::default()
        };
        assert_eq!(
            switch(&destination, false).unwrap().as_deref(),
            Some(ACCEPTED)
        );
        control.update(&Event::Recovering);
        assert_eq!(
            query(),
            json!({"version":1,"state":"recovering","server":server})
        );
        assert!(switch(&current, true).is_err());
        control.update(&Event::Connected(Mode::Tun));
        assert_eq!(switch(&current, true).unwrap(), status().unwrap());
        assert!(!stop.load(Ordering::Relaxed));
        assert_eq!(
            disconnect().unwrap().as_deref(),
            Some("Disconnect requested.")
        );
        assert!(stop.load(Ordering::Relaxed));
        assert_eq!(query(), json!({"version":1,"state":"stopping"}));
        drop(control);
        // Queue a request in the handoff gap without replaying it.
        let mut queued = UnixStream::connect_addr(&address().unwrap()).unwrap();
        check_peer(&queued, Duration::from_secs(2)).unwrap();
        queued.write_all(&[STATUS]).unwrap();
        let next = Control::start(
            SessionShutdown::default(),
            Arc::default(),
            Some((&socket, handler)),
            None,
        )
        .unwrap();
        assert_eq!(read_response(STATUS, queued).unwrap(), "Connecting.");
        drop(next);
        drop(socket);
        assert_eq!(status().unwrap(), None);
        assert_eq!(query(), json!({"version":1,"state":"disconnected"}));
        assert_eq!(switch(&current, true).unwrap(), None);
        let _service = Control::start(
            SessionShutdown::default(),
            Arc::default(),
            None,
            Some(Arc::new(OnceLock::from(test_catalog()))),
        )
        .unwrap();
        assert_eq!(query(), json!({"version":1,"state":"connecting"}));
        let ServiceCatalog::Ready(servers) = system_catalog().unwrap() else {
            panic!()
        };
        assert_eq!(servers.into_servers().len(), 40);
    }

    #[test]
    fn only_a_protected_connection_warns_about_lan_dns_on_each_status_request() {
        use crate::{Event, Mode};
        let servers = test_catalog().into_servers();
        let mut tracker =
            crate::ConnectionStatus::new(Some(dexgram_vpn::KillSwitch::default()), false);
        tracker.observe(&Event::Connecting(&servers[0]));
        tracker.observe(&Event::Connected(Mode::Tun));
        let status = tracker.snapshot();
        assert!(
            status
                .clone()
                .with_dns_advisory(|| true)
                .render()
                .contains("systemd-resolved")
        );
        assert_eq!(
            status.with_dns_advisory(|| false).render(),
            "Connected to Vienna (AT) · at-0.test · TUN · system kill switch on · DNS TrustTunnel default"
        );
        tracker.observe(&Event::Connected(Mode::Socks(1080)));
        let proxy = tracker.snapshot();
        assert_eq!(
            proxy
                .with_dns_advisory(|| panic!("must not inspect system DNS"))
                .render(),
            "Connected to Vienna (AT) · at-0.test · socks5h://127.0.0.1:1080"
        );
    }

    #[test]
    fn disconnect_cancels_a_verified_switch_while_the_engine_is_stopping() -> Result<()> {
        use crate::{Account, Event, ForegroundSwitch, Mode};

        let servers = test_catalog().into_servers();
        let (send, receive) = std::sync::mpsc::sync_channel(1);
        let change = ForegroundSwitch {
            tun: true,
            status: Arc::default(),
            stop: Arc::default(),
            handoff: Arc::default(),
            next: send,
        };
        let shutdown = SessionShutdown {
            stop: Arc::clone(&change.stop),
            handoff: Some(Arc::clone(&change.handoff)),
        };
        {
            let mut status = change.status()?;
            status.observe(&Event::Connecting(&servers[0]));
            status.observe(&Event::Connected(Mode::Tun));
        }
        let target = Selection {
            server: Some(servers[1].domain.clone()),
            ..Default::default()
        };
        change.request(target, true, |_| Account::parse("0123456789012345"))?;
        assert!(shutdown.switching());
        assert!(!shutdown.stop.load(Ordering::Acquire));
        assert_eq!(reply(STATUS, &change.status, &shutdown), "Disconnecting.");
        assert_eq!(
            serde_json::to_value(snapshot(&change.status, &shutdown))?,
            serde_json::json!({"version":1,"state":"stopping"})
        );
        assert_eq!(
            reply(DISCONNECT, &change.status, &shutdown),
            "Disconnect requested."
        );
        assert!(shutdown.stop.load(Ordering::Acquire));
        drop(change);
        assert!(shutdown.next_destination(&receive)?.is_none());
        Ok(())
    }

    #[test]
    fn only_disconnect_stops_the_tunnel() {
        let shutdown = SessionShutdown::default();
        let status = Mutex::new(ConnectionStatus::default());
        assert_eq!(reply(STATUS, &status, &shutdown), "Connecting.");
        assert_eq!(reply(b'?', &status, &shutdown), "Unknown command.");
        assert!(!shutdown.stop.load(Ordering::Relaxed));
        assert_eq!(
            reply(DISCONNECT, &status, &shutdown),
            "Disconnect requested."
        );
        assert!(shutdown.stop.load(Ordering::Relaxed));
        assert_eq!(reply(STATUS, &status, &shutdown), "Disconnecting.");
    }
}
