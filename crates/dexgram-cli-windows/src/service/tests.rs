//! Exercise the real protocol and worker without a privileged installation.
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use dexgram_cli_support::foreground::TunnelControl;
use dexgram_cli_support::status::{Dns, Status};
use dexgram_cli_support::trusttunnel::{Protocol, ProtocolChoice};
use dexgram_core::{Account, DeviceFingerprint, Selection};
use zeroize::Zeroizing;

use super::protocol::{Channel, LOCAL_TIMEOUT, Messages, Request};
use super::worker::Controller;

#[test]
fn check_and_foreground_connect_reject_a_busy_service_before_reading_an_account() -> Result<()> {
    use crate::{Cli, CommandLine, HOST};
    use clap::Parser;
    use dexgram_cli_support::foreground::Platform;

    let host = Platform {
        check_service_idle: Some(|| bail!("Service busy.")),
        ..HOST
    };
    for args in [
        &["dexgram-vpn", "check", "CA"][..],
        &["dexgram-vpn", "connect", "CA", "--socks5"],
        #[cfg(windows)]
        &["dexgram-vpn", "connect", "CA", "--foreground"],
    ] {
        let Some(CommandLine::Native(action)) = Cli::try_parse_from(args)?.action else {
            bail!("Expected a native command.");
        };
        let error = action.run(&host, true).unwrap_err();
        assert_eq!(error.to_string(), "Service busy.", "{args:?}");
    }
    Ok(())
}

const ID: &str = "05c7176c-78bb-48b6-a183-200d28857b9e";
const NUMBER: &str = "0000111122223333";
type Packet = Zeroizing<Vec<u8>>;

struct Peer {
    sender: SyncSender<Packet>,
    receiver: Receiver<Packet>,
}

impl Messages for Peer {
    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        self.sender
            .try_send(Zeroizing::new(bytes.to_vec()))
            .map_err(|_| anyhow!("Closed test peer."))
    }

    fn receive(&mut self, limit: usize, timeout: Duration) -> Result<Packet> {
        let packet = self.receiver.recv_timeout(timeout.min(LOCAL_TIMEOUT))?;
        ensure!(packet.len() <= limit, "Oversized test packet.");
        Ok(packet)
    }
}

fn pair() -> (Channel<Peer>, Channel<Peer>) {
    let (a, b) = mpsc::sync_channel(2);
    let (c, d) = mpsc::sync_channel(2);
    (
        Channel(Peer {
            sender: a,
            receiver: d,
        }),
        Channel(Peer {
            sender: c,
            receiver: b,
        }),
    )
}

fn query(controller: &mut Controller, request: Request) -> Result<Status> {
    let (mut client, server) = pair();
    let result = thread::spawn(move || client.query(request));
    controller.handle(server, |_, _, _, _, _| panic!("Unexpected connection"))?;
    result.join().unwrap()
}

fn connect(
    controller: &mut Controller,
    run: impl FnOnce(&mut dyn TunnelControl) -> Result<()> + Send + 'static,
) -> Result<Status> {
    let (mut client, server) = pair();
    let result = thread::spawn(move || {
        let selection = Selection {
            country: Some("CA".into()),
            city: Some("Québec".into()),
            server: None,
        };
        client.connect(
            selection,
            true,
            ProtocolChoice::Http3,
            Account::parse(NUMBER)?,
            || DeviceFingerprint::parse(ID),
        )
    });
    controller.handle(
        server,
        move |selection, ipv4_only, protocol, account, control| {
            assert_eq!(selection.city.as_deref(), Some("Québec"));
            assert_eq!(selection.country.as_deref(), Some("CA"));
            assert!(ipv4_only);
            assert_eq!(protocol, ProtocolChoice::Http3);
            assert!(account.expose_number() == NUMBER);
            drop(account);
            run(control)
        },
    )?;
    result.join().unwrap()
}

fn verify(control: &mut dyn TunnelControl) -> Result<()> {
    assert_eq!(control.device()?.as_str(), ID);
    let mut snapshot = Status::decode(
        r#"{"version":1,"state":"connecting","server":{"country":"CA","city":"Québec","domain":"ca.test"}}"#,
    )?;
    assert!(control.publish(snapshot.clone())?);
    snapshot.connected_tun(false, Dns::Default, false);
    snapshot.set_protocol(Protocol::Http3);
    assert!(control.publish(snapshot)?);
    Ok(())
}

fn wait_for_stop(control: &mut dyn TunnelControl) -> Result<()> {
    let deadline = Instant::now() + LOCAL_TIMEOUT;
    while !control.stopping()? {
        ensure!(Instant::now() < deadline, "Missing stop request.");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!control.publish(Status::default())?);
    Ok(())
}

#[test]
fn closing_the_cli_keeps_the_verified_worker_and_disconnect_waits_for_cleanup() -> Result<()> {
    let mut controller = Controller::default();
    let (finished, cleanup) = mpsc::channel();
    let status = connect(&mut controller, move |control| {
        verify(control)?;
        wait_for_stop(control)?;
        finished.send(())?;
        Ok(())
    })?;
    assert!(status.connected() && status.render().ends_with("http3"));
    let active = query(&mut controller, Request::Status)?;
    assert!(active.connected() && active.render().ends_with("http3"));
    let mut json = Vec::new();
    dexgram_cli_support::status::write_json(Ok(active), &mut json)?;
    assert!(!String::from_utf8(json)?.contains("protocol"));
    let busy = connect(&mut controller, |_| panic!("Duplicate worker"));
    assert!(busy.err().unwrap().to_string().contains("already active"));
    assert!(query(&mut controller, Request::Disconnect)?.is_stopping());
    cleanup.recv_timeout(LOCAL_TIMEOUT)?;
    controller.shutdown()?;
    assert!(query(&mut controller, Request::Status)?.is_disconnected());
    Ok(())
}

#[test]
fn service_stop_reaps_a_verified_worker() -> Result<()> {
    let mut controller = Controller::default();
    let (finished, cleanup) = mpsc::channel();
    assert!(
        connect(&mut controller, move |control| {
            verify(control)?;
            wait_for_stop(control)?;
            finished.send(())?;
            Ok(())
        })?
        .connected()
    );
    controller.shutdown()?;
    cleanup.recv_timeout(LOCAL_TIMEOUT)?;
    Ok(())
}

fn fail_verified_worker(controller: &mut Controller) -> Result<()> {
    let status = connect(controller, |control| {
        verify(control)?;
        bail!("Test engine stopped.")
    })?;
    assert!(status.connected());
    let deadline = Instant::now() + LOCAL_TIMEOUT;
    while query(controller, Request::Status)?.connected() {
        ensure!(Instant::now() < deadline, "Stale connection.");
    }
    assert!(query(controller, Request::Status)?.is_unavailable());
    Ok(())
}

#[test]
fn service_shutdown_reports_an_unacknowledged_worker_failure() -> Result<()> {
    let mut controller = Controller::default();
    fail_verified_worker(&mut controller)?;
    let error = controller.shutdown().unwrap_err();
    assert!(error.to_string().contains("Test engine stopped."));
    controller.shutdown()
}

#[test]
fn startup_errors_reach_the_cli_and_later_crashes_invalidate_status() -> Result<()> {
    let mut controller = Controller::default();
    let error = connect(&mut controller, |_| bail!("No matching server."))
        .err()
        .unwrap();
    assert!(error.to_string().contains("No matching server."));
    assert!(!error.to_string().contains(NUMBER));
    controller.shutdown()?;
    fail_verified_worker(&mut controller)?;
    // A client that checked status before the failure can still be waiting
    // for the account. Its late request must not clear the original error.
    let late = connect(&mut controller, |_| bail!("Unexpected second worker."))
        .err()
        .context("Unexpected connection after a failure.")?;
    assert!(late.to_string().contains("disconnect"));
    assert!(query(&mut controller, Request::Status)?.is_unavailable());
    let error = query(&mut controller, Request::Disconnect).err().unwrap();
    assert!(error.to_string().contains("Test engine stopped."));
    assert!(query(&mut controller, Request::Status)?.is_disconnected());
    Ok(())
}

#[test]
fn a_connection_that_loses_its_cli_before_acknowledgement_is_cancelled() -> Result<()> {
    let mut controller = Controller::default();
    let (mut client, server) = pair();
    client
        .0
        .send(br#"{"connect":{"selection":{},"ipv4_only":false}}"#)?;
    client.0.send(NUMBER.as_bytes())?;
    let (finished, cleanup) = mpsc::channel();
    controller.handle(server, move |_, _, _, _, control| {
        let result = verify(control);
        finished.send(result.is_err())?;
        result
    })?;
    assert_eq!(client.0.receive(16, LOCAL_TIMEOUT)?.as_slice(), b"DEVICE");
    client.0.send(ID.as_bytes())?;
    let verified = client.0.receive(2048, LOCAL_TIMEOUT)?;
    assert!(Status::decode_managed_tun(std::str::from_utf8(&verified)?)?.connected());
    drop(client);
    assert!(cleanup.recv_timeout(LOCAL_TIMEOUT)?);
    assert!(controller.shutdown().is_err());
    assert!(query(&mut controller, Request::Status)?.is_disconnected());
    Ok(())
}

#[test]
fn malformed_or_unverified_replies_never_acknowledge_a_connection() -> Result<()> {
    for reply in [
        "invalid reply",
        "IDLE",
        r#"{"version":1,"state":"connecting"}"#,
        r#"{"version":1,"state":"stopping"}"#,
    ] {
        let (mut client, mut server) = pair();
        let caller = thread::spawn(move || {
            client.connect(
                Selection::default(),
                false,
                ProtocolChoice::Auto,
                Account::parse(NUMBER)?,
                || DeviceFingerprint::parse(ID),
            )
        });
        assert!(matches!(server.receive_request()?, Request::Connect { .. }));
        drop(server.receive_account()?);
        assert_eq!(server.request_device()?.as_str(), ID);
        server.0.send(reply.as_bytes())?;
        assert!(caller.join().unwrap().is_err());
        assert!(server.0.receive(2, LOCAL_TIMEOUT).is_err());
    }
    Ok(())
}

#[test]
fn a_closed_channel_cannot_hide_the_original_startup_error() {
    struct ClosedAfterReply;

    impl Messages for ClosedAfterReply {
        fn send(&mut self, bytes: &[u8]) -> Result<()> {
            ensure!(bytes != b"OK", "Channel closed.");
            Ok(())
        }

        fn receive(&mut self, _: usize, _: Duration) -> Result<Packet> {
            Ok(Zeroizing::new(b"ERROR Device timeout.".to_vec()))
        }
    }

    let error = Channel(ClosedAfterReply)
        .connect(
            Selection::default(),
            false,
            ProtocolChoice::Http2,
            Account::parse(NUMBER).unwrap(),
            || panic!("Unexpected device request"),
        )
        .err()
        .unwrap();
    let message = format!("{error:#}");
    assert!(message.contains("Channel closed.") && message.contains("Device timeout."));
    assert!(!message.contains(NUMBER));
}

#[test]
fn service_defaults_to_auto_for_a_request_without_a_protocol() -> Result<()> {
    let (mut client, mut server) = pair();
    client
        .0
        .send(br#"{"connect":{"selection":{},"ipv4_only":true}}"#)?;
    assert!(matches!(
        server.receive_request()?,
        Request::Connect {
            protocol: ProtocolChoice::Auto,
            ..
        }
    ));
    Ok(())
}

#[test]
fn untrusted_requests_cannot_choose_paths_origins_or_engine_settings() -> Result<()> {
    for invalid in [
        r#"{"connect":{"selection":{},"ipv4_only":false,"client":"untrusted"}}"#,
        r#"{"connect":{"selection":{"api":"untrusted"},"ipv4_only":false}}"#,
        r#"{"connect":{"selection":{"country":"ABC"},"ipv4_only":true}}"#,
        r#"{"connect":{"selection":{},"ipv4_only":true,"protocol":"invalid"}}"#,
        r#"{"connect":{"selection":{},"ipv4_only":true,"config":"untrusted"}}"#,
        r#"{"connect":{"selection":{},"ipv4_only":true,"ipv4_only":false}}"#,
        NUMBER,
    ] {
        let (mut client, mut server) = pair();
        client.0.send(invalid.as_bytes())?;
        let error = server.receive_request().err().unwrap().to_string();
        assert!(!error.contains("untrusted") && !error.contains(NUMBER));
    }
    for invalid in ["short", "00001111222233333", "xxxx111122223333"] {
        let (mut client, mut server) = pair();
        client.0.send(invalid.as_bytes())?;
        let error = server.receive_account().err().unwrap().to_string();
        assert!(!error.contains(invalid));
    }
    Ok(())
}
