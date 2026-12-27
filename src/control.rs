//! Only the current user can control the tunnel. An abstract Unix socket
//! disappears on last close, even after a crash.
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use dexgram_vpn::Selection;
use rustix::{net::sockopt::get_socket_peercred, process::geteuid};

const STATUS: u8 = b'S';
const DISCONNECT: u8 = b'D';
const SWITCH: u8 = b'C';
const SWITCH_TUN: u8 = b'T';
const ACCEPTED: &str = "Switching destination. Run 'dexgram-vpn status' to check the connection.";
const MAX_SELECTION: u64 = 2048;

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

pub fn request(disconnect: bool) -> Result<Option<String>> {
    exchange(if disconnect { DISCONNECT } else { STATUS }, &[])
}

/// Only location filters cross the socket. The running process owns the
/// account lookup, engine path, proxy port, firewall and DNS settings.
pub fn switch(selection: &Selection, tun: bool) -> Result<Option<String>> {
    if selection.is_empty() {
        return request(false);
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
            message != "Unknown command.",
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
        // Account lookup and a catalog query happen before the old tunnel stops.
        stream.set_read_timeout(Some(Duration::from_secs(75)))?;
    }
    let mut response = String::new();
    stream.take(2049).read_to_string(&mut response)?;
    ensure!(
        !response.is_empty() && response.len() <= 2048 && !response.chars().any(char::is_control),
        "Invalid control response."
    );
    Ok(Some(response))
}

fn reply<'a>(action: u8, status: &'a str, stop: &AtomicBool) -> &'a str {
    match action {
        DISCONNECT => {
            stop.store(true, Ordering::Relaxed);
            "Disconnect requested."
        }
        STATUS if stop.load(Ordering::Relaxed) => "Disconnecting.",
        STATUS => status,
        _ => "Unknown command.",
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
    message: &Mutex<String>,
    stop: &AtomicBool,
    switch: Option<&SwitchHandler>,
    pending: &mut Option<thread::JoinHandle<()>>,
) -> Result<()> {
    let mut action = [0];
    stream.read_exact(&mut action)?;
    if matches!(action[0], SWITCH | SWITCH_TUN) {
        let selection = read_selection(&mut stream)?;
        let Some(handler) = switch else {
            stream.write_all(
                b"Use 'sudo dexgram-vpn connect' for the service or disconnect this session first.",
            )?;
            return Ok(());
        };
        if stop.load(Ordering::Acquire) || pending.as_ref().is_some_and(|job| !job.is_finished()) {
            stream.write_all(b"A connection change is already in progress.")?;
            return Ok(());
        }
        // The keyring or API can take time. Keep status and disconnect available.
        let handler = Arc::clone(handler);
        *pending = Some(thread::spawn(move || {
            let result = handler(selection, action[0] == SWITCH_TUN);
            let message = match result {
                Ok(()) => ACCEPTED.to_owned(),
                Err(error) => error.to_string(),
            };
            let _ = stream.write_all(message.as_bytes());
        }));
        return Ok(());
    }
    let status = message.lock().unwrap().clone();
    stream.write_all(reply(action[0], &status, stop).as_bytes())?;
    Ok(())
}

pub struct Control {
    message: Arc<Mutex<String>>,
    done: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Control {
    pub fn start(stop: Arc<AtomicBool>, switch: Option<SwitchHandler>) -> Result<Self> {
        let listener = UnixListener::bind_addr(&address()?)
            .context("Cannot bind the control socket. Run dexgram-vpn status")?;
        listener.set_nonblocking(true)?;
        let message = Arc::new(Mutex::new("Connecting.".into()));
        let done = Arc::new(AtomicBool::new(false));
        let status = Arc::clone(&message);
        let closed = Arc::clone(&done);
        let worker = thread::spawn(move || {
            let mut pending = None;
            while !closed.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if check_peer(&stream, Duration::from_millis(250)).is_ok() {
                            let _ = serve(stream, &status, &stop, switch.as_ref(), &mut pending);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(80))
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            message,
            done,
            worker: Some(worker),
        })
    }

    pub fn update(&self, status: String) {
        *self.message.lock().unwrap() = status;
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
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

    #[test]
    fn switch_protocol_only_forwards_the_destination_to_the_running_client() {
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
            &Mutex::new(String::new()),
            &AtomicBool::new(false),
            Some(&handler),
            &mut worker,
        )
        .unwrap();
        worker.unwrap().join().unwrap();
        assert_eq!(&*output.lock().unwrap(), ACCEPTED.as_bytes());
    }

    #[test]
    #[ignore = "requires local Unix sockets"]
    fn control_round_trip() {
        let stop = Arc::new(AtomicBool::new(false));
        let handler: SwitchHandler = Arc::new(|selection, tun| {
            assert_eq!(selection.country.as_deref(), Some("AT"));
            assert!(!tun);
            Ok(())
        });
        let control = Control::start(Arc::clone(&stop), Some(handler)).unwrap();
        control.update("Paris (FR)".to_owned());
        assert_eq!(request(false).unwrap().as_deref(), Some("Paris (FR)"));
        let destination = Selection {
            country: Some("AT".into()),
            ..Default::default()
        };
        assert_eq!(
            switch(&destination, false).unwrap().as_deref(),
            Some(ACCEPTED)
        );
        assert!(!stop.load(Ordering::Relaxed));
        assert_eq!(
            request(true).unwrap().as_deref(),
            Some("Disconnect requested.")
        );
        assert!(stop.load(Ordering::Relaxed));
        drop(control);
        assert_eq!(request(false).unwrap(), None);
    }

    #[test]
    fn only_disconnect_stops_the_tunnel() {
        let stop = AtomicBool::new(false);
        assert_eq!(reply(STATUS, "Paris", &stop), "Paris");
        assert_eq!(reply(b'?', "Paris", &stop), "Unknown command.");
        assert!(!stop.load(Ordering::Relaxed));
        assert_eq!(reply(DISCONNECT, "Paris", &stop), "Disconnect requested.");
        assert!(stop.load(Ordering::Relaxed));
        assert_eq!(reply(STATUS, "Paris", &stop), "Disconnecting.");
    }
}
