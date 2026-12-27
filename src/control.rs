//! Only the current user can control the tunnel. An abstract Unix socket
//! disappears on last close, even after a crash.
use std::io::{ErrorKind, Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rustix::{net::sockopt::get_socket_peercred, process::geteuid};

const STATUS: u8 = b'S';
const DISCONNECT: u8 = b'D';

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
    let mut stream = match UnixStream::connect_addr(&address()?) {
        Ok(stream) => stream,
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => return Ok(None),
        Err(e) => return Err(e).context("Cannot reach the local client"),
    };
    check_peer(&stream, Duration::from_secs(2))?;
    stream.write_all(&[if disconnect { DISCONNECT } else { STATUS }])?;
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

fn serve(mut stream: UnixStream, message: &Mutex<String>, stop: &AtomicBool) -> Result<()> {
    check_peer(&stream, Duration::from_millis(250))?;
    let mut action = [0];
    stream.read_exact(&mut action)?;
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
    pub fn start(stop: Arc<AtomicBool>) -> Result<Self> {
        let listener = UnixListener::bind_addr(&address()?)
            .context("Cannot bind the control socket. Run dexgram-vpn status")?;
        listener.set_nonblocking(true)?;
        let message = Arc::new(Mutex::new("Connecting.".into()));
        let done = Arc::new(AtomicBool::new(false));
        let status = Arc::clone(&message);
        let closed = Arc::clone(&done);
        let worker = thread::spawn(move || {
            while !closed.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = serve(stream, &status, &stop);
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

    #[test]
    #[ignore = "requires local Unix sockets"]
    fn control_round_trip() {
        let stop = Arc::new(AtomicBool::new(false));
        let control = Control::start(Arc::clone(&stop)).unwrap();
        control.update("Paris (FR)".to_owned());
        assert_eq!(request(false).unwrap().as_deref(), Some("Paris (FR)"));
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
