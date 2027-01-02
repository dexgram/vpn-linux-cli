//! A connection only requests activation. No VPN command or payload is accepted.
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::sync::Arc;

use iced::{Task, futures::SinkExt, stream};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect_unix, socket_with,
    sockopt::get_socket_peercred,
};
use rustix::process::geteuid;

use crate::{app::Message, tray::Event};

pub fn acquire() -> io::Result<Option<Arc<UnixListener>>> {
    let display = std::env::var_os("WAYLAND_DISPLAY").or_else(|| std::env::var_os("DISPLAY"));
    let mut name = format!("com.dexgram.VPN.{}.", geteuid().as_raw()).into_bytes();
    if let Some(display) = display {
        name.extend_from_slice(display.as_encoded_bytes());
    }
    bind_or_show(&name)
}

fn bind_or_show(name: &[u8]) -> io::Result<Option<Arc<UnixListener>>> {
    // Abstract sockets disappear with the last listener, including on a crash.
    match UnixListener::bind_addr(&SocketAddr::from_abstract_name(name)?) {
        Ok(listener) => {
            listener.set_nonblocking(true)?;
            Ok(Some(Arc::new(listener)))
        }
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            let client = socket_with(
                AddressFamily::UNIX,
                SocketType::STREAM,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )?;
            connect_unix(&client, &SocketAddrUnix::new_abstract_name(name)?)?;
            if get_socket_peercred(&client)?.uid != geteuid() {
                return Err(io::Error::other("Untrusted desktop activation socket."));
            }
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub fn activations(listener: Arc<UnixListener>) -> Task<Message> {
    let events = stream::channel(1, async move |mut output| {
        let listener = match listener
            .try_clone()
            .and_then(tokio::net::UnixListener::from_std)
        {
            Ok(listener) => listener,
            Err(error) => {
                eprintln!("Cannot monitor desktop activation: {error}");
                return;
            }
        };
        loop {
            let (peer, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => {
                    eprintln!("Desktop activation stopped: {error}");
                    break;
                }
            };
            if peer
                .peer_cred()
                .is_ok_and(|cred| cred.uid() == geteuid().as_raw())
                && output.send(Event::Show).await.is_err()
            {
                break;
            }
        }
    });
    Task::run(events, Message::Tray)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_launch_owns_the_display_until_exit() -> io::Result<()> {
        let _no_spawns = crate::TEST_PROCESS_SPAWNS.blocking_write();
        let name = format!("dexgram.test.{}", std::process::id());
        let first = bind_or_show(name.as_bytes())?.expect("first listener");
        assert!(bind_or_show(name.as_bytes())?.is_none());
        let (peer, _) = first.accept()?;
        assert_eq!(get_socket_peercred(&peer)?.uid, geteuid());
        drop(first);
        assert!(bind_or_show(name.as_bytes())?.is_some());
        Ok(())
    }
}
