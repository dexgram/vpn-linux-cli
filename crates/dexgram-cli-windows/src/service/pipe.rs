//! Windows-only transport for the personal CLI and its installed service.
use std::fs::OpenOptions;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::OwnedHandle;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use interprocess::os::windows::named_pipe::{
    DuplexPipeStream, PipeListener, PipeListenerOptions, PipeMode, pipe_mode::Messages,
};
use interprocess::os::windows::security_descriptor::SecurityDescriptor;
use recvmsg::{RecvResult, prelude::*};
use widestring::U16CString;
use windows_service::service::{Service, ServiceState, ServiceStatus, ServiceType};
use winsafe::{self as win, co};
use zeroize::Zeroizing;

use super::protocol::{Channel, LOCAL_TIMEOUT};

const NAME: &str = r"\\.\pipe\DexGramVPN.Control.v1";
// FILE_GENERIC_READ, FILE_WRITE_DATA, FILE_WRITE_EA and FILE_WRITE_ATTRIBUTES.
// GENERIC_WRITE would also give the client FILE_CREATE_PIPE_INSTANCE.
const CLIENT_ACCESS: u32 = 0x0012_019b;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const SECURITY_ANONYMOUS: u32 = 0;
const ERROR_PIPE_BUSY: i32 = 231;

pub(super) fn current_sid() -> Result<String> {
    let token = win::HPROCESS::GetCurrentProcess().OpenProcessToken(co::TOKEN::QUERY)?;
    let win::TokenInfo::User(user) =
        token.GetTokenInformation(co::TOKEN_INFORMATION_CLASS::User)?
    else {
        anyhow::bail!("Cannot determine the Windows account.");
    };
    Ok(win::ConvertSidToStringSid(
        user.User.Sid().context("Missing Windows account SID.")?,
    )?)
}

pub(super) type Listener = PipeListener<Messages, Messages>;

pub(super) fn listen(owner: &str) -> Result<Listener> {
    listen_at(owner, NAME)
}

pub(super) fn validate_owner(owner: &str) -> Result<()> {
    // The owner comes from SCM's protected ImagePath, never StartService
    // arguments. Only accept its canonical numeric representation in SDDL.
    let sid = win::ConvertStringSidToSid(owner)?;
    ensure!(
        win::ConvertSidToStringSid(&sid)? == owner,
        "Invalid Windows account SID."
    );
    Ok(())
}

fn listen_at(owner: &str, name: &str) -> Result<Listener> {
    validate_owner(owner)?;
    let server = current_sid()?;
    let dacl = U16CString::from_str(format!(
        "D:P(A;;GA;;;{server})(A;;0x{CLIENT_ACCESS:08x};;;{owner})"
    ))?;
    let security = SecurityDescriptor::deserialize(&dacl)?;
    // The listener requests FILE_FLAG_FIRST_PIPE_INSTANCE on the first
    // instance. Fail startup if another process already owns this name.
    let listener = PipeListenerOptions::new()
        .path(name)
        .mode(PipeMode::Messages)
        .security_descriptor(Some(security))
        .accept_remote(false)
        .nonblocking(true)
        .input_buffer_size_hint(8192)
        .output_buffer_size_hint(8192)
        .create_duplex::<Messages>()
        .context("Cannot create the local DexGram service pipe.")?;
    // At boot there may be no installer to check the channel. Before
    // reporting RUNNING, verify that an anonymous local open reaches this
    // particular listener. The probe sends no messages or credentials.
    let probe = Pipe(open(name)?);
    let this_process = std::process::id();
    ensure!(
        probe.0.server_process_id()? == this_process,
        "Another process owns the Windows service channel."
    );
    let accepted = Pipe(
        listener
            .accept()
            .context("Cannot verify the Windows service listener.")?,
    );
    ensure!(
        accepted.0.client_process_id()? == this_process,
        "Unexpected client during Windows service startup."
    );
    Ok(listener)
}

pub(super) struct Pipe(pub(super) DuplexPipeStream<Messages>);

impl Drop for Pipe {
    fn drop(&mut self) {
        // Each successful reply is acknowledged. On failure abandon pending
        // bytes instead of leaving a flush thread blocked on an idle caller.
        self.0.assume_flushed();
    }
}

impl super::protocol::Messages for Pipe {
    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        // Each message fits into the nonblocking pipe buffer. Never flush
        // synchronously, which could stall a privileged worker indefinitely.
        let written = self
            .0
            .send(bytes)
            .context("Cannot write the Windows service channel.")?;
        ensure!(written == bytes.len(), "Incomplete service message.");
        Ok(())
    }

    fn receive(&mut self, limit: usize, timeout: Duration) -> Result<Zeroizing<Vec<u8>>> {
        let deadline = Instant::now() + timeout;
        let size = loop {
            let size = self
                .0
                .peek_msg_len()
                .context("Windows service channel closed.")?;
            if size > 0 {
                break size;
            }
            ensure!(
                Instant::now() < deadline,
                "Timed out waiting for a Windows service message."
            );
            thread::sleep(Duration::from_millis(10));
        };
        ensure!(size <= limit, "Oversized Windows service message.");
        let mut frame = Zeroizing::new(vec![0; size]);
        let mut buf = MsgBuf::from(frame.as_mut_slice());
        buf.quota = Some(0);
        ensure!(
            matches!(self.0.recv_msg(&mut buf, None)?, RecvResult::Fit)
                && buf.msg().is_some_and(|msg| msg.len() == size),
            "Incomplete Windows service message."
        );
        drop(buf);
        Ok(frame)
    }
}

fn open(name: &str) -> Result<DuplexPipeStream<Messages>> {
    let deadline = Instant::now() + LOCAL_TIMEOUT;
    loop {
        // SQOS prevents a process that squats on the name from impersonating
        // the CLI even before we have checked the service PID.
        let result = OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .security_qos_flags(SECURITY_ANONYMOUS)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .open(name);
        match result {
            Ok(file) => {
                let stream = DuplexPipeStream::try_from(OwnedHandle::from(file))
                    .map_err(io::Error::from)
                    .context("Cannot inspect the Windows service channel.")?;
                stream.set_nonblocking(true).context("Cannot configure the Windows service channel.")?;
                return Ok(stream);
            }
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error).context(
                "Cannot open the local VPN service. Use the Windows account that installed it and check 'dexgram-vpn service status'.",
            ),
        }
    }
}

pub(super) fn connect(service: &Service) -> Result<Channel<Pipe>> {
    let pipe = Pipe(open(NAME)?);
    let server = pipe
        .0
        .server_process_id()
        .context("Cannot identify the Windows service.")?;
    verify_server(server, &service.query_status()?)?;
    Ok(Channel(pipe))
}

fn verify_server(server: u32, status: &ServiceStatus) -> Result<()> {
    ensure!(
        status.current_state == ServiceState::Running
            && status.service_type == ServiceType::OWN_PROCESS
            && server != 0
            && status.process_id == Some(server),
        "Cannot verify the Windows service identity. No credentials were sent."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::protocol::Request;
    use dexgram_cli_support::status::Status;
    use windows_service::service::{ServiceControlAccept, ServiceExitCode};

    #[test]
    fn only_the_running_dedicated_service_process_can_receive_credentials() -> Result<()> {
        let mut status = ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP,
            exit_code: ServiceExitCode::NO_ERROR,
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: Some(23),
        };
        verify_server(23, &status)?;
        assert!(verify_server(42, &status).is_err());
        status.current_state = ServiceState::StopPending;
        assert!(verify_server(23, &status).is_err());
        status.current_state = ServiceState::Running;
        status.service_type = ServiceType::SHARE_PROCESS;
        assert!(verify_server(23, &status).is_err());
        status.service_type = ServiceType::OWN_PROCESS;
        status.process_id = None;
        assert!(verify_server(23, &status).is_err());
        status.process_id = Some(0);
        assert!(verify_server(0, &status).is_err());
        Ok(())
    }

    #[test]
    fn windows_excludes_a_second_listener() -> Result<()> {
        let name = format!(r"\\.\pipe\DexGramVPN.Exclusive.{}", std::process::id());
        let owner = current_sid()?;
        let _listener = listen_at(&owner, &name)?;
        assert!(listen_at(&owner, &name).is_err());
        Ok(())
    }

    #[test]
    fn client_identifies_the_server_and_acknowledges_its_reply() -> Result<()> {
        let name = format!(r"\\.\pipe\DexGramVPN.Test.{}", std::process::id());
        let listener = listen_at(&current_sid()?, &name)?;
        let stream = open(&name)?;
        assert_eq!(stream.server_process_id()?, std::process::id());
        let mut client = Channel(Pipe(stream));
        let mut server = Channel(Pipe(listener.accept()?));
        let worker = thread::spawn(move || -> Result<()> {
            assert!(matches!(server.receive_request()?, Request::Status));
            server.reply(Status::disconnected())
        });
        let status = client.query(&Request::Status);
        drop(client);
        let result = worker.join().unwrap();
        assert!(
            result.is_ok() && status.as_ref().is_ok_and(Status::is_disconnected),
            "server {result:?}, client {:?}",
            status.err()
        );
        Ok(())
    }
}
