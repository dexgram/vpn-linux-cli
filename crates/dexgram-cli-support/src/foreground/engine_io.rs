//! Nonblocking parent ends, ordinary blocking stdin and stdout in the engine.
//! Owning both ends here avoids a thread stuck in a read or a write when
//! a descendant inherits an engine handle.
use std::io;
use std::process::Command;

use anyhow::Result;

#[cfg(unix)]
pub(super) use std::io::{PipeReader as Output, PipeWriter as Input};

#[cfg(unix)]
pub(super) fn attach(command: &mut Command) -> Result<(Input, Output)> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    let (stdin, input) = io::pipe()?;
    let (output, stdout) = io::pipe()?;
    fcntl_setfl(&input, fcntl_getfl(&input)? | OFlags::NONBLOCK)?;
    fcntl_setfl(&output, fcntl_getfl(&output)? | OFlags::NONBLOCK)?;
    command.stdin(stdin).stdout(stdout);
    Ok((input, output))
}

#[cfg(unix)]
pub(super) fn wait_writable(input: &Input, deadline: std::time::Instant) -> Result<()> {
    use rustix::event::{PollFd, PollFlags, poll};

    // Small OS pipes may require many writes for one configuration. Resume
    // as soon as the engine reads instead of adding a delay to every chunk.
    let mut fds = [PollFd::new(input, PollFlags::OUT)];
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    match poll(&mut fds, i32::try_from(remaining.as_millis())?.max(1)) {
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
pub(super) use windows::{Input, Output, attach};

#[cfg(windows)]
mod windows {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::windows::fs::OpenOptionsExt;

    use anyhow::ensure;
    use interprocess::os::windows::named_pipe::{
        DuplexPipeStream, PipeListenerOptions, PipeMode, pipe_mode::Messages,
    };
    use recvmsg::{RecvResult, prelude::*};

    use super::{Command, Result, io};

    type Endpoint = DuplexPipeStream<Messages>;

    // Rust's anonymous pipe handles lack the rights to switch to PIPE_NOWAIT.
    // Open both ends ourselves, reject remote clients, check the peer before
    // writing anything and drop the listener before starting the child.
    fn pair() -> Result<(Endpoint, File)> {
        let name = format!(r"\\.\pipe\DexGramVPN.Engine.{}", uuid::Uuid::new_v4());
        let listener = PipeListenerOptions::new()
            .path(name.as_str())
            .mode(PipeMode::Messages)
            .nonblocking(true)
            .accept_remote(false)
            .input_buffer_size_hint(8192)
            .output_buffer_size_hint(65536)
            .create_duplex::<Messages>()?;
        let child = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(0) // SECURITY_ANONYMOUS
            .open(&name)?;
        let parent = listener.accept()?;
        ensure!(
            parent.client_process_id()? == std::process::id(),
            "Unexpected client on the private TrustTunnel pipe."
        );
        Ok((parent, child))
    }

    pub(crate) fn attach(command: &mut Command) -> Result<(Input, Output)> {
        let (input, stdin) = pair()?;
        let (output, stdout) = pair()?;
        command.stdin(stdin).stdout(stdout);
        Ok((Input(input), Output(output)))
    }

    pub(crate) struct Input(Endpoint);

    impl Write for Input {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            // ACCEPTED acknowledges delivery. Never flush synchronously on
            // close or let an abandoned write keep a background worker alive.
            let written = self.0.send(data)?;
            self.0.assume_flushed();
            if written == 0 && !data.is_empty() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(crate) struct Output(Endpoint);

    impl Read for Output {
        fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
            if data.is_empty() {
                return Ok(0);
            }
            // Peek distinguishes an idle pipe from EOF, even in PIPE_NOWAIT.
            let size = match self.0.peek_msg_len() {
                Ok(0) => return Err(io::ErrorKind::WouldBlock.into()),
                Ok(size) => size,
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => return Ok(0),
                Err(error) => return Err(error),
            };
            if size > data.len() {
                return Err(io::Error::other("Oversized TrustTunnel status message."));
            }
            let mut buffer = MsgBuf::from(data);
            buffer.quota = Some(0);
            if matches!(self.0.recv_msg(&mut buffer, None)?, RecvResult::Fit)
                && buffer.msg().is_some_and(|msg| msg.len() == size)
            {
                Ok(size)
            } else {
                Err(io::Error::other("Incomplete TrustTunnel status message."))
            }
        }
    }
}
