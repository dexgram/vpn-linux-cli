//! The Service Control Manager identifies the only trusted pipe server.
use anyhow::{Result, ensure};
use dexgram_cli_support::foreground::service::{
    client::Service as ManagedService, protocol::Channel,
};
use windows_service::service::{Service, ServiceState};

use super::{host, manager, pipe};
use crate::{CommandLine, HOST};

struct WindowsService(Service);

impl ManagedService for WindowsService {
    type Transport = pipe::Pipe;
    fn installed() -> Result<Option<Self>> {
        Ok(manager::installed()?.map(Self))
    }
    fn channel(&self) -> Result<Channel<Self::Transport>> {
        manager::running(&self.0)?;
        pipe::connect(&self.0)
    }
}

pub(crate) fn check_service_idle() -> Result<()> {
    if let Some(service) = manager::installed()?
        && service.query_status()?.current_state != ServiceState::Stopped
    {
        WindowsService(service).require_idle()?;
    }
    Ok(())
}

pub(crate) fn run(command: CommandLine, account_stdin: bool) -> Result<()> {
    match command {
        CommandLine::Native(action) => WindowsService::run(&HOST, action, account_stdin),
        CommandLine::Service(action) => {
            ensure!(
                !account_stdin,
                "Service management does not accept an account."
            );
            manager::manage(action)
        }
        CommandLine::ServiceHost { owner } => host::dispatch(owner),
    }
}
