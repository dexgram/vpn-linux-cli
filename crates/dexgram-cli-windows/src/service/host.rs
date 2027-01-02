//! SCM entry point. The service remains idle until a verified local client
//! requests a tunnel. Stopping the service also stops and reaps TrustTunnel.
use std::ffi::OsString;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use dexgram_cli_support::diagnostic;
use dexgram_cli_support::foreground::run_managed_tun;
use dexgram_cli_support::with_cleanup;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

use super::manager::STOP_LIMIT;
use super::pipe::{self, Listener, Pipe};
use super::protocol::Channel;
use super::worker::Controller;
use super::{NAME, firewall};
use crate::HOST;

// The dispatcher supplies a function pointer. Only the protected executable
// command line provides the SID, never a caller's transient service arguments.
static OWNER: OnceLock<String> = OnceLock::new();
define_windows_service!(ffi_service_main, service_main);

pub(super) fn dispatch(owner: String) -> Result<()> {
    ensure!(OWNER.set(owner).is_ok(), "Windows service already started.");
    service_dispatcher::start(NAME, ffi_service_main)
        .context("Only the Windows Service Control Manager can start the service host.")
}

fn report(handle: &ServiceStatusHandle, state: ServiceState, exit: ServiceExitCode) -> Result<()> {
    let running = state == ServiceState::Running;
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: exit,
        checkpoint: u32::from(pending),
        wait_hint: if pending { STOP_LIMIT } else { Duration::ZERO },
        process_id: None,
    })?;
    Ok(())
}

fn serve(listener: Listener, stop: &AtomicBool, controller: &mut Controller) -> Result<()> {
    while !stop.load(Ordering::Acquire) {
        controller.reap();
        match listener.accept() {
            Ok(stream) => {
                let request = Channel(Pipe(stream));
                // A malformed frame, busy caller or closed terminal may end
                // this request. It must not terminate a different live tunnel.
                if let Err(error) = controller.handle(
                    request,
                    |selection, ipv4_only, protocol, account, control| {
                        run_managed_tun(
                            &HOST,
                            selection,
                            ipv4_only,
                            protocol,
                            account,
                            control,
                            &mut firewall::Policy::default(),
                        )
                    },
                ) {
                    diagnostic(format_args!("VPN control request failed: {error:#}"));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error).context("Windows control pipe failed."),
        }
    }
    Ok(())
}

fn run(handle: &ServiceStatusHandle, stop: &AtomicBool) -> Result<()> {
    report(
        handle,
        ServiceState::StartPending,
        ServiceExitCode::NO_ERROR,
    )?;
    let owner = OWNER.get().context("Missing Windows service owner.")?;
    let listener = pipe::listen(owner)?;
    report(handle, ServiceState::Running, ServiceExitCode::NO_ERROR)?;
    let mut controller = Controller::protected(firewall::retained(), firewall::release);
    let result = serve(listener, stop, &mut controller);
    let pending = report(handle, ServiceState::StopPending, ServiceExitCode::NO_ERROR)
        .context("Cannot report the pending service stop.");
    controller.finish(with_cleanup(result, pending))
}

fn service_main(_: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&stop);
    let handler = move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            signal.store(true, Ordering::Release);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let handle = match service_control_handler::register(NAME, handler) {
        Ok(handle) => handle,
        Err(error) => {
            diagnostic(format_args!("Cannot register service controls: {error}"));
            return;
        }
    };
    let exit = match run(&handle, &stop) {
        Ok(()) => ServiceExitCode::NO_ERROR,
        Err(error) => {
            diagnostic(format_args!("Service failure: {error:#}"));
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    if let Err(error) = report(&handle, ServiceState::Stopped, exit) {
        diagnostic(format_args!(
            "Cannot report final service status: {error:#}"
        ));
    }
}
