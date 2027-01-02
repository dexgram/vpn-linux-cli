//! Windows Service Control Manager operations. Only absence permits the
//! automatic foreground fallback. Access denials and broken installs surface.
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use dexgram_cli_support::foreground::uninstall::{self, Bundle};
use dexgram_cli_support::{json, output, with_cleanup};
use serde::Serialize;
use windows_service::service::{
    Service, ServiceAccess, ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType,
    ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use super::{NAME, bundle, pipe};
use crate::{HOST, Management};

const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ADMIN: &str = "Service management requires PowerShell as administrator.";
const DISPLAY_NAME: &str = "DexGram VPN";
const START_LIMIT: Duration = Duration::from_secs(30);
// A stop can race two outstanding API calls, logout, and engine cleanup.
pub(super) use dexgram_cli_support::foreground::service::client::STOP_LIMIT;

fn open(access: ServiceAccess) -> Result<Option<Service>> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("Cannot open the Windows Service Control Manager.")?;
    let rights = access | ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG;
    match manager.open_service(NAME, rights) {
        Ok(service) => {
            let config = service.query_config()?;
            let exe = bundle::directory()?.join(bundle::EXE);
            let prefix = format!("\"{}\" service-host ", exe.display());
            let owner = config
                .executable_path
                .to_str()
                .and_then(|cmd| cmd.strip_prefix(&prefix));
            ensure!(
                config.service_type == ServiceType::OWN_PROCESS
                    && config.display_name == DISPLAY_NAME
                    && owner.is_some_and(|sid| pipe::validate_owner(sid).is_ok()),
                "Another service uses the DexGram VPN name. Check its installation."
            );
            Ok(Some(service))
        }
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
        {
            Ok(None)
        }
        Err(error) => Err(error).context("Cannot access the DexGram Windows service."),
    }
}

fn wait(service: &Service, target: ServiceState, timeout: Duration) -> Result<ServiceStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        let status = service.query_status()?;
        if status.current_state == target {
            return Ok(status);
        }
        ensure!(
            (matches!(
                status.current_state,
                ServiceState::StartPending | ServiceState::StopPending
            ) || (target == ServiceState::Stopped
                && status.current_state == ServiceState::Running))
                && Instant::now() < deadline,
            "The Windows service did not reach {target:?}. State {:?}, exit code {:?}.",
            status.current_state,
            status.exit_code
        );
        thread::sleep(Duration::from_millis(100));
    }
}

pub(super) fn installed() -> Result<Option<Service>> {
    open(ServiceAccess::empty())
}

pub(super) fn running(service: &Service) -> Result<()> {
    wait(service, ServiceState::Running, START_LIMIT)
        .context("VPN service unavailable. Run 'dexgram-vpn service start' as administrator or use 'connect --foreground'.")?;
    Ok(())
}

fn start(service: &Service) -> Result<()> {
    match service.query_status()?.current_state {
        ServiceState::Stopped => service
            .start::<&str>(&[])
            .context("Cannot start the DexGram service.")?,
        ServiceState::StartPending | ServiceState::Running => {}
        state => bail!("Cannot start the service while it is {state:?}."),
    }
    running(service)?;
    // SCM running confirms a listener. Also authenticate and exercise it.
    pipe::connect(service)?.query(&super::protocol::Request::Status)?;
    Ok(())
}

fn stop(service: &Service) -> Result<()> {
    match service.query_status()?.current_state {
        ServiceState::StartPending => {
            running(service)?;
            service.stop()?;
        }
        ServiceState::Running => {
            service.stop()?;
        }
        ServiceState::StopPending => {}
        ServiceState::Stopped => return Ok(()),
        state => bail!("Cannot stop the service while it is {state:?}."),
    }
    let status = wait(service, ServiceState::Stopped, STOP_LIMIT)?;
    ensure!(
        status.exit_code == ServiceExitCode::NO_ERROR,
        "Service stopped with a cleanup error ({:?}). Check routes and DNS.",
        status.exit_code
    );
    Ok(())
}

enum Source {
    Portable,
    Desktop,
}

fn install(source: Source) -> Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context(ADMIN)?;
    ensure!(
        installed()?.is_none(),
        "DexGram VPN is already installed. Use 'service status' or uninstall the old bundle first."
    );
    let dir = bundle::directory()?;
    let owner = pipe::current_sid()?;
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: dir.join(bundle::EXE),
        launch_arguments: vec!["service-host".into(), owner.into()],
        dependencies: Vec::new(),
        // LocalSystem prepares Wintun and changes routes and DNS.
        account_name: None,
        account_password: None,
    };
    let rollback = || match source {
        Source::Portable => bundle::remove(&dir),
        // The desktop installer owns these files and handles its own rollback.
        Source::Desktop => Ok(()),
    };
    match source {
        Source::Portable => bundle::stage(&dir)?,
        Source::Desktop => {
            bundle::verify_desktop(&dir)?;
            ensure!(bundle::pending(&dir)?, "No pending desktop setup.");
            drop(crate::wintun::open_driver(&dir.join("wintun.dll"))?);
        }
    }
    let rights = ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::QUERY_STATUS
        | ServiceAccess::DELETE;
    let service = match manager.create_service(&info, rights) {
        Ok(service) => service,
        Err(error) => {
            return with_cleanup(
                Err(error).context("Cannot register the Windows service."),
                rollback(),
            );
        }
    };
    if let Err(error) = start(&service) {
        let cleanup = (|| {
            stop(&service)?;
            service.delete()?;
            drop(service);
            rollback()
        })();
        return with_cleanup(Err(error), cleanup);
    }
    output(format_args!(
        "DexGram VPN service installed in {} and running. Use 'dexgram-vpn connect FR' in a regular PowerShell as the same user.",
        dir.display()
    ))
}

#[derive(PartialEq, Eq)]
enum Removal {
    ServiceOnly,
    Registration,
    Full,
}

fn require_portable() -> Result<()> {
    let dir = bundle::directory()?;
    ensure!(
        !dir.join("unins000.dat").try_exists()? && !dir.join("dexgram-vpn-gui.exe").try_exists()?,
        "Use Settings in the desktop or Windows Installed apps to remove DexGram VPN."
    );
    Ok(())
}

fn uninstall(service: Service, removal: Removal) -> Result<()> {
    let dir = bundle::directory()?;
    let installed = dir.join(bundle::EXE);
    let running_copy = installed.try_exists()?
        && std::env::current_exe()?.canonicalize()? == installed.canonicalize()?;
    ensure!(
        !running_copy || removal != Removal::ServiceOnly,
        "Run 'service uninstall' from the extracted bundle so Windows can remove the installed executable."
    );
    // Validate the installed inventory before stopping the service, removing
    // credentials or unregistering anything. A missing directory needs no cleanup.
    let files = if dir.try_exists()? {
        Some(Bundle::load(&dir).with_context(|| {
            format!(
                "Service still installed. Restore the bundle inventory in {} and retry.",
                dir.display()
            )
        })?)
    } else {
        None
    };
    if removal == Removal::ServiceOnly {
        ensure!(
            HOST.foreground_status()?.is_disconnected(),
            "Disconnect the foreground session before removing the installed files."
        );
    }
    stop(&service)?;
    super::firewall::release()?;
    if removal == Removal::Full {
        // A foreground session can also be using the installed executable.
        // Wait for it before removing its engine or deleting the service.
        uninstall::personal(&HOST)?;
    }
    if let Some(files) = &files {
        // Shutdown and credential prompts can take time.
        files
            .check_inventory()
            .context("Service still registered. Check the installed files and retry.")?;
    }
    service
        .delete()
        .context("Cannot remove the Windows service.")?;
    drop(service);
    // When launched from Program Files the full uninstaller owns this same
    // bundle and must remove the running executable last.
    if !running_copy && let Some(files) = files {
        files.remove(bundle::remove_executable).with_context(|| {
            format!(
                "Service unregistered. Some files remain in {}.",
                dir.display()
            )
        })?;
    }
    Ok(())
}

pub(crate) fn uninstall_and_clear_user() -> Result<()> {
    require_portable()?;
    match open(ServiceAccess::STOP | ServiceAccess::DELETE).context(ADMIN)? {
        Some(service) => {
            owner(&service)?;
            uninstall(service, Removal::Full)
        }
        None => uninstall::personal(&HOST),
    }
}

fn owner(service: &Service) -> Result<()> {
    let config = service.query_config()?;
    let sid = pipe::current_sid()?;
    ensure!(
        config
            .executable_path
            .to_str()
            .and_then(|args| args.rsplit_once(' '))
            .is_some_and(|(_, owner)| owner == sid),
        "Use the Windows account that owns the VPN service."
    );
    Ok(())
}

fn report_json() -> Result<()> {
    #[derive(Serialize)]
    struct Snapshot {
        version: u8,
        state: &'static str,
    }
    let state = || -> Result<_> {
        let Some(service) = installed()? else {
            return Ok("absent");
        };
        Ok(match service.query_status()?.current_state {
            ServiceState::Running => "running",
            ServiceState::StartPending => "starting",
            ServiceState::StopPending => "stopping",
            ServiceState::Stopped => "stopped",
            state => bail!("Unsupported VPN service state {state:?}."),
        })
    };
    let (state, outcome) = match state() {
        Ok(state) => (state, Ok(())),
        Err(error) => ("unavailable", Err(error)),
    };
    json::reply(
        outcome,
        std::io::stdout().lock(),
        &Snapshot {
            version: json::VERSION,
            state,
        },
    )
}

pub(super) fn manage(action: Management) -> Result<()> {
    let access = match action {
        Management::Install => return install(Source::Portable),
        Management::Register => return install(Source::Desktop),
        Management::Purge | Management::Unregister => {
            let dir = bundle::directory()?;
            bundle::verify_desktop(&dir)?;
            let pending = bundle::pending(&dir)?;
            let service = open(ServiceAccess::STOP | ServiceAccess::DELETE)?;
            if matches!(action, Management::Purge) && pending {
                // A failed first setup has no service owner. Only the
                // installer may roll back its files, never a personal login.
                ensure!(
                    service.is_none(),
                    "Cannot roll back a registered desktop installation."
                );
                std::fs::remove_file(dir.join(bundle::PENDING))?;
                return output("Rolling back the incomplete desktop installation.");
            }
            let service = service.context("Missing desktop service.")?;
            owner(&service)?;
            let removal = if matches!(action, Management::Purge) {
                Removal::Full
            } else {
                ensure!(pending, "No pending desktop setup.");
                Removal::Registration
            };
            return uninstall(service, removal);
        }
        Management::VerifyOwner => {
            owner(&installed()?.context("No installed service.")?)?;
            let dir = bundle::directory()?;
            bundle::verify_desktop(&dir)?;
            drop(crate::wintun::open_driver(&dir.join("wintun.dll"))?);
            return Ok(());
        }
        Management::Status { json: true } => return report_json(),
        Management::Status { json: false } => {
            return match installed()? {
                None => output(
                    "DexGram VPN service is not installed. System tunnels run in the foreground.",
                ),
                Some(service) => {
                    let status = service.query_status()?;
                    output(format_args!(
                        "DexGram VPN service: {:?} (exit code {:?}).",
                        status.current_state, status.exit_code
                    ))
                }
            };
        }
        Management::Start => ServiceAccess::START,
        Management::Stop => ServiceAccess::STOP,
        Management::Uninstall => ServiceAccess::STOP | ServiceAccess::DELETE,
    };
    let service = open(access)
        .context(ADMIN)?
        .context("DexGram VPN service is not installed.")?;
    match action {
        Management::Start => {
            start(&service)?;
            output("DexGram VPN service running.")
        }
        Management::Stop => {
            stop(&service)?;
            output("DexGram VPN service stopped.")
        }
        Management::Uninstall => {
            require_portable()?;
            uninstall(service, Removal::ServiceOnly)?;
            output("DexGram VPN service removed. Your personal login and device ID are unchanged.")
        }
        Management::Install
        | Management::Register
        | Management::Unregister
        | Management::Purge
        | Management::VerifyOwner
        | Management::Status { .. } => {
            bail!("Unexpected service management operation.")
        }
    }
}
