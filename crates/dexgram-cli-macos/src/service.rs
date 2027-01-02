//! The installed launch daemon and the desktop mutually authenticate the
//! Unix socket. Only the installation owner may control the machine VPN.
use std::fs::{self, File, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use dexgram_cli_support::foreground::service::{
    client::Service, protocol::Channel, stream::Stream, worker::Controller,
};
use dexgram_cli_support::foreground::{Platform, TunDevice, run_managed_tun};
use dexgram_cli_support::{diagnostic, with_cleanup};
use nix::unistd::{Uid, getpeereid};

use crate::{HOST, firewall, on_interrupt};

const DIR: &str = "/Library/PrivilegedHelperTools/com.dexgram.VPN";
const SOCKET: &str = "/var/run/com.dexgram.VPN.sock";

fn trusted(path: &Path, directory: bool) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.uid() == 0
            && meta.mode() & 0o022 == 0
            && if directory {
                meta.is_dir()
            } else {
                meta.is_file() && meta.nlink() == 1
            },
        "Untrusted DexGram helper installation."
    );
    Ok(())
}

pub struct Daemon;

impl Service for Daemon {
    type Transport = Stream;

    fn installed() -> Result<Option<Self>> {
        let dir = Path::new(DIR);
        match dir.symlink_metadata() {
            Ok(_) => {
                trusted(dir, true)?;
                Ok(Some(Self))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                ensure!(
                    !std::env::current_exe()?.starts_with("/Applications/DexGram VPN.app"),
                    "The installed VPN helper is missing. Reinstall DexGram VPN."
                );
                Ok(None)
            }
            Err(error) => Err(error).context("Cannot inspect the VPN helper."),
        }
    }

    fn channel(&self) -> Result<Channel<Stream>> {
        let socket =
            UnixStream::connect(SOCKET).context("Cannot reach the installed VPN service.")?;
        ensure!(
            getpeereid(&socket)?.0.is_root(),
            "Untrusted VPN service. No credentials were sent."
        );
        Ok(Channel(Stream(socket)))
    }
}

pub fn check_idle() -> Result<()> {
    if let Some(service) = Daemon::installed()? {
        service.require_idle()?;
    }
    Ok(())
}

fn engine(path: &Path) -> Result<(Command, TunDevice)> {
    ensure!(
        path == Path::new(DIR).join("trusttunnel_client"),
        "Unexpected VPN engine path."
    );
    trusted(path, false)?;
    let mut command = Command::new(path);
    command
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    Ok((command, TunDevice::Utun))
}

fn listen(owner: Uid) -> Result<UnixListener> {
    let path = Path::new(SOCKET);
    match path.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_socket() && meta.uid() == owner.as_raw(),
                "Unexpected VPN socket owner."
            );
            ensure!(
                matches!(UnixStream::connect(path), Err(error) if error.kind() == io::ErrorKind::ConnectionRefused),
                "The VPN socket may still be active."
            );
            fs::remove_file(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(path)?;
    let setup = || -> Result<()> {
        listener.set_nonblocking(true)?;
        fs::set_permissions(path, Permissions::from_mode(0o600))?;
        nix::unistd::chown(path, Some(owner), None)?;
        Ok(())
    };
    if let Err(error) = setup() {
        return with_cleanup(Err(error), fs::remove_file(path).map_err(Into::into));
    }
    Ok(listener)
}

fn serve(
    listener: UnixListener,
    owner: Uid,
    stop: &AtomicBool,
    controller: &mut Controller,
) -> Result<()> {
    while !stop.load(Ordering::Acquire) {
        controller.reap();
        match listener.accept() {
            Ok((socket, _)) => {
                let request = || -> Result<()> {
                    socket.set_nonblocking(false)?;
                    ensure!(getpeereid(&socket)?.0 == owner, "Unauthorized VPN client.");
                    controller.handle(
                        Channel(Stream(socket)),
                        |selection, ipv4, protocol, account, control| {
                            let platform = Platform {
                                tun: engine,
                                ..HOST
                            };
                            run_managed_tun(
                                &platform,
                                selection,
                                ipv4,
                                protocol,
                                account,
                                control,
                                &mut firewall::Policy::default(),
                            )
                        },
                    )
                };
                if let Err(error) = request() {
                    diagnostic(format_args!("VPN control request failed: {error:#}"));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error).context("Cannot accept VPN requests."),
        }
    }
    Ok(())
}

fn installation_owner(path: &Path) -> Result<Uid> {
    trusted(path, false)?;
    // Ten decimal digits for a uid_t and one trailing newline.
    const LIMIT: u64 = 11;
    let mut value = String::new();
    let size = File::open(path)?
        .take(LIMIT + 1)
        .read_to_string(&mut value)?;
    let digits = value.strip_suffix('\n').unwrap_or(&value);
    ensure!(
        u64::try_from(size)? <= LIMIT && digits.bytes().all(|byte| byte.is_ascii_digit()),
        "Invalid VPN owner file."
    );
    let owner = Uid::from_raw(digits.parse()?);
    ensure!(
        owner.as_raw() >= 501 && owner.as_raw() != u32::MAX,
        "Expected a personal login."
    );
    Ok(owner)
}

pub fn run() -> Result<()> {
    let dir = Path::new(DIR);
    let cli = dir.join("dexgram-vpn");
    ensure!(
        Uid::effective().is_root() && std::env::current_exe()? == cli,
        "Use the installed launch daemon."
    );
    trusted(dir, true)?;
    trusted(&cli, false)?;
    let owner = installation_owner(&dir.join("owner"))?;
    let stop = Arc::new(AtomicBool::new(false));
    on_interrupt(Arc::clone(&stop))?;
    let listener = listen(owner)?;
    let mut controller = Controller::protected(firewall::retained(), firewall::release);
    let result = serve(listener, owner, &stop, &mut controller);
    with_cleanup(
        controller.finish(result),
        fs::remove_file(SOCKET).map_err(Into::into),
    )
}
