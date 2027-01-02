//! A per-user lease survives window recreation. A second launch can only
//! request a show operation. No arguments or connection data cross this boundary.
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use crate::{app::Message, preferences, tray::Event};
use fs2::FileExt;
use iced::{Task, futures::SinkExt, stream};

pub struct Instance {
    _lease: File,
    request: PathBuf,
}

pub fn acquire() -> io::Result<Option<Arc<Instance>>> {
    bind_or_show(&preferences::directory()?)
}

fn bind_or_show(dir: &Path) -> io::Result<Option<Arc<Instance>>> {
    preferences::prepare(dir)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(
            i32::try_from((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits())
                .map_err(io::Error::other)?,
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(OPEN_REPARSE_POINT);
    }
    let lease = options.open(dir.join("desktop.lock"))?;
    let meta = lease.metadata()?;
    preferences::check(&meta, false)?;
    if meta.len() != 0 {
        return Err(io::Error::other("Unexpected desktop lease file."));
    }
    let request = dir.join("desktop.show");
    match lease.try_lock_exclusive() {
        Ok(()) => Ok(Some(Arc::new(Instance {
            _lease: lease,
            request,
        }))),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
            let signal = options.open(request)?;
            preferences::check(&signal.metadata()?, false)?;
            if signal.metadata()?.len() != 0 {
                return Err(io::Error::other("Unexpected desktop activation file."));
            }
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn requested(path: &Path) -> io::Result<bool> {
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    preferences::check(&meta, false)?;
    if meta.len() != 0 {
        return Err(io::Error::other("Unexpected desktop activation file."));
    }
    fs::remove_file(path)?;
    Ok(true)
}

pub fn activations(instance: Arc<Instance>) -> Task<Message> {
    let events = stream::channel(1, async move |mut output| {
        // Coalesce repeated launches with at most one pending activation.
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            match requested(&instance.request) {
                Ok(true) => {
                    if output.send(Event::Show).await.is_err() {
                        break;
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    eprintln!("Desktop activation stopped: {error}");
                    break;
                }
            }
        }
    });
    Task::run(events, Message::Tray)
}

#[test]
fn second_launch_requests_activation_and_releases_with_owner() -> io::Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("desktop");
    let first = bind_or_show(&dir)?.unwrap();
    assert!(bind_or_show(&dir)?.is_none());
    assert!(requested(&first.request)?);
    assert!(!requested(&first.request)?);
    drop(first);
    assert!(bind_or_show(&dir)?.is_some());
    Ok(())
}
