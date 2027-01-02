//! The service accepts control requests while one worker owns `TrustTunnel`.
//! Only the status snapshot crosses threads. Never lock it during I/O.
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};

use crate::foreground::TunnelControl;
use crate::status::Status;
use crate::trusttunnel::ProtocolChoice;
use crate::with_cleanup;
use anyhow::{Context, Result, anyhow};
use dexgram_core::{Account, DeviceFingerprint, Selection};

use super::protocol::{Channel, Intent, Messages, Request};

type Snapshot = Arc<Mutex<Status>>;

fn lock(snapshot: &Snapshot) -> Result<MutexGuard<'_, Status>> {
    snapshot
        .lock()
        .map_err(|_| anyhow!("The VPN status lock failed."))
}

pub struct Control<S> {
    snapshot: Snapshot,
    startup: Option<Channel<S>>,
    previous: Option<Worker>,
}

impl<S> Control<S> {
    // The successor has resolved the built-in API over the old tunnel.
    // Join its engine before opening the next one, without releasing filters.
    pub(in crate::foreground) fn retire_previous(&mut self) -> Result<()> {
        if let Some(worker) = self.previous.take() {
            let stop = worker.stop();
            with_cleanup(stop, worker.join())?;
        }
        Ok(())
    }
}

impl<S> Drop for Control<S> {
    fn drop(&mut self) {
        // A failed thread spawn must never detach the old supervisor.
        if let Err(error) = self.retire_previous() {
            crate::diagnostic(format_args!("Previous tunnel cleanup failed: {error:#}"));
        }
    }
}

impl<S: Messages> TunnelControl for Control<S> {
    fn device(&mut self) -> Result<DeviceFingerprint> {
        self.startup
            .as_mut()
            .context("Missing connection request.")?
            .request_device()
    }

    fn stopping(&self) -> Result<bool> {
        Ok(lock(&self.snapshot)?.is_stopping())
    }

    fn publish(&mut self, status: Status) -> Result<bool> {
        let handoff = {
            let mut current = lock(&self.snapshot)?;
            if current.is_stopping() {
                return Ok(false);
            }
            *current = status;
            if current.connected() {
                self.startup
                    .take()
                    .map(|channel| (channel, current.clone()))
            } else {
                None
            }
        };
        if let Some((mut startup, status)) = handoff {
            startup
                .reply(status)
                .context("The CLI did not acknowledge the verified tunnel.")?;
        }
        Ok(true)
    }
}

struct Worker {
    snapshot: Snapshot,
    thread: JoinHandle<Result<()>>,
}

impl Worker {
    fn stop(&self) -> Result<()> {
        *lock(&self.snapshot)? = Status::stopping();
        Ok(())
    }

    fn join(self) -> Result<()> {
        self.thread
            .join()
            .map_err(|_| anyhow!("The system tunnel worker failed."))?
    }
}

// Only the protocol tests use a controller without a system policy.
#[cfg_attr(test, derive(Default))]
pub struct Controller {
    worker: Option<Worker>,
    failure: Option<anyhow::Error>,
    release: Option<fn() -> Result<()>>,
}

impl Controller {
    /// An idle disconnect can also recover filters retained after a service crash.
    pub fn protected(retained: Result<bool>, release: fn() -> Result<()>) -> Self {
        let failure = match retained {
            Ok(false) => None,
            Ok(true) => Some(anyhow!(
                "VPN filters survived the previous service. Check routes and DNS."
            )),
            Err(error) => Some(error.context("Cannot inspect retained VPN filters.")),
        };
        Self {
            release: Some(release),
            worker: None,
            failure,
        }
    }

    fn finish_worker(&self, worker: Worker) -> Result<()> {
        worker.join()?;
        if let Some(release) = self.release {
            release()?;
        }
        Ok(())
    }

    pub fn reap(&mut self) {
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| worker.thread.is_finished())
            && let Some(worker) = self.worker.take()
        {
            self.failure = self.finish_worker(worker).err();
        }
    }

    /// A failed listener must not silently open direct traffic. A requested
    /// service stop releases the filters only after clean worker shutdown.
    ///
    /// # Errors
    /// Combines the listener failure with any worker or filter cleanup error.
    pub fn finish(mut self, listener: Result<()>) -> Result<()> {
        if listener.is_err() {
            self.release = None;
        }
        with_cleanup(listener, self.shutdown())
    }

    pub(super) fn shutdown(&mut self) -> Result<()> {
        if let Some(worker) = self.worker.take() {
            let stop = worker.stop();
            if stop.is_err() {
                self.release = None;
            }
            let cleanup = self.finish_worker(worker);
            with_cleanup(stop, cleanup)?;
        }
        // The listener may already have joined the failed worker. Report
        // the same failure to the service manager in either shutdown order.
        if let Some(error) = self.failure.take() {
            return Err(error);
        }
        Ok(())
    }

    fn respond(&mut self, mut channel: Channel<impl Messages>, stop: bool) -> Result<()> {
        if let Some(worker) = &self.worker {
            if stop {
                worker.stop()?;
            }
            let snapshot = lock(&worker.snapshot)?.clone();
            return channel.reply(snapshot);
        }
        if stop
            && let Some(release) = self.release
            && let Err(error) = release()
        {
            let reply = channel.fail(&error);
            self.failure.get_or_insert(error);
            return reply;
        }
        if let Some(error) = &self.failure {
            if !stop {
                return channel.reply(Status::unavailable());
            }
            channel.fail(error)?;
            self.failure = None;
            return Ok(());
        }
        channel.reply(Status::disconnected())
    }

    /// Dispatch one authenticated request and keep long-running work off
    /// the listener thread. The worker owns the startup channel until handoff.
    ///
    /// # Errors
    /// Reports framing, response and worker startup failures. An interrupted
    /// replacement can leave the previous filters installed.
    pub fn handle<S>(
        &mut self,
        mut channel: Channel<S>,
        run: impl FnOnce(&Selection, bool, ProtocolChoice, Account, &mut Control<S>) -> Result<()>
        + Send
        + 'static,
    ) -> Result<()>
    where
        S: Messages + Send + 'static,
    {
        let request = channel.receive_request()?;
        self.reap();
        let (selection, ipv4_only, protocol, intent) = match request {
            Request::Status => return self.respond(channel, false),
            Request::Disconnect => return self.respond(channel, true),
            Request::Connect {
                selection,
                ipv4_only,
                protocol,
                intent,
            } => (selection, ipv4_only, protocol, intent),
        };
        let account = channel.receive_account()?;
        if self.failure.is_some() {
            return channel.fail(&anyhow!(super::PREVIOUS_FAILURE));
        }
        let protected = self.release.is_some();
        if !protected && !matches!(intent, Intent::Connect) {
            return channel.fail(&anyhow!("Protected service unavailable."));
        }
        let allowed = match &self.worker {
            Some(worker) => intent.check(&*lock(&worker.snapshot)?),
            None => intent.check(&Status::disconnected()),
        };
        if let Err(error) = allowed {
            return channel.fail(&error);
        }
        let snapshot = Arc::new(Mutex::new(Status::default()));
        let mut control = Control {
            snapshot: Arc::clone(&snapshot),
            startup: Some(channel),
            previous: self.worker.take(),
        };
        let spawn = thread::Builder::new()
            .name("dexgram-tun".into())
            .spawn(move || {
                let result = run(&selection, ipv4_only, protocol, account, &mut control);
                let result = with_cleanup(result, control.retire_previous());
                if let Some(mut startup) = control.startup.take() {
                    let error = result
                        .err()
                        .unwrap_or_else(|| anyhow!("The tunnel stopped before verification."));
                    startup.fail(&error).with_context(|| format!("{error:#}"))?;
                    // A protected startup can leave filters behind even after the
                    // client acknowledged the error. Only disconnect releases them.
                    return if protected { Err(error) } else { Ok(()) };
                }
                result
            });
        let thread = match spawn {
            Ok(thread) => thread,
            Err(error) => {
                if matches!(intent, Intent::Replace(_)) {
                    self.failure =
                        Some(anyhow!("VPN replacement aborted. Check retained filters."));
                }
                return Err(error).context("Cannot start the system tunnel worker.");
            }
        };
        self.worker = Some(Worker { snapshot, thread });
        Ok(())
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        self.release = None;
        if let Err(error) = self.shutdown() {
            crate::diagnostic(format_args!("VPN cleanup failed: {error:#}"));
        }
    }
}

#[cfg(test)]
#[test]
fn shutdown_reports_both_a_failed_stop_and_a_failed_join() {
    let snapshot = Arc::new(Mutex::new(Status::default()));
    let poison = Arc::clone(&snapshot);
    assert!(
        thread::spawn(move || {
            let _guard = poison.lock().unwrap();
            panic!("poison test snapshot");
        })
        .join()
        .is_err()
    );
    let worker = thread::spawn(|| Err(anyhow!("tunnel worker failed")));
    let mut controller = Controller {
        worker: Some(Worker {
            snapshot,
            thread: worker,
        }),
        failure: None,
        release: None,
    };
    let error = format!("{:#}", controller.shutdown().unwrap_err());
    assert!(error.contains("status lock failed"), "{error}");
    assert!(error.contains("tunnel worker failed"), "{error}");
    controller.shutdown().unwrap();
}
