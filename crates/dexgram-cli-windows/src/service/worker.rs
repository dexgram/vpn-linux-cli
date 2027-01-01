//! The service accepts control requests while one worker owns TrustTunnel.
//! Only the status snapshot crosses threads. Never lock it during I/O.
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result, anyhow};
use dexgram_cli_support::foreground::TunnelControl;
use dexgram_cli_support::status::Status;
use dexgram_cli_support::trusttunnel::ProtocolChoice;
use dexgram_cli_support::with_cleanup;
use dexgram_core::{Account, DeviceFingerprint, Selection};

use super::protocol::{Channel, Messages, Request};

type Snapshot = Arc<Mutex<Status>>;

fn lock(snapshot: &Snapshot) -> Result<MutexGuard<'_, Status>> {
    snapshot
        .lock()
        .map_err(|_| anyhow!("The VPN status lock failed."))
}

struct Control<S> {
    snapshot: Snapshot,
    startup: Option<Channel<S>>,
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
            .map_err(|_| anyhow!("The Windows tunnel worker failed."))?
    }
}

#[derive(Default)]
pub(super) struct Controller {
    worker: Option<Worker>,
    failure: Option<anyhow::Error>,
}

impl Controller {
    pub(super) fn reap(&mut self) {
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| worker.thread.is_finished())
            && let Some(worker) = self.worker.take()
        {
            self.failure = worker.join().err();
        }
    }

    pub(super) fn shutdown(&mut self) -> Result<()> {
        if let Some(worker) = self.worker.take() {
            let stop = worker.stop();
            let cleanup = worker.join();
            with_cleanup(stop, cleanup)?;
        }
        // The listener may already have joined the failed worker. Report
        // the same failure to the service manager in either shutdown order.
        if let Some(error) = self.failure.take() {
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn handle<S>(
        &mut self,
        mut channel: Channel<S>,
        run: impl FnOnce(
            &Selection,
            bool,
            ProtocolChoice,
            Account,
            &mut dyn TunnelControl,
        ) -> Result<()>
        + Send
        + 'static,
    ) -> Result<()>
    where
        S: Messages + Send + 'static,
    {
        let request = channel.receive_request()?;
        self.reap();
        match request {
            Request::Status | Request::Disconnect => {
                let stop = matches!(request, Request::Disconnect);
                if let Some(worker) = &self.worker {
                    if stop {
                        worker.stop()?;
                    }
                    let snapshot = lock(&worker.snapshot)?.clone();
                    return channel.reply(snapshot);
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
            Request::Connect {
                selection,
                ipv4_only,
                protocol,
            } => {
                let account = channel.receive_account()?;
                if self.failure.is_some() {
                    return channel.fail(&anyhow!(super::PREVIOUS_FAILURE));
                }
                if self.worker.is_some() {
                    return channel.fail(&anyhow!(
                        "A tunnel is already active. Use status or disconnect."
                    ));
                }
                let snapshot = Arc::new(Mutex::new(Status::default()));
                let mut control = Control {
                    snapshot: Arc::clone(&snapshot),
                    startup: Some(channel),
                };
                let thread = thread::Builder::new()
                    .name("dexgram-wintun".into())
                    .spawn(move || {
                        let result = run(&selection, ipv4_only, protocol, account, &mut control);
                        if let Some(mut startup) = control.startup {
                            let error = result.err().unwrap_or_else(|| {
                                anyhow!("The tunnel stopped before verification.")
                            });
                            return startup.fail(&error).with_context(|| format!("{error:#}"));
                        }
                        result
                    })
                    .context("Cannot start the Windows tunnel worker.")?;
                self.worker = Some(Worker { snapshot, thread });
                Ok(())
            }
        }
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        if let Err(error) = self.shutdown() {
            dexgram_cli_support::diagnostic(format_args!("VPN cleanup failed: {error:#}"));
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
    };
    let error = format!("{:#}", controller.shutdown().unwrap_err());
    assert!(error.contains("status lock failed"), "{error}");
    assert!(error.contains("tunnel worker failed"), "{error}");
    controller.shutdown().unwrap();
}
