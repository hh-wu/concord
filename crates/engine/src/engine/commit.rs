use std::collections::BTreeSet;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use concord_platform::{CallerScope, HomeDir};
use tokio::sync::{Notify, OwnedMutexGuard, watch};

use super::{Applied, Engine, ProfileFile, ProfileSource, apply};
use crate::error::Failure;
use crate::ops;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Tickets of this epoch are issued; the engine may or may not be initialized.
    Open,
    /// A shutdown owns the epoch until its teardown finishes.
    Ending,
    /// A teardown was dropped before it finished.
    Owed,
    Closed,
}

impl Stage {
    fn admits(self) -> Result<(), Failure> {
        match self {
            Stage::Open => Ok(()),
            Stage::Ending => Err(Failure::EngineBusy("shutting_down")),
            Stage::Owed => Err(Failure::EngineBusy("teardown_owed")),
            Stage::Closed => Err(Failure::core(super::NOT_INITIALIZED)),
        }
    }
}

#[derive(Clone, Copy)]
struct Life {
    epoch: u64,
    stage: Stage,
}

/// The lifetime of the engine a request began in, from an init to the shutdown that ends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifeTicket {
    engine: u64,
    epoch: u64,
}

/// Which lifetime the engine is in. Its reads never wait, and a value is copied out before any
/// other lock is taken.
pub(crate) struct Lifetime {
    engine: u64,
    life: watch::Sender<Life>,
}

impl Default for Lifetime {
    fn default() -> Self {
        static NEXT_ENGINE: AtomicU64 = AtomicU64::new(0);
        let (life, _) = watch::channel(Life {
            epoch: 0,
            stage: Stage::Open,
        });
        Self {
            engine: NEXT_ENGINE.fetch_add(1, Ordering::Relaxed),
            life,
        }
    }
}

pub(crate) enum Claim {
    Ours(Teardown),
    /// Another shutdown is ending the lifetime.
    Theirs,
}

/// The one right to leave `Ending`. Dropped unfinished, it leaves the teardown owed.
pub(crate) struct Teardown {
    lifetime: Arc<Lifetime>,
    finished: bool,
}

impl Teardown {
    /// The caller still holds the config lock, so no init runs between its teardown and this.
    pub(super) fn finish(mut self) {
        self.finished = true;
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        let stage = if self.finished {
            Stage::Closed
        } else {
            Stage::Owed
        };
        self.lifetime.life.send_modify(|life| life.stage = stage);
    }
}

impl Lifetime {
    fn now(&self) -> Life {
        *self.life.borrow()
    }

    pub(crate) fn is_open(&self) -> bool {
        self.now().stage == Stage::Open
    }

    #[cfg(test)]
    pub(super) fn stage(&self) -> Stage {
        self.now().stage
    }

    fn ticket(&self) -> Result<LifeTicket, Failure> {
        let life = self.now();
        life.stage.admits()?;
        Ok(LifeTicket {
            engine: self.engine,
            epoch: life.epoch,
        })
    }

    pub(super) fn still(&self, ticket: LifeTicket) -> Result<(), Failure> {
        if ticket.engine != self.engine {
            return Err(Failure::core("the ticket belongs to another engine"));
        }
        let life = self.now();
        life.stage.admits()?;
        if life.epoch == ticket.epoch {
            Ok(())
        } else {
            Err(Failure::EngineBusy("shutting_down"))
        }
    }

    /// Opens a closed engine again; refused while a teardown runs or is owed.
    fn reopen(&self) -> Result<(), Stage> {
        let mut refused = None;
        self.life.send_if_modified(|life| match life.stage {
            Stage::Open => false,
            Stage::Closed => {
                life.stage = Stage::Open;
                true
            }
            stage @ (Stage::Ending | Stage::Owed) => {
                refused = Some(stage);
                false
            }
        });
        refused.map_or(Ok(()), Err)
    }

    pub(super) async fn reopen_once_ended(&self) -> Result<(), Failure> {
        let mut changes = self.life.subscribe();
        loop {
            match self.reopen() {
                Ok(()) => return Ok(()),
                Err(Stage::Owed) => return Err(Failure::TeardownOwed),
                Err(_) => {
                    let _ = changes.changed().await;
                }
            }
        }
    }

    /// For an init holding the config lock. A teardown finishes inside that lock, so one still
    /// `Ending` has yet to start and will end what this init sets up.
    pub(super) fn reopen_queued(&self) -> Result<(), Failure> {
        match self.reopen() {
            Err(Stage::Owed) => Err(Failure::TeardownOwed),
            _ => Ok(()),
        }
    }

    /// Only this ends an open lifetime: from here its tickets are refused. `None` when it is
    /// closed already.
    pub(crate) fn claim(self: &Arc<Self>) -> Option<Claim> {
        let mut theirs = false;
        let ours = self.life.send_if_modified(|life| match life.stage {
            Stage::Open | Stage::Owed => {
                if life.stage == Stage::Open {
                    life.epoch += 1;
                }
                life.stage = Stage::Ending;
                true
            }
            Stage::Ending => {
                theirs = true;
                false
            }
            Stage::Closed => false,
        });
        if ours {
            Some(Claim::Ours(Teardown {
                lifetime: Arc::clone(self),
                finished: false,
            }))
        } else {
            theirs.then_some(Claim::Theirs)
        }
    }

    /// Waits out the teardown another shutdown runs; `true` when it was left owed, which the
    /// next `claim` takes up.
    pub(super) async fn left_owed(&self) -> bool {
        self.life
            .subscribe()
            .wait_for(|life| life.stage != Stage::Ending)
            .await
            .is_ok_and(|life| life.stage == Stage::Owed)
    }
}

impl Engine {
    /// Runs `work`, which owns the config guard and everything it commits, on a task the
    /// caller going away does not stop; the caller only waits for the outcome.
    pub(super) async fn hand_over<T, F>(&self, work: F) -> Result<T, Failure>
    where
        F: Future<Output = Result<T, Failure>> + Send + 'static,
        T: Send + 'static,
    {
        self.own
            .spawn_to_end_join(work)
            .await
            .map_err(|_| Failure::core("engine task aborted"))?
    }
}

#[derive(Default)]
pub(crate) struct ConfigOps {
    next_seq: AtomicU64,
    active: StdMutex<BTreeSet<u64>>,
    changed: Notify,
}

#[derive(Clone, Copy, Debug)]
pub struct ConfigSyncPoint(u64);

pub struct ConfigOpGuard {
    ops: Arc<ConfigOps>,
    seq: u64,
}

impl Drop for ConfigOpGuard {
    fn drop(&mut self) {
        let mut active = self.ops.active.lock().unwrap_or_else(|e| e.into_inner());
        active.remove(&self.seq);
        drop(active);
        self.ops.changed.notify_waiters();
    }
}

impl ConfigOps {
    pub(crate) fn begin(self: &Arc<Self>) -> ConfigOpGuard {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        active.insert(seq);
        drop(active);
        ConfigOpGuard {
            ops: Arc::clone(self),
            seq,
        }
    }

    pub(crate) fn sync_point(&self) -> ConfigSyncPoint {
        let _active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        ConfigSyncPoint(self.next_seq.load(Ordering::SeqCst))
    }

    pub(crate) async fn wait_before(&self, point: ConfigSyncPoint) {
        loop {
            let notified = self.changed.notified();
            {
                let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
                if active.first().is_none_or(|&oldest| oldest >= point.0) {
                    return;
                }
            }
            notified.await;
        }
    }
}

impl Engine {
    /// Taken where a request first reaches the engine, before it waits for a lock or reads a
    /// file, and passed down with the work it began.
    pub fn life_ticket(&self) -> Result<LifeTicket, Failure> {
        self.lifetime.ticket()
    }

    /// Keeps subsequent `config.sync` callers waiting until this guard drops.
    pub fn begin_config_sync_barrier(&self) -> ConfigOpGuard {
        self.config_ops.begin()
    }

    /// Captures the ordering boundary for a `config.sync` request when it is accepted.
    pub fn config_sync_point(&self) -> ConfigSyncPoint {
        self.config_ops.sync_point()
    }

    /// Reads a regular file inside the home directory for
    /// [`ProfileSource::File`]. The apply waits for no file under the config guard, and refuses
    /// the file if the home has changed since.
    pub async fn read_profile_file(&self, path: String) -> Result<ProfileFile, Failure> {
        let (home, bytes) = self
            .read_in_home(move |home| {
                let read = home.read_bounded(&path, ops::PROFILE_FILE_LIMIT);
                read.map_err(|source| (path, source))
            })
            .await?;
        let bytes = bytes.map_err(|(path, source)| Failure::Open { path, source })?;
        Ok(ProfileFile { bytes, home })
    }

    /// As [`Engine::read_profile_file`], for the file a core was started from, opened in its
    /// caller's scope.
    pub async fn read_started_file(
        &self,
        scope: CallerScope,
        path: PathBuf,
    ) -> Result<ProfileFile, Failure> {
        let (home, bytes) = self
            .read_in_home(move |_| HomeDir::read_scoped(&scope, &path, ops::PROFILE_FILE_LIMIT))
            .await?;
        let bytes = bytes.map_err(|err| Failure::core(err.to_string()))?;
        Ok(ProfileFile { bytes, home })
    }

    /// What `read` returns, and the home that was in force when it was asked.
    async fn read_in_home<T: Send + 'static>(
        &self,
        read: impl FnOnce(&HomeDir) -> T + Send + 'static,
    ) -> Result<(Arc<HomeDir>, T), Failure> {
        let home = self
            .home()
            .ok_or_else(|| Failure::core("the engine is not initialized"))?;
        let reader = home.clone();
        let read = self
            .shared
            .proxy_tasks
            .tasks()
            .spawn_blocking_independent(move || read(&reader))
            .await
            .map_err(|err| Failure::core(err.to_string()))?;
        Ok((home, read))
    }

    /// Reads what a request names before its apply is admitted, so no caller's file is waited
    /// for under the config guard. The home returned must still be in force at admission.
    pub(super) async fn read_source(
        &self,
        ticket: LifeTicket,
        source: ProfileSource,
    ) -> Result<(apply::Source, Option<Arc<HomeDir>>), Failure> {
        Ok(match source {
            ProfileSource::Working => (apply::Source::Working, None),
            ProfileSource::Started => (apply::Source::Started, None),
            ProfileSource::Text(bytes) => (apply::Source::Replacement(bytes), None),
            ProfileSource::File(file) => (apply::Source::Replacement(file.bytes), Some(file.home)),
            ProfileSource::Merged { path, overlay } => {
                // A request of an ended lifetime is refused without opening its file.
                self.lifetime.still(ticket)?;
                let name = path.clone();
                let (home, read) = self
                    .read_in_home(move |home| home.read_caller(&name, ops::PROFILE_FILE_LIMIT))
                    .await?;
                let source = apply::Source::Merged {
                    path,
                    read,
                    overlay,
                };
                (source, Some(home))
            }
        })
    }

    /// The config guard, once `ticket`'s lifetime admits the work: work from a lifetime that
    /// has ended changes nothing.
    pub(super) async fn admitted(
        &self,
        ticket: LifeTicket,
    ) -> Result<OwnedMutexGuard<Option<Applied>>, Failure> {
        let state = self.state.clone().lock_owned().await;
        self.lifetime.still(ticket)?;
        if !self.is_initialized() {
            return Err(Failure::core(super::NOT_INITIALIZED));
        }
        Ok(state)
    }

    /// Waits until earlier configuration operations (including pre-admission reads, closing
    /// sessions, and handed-off commits) finish and release the config guard.
    pub async fn sync_config(&self) -> Result<(), Failure> {
        self.sync_config_at(None).await
    }

    pub async fn sync_config_at(&self, point: Option<ConfigSyncPoint>) -> Result<(), Failure> {
        let ticket = self.life_ticket()?;
        let point = point.unwrap_or_else(|| self.config_ops.sync_point());
        self.config_ops.wait_before(point).await;
        let _state = self.state.lock().await;
        self.lifetime.still(ticket)
    }
}
