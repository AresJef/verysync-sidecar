//! Process-wide admission for short blocking work.

use super::limits::DEFAULT_SHORT_TASK_CONCURRENCY;
#[cfg(any(test, feature = "download"))]
use std::time::Duration;
use std::{
    io,
    sync::{Arc, OnceLock},
    thread,
};
#[cfg(any(test, feature = "download"))]
use tokio::time::sleep_until;
use tokio::{
    sync::{oneshot, OwnedSemaphorePermit, Semaphore},
    time::{timeout_at, Instant},
};

fn pool() -> &'static Arc<Semaphore> {
    static POOL: OnceLock<Arc<Semaphore>> = OnceLock::new();
    POOL.get_or_init(|| Arc::new(Semaphore::new(DEFAULT_SHORT_TASK_CONCURRENCY)))
}

#[derive(Debug)]
pub(crate) enum WorkerError {
    Timeout,
    Closed,
    Spawn(io::Error),
    WorkerLost,
}

async fn acquire(
    semaphore: &Arc<Semaphore>,
    deadline: Instant,
) -> Result<OwnedSemaphorePermit, WorkerError> {
    if Instant::now() >= deadline {
        return Err(WorkerError::Timeout);
    }
    timeout_at(deadline, semaphore.clone().acquire_owned())
        .await
        .map_err(|_| WorkerError::Timeout)?
        .map_err(|_| WorkerError::Closed)
}

pub(crate) async fn run<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, WorkerError> {
    run_on(pool(), deadline, work).await
}

async fn run_on<T: Send + 'static>(
    semaphore: &Arc<Semaphore>,
    deadline: Instant,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, WorkerError> {
    let permit = acquire(semaphore, deadline).await?;
    let (sender, receiver) = oneshot::channel();
    thread::Builder::new()
        .spawn(move || {
            let result = if Instant::now() >= deadline || sender.is_closed() {
                Err(WorkerError::Timeout)
            } else {
                Ok(work())
            };
            drop(permit);
            // An expired waiter cannot cancel work already in progress.
            let _ = sender.send(result);
        })
        .map_err(WorkerError::Spawn)?;
    timeout_at(deadline, receiver)
        .await
        .map_err(|_| WorkerError::Timeout)?
        .map_err(|_| WorkerError::WorkerLost)?
}

#[cfg(any(test, feature = "download"))]
#[derive(Debug)]
pub(crate) enum Admission<T> {
    Acquired(T),
    BusyLock,
}

#[cfg(test)]
impl<T> Admission<T> {
    /// Call only on a nonblocking lock result, before any write or dispatch.
    pub(crate) fn from_lock(result: io::Result<T>) -> io::Result<Self> {
        match result {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(Self::BusyLock),
            other => other.map(Self::Acquired),
        }
    }
}

/// Each attempt owns its prerequisite guards locally. Only an explicit lock
/// conflict requeues, after the thread releases both guards and permit.
#[cfg(feature = "download")]
pub(crate) async fn admit<T: Send + 'static>(
    deadline: Instant,
    attempt: impl Fn() -> io::Result<Admission<T>> + Send + Sync + 'static,
) -> Result<io::Result<T>, WorkerError> {
    admit_on(pool(), deadline, attempt).await
}

#[cfg(any(test, feature = "download"))]
async fn admit_on<T: Send + 'static>(
    semaphore: &Arc<Semaphore>,
    deadline: Instant,
    attempt: impl Fn() -> io::Result<Admission<T>> + Send + Sync + 'static,
) -> Result<io::Result<T>, WorkerError> {
    let attempt = Arc::new(attempt);
    loop {
        let next = attempt.clone();
        match run_on(semaphore, deadline, move || next()).await? {
            Ok(Admission::BusyLock) => {
                sleep_until(deadline.min(Instant::now() + Duration::from_millis(5))).await;
            }
            Ok(Admission::Acquired(value)) => return Ok(Ok(value)),
            Err(error) => return Ok(Err(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn sixteen_slots_timeout_and_busy_lock_releases_last_permit() {
        let semaphore = Arc::new(Semaphore::new(DEFAULT_SHORT_TASK_CONCURRENCY));
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut permits = Vec::new();
        for _ in 0..16 {
            permits.push(acquire(&semaphore, deadline).await.unwrap());
        }
        assert!(matches!(
            acquire(&semaphore, Instant::now() + Duration::from_millis(10)).await,
            Err(WorkerError::Timeout)
        ));
        permits.pop();
        let calls = AtomicUsize::new(0);
        let result = admit_on(&semaphore, deadline, move || {
            if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Admission::from_lock(Err(io::ErrorKind::WouldBlock.into()))
            } else {
                Admission::from_lock(Ok(42))
            }
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result, 42);
        assert_eq!(semaphore.available_permits(), 1);
        let failure = admit_on::<()>(&semaphore, deadline, || {
            Admission::from_lock(Err(io::ErrorKind::PermissionDenied.into()))
        })
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::PermissionDenied);
        assert!(matches!(
            run(Instant::now(), || ()).await,
            Err(WorkerError::Timeout)
        ));
    }
}
