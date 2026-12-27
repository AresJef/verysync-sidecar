//! Shared exact-program, stopped-state CLI execution and cancellation ownership.
use super::{bootstrap, io_error, state, ManagedInstance};
use crate::{upgrade_receipt::UpgradeAttempt, Error, ProcessDiagnostic, Result};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    sync::mpsc,
    time::{Duration, Instant},
};
pub(super) struct CliPlan {
    pub arguments: Vec<String>,
    pub positional: Vec<String>,
    pub operation: &'static str,
    pub may_modify: bool,
    pub clean_stop_required: bool,
}
pub(super) struct CliExit {
    pub code: Option<i32>,
    pub tree_stopped: bool,
    pub diagnostic: ProcessDiagnostic,
}
// Only the admitted worker may cross this handshake. Keep the native result
// channel independent of the queue deadline so cancellation cleanup and upgrade
// reconciliation can report their actual outcome after that deadline.
pub(super) async fn run_worker(
    deadline: Instant,
    operation: &'static str,
    on_admission: impl FnOnce(),
    work: impl FnOnce() + Send + 'static,
) -> Result<()> {
    use crate::internal::worker_pool::{self, WorkerError};
    let (admit, admitted) = tokio::sync::oneshot::channel();
    let (start, started) = mpsc::channel();
    let worker = worker_pool::run(
        deadline.into(),
        super::blocking_work(
            &const { crate::ErrorLocation::new("ManagedInstance::start", None) },
            move || {
                if admit.send(()).is_ok()
                    && started
                        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                        .is_ok()
                {
                    work();
                }
                Ok(())
            },
        ),
    );
    tokio::select! {
        biased;
        result = worker => return Err(match result {
            Err(WorkerError::Spawn(error)) => io_error("create managed worker", error),
            Ok(Err(error)) => error,
            Err(WorkerError::Timeout) | Ok(Ok(())) => Error::Timeout { operation, source:None, context:crate::error::context!("ManagedInstance::start",Receive) },
            Err(WorkerError::Closed | WorkerError::WorkerLost) => Error::ManagedFailure { reason: "managed worker unavailable", context:crate::error::context!("ManagedInstance::start",Dispatch) },
        }),
        result = admitted => result.map_err(|_| Error::ManagedFailure { reason: "managed worker ended before admission", context:crate::error::context!("ManagedInstance::start",Dispatch) })?,
    }
    if Instant::now() >= deadline {
        return Err(Error::Timeout {
            operation,
            source: None,
            context: crate::error::context!("ManagedInstance::start", Receive),
        });
    }
    on_admission();
    start.send(()).map_err(|_| Error::Timeout {
        operation,
        source: None,
        context: crate::error::context!("ManagedInstance::start", Receive),
    })
}

#[tokio::test]
async fn queue_timeout_preserves_backup_eligibility() {
    // Isolate the process-wide pool from tests running in parallel.
    const CHILD: &str = "VSS_TEST_CLI_POOL_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "managed::command::queue_timeout_preserves_backup_eligibility",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8(output.stdout)
            .unwrap()
            .contains("1 passed"));
        return;
    }
    let mut releases = Vec::new();
    let mut completions = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    for _ in 0..crate::internal::limits::DEFAULT_SHORT_TASK_CONCURRENCY {
        let (release, wait) = mpsc::channel::<()>();
        let (done, completion) = tokio::sync::oneshot::channel();
        run_worker(
            deadline,
            "hold worker",
            || {},
            move || {
                let result = wait.recv_timeout(Duration::from_secs(5));
                let _ = done.send(result);
            },
        )
        .await
        .unwrap();
        releases.push(release);
        completions.push(completion);
    }
    let mut eligible = true;
    let result = run_worker(
        Instant::now() + Duration::from_millis(20),
        "test admission",
        || eligible = false,
        || {
            panic!("expired work must not start");
        },
    )
    .await;
    assert!(matches!(result, Err(Error::Timeout { .. })));
    assert!(eligible);
    for release in releases {
        release.send(()).unwrap();
    }
    for completion in completions {
        completion.await.unwrap().unwrap();
    }
}

impl ManagedInstance {
    pub(super) async fn run_stopped_cli(
        &mut self,
        plan: CliPlan,
        timeout: Duration,
    ) -> Result<CliExit> {
        self.run_stopped_cli_observed(plan, timeout, None).await
    }

    pub(super) async fn run_stopped_cli_observed(
        &mut self,
        plan: CliPlan,
        timeout: Duration,
        attempt: Option<&UpgradeAttempt>,
    ) -> Result<CliExit> {
        let exit = self
            .exit_snapshot()
            .filter(|exit| exit.tree_stopped)
            .ok_or(Error::ManagedFailure {
                reason: "CLI operation requires a confirmed stopped owned tree",
                context: crate::error::context!("ManagedInstance::start", Dispatch),
            })?;
        if plan.clean_stop_required
            && (!self.state_ready_for_backup || exit.forced || exit.code != Some(0))
        {
            return Err(Error::ManagedFailure {
                reason: "CLI upgrade requires a known normally stopped owner",
                context: crate::error::context!("ManagedInstance::start", Dispatch),
            });
        }
        let deadline = match attempt {
            Some(attempt) => attempt.deadline,
            None => Instant::now()
                .checked_add(timeout)
                .filter(|_| !timeout.is_zero())
                .ok_or(Error::InvalidInput {
                    reason: "CLI deadline must be positive and representable",
                    issue: crate::InputIssue::OutOfRange,
                    context: crate::error::context!("ManagedInstance::start", Validate),
                })?,
        };
        let progress = attempt.map(|attempt| attempt.progress.clone());
        let source = self.selected_program().path().to_owned();
        let selected = source.clone();
        let expected = self.program_info().sha256;
        let generation = self.generation;
        let cli_program = self.cli_program.clone();
        let state = self.state_directory().to_owned();
        let management_socket = self
            .options
            .endpoint
            .socket_path()
            .map(std::path::Path::to_owned);
        let (cancel, cancelled) = mpsc::channel::<()>();
        let (send, receive) = tokio::sync::oneshot::channel();
        run_worker(
            deadline,
            plan.operation,
            || self.state_ready_for_backup = false,
            move || {
                let result = (|| {
                    let state = state::existing(&state)?;
                    let mut lease = state::StateLease::acquire(&state)?;
                    lease.require_stopped_generation(
                        generation,
                        expected,
                        plan.clean_stop_required,
                    )?;
                    if plan.arguments.first().is_some_and(|s| {
                        matches!(
                            s.as_str(),
                            "debug" | "install-completions" | "configure-host"
                        )
                    }) {
                        let management_socket = management_socket
                            .as_deref()
                            .and_then(|path| std::fs::canonicalize(path).ok());
                        verify_stopped_state(
                            lease.path(),
                            management_socket.as_deref(),
                            &cancelled,
                            deadline,
                        )?;
                    }
                    let (source, mut file) = bootstrap::open_selected_program(&source)?;
                    if cli_digest(&mut file, || bootstrap::check_active(&cancelled, deadline))?
                        != expected
                    {
                        return Err(Error::InvalidArtifact {
                            reason: "CLI program differs from the last ready generation",
                            source: None,
                            kind: crate::ArtifactKind::Executable,
                            context: crate::error::context!("ManagedInstance::start", Verify),
                        });
                    }
                    if let Some(progress) = &progress {
                        progress.verified_program(expected);
                    }
                    // Windows must be able to replace the old executable. Do not
                    // retain a verification handle across the modifying CLI.
                    drop(file);
                    let args = plan
                        .arguments
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>();
                    let positional = plan
                        .positional
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>();
                    if plan.may_modify {
                        lease.record_stop(generation, expected, false)?;
                        *cli_program.lock().map_err(|_| Error::UnmanagedState {
                            context: crate::error::context!("ManagedInstance::start", Preflight),
                        })? = None;
                    }
                    lease.release_engine_lock_for_spawn();
                    let mut observation = bootstrap::CliObservation {
                        progress: progress.as_ref(),
                        tree_stopped: false,
                    };
                    let outcome = bootstrap::cli_capture_positional(
                        &source,
                        lease.path(),
                        (&args, &positional),
                        None,
                        &cancelled,
                        deadline,
                        &mut observation,
                    );
                    if plan.may_modify && observation.tree_stopped {
                        // The worker still owns the state lease after cancellation.
                        // Budget for both release and a full executable hash on slow
                        // debug builds, independently of the receiver's deadline.
                        let reconcile_deadline = Instant::now() + Duration::from_secs(15);
                        lease.confirm_engine_released(reconcile_deadline)?;
                        lease.require_stopped_generation(generation, expected, false)?;
                        let (_, mut file) = bootstrap::open_selected_program(&source)?;
                        let digest = cli_digest(&mut file, || {
                            if Instant::now() >= reconcile_deadline {
                                return Err(Error::Timeout {
                                    operation: "reconcile stopped CLI program",
                                    source: None,
                                    context: crate::error::context!(
                                        "ManagedInstance::start",
                                        Receive
                                    ),
                                });
                            }
                            Ok(())
                        })?;
                        if outcome.is_ok()
                            && args.first() == Some(&"upgrade")
                            && !send.is_closed()
                            && Instant::now() < deadline
                        {
                            lease.record_stop(generation, digest, false)?;
                        } else if digest != expected {
                            return Err(Error::MutationOutcomeUnknown {
                                operation: plan.operation,
                                source: Box::new(outcome.err().unwrap_or(Error::InvalidArtifact {
                                    reason: "CLI program changed without a completed upgrade",
                                    source: None,
                                    kind: crate::ArtifactKind::Executable,
                                    context: crate::error::context!(
                                        "ManagedInstance::start",
                                        Verify
                                    ),
                                })),
                                context: crate::error::context!("ManagedInstance::start", Dispatch),
                            });
                        }
                        *cli_program.lock().map_err(|_| Error::UnmanagedState {
                            context: crate::error::context!("ManagedInstance::start", Preflight),
                        })? = Some(bootstrap::CliProgram {
                            path: selected,
                            digest,
                        });
                    }
                    let (status, bytes) = outcome.map_err(|source| {
                        if !plan.may_modify {
                            source
                        } else {
                            Error::MutationOutcomeUnknown {
                                operation: plan.operation,
                                source: Box::new(source),
                                context: crate::error::context!("ManagedInstance::start", Dispatch),
                            }
                        }
                    })?;
                    Ok(CliExit {
                        code: status.code(),
                        tree_stopped: true,
                        diagnostic: ProcessDiagnostic::new(bytes),
                    })
                })();
                let _ = send.send(result);
            },
        )
        .await?;
        let result = receive.await.map_err(|_| Error::ManagedFailure {
            reason: "CLI worker ended without an outcome",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        })?;
        drop(cancel);
        result
    }
}

// Inspect only the stopped private state, never registered synchronization
// roots. No alias is followed; the lease is held through native cleanup.
fn verify_stopped_state(
    root: &std::path::Path,
    management_socket: Option<&std::path::Path>,
    cancelled: &mpsc::Receiver<()>,
    deadline: Instant,
) -> Result<()> {
    #[cfg(not(unix))]
    let _ = management_socket;
    let mut pending = vec![(root.to_owned(), 0usize)];
    let mut entries = 0usize;
    while let Some((directory, depth)) = pending.pop() {
        bootstrap::check_active(cancelled, deadline)?;
        for item in std::fs::read_dir(&directory)
            .map_err(|e| io_error("enumerate stopped database state", e))?
        {
            bootstrap::check_active(cancelled, deadline)?;
            let item = item.map_err(|e| io_error("read stopped database state entry", e))?;
            entries += 1;
            if entries > 65536 {
                return Err(Error::UnmanagedState {
                    context: crate::error::context!("ManagedInstance::start", Preflight),
                });
            }
            let path = item.path();
            let metadata = std::fs::symlink_metadata(&path)
                .map_err(|e| io_error("inspect stopped database state entry", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if Some(path.as_path()) == management_socket && metadata.file_type().is_socket() {
                    continue;
                }
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if metadata.file_attributes()
                    & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                    != 0
                {
                    return Err(Error::UnmanagedState {
                        context: crate::error::context!("ManagedInstance::start", Preflight),
                    });
                }
            }
            if metadata.file_type().is_symlink() || (!metadata.is_dir() && !metadata.is_file()) {
                return Err(Error::UnmanagedState {
                    context: crate::error::context!("ManagedInstance::start", Preflight),
                });
            }
            if metadata.is_dir() {
                if depth >= 63 {
                    return Err(Error::UnmanagedState {
                        context: crate::error::context!("ManagedInstance::start", Preflight),
                    });
                }
                pending.push((path, depth + 1));
            }
        }
    }
    Ok(())
}

fn cli_digest(file: &mut std::fs::File, check: impl Fn() -> Result<()>) -> Result<[u8; 32]> {
    if file
        .metadata()
        .map_err(|e| io_error("inspect selected CLI program", e))?
        .len()
        > 256 * 1024 * 1024
    {
        return Err(Error::InvalidArtifact {
            reason: "the stopped-state CLI executable exceeds 256 MiB",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        check()?;
        let n = file
            .read(&mut buffer)
            .map_err(|e| io_error("verify selected CLI program", e))?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hash.finalize().into())
}
