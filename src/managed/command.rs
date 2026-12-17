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
            })?;
        if plan.clean_stop_required
            && (!self.state_ready_for_backup || exit.forced || exit.code != Some(0))
        {
            return Err(Error::ManagedFailure {
                reason: "CLI upgrade requires a known normally stopped owner",
            });
        }
        let deadline = match attempt {
            Some(attempt) => attempt.deadline,
            None => Instant::now()
                .checked_add(timeout)
                .filter(|_| !timeout.is_zero())
                .ok_or(Error::InvalidConfiguration {
                    reason: "CLI deadline must be positive and representable",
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
        self.state_ready_for_backup = false;
        std::thread::Builder::new()
            .name("verysync-sidecar-stopped-cli".into())
            .spawn(move || {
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
                        return Err(Error::ProgramRejected {
                            reason: "CLI program differs from the last ready generation",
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
                        *cli_program.lock().map_err(|_| Error::UnmanagedState)? = None;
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
                                source: Box::new(outcome.err().unwrap_or(Error::ProgramRejected {
                                    reason: "CLI program changed without a completed upgrade",
                                })),
                            });
                        }
                        *cli_program.lock().map_err(|_| Error::UnmanagedState)? =
                            Some(bootstrap::CliProgram {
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
            })
            .map_err(|e| io_error("create contained CLI worker", e))?;
        let result = receive.await.map_err(|_| Error::ManagedFailure {
            reason: "CLI worker ended without an outcome",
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
                return Err(Error::UnmanagedState);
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
                    return Err(Error::UnmanagedState);
                }
            }
            if metadata.file_type().is_symlink() || (!metadata.is_dir() && !metadata.is_file()) {
                return Err(Error::UnmanagedState);
            }
            if metadata.is_dir() {
                if depth >= 63 {
                    return Err(Error::UnmanagedState);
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
        return Err(Error::ProgramRejected {
            reason: "the stopped-state CLI executable exceeds 256 MiB",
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
