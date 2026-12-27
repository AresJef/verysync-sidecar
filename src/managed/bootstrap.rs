//! Fixed-baseline preparation on the exclusive private owner thread.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use rmpv::Value;
use sha2::{Digest, Sha256};

use super::{io_error, native, process::OwnedProcess, state::StateLease, ManagedOptions};
use crate::{ApiKey, DeviceId, Error, ProgramInfo, Result, VersionPolicy, BASELINE_ENGINE_VERSION};

pub(super) struct Prepared {
    pub(super) lease: StateLease,
    pub(super) generation: super::state::Generation,
    pub(super) binary: PathBuf,
    pub(super) info: ProgramInfo,
    pub(super) key: ApiKey,
    pub(super) identity: DeviceId,
    pub(super) outbound_proxy: Option<String>,
}

pub(super) fn check_active(cancel: &Receiver<()>, deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(Error::Timeout {
            operation: "start managed instance",
            source: None,
            context: crate::error::context!("ManagedInstance::start", Receive),
        });
    }
    match cancel.try_recv() {
        Err(TryRecvError::Empty) => Ok(()),
        _ => Err(Error::ManagedFailure {
            reason: "startup or ownership was cancelled",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        }),
    }
}

pub(super) fn command(binary: &Path, state: &Path) -> Command {
    let mut command = Command::new(binary);
    // Windows native creation consumes this explicit, case-normalized snapshot.
    // Never alter the caller environment or rely on ambient process attributes.
    #[cfg(windows)]
    command.env_clear().envs(std::env::vars_os());
    command.current_dir(state).env("TMPDIR", state.join("tmp"));
    #[cfg(unix)]
    command
        .env("HOME", state.join("profile"))
        .env("XDG_CONFIG_HOME", state.join("roaming"))
        .env("XDG_CACHE_HOME", state.join("local"))
        .env("XDG_DATA_HOME", state.join("profile").join("data"));
    #[cfg(windows)]
    command
        .env("APPDATA", state.join("roaming"))
        .env("LOCALAPPDATA", state.join("local"))
        .env("USERPROFILE", state.join("profile"))
        .env("TEMP", state.join("tmp"))
        .env("TMP", state.join("tmp"));
    command
}

fn persisted_file(state: &Path, name: &str) -> Result<bool> {
    let path = state.join(name);
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            // Inspect the entry itself, including dangling aliases. A followed
            // existence check must not turn a broken link into fresh state.
            native::open_private(&path, true)
                .map_err(|e| io_error("check persisted private resource", e))?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error("inspect persisted private resource", error)),
    }
}

use super::appconf::prepare_app_settings;
pub(super) fn open_selected_program(path: &Path) -> Result<(PathBuf, File)> {
    #[cfg(windows)]
    let resolved = dunce::canonicalize(path);
    #[cfg(not(windows))]
    let resolved = fs::canonicalize(path);
    let path = resolved.map_err(|e| io_error("resolve selected executable", e))?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options
        .open(&path)
        .map_err(|e| io_error("open selected executable", e))?;
    let metadata = file
        .metadata()
        .map_err(|e| io_error("inspect selected executable", e))?;
    if !metadata.is_file() {
        return Err(Error::InvalidArtifact {
            reason: "executable must be a regular file",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return Err(Error::InvalidArtifact {
                reason: "executable cannot be a reparse point",
                source: None,
                kind: crate::ArtifactKind::Executable,
                context: crate::error::context!("ManagedInstance::start", Verify),
            });
        }
    }
    Ok((path, file))
}

pub(super) fn prepare(
    options: &ManagedOptions,
    cancel: &Receiver<()>,
    deadline: Instant,
) -> Result<Prepared> {
    prepare_bound(options, cancel, deadline, None)
}

pub(super) struct PendingStartAttempt {
    generation: super::state::Generation,
    program: [u8; 32],
    path: std::path::PathBuf,
    spawning: bool,
}

pub(super) struct CliProgram {
    pub(super) path: std::path::PathBuf,
    pub(super) digest: [u8; 32],
}

pub(super) struct RestartOrigin {
    pub(super) pending: std::sync::Arc<std::sync::Mutex<Option<PendingStartAttempt>>>,
    pub(super) cli_program: std::sync::Arc<std::sync::Mutex<Option<CliProgram>>>,
    pub(super) generation: super::state::Generation,
    pub(super) program_sha256: [u8; 32],
    pub(super) device_id: DeviceId,
    pub(super) clean_stop_required: bool,
}

impl RestartOrigin {
    fn require_identity(&self, expected_id: &Path) -> Result<()> {
        let actual = read_persisted_identity(expected_id)?;
        if actual != self.device_id {
            return Err(Error::IdentityMismatch {
                expected: self.device_id.clone(),
                actual,
                context: crate::error::context!("ManagedInstance::start", Verify),
            });
        }
        Ok(())
    }
    fn begin_attempt(
        &self,
        lease: &StateLease,
        selected: &Path,
        sha256: [u8; 32],
    ) -> Result<super::state::Generation> {
        lease.begin_attempt(|generation| {
            *self.pending.lock().map_err(|_| Error::UnmanagedState {
                context: crate::error::context!("ManagedInstance::start", Preflight),
            })? = Some(PendingStartAttempt {
                generation,
                program: sha256,
                path: selected.to_owned(),
                spawning: false,
            });
            Ok(())
        })
    }

    pub(super) fn mark_spawning(&self) -> Result<()> {
        let mut pending = self.pending.lock().map_err(|_| Error::UnmanagedState {
            context: crate::error::context!("ManagedInstance::start", Preflight),
        })?;
        pending
            .as_mut()
            .ok_or(Error::UnmanagedState {
                context: crate::error::context!("ManagedInstance::start", Preflight),
            })?
            .spawning = true;
        Ok(())
    }

    fn require_origin(&self, lease: &StateLease, selected: &Path) -> Result<Option<[u8; 32]>> {
        let pending = self.pending.lock().map_err(|_| Error::UnmanagedState {
            context: crate::error::context!("ManagedInstance::start", Preflight),
        })?;
        if let Some(attempt) = pending.as_ref() {
            if selected != attempt.path {
                return Err(Error::UnmanagedState {
                    context: crate::error::context!("ManagedInstance::start", Preflight),
                });
            }
            if attempt.spawning {
                lease.require_stopped_generation(attempt.generation, attempt.program, false)?;
            } else {
                lease.require_unspawned(attempt.generation)?;
            }
            return Ok(Some(attempt.program));
        }
        let cli = self.cli_program.lock().map_err(|_| Error::UnmanagedState {
            context: crate::error::context!("ManagedInstance::start", Preflight),
        })?;
        let cli = cli.as_ref();
        if cli.is_some_and(|program| program.path != selected) {
            return Err(Error::UnmanagedState {
                context: crate::error::context!("ManagedInstance::start", Preflight),
            });
        }
        lease.require_stopped_generation(
            self.generation,
            cli.map_or(self.program_sha256, |program| program.digest),
            self.clean_stop_required && cli.is_none(),
        )?;
        Ok(cli.map(|program| program.digest))
    }
}

pub(super) fn prepare_bound(
    options: &ManagedOptions,
    cancel: &Receiver<()>,
    deadline: Instant,
    origin: Option<&RestartOrigin>,
) -> Result<Prepared> {
    check_active(cancel, deadline)?;
    let (lease, generation, required_digest) = if let Some(origin) = origin {
        let lease = StateLease::acquire_for_restart(&options.state)?;
        let digest = origin.require_origin(&lease, options.program.path())?;
        (lease, None, digest)
    } else {
        let lease = StateLease::acquire(&options.state)?;
        let generation = lease.begin_generation()?;
        (lease, Some(generation), None)
    };
    let state = lease.path();
    let key_exists = persisted_file(state, "key.pem")?;
    let cert_exists = persisted_file(state, "cert.pem")?;
    let config_exists = persisted_file(state, "setting.dat")?;
    let identity_exists = persisted_file(state, ".verysync-sidecar-identity")?;
    let configured_exists = persisted_file(state, ".verysync-sidecar-configured")?;
    if key_exists != cert_exists || (!key_exists && (identity_exists || configured_exists)) {
        return Err(Error::ManagedFailure {
            reason: "persistent identity is incomplete; it was not regenerated",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        });
    }
    let fresh = !key_exists;
    if fresh && config_exists {
        return Err(Error::ManagedFailure {
            reason: "configuration exists without a complete identity; it was not reset",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        });
    }
    if !fresh && !config_exists {
        return Err(Error::ManagedFailure {
            reason: "persistent configuration is missing; it was not regenerated",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        });
    }
    let expected_id = state.join(".verysync-sidecar-identity");
    if let Some(origin) = origin {
        if fresh || !configured_exists || !identity_exists {
            return Err(Error::UnmanagedState {
                context: crate::error::context!("ManagedInstance::start", Preflight),
            });
        }
        origin.require_identity(&expected_id)?;
    }
    for name in ["tmp", "roaming", "local", "profile"] {
        let path = state.join(name);
        if path
            .try_exists()
            .map_err(|e| io_error("inspect private subdirectory", e))?
        {
            let metadata = fs::symlink_metadata(&path)
                .map_err(|e| io_error("inspect private subdirectory", e))?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(Error::UnmanagedState {
                    context: crate::error::context!("ManagedInstance::start", Preflight),
                });
            }
            native::private_directory(&path, &metadata)
                .map_err(|e| io_error("check private subdirectory", e))?;
        } else {
            native::create_directory(&path)
                .map_err(|e| io_error("create private subdirectory", e))?;
        }
    }
    prepare_app_settings(state, options.local_api_enabled)?;
    let (binary, mut input) = open_selected_program(&options.program.path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        check_active(cancel, deadline)?;
        let count = input
            .read(&mut buffer)
            .map_err(|e| io_error("hash executable", e))?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    let sha256: [u8; 32] = digest.finalize().into();
    if required_digest.is_some_and(|expected| expected != sha256) {
        return Err(Error::InvalidArtifact {
            reason: "selected executable differs from the reconciled restart program",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    if options
        .program
        .expected_sha256
        .is_some_and(|expected| expected != sha256)
    {
        return Err(Error::InvalidArtifact {
            reason: "executable SHA-256 differs",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    let version = cli(&binary, state, &["version"], None, cancel, deadline)?;
    let mut versions = version
        .lines()
        .filter_map(|line| line.strip_prefix("verysync "));
    let actual_version = versions
        .next()
        .and_then(|line| line.split_whitespace().next())
        .filter(|value| value.starts_with('v') && value.len() > 1)
        .ok_or(Error::InvalidArtifact {
            reason: "the program does not report one explicit version",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("ManagedInstance::start", Verify),
        })?;
    if versions.next().is_some()
        || (options.version_policy == VersionPolicy::ValidatedOnly
            && actual_version != BASELINE_ENGINE_VERSION)
    {
        return Err(Error::InvalidArtifact {
            reason: "the program does not report the exact v2.33.2 baseline",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    if fresh {
        let mut entropy = [0; 32];
        getrandom::fill(&mut entropy).map_err(|source| Error::RuntimeUnavailable {
            kind: crate::RuntimeUnavailableKind::Entropy,
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::LocalSystem,
            )),
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        })?;
        let password: String = crate::internal::hex_digest::encode_lower(&entropy);
        cli(
            &binary,
            state,
            &[
                "generate",
                "--no-port-probing",
                "--gui-user",
                "sidecar-managed",
                "--gui-password",
                "-",
            ],
            Some(&password),
            cancel,
            deadline,
        )?;
        for name in ["setting.dat", "key.pem", "cert.pem"] {
            native::protect_generated(&state.join(name))
                .map_err(|e| io_error("protect generated private resource", e))?;
        }
    }
    let output = cli(&binary, state, &["device-id"], None, cancel, deadline)?;
    let identities: Vec<_> = output
        .lines()
        .filter_map(|line| DeviceId::parse(line.trim()).ok())
        .collect();
    if identities.len() != 1 {
        return Err(Error::InvalidArtifact {
            reason: "CLI did not return one unambiguous identity",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    let identity = identities.into_iter().next().ok_or(Error::ManagedFailure {
        reason: "identity missing",
        context: crate::error::context!("ManagedInstance::start", Dispatch),
    })?;
    if let Some(origin) = origin.filter(|origin| origin.device_id != identity) {
        return Err(Error::IdentityMismatch {
            expected: origin.device_id.clone(),
            actual: identity,
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    if identity_exists {
        let expected = read_persisted_identity(&expected_id)?;
        if expected != identity {
            return Err(Error::IdentityMismatch {
                expected,
                actual: identity,
                context: crate::error::context!("ManagedInstance::start", Verify),
            });
        }
    } else {
        native::create_private(&expected_id)
            .map_err(|e| io_error("create persistent identity record", e))?
            .write_all(identity.as_str().as_bytes())
            .map_err(|e| io_error("persist identity record", e))?;
    }
    let generation = match generation {
        Some(generation) => generation,
        None => {
            let origin = origin.ok_or(Error::UnmanagedState {
                context: crate::error::context!("ManagedInstance::start", Preflight),
            })?;
            origin.begin_attempt(&lease, options.program.path(), sha256)?
        }
    };
    let ready = state.join(".verysync-sidecar-configured");
    let first_configuration = !configured_exists;
    if !first_configuration {
        let mut mark = Vec::new();
        native::open_private(&ready, true)
            .map_err(|e| io_error("read startup completion", e))?
            .take(2)
            .read_to_end(&mut mark)
            .map_err(|e| io_error("read startup completion", e))?;
        if mark != b"1" {
            return Err(Error::UnmanagedState {
                context: crate::error::context!("ManagedInstance::start", Preflight),
            });
        }
    }
    let (key, outbound_proxy) = configure(state, options, first_configuration)?;
    if first_configuration {
        native::create_private(&ready)
            .map_err(|e| io_error("record startup configuration", e))?
            .write_all(b"1")
            .map_err(|e| io_error("persist startup configuration", e))?;
    }
    check_active(cancel, deadline)?;
    Ok(Prepared {
        lease,
        generation,
        binary,
        info: ProgramInfo {
            sha256,
            version: actual_version.to_owned(),
        },
        key,
        identity,
        outbound_proxy,
    })
}

pub(super) fn read_persisted_identity(path: &Path) -> Result<DeviceId> {
    let mut text = String::new();
    native::open_private(path, true)
        .map_err(|error| io_error("read persisted identity", error))?
        .take(128)
        .read_to_string(&mut text)
        .map_err(|error| io_error("read persisted identity", error))?;
    DeviceId::parse(&text)
}

fn cli(
    binary: &Path,
    state: &Path,
    args: &[&str],
    password: Option<&str>,
    cancel: &Receiver<()>,
    deadline: Instant,
) -> Result<String> {
    let (status, mut bytes) = cli_capture(binary, state, args, password, cancel, deadline)?;
    if !status.success() {
        let operation = match args.first().copied() {
            Some("version") => "inspect executable version",
            Some("generate") => "generate private identity",
            Some("device-id") => "read persistent device identity",
            _ => "run metadata helper",
        };
        if let Some(password) = password {
            bytes = String::from_utf8_lossy(&bytes)
                .replace(password, "[REDACTED]")
                .into_bytes();
        }
        return Err(Error::ManagedProcessExited {
            operation,
            code: status.code(),
            diagnostic: Some(crate::ProcessDiagnostic::new(bytes)),
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        });
    }
    String::from_utf8(bytes).map_err(|_| Error::InvalidArtifact {
        reason: "CLI metadata is not UTF-8",
        source: None,
        kind: crate::ArtifactKind::Executable,
        context: crate::error::context!("ManagedInstance::start", Verify),
    })
}

pub(super) fn cli_capture(
    binary: &Path,
    state: &Path,
    args: &[&str],
    password: Option<&str>,
    cancel: &Receiver<()>,
    deadline: Instant,
) -> Result<(std::process::ExitStatus, Vec<u8>)> {
    cli_capture_positional(
        binary,
        state,
        (args, &[]),
        password,
        cancel,
        deadline,
        &mut CliObservation::default(),
    )
}

#[derive(Default)]
pub(super) struct CliObservation<'a> {
    pub progress: Option<&'a crate::upgrade_receipt::UpgradeProgress>,
    pub tree_stopped: bool,
}

pub(super) fn cli_capture_positional(
    binary: &Path,
    state: &Path,
    arguments: (&[&str], &[&str]),
    password: Option<&str>,
    cancel: &Receiver<()>,
    deadline: Instant,
    observation: &mut CliObservation<'_>,
) -> Result<(std::process::ExitStatus, Vec<u8>)> {
    use crate::UpgradeDispatch;
    let (args, positional) = arguments;
    observation.tree_stopped = false;
    let record = |stage| {
        if let Some(progress) = observation.progress {
            progress.dispatch(stage);
        }
    };
    let active = || {
        check_active(cancel, deadline).map_err(|error| {
            if args.first() == Some(&"upgrade") && matches!(error, Error::Timeout { .. }) {
                Error::Timeout {
                    operation: "run kernel upgrade CLI",
                    source: None,
                    context: crate::error::context!("ManagedInstance::start", Receive),
                }
            } else {
                error
            }
        })
    };
    active()?;
    let (scratch, capture) = crate::internal::fs_safe::PrivateStage::create(state)
        .map_err(|e| io_error("create private CLI capture", e))?;
    let mut command = command(binary, state);
    command.args(args).arg("--home").arg(state);
    if !positional.is_empty() {
        command.arg("--").args(positional);
    }
    // Database debug commands need no credential stdin. Retain the existing
    // caller-owned stdin PTY so both output streams can use the private capture.
    // Credential/metadata helpers keep their original stderr controlling PTY.
    let helper = args.first() != Some(&"debug") || password.is_some();
    if args.first() == Some(&"upgrade") {
        command.env_remove("STNOUPGRADE").env("STNORESTART", "yes");
    }
    let io = super::process::ProcessIo {
        stdin_pipe: password.is_some(),
        stdout: Some(
            capture
                .try_clone()
                .map_err(|e| io_error("attach private CLI capture", e))?,
        ),
        stderr: if cfg!(windows) || !helper {
            Some(
                capture
                    .try_clone()
                    .map_err(|e| io_error("attach private CLI diagnostics", e))?,
            )
        } else {
            None
        },
    };
    record(UpgradeDispatch::CliSpawnUnconfirmed);
    let mut process = OwnedProcess::spawn(command, helper, super::ManagedLifetime::CallerOwned, io)
        .map_err(|e| io_error("spawn metadata helper", e))?;
    record(UpgradeDispatch::CliStarted);
    let observed = (|| {
        if let Some(password) = password {
            let mut input = process
                .child_mut()
                .stdin
                .take()
                .ok_or(Error::ManagedFailure {
                    reason: "private credential pipe missing",
                    context: crate::error::context!("ManagedInstance::start", Dispatch),
                })?;
            writeln!(input, "{password}")
                .map_err(|e| io_error("supply private generated credential", e))?;
        }
        let status = loop {
            active()?;
            if capture
                .metadata()
                .map_err(|e| io_error("bound CLI capture", e))?
                .len()
                > 65536
            {
                return Err(Error::InvalidArtifact {
                    reason: "CLI output exceeds the metadata bound",
                    source: None,
                    kind: crate::ArtifactKind::Executable,
                    context: crate::error::context!("ManagedInstance::start", Verify),
                });
            }
            if let Some(status) = process
                .try_wait()
                .map_err(|e| io_error("observe metadata helper", e))?
            {
                break status;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        Ok(status)
    })();
    let status = match observed {
        Ok(status) => status,
        Err(error) => {
            // Drop is a last resort. Only an explicit reap and containment
            // check can authorize reuse after an interrupted capture.
            process
                .abort()
                .map_err(|e| io_error("confirm interrupted helper tree exit", e))?;
            observation.tree_stopped = true;
            return Err(error);
        }
    };
    record(UpgradeDispatch::CliExited {
        code: status.code(),
        tree_stopped: false,
    });
    process
        .finish()
        .map_err(|e| io_error("confirm helper tree exit", e))?;
    observation.tree_stopped = true;
    record(UpgradeDispatch::CliExited {
        code: status.code(),
        tree_stopped: true,
    });
    let mut bytes = Vec::new();
    scratch
        .reopen()
        .map_err(|e| io_error("read private CLI result", e))?
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error("read private CLI result", e))?;
    if bytes.len() > 65536 {
        return Err(Error::InvalidArtifact {
            reason: "CLI metadata exceeds its bound",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    Ok((status, bytes))
}

fn set(value: &mut Value, key: &str, replacement: Value) -> Result<()> {
    let Value::Map(entries) = value else {
        return Err(Error::ManagedFailure {
            reason: "unexpected fixed-baseline configuration map",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        });
    };
    if let Some((_, old)) = entries.iter_mut().find(|(k, _)| k.as_str() == Some(key)) {
        *old = replacement;
    } else {
        entries.push((Value::from(key), replacement));
    }
    Ok(())
}

fn field_mut<'a>(root: &'a mut Value, key: &str) -> Result<&'a mut Value> {
    let Value::Map(entries) = root else {
        return Err(Error::ManagedFailure {
            reason: "configuration root is not a map",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        });
    };
    entries
        .iter_mut()
        .find(|(field, _)| field.as_str() == Some(key))
        .map(|(_, value)| value)
        .ok_or(Error::ManagedFailure {
            reason: "required baseline configuration section is missing",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        })
}

// Validate the exact immutable input before rmpv can allocate a value tree.
fn validate_messagepack(mut bytes: &[u8]) -> Result<()> {
    use crate::internal::limits::{
        MAX_MSGPACK_ARRAY_LEN, MAX_MSGPACK_DEPTH, MAX_MSGPACK_MAP_PAIRS, MAX_MSGPACK_NODES,
    };
    fn invalid() -> Error {
        Error::InvalidArtifact {
            kind: crate::ArtifactKind::ManagedState,
            reason: "configuration is not baseline MessagePack",
            source: None,
            context: crate::error::context!("ManagedInstance::start", Verify),
        }
    }
    fn elements() -> Error {
        Error::LimitExceeded {
            resource: crate::LimitResource::MessagePackElements,
            limit: MAX_MSGPACK_NODES,
            context: crate::error::context!("ManagedInstance::start", Verify),
        }
    }
    fn length(bytes: &mut &[u8], width: usize) -> Result<usize> {
        let (prefix, rest) = bytes.split_at_checked(width).ok_or_else(invalid)?;
        *bytes = rest;
        let mut encoded = [0; 4];
        encoded[4 - width..].copy_from_slice(prefix);
        usize::try_from(u32::from_be_bytes(encoded)).map_err(|_| invalid())
    }

    // Each frame remembers the outstanding ancestor siblings when it opened.
    let mut siblings = [0; MAX_MSGPACK_DEPTH];
    let mut depth = 0;
    let mut pending = 1usize;
    let mut budget = MAX_MSGPACK_NODES;
    while pending != 0 {
        let (&marker, rest) = bytes.split_first().ok_or_else(invalid)?;
        bytes = rest;
        pending = pending.checked_sub(1).ok_or_else(invalid)?;
        budget = budget.checked_sub(1).ok_or_else(elements)?;
        match marker {
            0x80..=0x9f | 0xdc..=0xdf => {
                if depth == MAX_MSGPACK_DEPTH {
                    return Err(Error::LimitExceeded {
                        resource: crate::LimitResource::MessagePackDepth,
                        limit: MAX_MSGPACK_DEPTH,
                        context: crate::error::context!("ManagedInstance::start", Verify),
                    });
                }
                let count = match marker {
                    0xdc | 0xde => length(&mut bytes, 2)?,
                    0xdd | 0xdf => length(&mut bytes, 4)?,
                    _ => usize::from(marker & 15),
                };
                let children = if matches!(marker, 0x80..=0x8f | 0xde | 0xdf) {
                    if count > MAX_MSGPACK_MAP_PAIRS {
                        return Err(elements());
                    }
                    count.checked_mul(2).ok_or_else(elements)?
                } else {
                    if count > MAX_MSGPACK_ARRAY_LEN {
                        return Err(elements());
                    }
                    count
                };
                siblings[depth] = pending;
                depth += 1;
                pending = pending.checked_add(children).ok_or_else(elements)?;
            }
            _ => {
                let payload = match marker {
                    0xc1 => return Err(invalid()),
                    0xa0..=0xbf => usize::from(marker & 31),
                    0xc4 | 0xd9 => length(&mut bytes, 1)?,
                    0xc5 | 0xda => length(&mut bytes, 2)?,
                    0xc6 | 0xdb => length(&mut bytes, 4)?,
                    0xc7..=0xc9 => {
                        let width = 1 << (marker - 0xc7);
                        length(&mut bytes, width)?
                            .checked_add(1)
                            .ok_or_else(invalid)?
                    }
                    0xcc | 0xd0 => 1,
                    0xcd | 0xd1 => 2,
                    0xca | 0xce | 0xd2 => 4,
                    0xcb | 0xcf | 0xd3 => 8,
                    0xd4..=0xd8 => 1 + (1 << (marker - 0xd4)),
                    _ => 0, // Fixed integers, nil and booleans.
                };
                bytes = bytes.get(payload..).ok_or_else(invalid)?;
            }
        }
        if pending > budget {
            return Err(elements());
        }
        if pending > bytes.len() {
            return Err(invalid());
        }
        while depth > 0 && pending == siblings[depth - 1] {
            depth -= 1;
        }
    }
    if !bytes.is_empty() {
        return Err(invalid());
    }
    Ok(())
}

fn read_configuration(state: &Path) -> Result<Value> {
    const MAX_STATE_BYTES: usize = 8 * 1024 * 1024;
    let path = state.join("setting.dat");
    let mut input =
        native::open_private(&path, true).map_err(|e| io_error("open private configuration", e))?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut input)
        .take(MAX_STATE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error("read private configuration", e))?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(Error::LimitExceeded {
            resource: crate::LimitResource::StateBytes,
            limit: MAX_STATE_BYTES,
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    validate_messagepack(&bytes)?;
    let mut cursor = std::io::Cursor::new(bytes.as_slice());
    let root = rmpv::decode::read_value(&mut cursor).map_err(|source| Error::InvalidArtifact {
        kind: crate::ArtifactKind::ManagedState,
        source: Some(crate::OpaqueError::new(
            source,
            crate::ErrorCategory::LocalSystem,
        )),
        reason: "configuration is not baseline MessagePack",
        context: crate::error::context!("ManagedInstance::start", Verify),
    })?;
    if cursor.position() != bytes.len() as u64 || root["1"].as_i64() != Some(54) {
        return Err(Error::InvalidArtifact {
            kind: crate::ArtifactKind::ManagedState,
            source: None,
            reason: "configuration does not match the verified baseline schema",
            context: crate::error::context!("ManagedInstance::start", Verify),
        });
    }
    Ok(root)
}

#[cfg(all(test, feature = "engine-tests"))]
pub(super) fn test_persisted_key(state: &Path) -> Result<ApiKey> {
    persisted_key(&read_configuration(state)?)
}

fn persisted_key(root: &Value) -> Result<ApiKey> {
    let key = ApiKey::new(
        root["4"]["6"]
            .as_str()
            .filter(|key| key.len() >= 20)
            .ok_or(Error::ManagedFailure {
                reason: "persistent API credential missing",
                context: crate::error::context!("ManagedInstance::start", Dispatch),
            })?,
    )?;
    if root["4"]["4"].as_str().is_none_or(str::is_empty) {
        return Err(Error::ManagedFailure {
            reason: "persistent GUI authentication missing",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        });
    }
    Ok(key)
}

fn management_address(options: &ManagedOptions) -> Result<String> {
    let address = if let Some(socket) = options.endpoint.socket_path() {
        socket
            .to_str()
            .ok_or(Error::InvalidInput {
                reason: "path encoding is not representable",
                issue: crate::InputIssue::Encoding,
                context: crate::error::context!("ManagedInstance::start", Validate),
            })?
            .to_owned()
    } else {
        let url = options.endpoint.http_url().ok_or(Error::ManagedFailure {
            reason: "management address missing",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        })?;
        let host = url.host_str().ok_or(Error::ManagedFailure {
            reason: "management host missing",
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        })?;
        format!(
            "{host}:{}",
            url.port_or_known_default().ok_or(Error::ManagedFailure {
                reason: "management port missing",
                context: crate::error::context!("ManagedInstance::start", Dispatch)
            })?
        )
    };
    Ok(address)
}

pub(super) fn existing_connection(options: &ManagedOptions) -> Result<(ApiKey, DeviceId)> {
    let state = super::state::existing(&options.state)?;
    for name in [
        "key.pem",
        "cert.pem",
        "setting.dat",
        ".verysync-sidecar-identity",
        ".verysync-sidecar-configured",
    ] {
        if !persisted_file(&state, name)? {
            return Err(Error::UnmanagedState {
                context: crate::error::context!("ManagedInstance::start", Preflight),
            });
        }
    }
    let mut completion = Vec::new();
    native::open_private(&state.join(".verysync-sidecar-configured"), true)
        .map_err(|e| io_error("read existing completion marker", e))?
        .take(2)
        .read_to_end(&mut completion)
        .map_err(|e| io_error("read existing completion marker", e))?;
    if completion != b"1" {
        return Err(Error::UnmanagedState {
            context: crate::error::context!("ManagedInstance::start", Preflight),
        });
    }
    let mut identity = String::new();
    native::open_private(&state.join(".verysync-sidecar-identity"), true)
        .map_err(|e| io_error("read existing identity", e))?
        .take(256)
        .read_to_string(&mut identity)
        .map_err(|e| io_error("read existing identity", e))?;
    let identity = DeviceId::parse(identity.trim())?;
    let root = read_configuration(&state)?;
    let address = root["4"]["2"].as_str().ok_or(Error::UnmanagedState {
        context: crate::error::context!("ManagedInstance::start", Preflight),
    })?;
    let matches = if let Some(socket) = options.endpoint.socket_path() {
        let selected =
            fs::canonicalize(socket).map_err(|e| io_error("resolve selected socket", e))?;
        let persisted = fs::canonicalize(Path::new(address))
            .map_err(|e| io_error("resolve persisted socket", e))?;
        selected == persisted && selected.parent() == Some(state.as_path())
    } else {
        address == management_address(options)?
    };
    let selected_tls = options
        .endpoint
        .http_url()
        .is_some_and(|u| u.scheme() == "https");
    if !matches || root["4"]["5"].as_bool() != Some(selected_tls) {
        return Err(Error::InvalidInput {
            reason: "selected endpoint does not match completed private state",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("ManagedInstance::start", Validate),
        });
    }
    Ok((persisted_key(&root)?, identity))
}

fn configure(
    state: &Path,
    options: &ManagedOptions,
    fresh: bool,
) -> Result<(ApiKey, Option<String>)> {
    let path = state.join("setting.dat");
    let mut root = read_configuration(state)?;
    let key = persisted_key(&root)?;
    let outbound_proxy = native_outbound_proxy(&root)?;
    let address = management_address(options)?;
    for (key, value) in [("1", true), ("7", false), ("10", false)] {
        set(field_mut(&mut root, "4")?, key, Value::Boolean(value))?;
    }
    set(
        field_mut(&mut root, "4")?,
        "5",
        Value::Boolean(
            options
                .endpoint
                .http_url()
                .is_some_and(|u| u.scheme() == "https"),
        ),
    )?;
    set(field_mut(&mut root, "4")?, "2", Value::from(address))?;
    set(field_mut(&mut root, "12")?, "0", Value::Boolean(false))?;
    if fresh {
        set(
            field_mut(&mut root, "5")?,
            "1",
            Value::Array(vec![Value::from("tcp://127.0.0.1:0")]),
        )?;
        set(field_mut(&mut root, "5")?, "2", Value::Array(Vec::new()))?;
        // Schema 54 field 81 is TCPPunchEnabled. Disable it before the first
        // serve, independently of NAT mapping and tracker settings.
        for key in ["3", "4", "10", "12", "13", "59", "74", "79", "81"] {
            set(field_mut(&mut root, "5")?, key, Value::Boolean(false))?;
        }
        set(field_mut(&mut root, "5")?, "17", Value::from(-1))?;
        set(field_mut(&mut root, "5")?, "24", Value::from(0))?;
        // Baseline schema 54 options field 99 is localTunnelAddress. Fresh
        // isolated cores must not use the shared upstream loopback port 18886.
        set(field_mut(&mut root, "5")?, "99", Value::from("127.0.0.1:0"))?;
    }
    if options.upgrade_checks == super::ManagedUpgradeChecks::Manual {
        set(field_mut(&mut root, "5")?, "24", Value::from(0))?;
    }
    let mut encoded = Vec::new();
    rmpv::encode::write_value(&mut encoded, &root).map_err(|source| {
        crate::Error::EncodingFailed {
            source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
            context: crate::error::context!("ManagedInstance::start", Dispatch),
        }
    })?;
    crate::internal::fs_safe::PrivateStage::write(&path, &encoded)
        .and_then(|stage| stage.replace(&path))
        .map_err(|e| io_error("atomically replace owned configuration", e))?;
    Ok((key, outbound_proxy))
}

fn native_outbound_proxy(root: &Value) -> Result<Option<String>> {
    // Fixed schema 54 fields 77/78 are userProxyEnabled/userProxyAddress.
    // The upstream monitor prepends socks5:// and disables direct fallback.
    // Managed direct-core launches must apply the same child-only selection.
    let enabled = root["5"]["77"].as_bool().ok_or(Error::ManagedFailure {
        reason: "native proxy selection is not a baseline boolean",
        context: crate::error::context!("ManagedInstance::start", Dispatch),
    })?;
    if !enabled {
        return Ok(None);
    }
    let address = root["5"]["78"].as_str().ok_or(Error::ManagedFailure {
        reason: "native proxy address is not baseline text",
        context: crate::error::context!("ManagedInstance::start", Dispatch),
    })?;
    crate::admin::preferences::check_text(
        address,
        32768,
        crate::error::context!("Socks5ProxyAuthority::parse", Validate),
    )?;
    crate::system_preferences::validate_proxy_address(address)?;
    Ok((!address.is_empty()).then(|| format!("socks5://{address}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_configuration_size_and_schema_have_distinct_errors() {
        let root = tempfile::tempdir().unwrap();
        let lease = StateLease::acquire(&root.path().join("state")).unwrap();
        let path = lease.path().join("setting.dat");
        let file = native::create_private(&path).unwrap();
        file.set_len(8_388_609).unwrap();
        drop(file);
        assert!(matches!(
            read_configuration(lease.path()),
            Err(Error::LimitExceeded {
                resource: crate::LimitResource::StateBytes,
                limit: 8_388_608,
                ..
            })
        ));
        for bytes in [[0xc1], [0x80]] {
            std::fs::write(&path, bytes).unwrap();
            assert!(matches!(
                read_configuration(lease.path()),
                Err(Error::InvalidArtifact {
                    kind: crate::ArtifactKind::ManagedState,
                    ..
                })
            ));
        }
    }

    #[test]
    fn messagepack_limits_include_containers_keys_and_ancestor_siblings() {
        let mut chain = vec![0x91; 64];
        chain.push(0xc0);
        validate_messagepack(&chain).unwrap();
        rmpv::decode::read_value(&mut chain.as_slice()).unwrap();
        chain.insert(0, 0x91);
        assert!(matches!(
            validate_messagepack(&chain),
            Err(Error::LimitExceeded {
                resource: crate::LimitResource::MessagePackDepth,
                ..
            })
        ));
        chain[65] = 0x80;
        assert!(validate_messagepack(&chain).is_err());

        // Root array plus a map with 65,535 pairs is exactly 131,072 nodes.
        let mut exact = vec![0x91, 0xde, 0xff, 0xff];
        exact.extend(std::iter::repeat_n(0, 131_070));
        validate_messagepack(&exact).unwrap();
        exact[0] = 0x92;
        exact.push(0);
        assert!(matches!(
            validate_messagepack(&exact),
            Err(Error::LimitExceeded {
                resource: crate::LimitResource::MessagePackElements,
                ..
            })
        ));
        let mut wide = vec![0xdd, 0, 1, 0, 0];
        wide.extend(std::iter::repeat_n(0, 65_536));
        validate_messagepack(&wide).unwrap();
        wide[4] = 1;
        wide.push(0);
        assert!(validate_messagepack(&wide).is_err());
        wide[0] = 0xdf;
        wide[4] = 0;
        wide.resize(5 + 131_072, 0);
        assert!(validate_messagepack(&wide).is_err());
        assert!(validate_messagepack(&[0xdd, 255, 255, 255, 255]).is_err());
    }

    #[test]
    fn messagepack_skips_payloads_and_requires_one_complete_root() {
        for invalid in [&[][..], &[0xc1], &[0, 0], &[0x92, 0x91, 0], &[0x81, 0]] {
            assert!(validate_messagepack(invalid).is_err());
        }
        for marker in 0u8..=255 {
            let mut value = vec![marker];
            match marker {
                0x80..=0x9f | 0xc1 | 0xdc..=0xdf => continue,
                0xa0..=0xbf => value.resize(1 + usize::from(marker & 31), 0xc1),
                0xc4 | 0xd9 => value.extend([1, 0xc1]),
                0xc5 | 0xda => value.extend([0, 1, 0xc1]),
                0xc6 | 0xdb => value.extend([0, 0, 0, 1, 0xc1]),
                0xc7 => value.extend([1, 0xc1, 0xc1]),
                0xc8 => value.extend([0, 1, 0xc1, 0xc1]),
                0xc9 => value.extend([0, 0, 0, 1, 0xc1, 0xc1]),
                0xca | 0xce | 0xd2 => value.extend([0xc1; 4]),
                0xcb | 0xcf | 0xd3 => value.extend([0xc1; 8]),
                0xcc | 0xd0 => value.push(0xc1),
                0xcd | 0xd1 => value.extend([0xc1; 2]),
                0xd4..=0xd8 => value.resize(2 + (1 << (marker - 0xd4)), 0xc1),
                _ => {}
            }
            validate_messagepack(&value).unwrap();
            for end in 0..value.len() {
                assert!(validate_messagepack(&value[..end]).is_err(), "{marker:x}");
            }
        }
    }

    #[test]
    fn restart_matches_only_the_ready_or_own_reaped_attempt() -> Result<()> {
        let root = tempfile::tempdir().map_err(|e| io_error("create restart fixture", e))?;
        let path = root.path().join("state");
        let selected = root.path().join("new-program");
        let lease = StateLease::acquire(&path)?;
        let generation = lease.begin_generation()?;
        lease.record_stop(generation, [1; 32], true)?;
        drop(lease);
        let origin = RestartOrigin {
            generation,
            program_sha256: [1; 32],
            device_id: DeviceId::parse(
                "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA",
            )?,
            pending: Default::default(),
            cli_program: Default::default(),
            clean_stop_required: true,
        };
        let lease = StateLease::acquire_for_restart(&path)?;
        assert_eq!(origin.require_origin(&lease, &selected)?, None);
        let attempt = origin.begin_attempt(&lease, &selected, [2; 32])?;
        assert!(StateLease::acquire_for_restart(&path).is_err());
        drop(lease);
        let lease = StateLease::acquire_for_restart(&path)?;
        assert_eq!(origin.require_origin(&lease, &selected)?, Some([2; 32]));
        assert!(origin.require_origin(&lease, root.path()).is_err());
        origin.mark_spawning()?;
        assert!(origin.require_origin(&lease, &selected).is_err());
        lease.record_stop(attempt, [2; 32], false)?;
        assert_eq!(origin.require_origin(&lease, &selected)?, Some([2; 32]));
        assert!(lease
            .require_stopped_generation(attempt, [2; 32], true)
            .is_err());
        let external = lease.begin_generation()?;
        lease.record_stop(external, [2; 32], true)?;
        assert!(origin.require_origin(&lease, &selected).is_err());
        Ok(())
    }

    #[test]
    fn interrupted_before_spawn_cannot_reuse_a_previous_cleanup_observation() {
        let root = tempfile::tempdir().unwrap();
        let (cancel, receiver) = std::sync::mpsc::channel();
        drop(cancel);
        let mut observation = CliObservation {
            progress: None,
            tree_stopped: true,
        };
        let result = cli_capture_positional(
            &root.path().join("missing"),
            root.path(),
            (&["upgrade"], &[]),
            None,
            &receiver,
            Instant::now() + Duration::from_secs(1),
            &mut observation,
        );
        assert!(result.is_err());
        assert!(!observation.tree_stopped);
    }

    #[test]
    fn cli_restart_requires_reconciled_digest_path_generation_and_identity() -> Result<()> {
        let root = tempfile::tempdir().map_err(|e| io_error("create CLI fixture", e))?;
        let path = root.path().join("state");
        let selected = root.path().join("program");
        let lease = StateLease::acquire(&path)?;
        let generation = lease.begin_generation()?;
        let device_id =
            DeviceId::parse("AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA")?;
        let identity = path.join(".verysync-sidecar-identity");
        native::create_private(&identity)
            .and_then(|mut file| file.write_all(device_id.as_str().as_bytes()))
            .map_err(|e| io_error("write fixture identity", e))?;
        let mut origin = RestartOrigin {
            generation,
            program_sha256: [1; 32],
            device_id,
            pending: Default::default(),
            cli_program: Default::default(),
            clean_stop_required: true,
        };
        lease.record_stop(generation, [2; 32], false)?;
        drop(lease);
        let lease = StateLease::acquire_for_restart(&path)?;
        assert!(origin.require_origin(&lease, &selected).is_err());
        *origin.cli_program.lock().unwrap() = Some(CliProgram {
            path: selected.clone(),
            digest: [2; 32],
        });
        assert_eq!(origin.require_origin(&lease, &selected)?, Some([2; 32]));
        origin.require_identity(&identity)?;
        origin.device_id =
            DeviceId::parse("BAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA")?;
        assert!(matches!(
            origin.require_identity(&identity),
            Err(Error::IdentityMismatch { .. })
        ));
        assert!(origin.require_origin(&lease, root.path()).is_err());
        lease.record_stop(generation, [3; 32], false)?;
        assert!(origin.require_origin(&lease, &selected).is_err());
        let external = lease.begin_generation()?;
        lease.record_stop(external, [2; 32], true)?;
        assert!(origin.require_origin(&lease, &selected).is_err());
        Ok(())
    }

    #[test]
    fn local_api_app_settings_migrate_only_known_files_and_preserve_custom_bytes() -> Result<()> {
        let root = tempfile::tempdir().map_err(|e| io_error("create test root", e))?;
        let lease = StateLease::acquire(&root.path().join("state"))?;
        let path = lease.path().join("appconf.yaml");
        native::create_private(&path)
            .map_err(|e| io_error("create legacy app settings", e))?
            .write_all(b"auto_startup: false\n")
            .map_err(|e| io_error("write legacy app settings", e))?;
        prepare_app_settings(lease.path(), Some(true))?;
        assert_eq!(
            fs::read_to_string(&path).map_err(|e| io_error("read app settings", e))?,
            "verysync:\n  auto_startup: false\n  local_api_enabled: true\n"
        );
        prepare_app_settings(lease.path(), Some(false))?;
        assert_eq!(
            fs::read_to_string(&path).map_err(|e| io_error("read app settings", e))?,
            "verysync:\n  auto_startup: false\n  local_api_enabled: false\n"
        );
        let custom = b"verysync:\n  local_api_enabled: true\n  caller_owned_setting: preserve-me\n";
        fs::write(&path, custom).map_err(|e| io_error("write custom app settings", e))?;
        assert!(prepare_app_settings(lease.path(), Some(false)).is_err());
        assert_eq!(
            fs::read(&path).map_err(|e| io_error("read custom app settings", e))?,
            custom
        );
        Ok(())
    }
    #[test]
    fn malformed_sections_fail_without_replacing_configuration() -> Result<()> {
        let root = tempfile::tempdir().map_err(|e| io_error("create test root", e))?;
        let state = root.path().join("state");
        let lease = StateLease::acquire(&state)?;
        let settings = ManagedOptions::new(
            crate::LocalProgram::new(crate::LocalAbsolutePath::parse(
                lease.path().join("not-executed"),
            )?),
            crate::LocalAbsolutePath::parse(lease.path())?,
            crate::managed::ManagedBindTarget::LoopbackHttp {
                endpoint: crate::managed::LoopbackEndpoint::new(crate::ManagementEndpoint::http(
                    "http://127.0.0.1:43219",
                )?)?,
                local_api: crate::managed::HttpLocalApiPolicy::Preserve,
            },
        )?;
        let mut config = Value::Map(vec![
            (Value::from("1"), Value::from(54)),
            (
                Value::from("4"),
                Value::Map(vec![
                    (Value::from("4"), Value::from("synthetic password hash")),
                    (
                        Value::from("6"),
                        Value::from("synthetic-key-of-sufficient-length"),
                    ),
                ]),
            ),
            (Value::from("12"), Value::Array(Vec::new())),
        ]);
        let mut bytes = Vec::new();
        rmpv::encode::write_value(&mut bytes, &config).map_err(|source| {
            crate::Error::EncodingFailed {
                source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
                context: crate::error::context!("ManagedInstance::start", Dispatch),
            }
        })?;
        let path = lease.path().join("setting.dat");
        native::create_private(&path)
            .map_err(|e| io_error("create sample configuration", e))?
            .write_all(&bytes)
            .map_err(|e| io_error("write sample configuration", e))?;
        assert!(configure(lease.path(), &settings, false).is_err());
        assert_eq!(
            fs::read(path).map_err(|e| io_error("read original configuration", e))?,
            bytes
        );
        assert!(field_mut(&mut config, "missing").is_err());
        Ok(())
    }
}
