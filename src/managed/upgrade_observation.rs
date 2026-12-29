//! Read-only observations of an explicitly selected owner's program.

use super::{bootstrap, io_error, native, state, ManagedInstance, ManagedOptions};
use crate::{Error, OfficialProgram, Result, UpgradeOutcome, UpgradeReceipt};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant, SystemTime},
};

const MAX_PROGRAM_BYTES: u64 = 256 * 1024 * 1024;

/// How the program file compared with the two digests fixed before dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UpgradeProgramMatch {
    /// The current file matches the exact target executable.
    Target,
    /// The current file still matches the original executable.
    Previous,
    /// The current digest matches neither expected executable.
    Other,
    /// The SDK could not establish a stable, trusted comparison.
    Unconfirmed(UpgradeProgramUncertainty),
}

/// Why an observation did not establish the current program file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum UpgradeProgramUncertainty {
    /// The original receipt did not record an unknown modification.
    OriginalOutcomeIsKnown,
    /// There was no recorded position and distinct trusted target digest.
    NoTrustedTarget,
    /// The saved owner or stopped generation no longer matches.
    OwnerChanged,
    /// The original tree is active or cleanup or another writer still holds the lease.
    WriterNotFinished,
    /// The program was missing, inaccessible, outside its bound or unstable.
    FileUnverified,
    /// The observation deadline expired.
    TimedOut,
}

/// A later observation of the selected program position. These findings say what
/// was observed on disk. They do not identify who wrote the file or confirm
/// another startup, a database migration, or the original response.
#[non_exhaustive]
pub struct UpgradeProgramObservation {
    /// The initiating receipt's correlation ID.
    pub operation_id: [u8; 16],
    /// The outcome recorded in the supplied receipt. A before-upload checkpoint
    /// does not establish the final outcome. See [UpgradeReceipt::request_evidence].
    pub original_outcome: UpgradeOutcome,
    /// Time when this observation completed.
    pub observed_at: SystemTime,
    /// The verified current file's SHA-256, if obtained.
    pub current_sha256: Option<[u8; 32]>,
    /// The comparison or the reason no comparison is available.
    pub comparison: UpgradeProgramMatch,
    /// The underlying local error, when one caused the observation to fail.
    pub source: Option<Error>,
}
impl std::fmt::Debug for UpgradeProgramObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeProgramObservation")
            .field("original_outcome", &self.original_outcome)
            .field("observed_at", &self.observed_at)
            .field("comparison", &self.comparison)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub(crate) struct UpgradeObservationScope {
    position: PathBuf,
    parent_identity: native::FileIdentity,
    pub(crate) previous: [u8; 32],
    pub(crate) target: [u8; 32],
}

/// Compare the currently selected executable with a reopened fixed-upgrade receipt.
///
/// Choose the trusted private state and dedicated executable independently
/// of the receipt. The state must be stopped and belong to the device
/// recorded in the receipt. This only checks the current file. It cannot
/// recover the original response, attribute the file to the earlier upload,
/// or establish engine readiness. No program starts and no requests are sent.
///
/// # Errors
///
/// A deadline setup failure prevents observation. Check the returned comparison
/// for an unconfirmed result, including a receipt without a distinct trusted target.
pub async fn observe_current_upgrade_program(
    options: &ManagedOptions,
    receipt: &UpgradeReceipt,
    timeout: crate::NonZeroTimeout,
) -> Result<UpgradeProgramObservation> {
    crate::error::at_entry!("observe_current_upgrade_program", async move {
        let timeout = timeout.as_duration();
        use UpgradeProgramMatch::Unconfirmed;
        use UpgradeProgramUncertainty::*;

        let deadline = read_deadline(timeout)?;
        let mut report = UpgradeProgramObservation {
            operation_id: receipt.operation_id(),
            original_outcome: receipt.outcome(),
            observed_at: SystemTime::now(),
            current_sha256: None,
            comparison: Unconfirmed(NoTrustedTarget),
            source: None,
        };
        let (Some(previous), Some(target)) = (
            receipt.previous_program_sha256(),
            receipt.target_program_sha256(),
        ) else {
            return Ok(report);
        };
        if previous == target || receipt.action().is_query() {
            return Ok(report);
        }
        let selected = options.program().path().to_owned();
        let state = options.state_directory().to_owned();
        let expected = receipt.device_id().clone();
        let current = run_read_worker(deadline, move |cancelled| {
            let guard = state::StoppedProgramObservation::acquire(&state)?;
            let verify_device = || {
                let actual = guard.device_id()?;
                if actual == expected {
                    Ok(())
                } else {
                    Err(Error::IdentityMismatch {
                        expected: expected.clone(),
                        actual,
                        context: crate::error::context!("observe_current_upgrade_program", Verify),
                    })
                }
            };
            verify_device()?;
            let scope = UpgradeObservationScope::at_position(&selected, previous, target)?;
            let current = scope.read_program(&cancelled, deadline)?;
            verify_device()?;
            bootstrap::check_active(&cancelled, deadline)?;
            Ok((current, scope.compare(current)))
        })
        .await;
        match current {
            Ok((digest, comparison)) => {
                report.current_sha256 = Some(digest);
                report.comparison = comparison;
            }
            Err(source) => {
                report.comparison = Unconfirmed(match source {
                    Error::IdentityMismatch { .. } => OwnerChanged,
                    Error::ManagedStateInUse { .. } => WriterNotFinished,
                    Error::Timeout { .. } => TimedOut,
                    _ => FileUnverified,
                });
                report.source = Some(source);
            }
        }
        report.observed_at = SystemTime::now();
        Ok(report)
    })
    .await
}

impl ManagedInstance {
    pub(super) async fn bind_upgrade_observation(
        &self,
        target: &OfficialProgram,
        deadline: Instant,
    ) -> Result<UpgradeObservationScope> {
        self.bind_upgrade_position(target, deadline, false).await
    }

    pub(super) async fn bind_upgrade_position(
        &self,
        target: &OfficialProgram,
        deadline: Instant,
        accept_current: bool,
    ) -> Result<UpgradeObservationScope> {
        let target = fixed_program_digest(target, &self.client().instance().version)?;
        let previous = self.program_info().sha256;
        if previous == target && !accept_current {
            return Err(Error::InvalidInput {
                reason: "the candidate executable must differ from the previous executable",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "ManagedInstance::observe_upgrade_program",
                    Validate
                ),
            });
        }
        let selected = self.selected_program().path().to_owned();
        run_read_worker(deadline, move |cancelled| {
            let scope = UpgradeObservationScope::at_position(&selected, previous, target)?;
            if scope.read_program(&cancelled, deadline)? != previous {
                return Err(Error::InvalidArtifact {
                    reason:
                        "the selected program differs from the owner's last verified executable",
                    source: None,
                    kind: crate::ArtifactKind::Executable,
                    context: crate::error::context!("observe_current_upgrade_program", Verify),
                });
            }
            Ok(scope)
        })
        .await
    }

    /// Inspect the original owner's dedicated program after an unknown upgrade.
    ///
    /// The initiating call must bind a trusted target before dispatch. Use
    /// the same owning handle after its process and upgrade worker have exited.
    /// No request or process is started. The SDK opens existing private state
    /// and the executable read-only. Coordinate external writers to these
    /// directories, including other applications using the same executable.
    ///
    /// # Errors
    ///
    /// A deadline setup failure prevents observation. Inspect the returned comparison
    /// before treating the program on disk as the target of this receipt.
    pub async fn observe_upgrade_program(
        &self,
        receipt: &UpgradeReceipt,
        timeout: crate::NonZeroTimeout,
    ) -> Result<UpgradeProgramObservation> {
        crate::error::at_entry!("ManagedInstance::observe_upgrade_program", async move {
            let timeout = timeout.as_duration();
            self.observe_bound_upgrade_program(receipt, timeout, false)
                .await
        })
        .await
    }

    pub(super) async fn observe_bound_upgrade_program(
        &self,
        receipt: &UpgradeReceipt,
        timeout: Duration,
        include_acknowledged: bool,
    ) -> Result<UpgradeProgramObservation> {
        use UpgradeProgramMatch::*;
        use UpgradeProgramUncertainty::*;

        let deadline = read_deadline(timeout)?;
        let outcome = receipt.outcome();
        let mut report = UpgradeProgramObservation {
            operation_id: receipt.operation_id(),
            original_outcome: outcome,
            observed_at: SystemTime::now(),
            current_sha256: None,
            comparison: Unconfirmed(OriginalOutcomeIsKnown),
            source: None,
        };
        let finish = |mut report: UpgradeProgramObservation, comparison| {
            report.comparison = comparison;
            report.observed_at = SystemTime::now();
            Ok(report)
        };
        if outcome != UpgradeOutcome::Unknown
            && !(include_acknowledged && outcome == UpgradeOutcome::Acknowledged)
        {
            return finish(report, Unconfirmed(OriginalOutcomeIsKnown));
        }
        let Some(scope) = receipt.observation_scope.clone() else {
            return finish(report, Unconfirmed(NoTrustedTarget));
        };
        if receipt.owner_generation() != Some(self.generation)
            || receipt.device_id() != &self.client().instance().device_id
            || scope.previous != self.program_info().sha256
        {
            return finish(report, Unconfirmed(OwnerChanged));
        }
        if !self
            .exit_snapshot()
            .is_some_and(|exit| exit.tree_stopped && exit.state_released)
        {
            return finish(report, Unconfirmed(WriterNotFinished));
        }

        let root = self.state_directory().to_owned();
        let selected = self.selected_program().path().to_owned();
        let generation = self.generation;
        let cli_program = self.cli_program.clone();
        let result = run_read_worker(deadline, move |cancelled| {
            let guard = state::StoppedProgramObservation::acquire(&root)?;
            let stopped_digest = cli_program
                .lock()
                .map_err(|_| Error::UnmanagedState {
                    context: crate::error::context!(
                        "ManagedInstance::observe_upgrade_program",
                        Preflight
                    ),
                })?
                .as_ref()
                .map_or(scope.previous, |program| program.digest);
            if !guard.matches_generation(generation, stopped_digest)? {
                return Ok((Unconfirmed(OwnerChanged), None));
            }
            if canonical_position(&selected)? != scope.position {
                return Ok((Unconfirmed(OwnerChanged), None));
            }
            let current = scope.read_program(&cancelled, deadline)?;
            if !guard.matches_generation(generation, stopped_digest)? {
                return Ok((Unconfirmed(OwnerChanged), None));
            }
            Ok((scope.compare(current), Some(current)))
        })
        .await;
        match result {
            Ok((comparison, digest)) => {
                report.current_sha256 = digest;
                finish(report, comparison)
            }
            Err(source) => {
                let reason = match source {
                    Error::ManagedStateInUse { .. } => WriterNotFinished,
                    Error::Timeout { .. } => TimedOut,
                    _ => FileUnverified,
                };
                report.source = Some(source);
                finish(report, Unconfirmed(reason))
            }
        }
    }
}

pub(super) fn read_deadline(timeout: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or(Error::InvalidInput {
            reason: "program observation deadline must be positive and representable",
            issue: crate::InputIssue::OutOfRange,
            context: crate::error::context!("ManagedInstance::observe_upgrade_program", Validate),
        })
}

async fn run_read_worker<T: Send + 'static>(
    deadline: Instant,
    work: impl FnOnce(mpsc::Receiver<()>) -> Result<T> + Send + 'static,
) -> Result<T> {
    crate::error::require_runtime(crate::error::context!(
        "ManagedInstance::observe_upgrade_program",
        Preflight
    ))?;
    let (cancel, cancelled) = mpsc::channel();
    let task = tokio::task::spawn_blocking(super::blocking_work(
        &const { crate::ErrorLocation::new("ManagedInstance::observe_upgrade_program", None) },
        move || work(cancelled),
    ));
    let result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task).await;
    drop(cancel);
    match result {
        Ok(Ok(value)) => value,
        Ok(Err(source)) => Err(Error::TaskFailed {
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::LocalSystem,
            )),
            context: crate::error::context!("ManagedInstance::observe_upgrade_program", Dispatch),
        }),
        Err(_) => Err(Error::Timeout {
            operation: "observe selected upgrade program",
            source: None,
            context: crate::error::context!("ManagedInstance::observe_upgrade_program", Receive),
        }),
    }
}

fn canonical_position(path: &Path) -> Result<PathBuf> {
    #[cfg(windows)]
    let canonical = dunce::canonicalize(path);
    #[cfg(not(windows))]
    let canonical = fs::canonicalize(path);
    canonical.map_err(|e| io_error("resolve selected upgrade program position", e))
}

fn open_resource(path: &Path, directory: bool) -> Result<fs::File> {
    native::open_observed_resource(path, directory)
        .map_err(|e| io_error("open selected upgrade program resource", e))
}

fn stamp(file: &fs::File) -> Result<native::FileStamp> {
    native::observed_file_stamp(file)
        .map_err(|e| io_error("inspect selected upgrade program resource", e))
}

impl UpgradeObservationScope {
    fn at_position(selected: &Path, previous: [u8; 32], target: [u8; 32]) -> Result<Self> {
        let parent = selected.parent().ok_or(Error::InvalidInput {
            reason: "the dedicated executable must have a parent directory",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("ManagedInstance::observe_upgrade_program", Validate),
        })?;
        let parent = canonical_position(parent)?;
        let name = selected.file_name().ok_or(Error::InvalidInput {
            reason: "the dedicated executable must have a filename",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("ManagedInstance::observe_upgrade_program", Validate),
        })?;
        let directory = open_resource(&parent, true)?;
        Ok(Self {
            position: parent.join(name),
            parent_identity: stamp(&directory)?.identity,
            previous,
            target,
        })
    }

    fn compare(&self, digest: [u8; 32]) -> UpgradeProgramMatch {
        if digest == self.target {
            UpgradeProgramMatch::Target
        } else if digest == self.previous {
            UpgradeProgramMatch::Previous
        } else {
            UpgradeProgramMatch::Other
        }
    }

    pub(super) async fn verify_before_upload(&self, deadline: Instant) -> Result<()> {
        let scope = self.clone();
        run_read_worker(deadline, move |cancelled| {
            if scope.read_program(&cancelled, deadline)? != scope.previous {
                return Err(Error::InvalidArtifact {
                    reason: "the selected executable changed before the upgrade could be submitted",
                    source: None,
                    kind: crate::ArtifactKind::Executable,
                    context: crate::error::context!(
                        "ManagedInstance::observe_upgrade_program",
                        Verify
                    ),
                });
            }
            Ok(())
        })
        .await
    }

    fn read_program(&self, cancelled: &mpsc::Receiver<()>, deadline: Instant) -> Result<[u8; 32]> {
        self.read_program_with_checkpoint(cancelled, deadline, || Ok(()))
    }

    fn read_program_with_checkpoint(
        &self,
        cancelled: &mpsc::Receiver<()>,
        deadline: Instant,
        before_verify: impl FnOnce() -> Result<()>,
    ) -> Result<[u8; 32]> {
        let unstable = || Error::InvalidArtifact {
            reason: "the selected program or its containing directory changed during observation",
            source: None,
            kind: crate::ArtifactKind::Executable,
            context: crate::error::context!("ManagedInstance::observe_upgrade_program", Verify),
        };
        let parent = self.position.parent().ok_or_else(unstable)?;
        for ancestor in parent.ancestors() {
            match fs::symlink_metadata(ancestor.join(super::PROGRAM_CACHE_MARKER)) {
                Ok(_) => {
                    return Err(Error::InvalidArtifact { reason: "a shared program-cache path cannot be used for owned upgrade observation", source:None,kind:crate::ArtifactKind::Executable, context:crate::error::context!("ManagedInstance::observe_upgrade_program",Verify) });
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(io_error("check for a shared upgrade program cache", error))
                }
            }
        }

        let directory = open_resource(parent, true)?;
        let parent_before = stamp(&directory)?;
        if parent_before.identity != self.parent_identity {
            return Err(unstable());
        }
        let mut program = open_resource(&self.position, false)?;
        let before = stamp(&program)?;
        if before.links != 1 || before.bytes == 0 || before.bytes > MAX_PROGRAM_BYTES {
            return Err(Error::InvalidArtifact {
                reason:
                    "the selected program must be a single linked regular file of at most 256 MiB",
                source: None,
                kind: crate::ArtifactKind::Executable,
                context: crate::error::context!("ManagedInstance::observe_upgrade_program", Verify),
            });
        }
        let mut hash = Sha256::new();
        let mut total = 0;
        let mut buffer = [0; 65536];
        loop {
            bootstrap::check_active(cancelled, deadline)?;
            let count = program
                .read(&mut buffer)
                .map_err(|e| io_error("read selected upgrade program", e))?;
            if count == 0 {
                break;
            }
            total += count as u64;
            if total > before.bytes {
                return Err(unstable());
            }
            hash.update(&buffer[..count]);
        }
        before_verify()?;
        let now = open_resource(&self.position, false)?;
        let parent_now = open_resource(parent, true)?;
        if total != before.bytes
            || stamp(&program)? != before
            || stamp(&now)? != before
            || stamp(&directory)? != parent_before
            || stamp(&parent_now)? != parent_before
        {
            return Err(unstable());
        }
        bootstrap::check_active(cancelled, deadline)?;
        Ok(hash.finalize().into())
    }
}

// These program digests are independently derived from the matching verified
// archive. Match the release catalog's archive identity, never an asserted
// version string or a post-upgrade read of the program being verified.
fn fixed_program_digest(
    target: &OfficialProgram,
    version: &crate::EngineVersion,
) -> Result<[u8; 32]> {
    use crate::{BuildVariant, ProgramArchitecture::*, ProgramOs::*};

    #[derive(serde::Deserialize)]
    struct Catalog {
        version: String,
        packages: Vec<Binary>,
    }
    #[derive(serde::Deserialize)]
    struct Binary {
        id: String,
        archive_sha256: String,
        binary_sha256: String,
    }

    let selected = target.target();
    let matches_host = matches!(
        (
            selected.os(),
            selected.architecture(),
            version.os.as_str(),
            version.arch.as_str()
        ),
        (Linux, Amd64, "linux", "amd64")
            | (Linux, Arm64, "linux", "arm64")
            | (MacOs, Amd64, "darwin", "amd64")
            | (MacOs, Arm64, "darwin", "arm64")
            | (Windows, Amd64, "windows", "amd64")
            | (Windows, Arm64, "windows", "arm64")
    );
    let invalid = || Error::InvalidInput {
        reason: "no trusted executable digest for this release and owned engine architecture",
        issue: crate::InputIssue::Format,
        context: crate::error::context!("ManagedInstance::observe_upgrade_program", Validate),
    };
    if !matches_host || selected.variant() != BuildVariant::Standard {
        return Err(invalid());
    }
    let manifest: Catalog = serde_json::from_str(include_str!(
        "../../releases/verysync-v2.33.2-standard-binaries.json"
    ))
    .map_err(|_| invalid())?;
    if manifest.version != target.version().as_str() {
        return Err(invalid());
    }
    let bundled = OfficialProgram::select(target.version(), selected).map_err(|_| invalid())?;
    // The upload sends the filename, but the mirror host and directory are private.
    if target.archive_filename() != bundled.archive_filename()
        || target.archive_bytes() != bundled.archive_bytes()
        || target.archive_format() != bundled.archive_format()
        || target.executable_name() != bundled.executable_name()
        || target.archive_sha256() != bundled.archive_sha256()
    {
        return Err(invalid());
    }
    let id = selected.id();
    let archive = target.archive_sha256();
    let mut matches = manifest
        .packages
        .into_iter()
        .filter(|item| item.id == id && decode_digest(&item.archive_sha256) == Some(archive));
    let digest = matches
        .next()
        .and_then(|item| decode_digest(&item.binary_sha256));
    if matches.next().is_some() {
        return Err(invalid());
    }
    digest
        .filter(|digest| target.binary_sha256().is_none_or(|pin| pin == *digest))
        .ok_or_else(invalid)
}

fn decode_digest(hex: &str) -> Option<[u8; 32]> {
    crate::internal::hex_digest::decode_fixed(hex)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{
        releases::PinnedProgramSpec, BuildVariant, PinnedVersion, ProgramArchitecture, ProgramOs,
        ProgramTarget,
    };

    pub(crate) const AMD64_DIGEST: &str =
        "770324d3411bf6ff7d18109ba5fa1e5057056b5e93441f29185b50895f55693a";

    pub(crate) fn linux_program(arch: ProgramArchitecture) -> OfficialProgram {
        OfficialProgram::select(
            &PinnedVersion::new(crate::BASELINE_ENGINE_VERSION).unwrap(),
            ProgramTarget::new(ProgramOs::Linux, arch, BuildVariant::Standard),
        )
        .unwrap()
    }

    pub(crate) fn mirror_spec(program: &OfficialProgram) -> PinnedProgramSpec {
        PinnedProgramSpec::new(
            program.version().clone(),
            program.target(),
            format!(
                "https://mirror.example.invalid/releases/{}",
                program.archive_filename()
            )
            .parse()
            .unwrap(),
            program.archive_bytes(),
            crate::internal::hex_digest::encode_lower(&program.archive_sha256()),
            program.archive_format(),
            program.executable_name().into(),
        )
    }

    #[test]
    fn fixed_program_digest_binds_catalog_identity_and_optional_pin() {
        let owner = crate::EngineVersion {
            version: crate::BASELINE_ENGINE_VERSION.into(),
            os: "linux".into(),
            arch: "amd64".into(),
            long_version: None,
            extra: Default::default(),
        };
        let bundled = linux_program(ProgramArchitecture::Amd64);
        let expected = decode_digest(AMD64_DIGEST).unwrap();
        assert_eq!(fixed_program_digest(&bundled, &owner).unwrap(), expected);
        let mirror = mirror_spec(&bundled);
        let bind = |spec| {
            let program = OfficialProgram::from_pinned_manifest(spec).unwrap();
            fixed_program_digest(&program, &owner)
        };
        assert_eq!(bind(mirror.clone()).unwrap(), expected);
        assert_eq!(
            bind(mirror.clone().with_binary_sha256(AMD64_DIGEST.into())).unwrap(),
            expected
        );
        let reject = |spec| assert!(matches!(bind(spec), Err(Error::InvalidInput { .. })));
        let arm = mirror_spec(&linux_program(ProgramArchitecture::Arm64));
        let variant = |bytes, digest: &str, name: &str, format, url| {
            PinnedProgramSpec::new(
                mirror.version().clone(),
                mirror.target(),
                url,
                bytes,
                digest.to_owned(),
                format,
                name.to_owned(),
            )
        };
        let wrong = variant(
            mirror.archive_bytes(),
            arm.archive_sha256(),
            mirror.executable_name(),
            mirror.format(),
            mirror.url().clone(),
        );
        reject(wrong.clone());
        reject(wrong.with_binary_sha256(
            "7134a1d78cc45a47f6eb1455094ccd199b98a36eb05862b2ef95332538127b98".into(),
        ));
        reject(mirror.clone().with_binary_sha256("00".repeat(32)));
        reject(variant(
            mirror.archive_bytes() + 1,
            mirror.archive_sha256(),
            mirror.executable_name(),
            mirror.format(),
            mirror.url().clone(),
        ));
        reject(variant(
            mirror.archive_bytes(),
            mirror.archive_sha256(),
            "other",
            mirror.format(),
            mirror.url().clone(),
        ));
        for (format, file) in [
            (mirror.format(), "other.tar.gz"),
            (crate::releases::ArchiveFormat::Zip, "other.zip"),
        ] {
            reject(variant(
                mirror.archive_bytes(),
                mirror.archive_sha256(),
                mirror.executable_name(),
                format,
                format!("https://mirror.example.invalid/releases/{file}")
                    .parse()
                    .unwrap(),
            ));
        }
    }

    #[test]
    fn comparison_rejects_aliases_and_distinguishes_a_replaced_directory() -> Result<()> {
        let root = tempfile::tempdir().map_err(|e| io_error("create test directory", e))?;
        let map = |e| io_error("prepare synthetic receipt control", e);
        let location = root.path().join("dedicated");
        fs::create_dir(&location).map_err(map)?;
        let position = location.join("program");
        fs::write(&position, b"original synthetic bytes").map_err(map)?;
        let old = Sha256::digest(b"original synthetic bytes").into();
        let scope = UpgradeObservationScope {
            parent_identity: stamp(&open_resource(&location, true)?)?.identity,
            position: position.clone(),
            previous: old,
            target: Sha256::digest(b"different bytes").into(),
        };
        let (_cancel, active) = mpsc::channel();
        let read = || scope.read_program(&active, Instant::now() + Duration::from_secs(2));
        assert_eq!(read()?, old);
        let alias = location.join("second-name");
        fs::hard_link(&position, &alias).map_err(map)?;
        assert!(matches!(read(), Err(Error::InvalidArtifact { .. })));
        fs::remove_file(alias).map_err(map)?;
        let archived = root.path().join("original-directory");
        fs::rename(&location, archived).map_err(map)?;
        fs::create_dir(&location).map_err(map)?;
        fs::write(&position, b"original synthetic bytes").map_err(map)?;
        assert!(matches!(read(), Err(Error::InvalidArtifact { .. })));
        Ok(())
    }
    #[test]
    fn observing_the_same_handle_rejects_replacement_or_holds_windows_write_sharing() -> Result<()>
    {
        let map = |e| io_error("prepare deterministic read-time change control", e);
        let root = tempfile::tempdir().map_err(map)?;
        let selected = root.path().join("selected");
        let replacement = root.path().join("replacement");
        fs::write(&selected, b"original bytes").map_err(map)?;
        fs::write(&replacement, b"replaced bytes").map_err(map)?;
        let old = Sha256::digest(b"original bytes").into();
        let scope = UpgradeObservationScope {
            parent_identity: stamp(&open_resource(root.path(), true)?)?.identity,
            position: selected.clone(),
            previous: old,
            target: Sha256::digest(b"replaced bytes").into(),
        };
        let (_cancel, active) = mpsc::channel();
        let result = scope.read_program_with_checkpoint(
            &active,
            Instant::now() + Duration::from_secs(2),
            || {
                #[cfg(unix)]
                fs::rename(&replacement, &selected).map_err(map)?;
                #[cfg(windows)]
                assert_eq!(
                    fs::OpenOptions::new()
                        .write(true)
                        .open(&selected)
                        .unwrap_err()
                        .raw_os_error(),
                    Some(32),
                );
                Ok(())
            },
        );
        #[cfg(unix)]
        assert!(matches!(result, Err(Error::InvalidArtifact { .. })));
        #[cfg(windows)]
        assert_eq!(result?, old);
        Ok(())
    }
}

#[test]
fn program_observation_debug_omits_digest() {
    let observation = UpgradeProgramObservation {
        operation_id: [0; 16],
        original_outcome: UpgradeOutcome::Acknowledged,
        observed_at: SystemTime::UNIX_EPOCH,
        current_sha256: Some([171; 32]),
        comparison: UpgradeProgramMatch::Target,
        source: None,
    };
    super::assert_digest_redacted(&observation);
}
