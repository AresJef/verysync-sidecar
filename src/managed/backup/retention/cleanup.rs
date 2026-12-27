//! Optional cleanup for registered copies in an application-owned backup directory.

use super::super::TraversalBudget;
use super::{
    borrow_snapshot, inventory, io_error, native, private_tag, read_manifest, read_role, rejected,
    state, verify_tree, worker, Control, CopyRole, StateCopyKind, StateCopyRecoveryWitness,
    COPY_OWNER, INCOMPLETE,
};
use crate::internal::fs_safe;
use crate::{DeviceId, Result};
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fmt,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

/// Operator-selected limits for a private backup directory.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct StateCopyPolicy {
    /// Desired maximum number of copy directories, including protected copies.
    max_copies: Option<usize>,
    /// Desired maximum of measured logical bytes, including protected copies.
    max_logical_bytes: Option<u64>,
    /// Prefer to remove eligible copies older than this age.
    max_age: Option<Duration>,
    /// Admit abandoned incomplete snapshots and restores to the preview.
    include_incomplete: bool,
}

impl StateCopyPolicy {
    /// Include abandoned incomplete copies.
    pub fn include_incomplete(mut self, value: bool) -> Self {
        self.include_incomplete = value;
        self
    }
    /// Prefer copies older than this age.
    pub fn max_age(mut self, value: Duration) -> Self {
        self.max_age = Some(value);
        self
    }
    /// Set the desired logical byte ceiling.
    pub fn max_logical_bytes(mut self, value: u64) -> Self {
        self.max_logical_bytes = Some(value);
        self
    }
    /// Set the desired copy count.
    pub fn max_copies(mut self, value: usize) -> Self {
        self.max_copies = Some(value);
        self
    }
    /// Preserve all existing data until an explicit limit is supplied.
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Clone)]
struct PlannedCopy {
    name: OsString,
    kind: StateCopyKind,
    bytes: u64,
    identity: native::FileIdentity,
    contents: [u8; 32],
    #[cfg(test)]
    before_delete: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
}

/// The estimated effect of a read-only cleanup preview.
#[non_exhaustive]
pub struct StateCopyCleanupPlan {
    directory: PathBuf,
    parent: native::FileIdentity,
    copies: Vec<PlannedCopy>,
    replacement: Option<StateCopyRecoveryWitness>,
    /// Known logical bytes expected to be released by this preview.
    pub estimated_release_bytes: u64,
    /// Known logical bytes that will remain outside the planned removals.
    pub estimated_retained_bytes: u64,
    /// Entries in the preview that could not be measured.
    pub unmeasured_entries: usize,
    /// Number of entries expected to remain after applying this preview.
    pub estimated_retained_copies: usize,
    /// Whether all requested limits could be established after these proposed removals.
    pub limits_satisfied: bool,
}

impl StateCopyCleanupPlan {
    /// List only the child names that this preview would attempt to remove.
    pub fn removals(&self) -> impl ExactSizeIterator<Item = &std::ffi::OsStr> + '_ {
        self.copies.iter().map(|copy| copy.name.as_os_str())
    }
}

impl fmt::Debug for StateCopyCleanupPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateCopyCleanupPlan")
            .field("removal_count", &self.copies.len())
            .field("estimated_release_bytes", &self.estimated_release_bytes)
            .field("limits_satisfied", &self.limits_satisfied)
            .finish_non_exhaustive()
    }
}

/// Actual result of an explicit cleanup call.
#[derive(Debug)]
#[non_exhaustive]
pub struct StateCopyCleanupResult {
    /// Planned directories for which the SDK completed removal.
    pub removed: usize,
    /// Estimated logical bytes removed according to their reverified contents.
    pub released_logical_bytes: u64,
    /// Planned directories preserved after a state, access, or ownership change.
    pub preserved: usize,
    /// First error that stopped cleanup after a removal had been attempted.
    pub error: Option<crate::Error>,
}

/// Preview a policy without changing the selected directory.
///
/// Completed snapshots are considered only if a different snapshot of the
/// same device was independently restored and read. Retain the provided
/// replacement as a current backup. Unregistered, active, and restored state
/// directories are protected. Space estimates are logical bytes, not volume
/// allocation. An unknown count or a protected copy can prevent the target.
///
/// # Errors
///
/// Returns `LocalIo` for filesystem failures or `Timeout` if the snapshot worker exceeds its
/// deadline. Ownership and integrity checks must succeed.
pub async fn preview_state_copy_cleanup(
    directory: crate::LocalAbsolutePath,
    policy: StateCopyPolicy,
    replacement: Option<&StateCopyRecoveryWitness>,
    max_children: crate::managed::InventoryLimit,
    timeout: crate::NonZeroTimeout,
) -> Result<StateCopyCleanupPlan> {
    let timeout = timeout.as_duration();
    let directory = directory.into_path_buf();
    let max_children = max_children.get();
    let replacement = replacement.cloned();
    const ENTRY: crate::ErrorLocation =
        crate::ErrorLocation::new("preview_state_copy_cleanup", None);
    worker(&ENTRY, timeout, move |control| {
        let directory = super::super::private_root(&directory)?;
        let observed = inventory(&directory, max_children, control)?;
        let parent = dir_id(&directory)?;
        let _keep = replacement
            .as_ref()
            .map(|replacement| replacement_lock(&directory, replacement, control))
            .transpose()?;
        let mut count = observed.entries.len();
        let known = observed
            .entries
            .iter()
            .filter_map(|entry| entry.logical_bytes)
            .fold(0u64, u64::saturating_add);
        let unmeasured = observed
            .entries
            .iter()
            .filter(|e| e.logical_bytes.is_none())
            .count();
        let now = SystemTime::now();
        let mut ordered = observed
            .entries
            .into_iter()
            .map(|entry| {
                let time = fs::symlink_metadata(&entry.directory)
                    .and_then(|m| m.modified())
                    .ok();
                (time, entry)
            })
            .collect::<Vec<_>>();
        ordered.sort_by_key(|(modified, _)| *modified);
        let (mut retained, mut release) = (known, 0u64);
        let mut copies = Vec::new();
        let mut expired = 0usize;
        for (modified, entry) in ordered {
            let too_old = policy.max_age.is_some_and(|age| {
                modified
                    .and_then(|date| now.duration_since(date).ok())
                    .is_some_and(|age_now| age_now > age)
            });
            if !too_old && !over_capacity(&policy, count, retained) {
                continue;
            }
            let is_keeper = replacement
                .as_ref()
                .is_some_and(|r| r.snapshot == entry.directory);
            let evidence = match (entry.kind, entry.logical_bytes) {
                (StateCopyKind::Snapshot, Some(bytes)) if !is_keeper && replacement.is_some() => {
                    planned(
                        &entry.directory,
                        entry.kind,
                        bytes,
                        replacement.as_ref().map(|r| &r.device),
                        control,
                    )
                }
                (
                    StateCopyKind::IncompleteSnapshot | StateCopyKind::IncompleteRestore,
                    Some(bytes),
                ) if policy.include_incomplete => {
                    planned(&entry.directory, entry.kind, bytes, None, control)
                }
                _ => None,
            };
            if let Some(candidate) = evidence {
                count -= 1;
                retained = retained.saturating_sub(candidate.bytes);
                release = release.saturating_add(candidate.bytes);
                copies.push(candidate);
            } else if too_old {
                expired += 1;
            }
        }
        let limits_satisfied = observed.fully_listed
            && expired == 0
            && !over_capacity(&policy, count, retained)
            && (policy.max_logical_bytes.is_none() || unmeasured == 0);
        Ok(StateCopyCleanupPlan {
            directory,
            parent,
            copies,
            replacement,
            estimated_release_bytes: release,
            estimated_retained_bytes: retained,
            unmeasured_entries: unmeasured,
            estimated_retained_copies: count,
            limits_satisfied,
        })
    })
    .await
}

fn over_capacity(policy: &StateCopyPolicy, count: usize, bytes: u64) -> bool {
    policy.max_copies.is_some_and(|limit| count > limit)
        || policy.max_logical_bytes.is_some_and(|limit| bytes > limit)
}

fn dir_id(path: &Path) -> Result<native::FileIdentity> {
    native::retain_private_directory(path)
        .and_then(|file| native::observed_file_stamp(&file))
        .map(|stamp| stamp.identity)
        .map_err(|error| io_error("verify the private state-copy directory", error))
}

fn replacement_lock(
    directory: &Path,
    witness: &StateCopyRecoveryWitness,
    control: &Control,
) -> Result<fs_safe::LockedFile> {
    if witness.snapshot.parent() != Some(directory) {
        return Err(rejected(
            "the recovery witness must identify a snapshot in the selected directory",
        ));
    }
    let lease = borrow_snapshot(&witness.snapshot)?
        .ok_or_else(|| rejected("the recovery witness snapshot has no registered ownership"))?;
    let (source, manifest, _) = read_manifest(&witness.snapshot, Some(witness.manifest_sha256))?;
    if manifest.device != witness.device {
        return Err(rejected("the recovery witness snapshot identity changed"));
    }
    verify_tree(&source.join("data"), &manifest, control)?;
    Ok(lease)
}

fn planned(
    path: &Path,
    kind: StateCopyKind,
    bytes: u64,
    replacement_device: Option<&DeviceId>,
    control: &Control,
) -> Option<PlannedCopy> {
    let lease = admit(path, kind, replacement_device).ok()?;
    Some(PlannedCopy {
        #[cfg(test)]
        before_delete: None,
        name: path.file_name()?.to_owned(),
        kind,
        bytes,
        identity: dir_id(path).ok()?,
        contents: tree_stamp(path, lease_name(kind), &lease, control).ok()?,
    })
}

fn lease_name(kind: StateCopyKind) -> &'static str {
    if kind == StateCopyKind::IncompleteRestore {
        state::LEASE
    } else {
        COPY_OWNER
    }
}

fn admit(
    path: &Path,
    kind: StateCopyKind,
    replacement_device: Option<&DeviceId>,
) -> Result<fs_safe::LockedFile> {
    let _id = dir_id(path)?;
    super::require_unreserved(path)?;
    let lease = removal_lease(path, kind)?;
    super::require_unreserved(path)?;
    let role =
        read_role(&lease).map_err(|error| io_error("read the private state-copy lease", error))?;
    let known = match kind {
        StateCopyKind::Snapshot if role == Some(CopyRole::Snapshot) => {
            let (_, manifest, _) = read_manifest(path, None)?;
            replacement_device == Some(&manifest.device)
        }
        StateCopyKind::IncompleteSnapshot => {
            role == Some(CopyRole::Snapshot)
                && private_tag(&path.join(INCOMPLETE), b"incomplete private snapshot\n")
        }
        StateCopyKind::IncompleteRestore => {
            role == Some(CopyRole::Restore)
                && private_tag(
                    &path.join(state::RESTORE_INCOMPLETE),
                    b"incomplete private restore\n",
                )
                && !path.join(state::MARKER).exists()
        }
        _ => false,
    };
    if !known {
        return Err(rejected(
            "the state-copy ownership or retained replacement no longer matches",
        ));
    }
    // The directory may contain private state files. Ignore any unrelated
    // sibling in the repository and never use a recursive path from the user.
    Ok(lease)
}

fn removal_lease(path: &Path, kind: StateCopyKind) -> Result<fs_safe::LockedFile> {
    let lease = native::open_movable_copy_lock(&path.join(lease_name(kind)))
        .map_err(|error| io_error("open the private state-copy cleanup lease", error))?;
    let lease = fs_safe::LockedFile::exclusive(lease)
        .map_err(|error| io_error("reserve the private state copy for cleanup", error.into()))?;
    Ok(lease)
}

fn tree_stamp(root: &Path, lease_name: &str, lease: &File, control: &Control) -> Result<[u8; 32]> {
    fn visit(
        root: &Path,
        path: &Path,
        lease: (&str, &File),
        depth: usize,
        budget: &mut TraversalBudget,
        hash: &mut Sha256,
        control: &Control,
    ) -> Result<()> {
        control.check()?;
        if depth > 64 {
            return Err(rejected(
                "the state-copy cleanup reached its entry or depth bound",
            ));
        }
        let metadata = fs::symlink_metadata(path)
            .map_err(|error| io_error("inspect the state-copy cleanup entry", error))?;
        if super::linked(&metadata) || (!metadata.is_dir() && !metadata.is_file()) {
            return Err(rejected(
                "a state-copy cleanup entry is linked or has an unknown type",
            ));
        }
        let relative = path
            .strip_prefix(root)
            .map_err(|_| rejected("the cleanup entry is outside the selected copy"))?;
        if path != root {
            let record = if relative == Path::new(lease.0) {
                native::observed_file_stamp(lease.1)
            } else {
                native::open_observed_resource(path, metadata.is_dir())
                    .and_then(|file| native::observed_file_stamp(&file))
            }
            .map_err(|error| io_error("verify the state-copy cleanup entry", error))?;
            if metadata.is_file() && record.links != 1 {
                return Err(rejected("a state-copy cleanup entry has an extra link"));
            }
            let name = relative.as_os_str().as_encoded_bytes();
            hash.update((name.len() as u64).to_le_bytes());
            hash.update(name);
            hash.update(
                serde_json::to_vec(&record)
                    .map_err(|_| rejected("could not record the state-copy cleanup identity"))?,
            );
        }
        if metadata.is_dir() {
            let children = fs::read_dir(path)
                .map_err(|error| io_error("list the state-copy cleanup entries", error))?;
            let mut names = Vec::new();
            for child in children {
                control.check()?;
                let name = child
                    .map_err(|error| io_error("read the state-copy cleanup entries", error))?
                    .file_name();
                if path == root && name == super::COPY_CLEANUP {
                    continue;
                }
                budget.enqueue(&name)?;
                names.push(name);
            }
            names.sort_unstable();
            for name in names {
                budget.dequeue(&name);
                visit(
                    root,
                    &path.join(name),
                    lease,
                    depth + 1,
                    budget,
                    hash,
                    control,
                )?;
            }
        }
        Ok(())
    }
    let mut hash = Sha256::new();
    let mut budget = TraversalBudget::new(super::super::MAX_ENTRIES - 1);
    visit(
        root,
        root,
        (lease_name, lease),
        0,
        &mut budget,
        &mut hash,
        control,
    )?;
    Ok(hash.finalize().into())
}

/// Recheck and apply a previously prepared cleanup in an application-owned directory.
///
/// Use an isolated repository whose contents are reserved for this library and
/// coordinated by its copy leases. A changed or active copy is preserved. If
/// removing a quarantined copy fails, the report preserves the first error;
/// inspect the repository before retrying. The verified replacement remains in place.
///
/// # Errors
///
/// Returns `LocalIo` for filesystem failures or `Timeout` if the snapshot worker exceeds its
/// deadline. Ownership and integrity checks must succeed.
pub async fn apply_state_copy_cleanup(
    plan: StateCopyCleanupPlan,
    timeout: crate::NonZeroTimeout,
) -> Result<StateCopyCleanupResult> {
    let timeout = timeout.as_duration();
    const ENTRY: crate::ErrorLocation = crate::ErrorLocation::new("apply_state_copy_cleanup", None);
    worker(&ENTRY, timeout, move |control| {
        if dir_id(&plan.directory)? != plan.parent {
            return Err(rejected("the cleanup repository changed since preview"));
        }
        let _keep = plan
            .replacement
            .as_ref()
            .map(|replacement| replacement_lock(&plan.directory, replacement, control))
            .transpose()?;
        let mut result = StateCopyCleanupResult {
            removed: 0,
            released_logical_bytes: 0,
            preserved: 0,
            error: None,
        };
        for copy in &plan.copies {
            if let Err(error) = control.check() {
                result.error = Some(error);
                break;
            }
            let path = plan.directory.join(&copy.name);
            let device = plan
                .replacement
                .as_ref()
                .map(|replacement| &replacement.device);
            let current = admit(&path, copy.kind, device).and_then(|lease| {
                if dir_id(&path)? != copy.identity
                    || tree_stamp(&path, lease_name(copy.kind), &lease, control)? != copy.contents
                {
                    return Err(rejected("the state copy changed after cleanup preview"));
                }
                Ok(lease)
            });
            // Revalidation may have crossed the deadline even for the last
            // candidate. Do not start quarantine after cancellation or expiry.
            if let Err(error) = control.check() {
                result.error = Some(error);
                break;
            }
            let Ok(lease) = current else {
                continue;
            };
            match remove_copy(&plan.directory, &path, copy, lease, control) {
                Ok(()) => {
                    result.removed += 1;
                    result.released_logical_bytes =
                        result.released_logical_bytes.saturating_add(copy.bytes);
                }
                Err(error) => {
                    result.error = Some(error);
                    break;
                }
            }
        }
        result.preserved = plan.copies.len() - result.removed;
        Ok(result)
    })
    .await
}

fn remove_copy(
    parent: &Path,
    path: &Path,
    copy: &PlannedCopy,
    lease: fs_safe::LockedFile,
    control: &Control,
) -> Result<()> {
    // First take the checked copy out of the ordinary namespace. Never erase
    // a replacement found at the old path, including after an interrupted cleanup.
    let tag = fs_safe::nonce()
        .map_err(|_| rejected("could not identify the private cleanup workspace"))?;
    let quarantine = parent.join(format!(".verysync-copy-cleanup-{tag}"));
    let moved = quarantine.join("copy");
    native::create_directory(&quarantine)
        .map_err(|error| io_error("create the private state-copy cleanup workspace", error))?;

    // NTFS can refuse a directory move while any of its files are open.
    // Publish the reservation while the original lease is exclusive. New
    // readers and cleaners check it after acquiring their own copy lease.
    let reservation = match reserve_move(path) {
        Ok(reservation) => reservation,
        Err(error) => {
            let _ = fs::remove_dir(&quarantine);
            return Err(error);
        }
    };
    drop(lease);
    if let Err(error) = fs::rename(path, &moved) {
        let _ = fs::remove_dir(&quarantine);
        if let Ok(_lease) = removal_lease(path, copy.kind) {
            if dir_id(path).is_ok_and(|identity| identity == copy.identity)
                && move_reservation(path).is_ok_and(|stamp| stamp == reservation)
            {
                let _ = fs::remove_file(path.join(super::COPY_CLEANUP));
            }
        }
        return Err(io_error("move the state copy into private cleanup", error));
    }
    let lease = removal_lease(&moved, copy.kind)?;
    if dir_id(&moved)? != copy.identity
        || move_reservation(&moved)? != reservation
        || tree_stamp(&moved, lease_name(copy.kind), &lease, control)? != copy.contents
    {
        return Err(rejected("the isolated state copy changed during cleanup"));
    }
    control.check()?;
    drop(lease);
    #[cfg(test)]
    if let Some(before_delete) = &copy.before_delete {
        before_delete();
    }
    fs::remove_dir_all(&moved)
        .and_then(|()| fs::remove_dir(&quarantine))
        .map_err(|error| io_error("remove the verified private state copy", error))
}

fn reserve_move(path: &Path) -> Result<native::FileIdentity> {
    let marker = path.join(super::COPY_CLEANUP);
    let file = native::create_private(&marker)
        .map_err(|error| io_error("reserve the private state copy for its move", error))?;
    file.sync_all()
        .map_err(|error| io_error("flush the state-copy move reservation", error))?;
    native::observed_file_stamp(&file)
        .map(|stamp| stamp.identity)
        .map_err(|error| io_error("identify the state-copy move reservation", error))
}

fn move_reservation(path: &Path) -> Result<native::FileIdentity> {
    let marker = path.join(super::COPY_CLEANUP);
    native::open_private(&marker, true)
        .and_then(|file| native::observed_file_stamp(&file))
        .and_then(|stamp| {
            if stamp.links != 1 || stamp.bytes != 0 {
                return Err(io::Error::other("the state-copy move reservation changed"));
            }
            Ok(stamp.identity)
        })
        .map_err(|error| io_error("verify the state-copy move reservation", error))
}

#[tokio::test]
async fn cleanup_waits_for_an_admitted_deletion_and_reports_its_effect() -> Result<()> {
    use std::sync::{Arc, Barrier};
    let temporary = tempfile::tempdir().unwrap();
    let repository = temporary.path().join("repository");
    native::create_directory(&repository).unwrap();
    for name in ["first", "second"] {
        let directory = repository.join(name);
        native::create_directory(&directory).unwrap();
        drop(super::register(&directory, CopyRole::Snapshot)?);
        super::super::write_private(
            &directory.join(INCOMPLETE),
            b"incomplete private snapshot\n",
        )?;
    }
    let policy = StateCopyPolicy::new()
        .max_copies(0)
        .include_incomplete(true);
    let mut plan = preview_state_copy_cleanup(
        crate::LocalAbsolutePath::parse(&repository)?,
        policy,
        None,
        crate::managed::InventoryLimit::new(16)?,
        crate::NonZeroTimeout::from_secs(5)?,
    )
    .await?;
    assert_eq!(plan.copies.len(), 2);
    let removed = repository.join(&plan.copies[0].name);
    let preserved = repository.join(&plan.copies[1].name);
    let bytes = plan.copies[0].bytes;
    let release = Arc::new(Barrier::new(2));
    let gate = release.clone();
    let (entered, mut started) = tokio::sync::mpsc::channel(1);
    plan.copies[0].before_delete = Some(Arc::new(move || {
        entered.blocking_send(()).unwrap();
        gate.wait();
    }));
    let timeout = Duration::from_millis(500);
    let task = tokio::spawn(apply_state_copy_cleanup(
        plan,
        crate::NonZeroTimeout::new(timeout)?,
    ));
    assert_eq!(started.recv().await, Some(()));
    tokio::time::sleep(timeout).await;
    let returned_early = task.is_finished();
    release.wait();
    let result = task.await.unwrap()?;
    assert!(!returned_early);
    assert_eq!((result.removed, result.preserved), (1, 1));
    assert_eq!(result.released_logical_bytes, bytes);
    assert!(matches!(result.error, Some(crate::Error::Timeout { .. })));
    assert!(!removed.exists());
    assert!(preserved.join(INCOMPLETE).is_file());
    assert_eq!(fs::read_dir(&repository).unwrap().count(), 1);
    tokio::task::yield_now().await;
    assert_eq!(
        fs::read_dir(&repository)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
        preserved
    );
    Ok(())
}
