//! Read-only inventory of private snapshot and restore directories.

use super::{
    io_error, linked, native, read_manifest, rejected, state, worker, Control, INCOMPLETE,
};
use crate::internal::fs_safe;
use crate::Result;
use sha2::{Digest, Sha256};
use std::{
    fmt,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

mod cleanup;
pub use cleanup::{
    apply_state_copy_cleanup, preview_state_copy_cleanup, StateCopyCleanupPlan,
    StateCopyCleanupResult, StateCopyPolicy,
};

const COPY_OWNER: &str = ".verysync-sidecar-copy-owner";
const COPY_CLEANUP: &str = ".verysync-sidecar-copy-cleanup";
const SNAPSHOT: &[u8] = b"verysync-sidecar private snapshot\n";
const RESTORE: &[u8] = b"verysync-sidecar private restore\n";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum CopyRole {
    Snapshot,
    Restore,
}

pub(super) fn register(directory: &Path, role: CopyRole) -> Result<fs_safe::LockedFile> {
    let result = (|| {
        let marker = match role {
            CopyRole::Snapshot => COPY_OWNER,
            CopyRole::Restore => state::LEASE,
        };
        let lease = native::create_private(&directory.join(marker))?;
        let lease = fs_safe::LockedFile::exclusive(lease)?;
        (&*lease).write_all(match role {
            CopyRole::Snapshot => SNAPSHOT,
            CopyRole::Restore => RESTORE,
        })?;
        lease.sync_all()?;
        Ok(lease)
    })();
    result.map_err(|error| io_error("seal the private state-copy registration", error))
}

pub(super) fn borrow_snapshot(directory: &Path) -> Result<Option<fs_safe::LockedFile>> {
    require_unreserved(directory)?;
    let lease = match native::open_private(&directory.join(COPY_OWNER), true) {
        Ok(lease) => lease,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            require_unreserved(directory)?;
            return Ok(None);
        }
        Err(error) => return Err(io_error("open the private snapshot registration", error)),
    };
    let lease = fs_safe::LockedFile::shared(lease)
        .map_err(|error| io_error("borrow the private snapshot", error.into()))?;
    require_unreserved(directory)?;
    if read_role(&lease)
        .map_err(|error| io_error("read the private snapshot registration", error))?
        != Some(CopyRole::Snapshot)
    {
        return Err(rejected(
            "the state-copy registration does not describe a snapshot",
        ));
    }
    Ok(Some(lease))
}

fn require_unreserved(directory: &Path) -> Result<()> {
    match fs::symlink_metadata(directory.join(COPY_CLEANUP)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(
            "check the private state-copy cleanup reservation",
            error,
        )),
        Ok(_) => Err(rejected("the state copy is reserved for cleanup")),
    }
}

fn read_role(file: &File) -> io::Result<Option<CopyRole>> {
    let mut bytes = Vec::new();
    if native::observed_file_stamp(file)?.links != 1 {
        return Ok(None);
    }
    file.take(65).read_to_end(&mut bytes)?;
    Ok(match bytes.as_slice() {
        SNAPSHOT => Some(CopyRole::Snapshot),
        RESTORE => Some(CopyRole::Restore),
        _ => None,
    })
}

/// What the inventory could establish about a directly selected state copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum StateCopyKind {
    /// The snapshot manifest opened. Data and restore readiness require verification.
    Snapshot,
    /// A backup worker created the directory and did not finish writing the snapshot.
    IncompleteSnapshot,
    /// A restore worker created the directory and did not finish restoring the state.
    IncompleteRestore,
    /// The directory is now a restored state directory. It is not disposable staging.
    RestoredState,
    /// An operation still holds the state-copy lease.
    Active,
    /// A private copy could not be identified or fully inspected.
    Unverified,
}

/// An observed entry in an explicitly selected backup directory.
#[non_exhaustive]
pub struct StateCopyEntry {
    directory: PathBuf,
    /// Observed state. A new operation may change it after the inventory returns.
    pub kind: StateCopyKind,
    /// Logical bytes actually visible, including metadata files. Absent when the count is uncertain.
    pub logical_bytes: Option<u64>,
    /// A readable snapshot manifest pin. Retain an independent pin for a restore.
    pub manifest_sha256: Option<[u8; 32]>,
}

impl StateCopyEntry {
    /// Location beneath the directory the caller supplied.
    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

impl fmt::Debug for StateCopyEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateCopyEntry")
            .field("kind", &self.kind)
            .field("logical_bytes", &self.logical_bytes)
            .finish_non_exhaustive()
    }
}

/// Evidence that one pinned snapshot was actually restored and its files independently read.
#[derive(Clone)]
#[non_exhaustive]
pub struct StateCopyRecoveryWitness {
    snapshot: PathBuf,
    restored: PathBuf,
    manifest_sha256: [u8; 32],
    device: crate::DeviceId,
    file_count: u64,
    logical_bytes: u64,
}

impl StateCopyRecoveryWitness {
    /// The verified snapshot source directory.
    pub fn snapshot(&self) -> &Path {
        &self.snapshot
    }

    /// The private restored state directory created during verification.
    pub fn restored(&self) -> &Path {
        &self.restored
    }

    /// The independently retained manifest identity used to open the snapshot.
    pub fn manifest_sha256(&self) -> &[u8; 32] {
        &self.manifest_sha256
    }

    /// The device that the restored state identifies.
    pub fn device_id(&self) -> &crate::DeviceId {
        &self.device
    }

    /// Exact count and logical bytes of regular files read and verified on the restore.
    pub fn verified_files(&self) -> (u64, u64) {
        (self.file_count, self.logical_bytes)
    }
}

impl fmt::Debug for StateCopyRecoveryWitness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateCopyRecoveryWitness")
            .field("file_count", &self.file_count)
            .field("logical_bytes", &self.logical_bytes)
            .finish_non_exhaustive()
    }
}

impl super::StateBackup {
    /// Restore into a new private directory and independently read the restored files.
    ///
    /// Open the backup first with a manifest digest saved outside the snapshot.
    /// This copies credentials into the new directory as a regular restore does.
    /// It does not start an engine or remove either directory. If verification
    /// fails, inspect the new directory before disposing of it.
    ///
    /// # Errors
    ///
    /// Returns `LocalIo` for filesystem failures or `Timeout` if the snapshot worker exceeds its
    /// deadline. Ownership and integrity checks must succeed.
    pub async fn verify_recovery(
        &self,
        destination: crate::LocalAbsolutePath,
        timeout: crate::NonZeroTimeout,
    ) -> Result<StateCopyRecoveryWitness> {
        let timeout = timeout.as_duration();
        let destination = destination.into_path_buf();
        let snapshot = self.directory.clone();
        let expected = self.info.manifest_sha256;
        const ENTRY: crate::ErrorLocation =
            crate::ErrorLocation::new("StateBackup::verify_recovery", None);
        worker(&ENTRY, timeout, move |control| {
            let _source_lease = borrow_snapshot(&snapshot)?;
            let (snapshot, manifest, digest) = read_manifest(&snapshot, Some(expected))?;
            let restored = super::restore_manifest(&snapshot, &manifest, &destination, control)?;
            let destination_lease =
                native::open_existing_private_writable(&restored.join(state::LEASE))
                    .map_err(|error| io_error("open the restored state for verification", error))?;
            let _destination_lease =
                fs_safe::LockedFile::exclusive(destination_lease).map_err(|error| {
                    io_error("lock the restored state for verification", error.into())
                })?;
            let (file_count, logical_bytes) = verify_tree(&restored, &manifest, control)?;
            if super::identity(&restored)? != manifest.device {
                return Err(rejected("the independently read restored identity differs"));
            }
            Ok(StateCopyRecoveryWitness {
                snapshot,
                restored,
                manifest_sha256: digest,
                device: manifest.device,
                file_count,
                logical_bytes,
            })
        })
        .await
    }
}

fn verify_tree(root: &Path, manifest: &super::Manifest, control: &Control) -> Result<(u64, u64)> {
    let mut files = 0;
    let mut bytes = 0;
    let mut buffer = [0; 64 * 1024];
    for entry in &manifest.entries {
        control.check()?;
        let path = super::source_path(root, &entry.path)?;
        if entry.directory {
            native::retain_private_directory(&path)
                .map_err(|error| io_error("open the verified state directory", error))?;
            continue;
        }
        let mut file = native::open_snapshot_input(&path)
            .map_err(|error| io_error("open the verified state file", error))?;
        let before = native::observed_file_stamp(&file)
            .map_err(|error| io_error("inspect the verified state file", error))?;
        if before.bytes != entry.bytes || before.links != 1 {
            return Err(rejected("the verified state file length or links differ"));
        }
        let mut left = entry.bytes;
        let mut hash = Sha256::new();
        while left != 0 {
            control.check()?;
            let length = left.min(buffer.len() as u64) as usize;
            file.read_exact(&mut buffer[..length])
                .map_err(|error| io_error("read the verified state file", error))?;
            hash.update(&buffer[..length]);
            left -= length as u64;
        }
        let after = native::observed_file_stamp(&file)
            .map_err(|error| io_error("recheck the verified state file", error))?;
        if after != before || <[u8; 32]>::from(hash.finalize()) != entry.sha256 {
            return Err(rejected(
                "the verified state file no longer matches its manifest",
            ));
        }
        files += 1;
        bytes += entry.bytes;
    }
    Ok((files, bytes))
}

/// A bounded read-only inventory. A report can contain protected or unreadable entries.
#[derive(Debug)]
#[non_exhaustive]
pub struct StateCopyInventory {
    /// Direct child directories (or links at those locations), in native name order.
    pub entries: Vec<StateCopyEntry>,
    /// Whether the inventory examined every child without reaching the caller's entry limit.
    pub fully_listed: bool,
}

/// Inspect the contents of an absolute, private directory selected by the caller.
///
/// Only direct children are treated as possible copies. Per-copy byte counts stop
/// at the SDK snapshot entry/depth bounds. Links, unknown formats, and interrupted
/// reads stay unverified. This does not create directories or update copy metadata.
///
/// # Errors
///
/// Returns `LocalIo` for filesystem failures or `Timeout` if the snapshot worker exceeds its
/// deadline. Ownership and integrity checks must succeed.
pub async fn inspect_state_copies(
    parent: crate::LocalAbsolutePath,
    max_children: crate::managed::InventoryLimit,
    timeout: crate::NonZeroTimeout,
) -> Result<StateCopyInventory> {
    let timeout = timeout.as_duration();
    let parent = parent.into_path_buf();
    let max_children = max_children.get();
    const ENTRY: crate::ErrorLocation = crate::ErrorLocation::new("inspect_state_copies", None);
    worker(&ENTRY, timeout, move |control| {
        inventory(&parent, max_children, control)
    })
    .await
}

fn inventory(parent: &Path, max_children: usize, control: &Control) -> Result<StateCopyInventory> {
    let parent = super::private_root(parent)?;
    let mut children =
        fs::read_dir(parent).map_err(|error| io_error("list state copies", error))?;
    let mut entries = Vec::new();
    for entry in children.by_ref().take(max_children) {
        control.check()?;
        let path = entry
            .map_err(|error| io_error("read a state-copy entry", error))?
            .path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.is_dir() || linked(&metadata) {
            entries.push(observe_entry(path, control));
        }
    }
    let fully_listed = children.next().is_none();
    entries.sort_unstable_by(|left, right| left.directory.cmp(&right.directory));
    Ok(StateCopyInventory {
        entries,
        fully_listed,
    })
}

fn observe_entry(directory: PathBuf, control: &Control) -> StateCopyEntry {
    let mut entry = StateCopyEntry {
        directory,
        kind: StateCopyKind::Unverified,
        logical_bytes: None,
        manifest_sha256: None,
    };
    let Ok(_directory) = native::retain_private_directory(&entry.directory) else {
        return entry;
    };
    if require_unreserved(&entry.directory).is_err() {
        entry.logical_bytes = tree_bytes(&entry.directory, control).ok();
        return entry;
    }
    let lease = match open_registration(&entry.directory) {
        Ok(lease) => lease,
        Err(_) => return entry,
    };
    let lease = match lease.map(fs_safe::LockedFile::exclusive).transpose() {
        Ok(lease) => lease,
        Err(error) => {
            if matches!(error, std::fs::TryLockError::WouldBlock) {
                entry.kind = StateCopyKind::Active;
            }
            return entry;
        }
    };
    let role = lease
        .as_ref()
        .and_then(|file| read_role(file).ok().flatten());
    entry.logical_bytes = tree_bytes(&entry.directory, control).ok();
    if entry.logical_bytes.is_none() || require_unreserved(&entry.directory).is_err() {
        return entry;
    }
    let partial_snapshot = private_tag(
        &entry.directory.join(INCOMPLETE),
        b"incomplete private snapshot\n",
    );
    let partial_restore = private_tag(
        &entry.directory.join(state::RESTORE_INCOMPLETE),
        b"incomplete private restore\n",
    );
    if partial_snapshot && !partial_restore && role != Some(CopyRole::Restore) {
        entry.kind = StateCopyKind::IncompleteSnapshot;
    } else if partial_restore && !partial_snapshot && role != Some(CopyRole::Snapshot) {
        entry.kind = StateCopyKind::IncompleteRestore;
    } else if role == Some(CopyRole::Restore)
        && private_tag(&entry.directory.join(state::MARKER), state::FORMAT)
    {
        entry.kind = StateCopyKind::RestoredState;
    } else if !partial_snapshot && !partial_restore && role != Some(CopyRole::Restore) {
        if let Ok((_, _, digest)) = read_manifest(&entry.directory, None) {
            entry.kind = StateCopyKind::Snapshot;
            entry.manifest_sha256 = Some(digest);
        }
    }
    entry
}

fn open_registration(directory: &Path) -> io::Result<Option<File>> {
    for name in [COPY_OWNER, state::LEASE] {
        match native::open_existing_private_writable(&directory.join(name)) {
            Ok(file) => return Ok(Some(file)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

fn private_tag(path: &Path, expected: &[u8]) -> bool {
    let mut body = Vec::new();
    native::open_private(path, true).is_ok_and(|file| {
        file.take(expected.len() as u64 + 1)
            .read_to_end(&mut body)
            .is_ok()
            && body == expected
    })
}

fn tree_bytes(root: &Path, control: &Control) -> Result<u64> {
    fn visit(path: &Path, depth: usize, remaining: &mut usize, control: &Control) -> Result<u64> {
        control.check()?;
        if depth > 64 || *remaining == 0 {
            return Err(rejected(
                "the state-copy inventory reached its entry or depth bound",
            ));
        }
        *remaining -= 1;
        let metadata = fs::symlink_metadata(path).map_err(|e| io_error("inspect state copy", e))?;
        if linked(&metadata) {
            return Err(rejected("the state copy contains a link"));
        }
        if metadata.is_file() {
            return Ok(metadata.len());
        }
        if !metadata.is_dir() {
            return Err(rejected("the state copy contains a special entry"));
        }
        let mut bytes = 0u64;
        for entry in fs::read_dir(path).map_err(|e| io_error("list state-copy contents", e))? {
            let child = entry
                .map_err(|e| io_error("read state-copy contents", e))?
                .path();
            bytes = bytes
                .checked_add(visit(&child, depth + 1, remaining, control)?)
                .ok_or_else(|| rejected("the state-copy byte count overflowed"))?;
        }
        Ok(bytes)
    }
    let mut remaining = super::MAX_ENTRIES;
    visit(root, 0, &mut remaining, control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn active_private_copy_never_qualifies_for_cleanup() -> Result<()> {
        let temporary = tempfile::tempdir().unwrap();
        let repository = temporary.path().join("repository");
        native::create_directory(&repository).unwrap();
        let incomplete = repository.join("incomplete");
        native::create_directory(&incomplete).unwrap();
        let active = register(&incomplete, CopyRole::Snapshot)?;
        super::super::write_private(
            &incomplete.join(INCOMPLETE),
            b"incomplete private snapshot\n",
        )?;
        let observed = inspect_state_copies(
            crate::LocalAbsolutePath::parse(&repository)?,
            crate::managed::InventoryLimit::new(16)?,
            crate::NonZeroTimeout::from_secs(5)?,
        )
        .await?;
        assert_eq!(observed.entries[0].kind, StateCopyKind::Active);
        let policy = StateCopyPolicy::new()
            .max_copies(0)
            .include_incomplete(true);
        let before = preview_state_copy_cleanup(
            crate::LocalAbsolutePath::parse(&repository)?,
            policy.clone(),
            None,
            crate::managed::InventoryLimit::new(16)?,
            crate::NonZeroTimeout::from_secs(5)?,
        )
        .await?;
        assert_eq!(before.removals().len(), 0);
        assert!(!before.limits_satisfied);
        drop(active);
        let ready = preview_state_copy_cleanup(
            crate::LocalAbsolutePath::parse(&repository)?,
            policy,
            None,
            crate::managed::InventoryLimit::new(16)?,
            crate::NonZeroTimeout::from_secs(5)?,
        )
        .await?;
        assert_eq!(ready.removals().len(), 1);
        let done = apply_state_copy_cleanup(ready, crate::NonZeroTimeout::from_secs(5)?).await?;
        assert!(done.error.is_none(), "{:?}", done.error);
        assert_eq!((done.removed, done.preserved), (1, 0));
        assert!(!incomplete.exists());
        Ok(())
    }

    #[test]
    fn cleanup_reservation_blocks_new_snapshot_borrows() -> Result<()> {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("copy");
        native::create_directory(&directory).unwrap();
        drop(register(&directory, CopyRole::Snapshot)?);
        assert!(borrow_snapshot(&directory)?.is_some());
        let marker = directory.join(COPY_CLEANUP);
        super::super::write_private(&marker, b"test reservation\n")?;
        assert!(borrow_snapshot(&directory).is_err());
        fs::remove_file(directory.join(COPY_OWNER)).unwrap();
        assert!(borrow_snapshot(&directory).is_err());
        Ok(())
    }
}
