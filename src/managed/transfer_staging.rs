//! Private local staging for a single authenticated file download.

use std::{
    ffi::{OsStr, OsString},
    fmt,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use crate::file_transfers::{StagingAutoCleanup, StagingQuota};
use crate::internal::{
    fs_safe,
    limits::{DEFAULT_INVENTORY_LIMIT, MAX_INVENTORY_LIMIT, MAX_READ_DIR_HARD_CAP},
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime};

use super::native;
use crate::{DownloadStagingToken, Error, Result};

// Direct output works without the optional archive download feature.
pub(crate) struct DirectOutput {
    parent: native::Directory,
    directory: File,
    path: PathBuf,
    file: File,
    stamp: native::FileStamp,
    cleanup: bool,
}

impl DirectOutput {
    pub(crate) fn create(path: PathBuf) -> io::Result<Self> {
        let root = path
            .parent()
            .ok_or_else(|| io::Error::other("missing output parent"))?;
        let parent = native::Directory::walk(root)?;
        let directory = native::download_parent(root)?;
        if native::observed_file_stamp(&directory)?.identity != parent.identity()? {
            return Err(io::Error::other("resource parent changed"));
        }
        let file = native::create_direct_output(&directory, &path)?;
        let stamp = native::observed_file_stamp(&file)?;
        let output = Self {
            parent,
            directory,
            path,
            file,
            stamp,
            cleanup: true,
        };
        output.verify()?;
        Ok(output)
    }

    fn verify(&self) -> io::Result<()> {
        self.parent.verify_identity()?;
        if self.stamp.links != 1 || native::observed_file_stamp(&self.file)? != self.stamp {
            return Err(io::Error::other("resource output changed"));
        }
        #[cfg(unix)]
        {
            let name = self
                .path
                .file_name()
                .ok_or_else(|| io::Error::other("missing output name"))?;
            let current = self.parent.open_regular_in(Path::new(name))?;
            if native::observed_file_stamp(&current)? != self.stamp {
                return Err(io::Error::other("resource output was replaced"));
            }
        }
        Ok(())
    }

    pub(crate) fn write(&mut self, mut block: &[u8]) -> io::Result<()> {
        while !block.is_empty() {
            self.verify()?;
            let written = self.file.write(block)?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            let expected = self
                .stamp
                .bytes
                .checked_add(written as u64)
                .ok_or_else(|| io::Error::other("resource length overflow"))?;
            let stamp = native::observed_file_stamp(&self.file)?;
            if stamp.bytes != expected || stamp.identity != self.stamp.identity || stamp.links != 1
            {
                return Err(io::Error::other("resource output changed during a write"));
            }
            self.stamp = stamp;
            block = &block[written..];
        }
        Ok(())
    }

    pub(crate) fn flush(mut self) -> io::Result<Self> {
        self.file.flush()?;
        self.verify()?;
        Ok(self)
    }

    pub(crate) fn finish(mut self) {
        self.cleanup = false;
    }

    pub(crate) fn discard(&mut self) -> io::Result<()> {
        self.cleanup = false;
        self.verify()?;
        #[cfg(unix)]
        native::private_directory(
            self.path
                .parent()
                .ok_or_else(|| io::Error::other("missing parent"))?,
            &self.directory.metadata()?,
        )?;
        native::remove_download_entry(&self.directory, &self.path, &self.file)
    }
}

impl Drop for DirectOutput {
    fn drop(&mut self) {
        // Only cancellation loses the result channel. No accepted write can
        // outlive this owner, even when a blocking task has been detached.
        if self.cleanup {
            let _ = self.discard();
        }
    }
}

impl DownloadStagingToken {
    // The persistent directory key must be independent of display formatting.
    pub(crate) fn to_hex(self) -> String {
        crate::internal::hex_digest::encode_lower(self.as_bytes())
    }
}

#[test]
fn staging_key_is_fixed_width_lowercase_hex() {
    let token = DownloadStagingToken::from_bytes([
        0x0a, 0xbc, 0xde, 0xff, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
    ]);
    assert_eq!(token.to_hex(), "0abcdeff000102030405060708090a0b");
    let id = token
        .to_hex()
        .parse::<DownloadStagingId>()
        .expect("canonical staging token");
    assert_eq!(id.as_str(), token.to_hex());
    assert!("A".repeat(32).parse::<DownloadStagingId>().is_err());
}

const QUOTA_LOCK: &str = ".verysync-staging-quota.lock";
const PREFIX: &str = ".verysync-download-";
const PART: &str = "download.part";
const FILE_ANCHOR: &str = "payload.anchor";
const REGISTRATION: &str = "registration";
const MAX_REGISTRATION: u64 = 16 * 1024;
const WRITING: u8 = b'W';
const PUBLISHING: u8 = b'P';
const HANDED_OFF: u8 = b'H';

/// Opaque identifier for one verified download, usable after process restart.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct DownloadStagingId(String);
crate::internal::redact::private_debug!(DownloadStagingId);

impl std::str::FromStr for DownloadStagingId {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("DownloadStagingId::from_str", Validate, Some("value")),
            )
        })
    }
}

impl DownloadStagingId {
    /// Parse the identifier returned by the staging inventory.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` unless the ID consists of 32 lowercase hexadecimal digits.
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::InvalidInput {
                reason: "invalid download staging identifier",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "DownloadStagingId::parse",
                    Validate,
                    Some("value")
                ),
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// Return the portable identifier, without any local paths or remote data.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn directory(&self, parent: &Path) -> PathBuf {
        parent.join(format!("{PREFIX}{}", self.as_str()))
    }
}

/// Admission state of a private verified-download staging directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DownloadStagingState {
    /// A live download or cleanup is holding the registration lock.
    Active,
    /// The SDK reserved the partial data for a returned or in-flight report.
    RetainedByCaller,
    /// The registered download ended without returning this staging to its caller.
    Abandoned,
    /// The registration, file identity, or current access could not be established.
    Unverified,
    /// An idle resumable download has a valid registration and private entries.
    Checkpointed,
}

/// One read-only inventory result from a caller-controlled destination directory.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DownloadStagingEntry {
    /// Opaque identifier suitable for a subsequent explicit recovery request.
    pub id: DownloadStagingId,
    /// Current staging state, which is checked again before reclamation.
    pub state: DownloadStagingState,
    /// Logical payload bytes when the staging identity could be confirmed.
    pub bytes: Option<u64>,
}

/// Result of asking to reclaim one abandoned registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DownloadStagingReclaim {
    /// The private staging was removed. This does not remove a published file.
    Reclaimed,
    /// The staging was preserved because its admission checks did not pass.
    Preserved(DownloadStagingState),
    /// The operation identifier has no staging left in this destination directory.
    Missing,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    version: u8,
    id: String,
    parent: native::FileIdentity,
    directory: native::FileIdentity,
    payload: native::FileIdentity,
    output_name: Vec<u8>,
}

pub(crate) struct DownloadStaging {
    pub(crate) path: PathBuf,
    directory: PathBuf,
    directory_handle: File,
    lease: Arc<fs_safe::LockedFile>,
    handed_off: std::sync::Mutex<bool>,
    registration: Registration,
    token: DownloadStagingToken,
}

pub(crate) struct StagedFileStamp(native::FileStamp);

pub(crate) struct StagingSetupFailure {
    pub(crate) error: Error,
    pub(crate) staging_id: Option<DownloadStagingToken>,
    pub(crate) rollback_complete: bool,
}

impl From<Error> for StagingSetupFailure {
    fn from(error: Error) -> Self {
        Self {
            error,
            staging_id: None,
            rollback_complete: false,
        }
    }
}

struct UnsealedStaging {
    directory: File,
    marker: Option<native::FileIdentity>,
    payload: Option<native::FileIdentity>,
    pending: Option<native::FileIdentity>,
    anchor: bool,
}

impl UnsealedStaging {
    fn discard(self, path: &Path) -> io::Result<()> {
        let reopened = check_staging_directory(path, &self.directory)?;
        let links = if self.anchor { 2 } else { 1 };
        let expected = [
            (REGISTRATION, self.marker, 1),
            (checkpoint::PENDING, self.pending, 1),
            (PART, self.payload, links),
            (FILE_ANCHOR, self.payload.filter(|_| self.anchor), links),
        ];
        let mut registration = None;
        let mut owned = Vec::new();
        for (name, identity, links) in expected {
            if let Some(identity) = identity {
                let leaf = path.join(name);
                let file = native::open_download_removal(&leaf)?;
                let seen = if name == REGISTRATION {
                    let lock = fs_safe::LockedFile::exclusive(file)?;
                    let seen = native::observed_file_stamp(&lock)?;
                    registration = Some((leaf, lock));
                    seen
                } else {
                    let seen = native::observed_file_stamp(&file)?;
                    owned.push((leaf, file));
                    seen
                };
                if seen.identity != identity || seen.links != links {
                    return Err(io::Error::other("the unsealed download entry changed"));
                }
            }
        }
        // Establish ownership of every current leaf before removing any. No
        // recursive removal is needed and there has been no body request.
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if !owned.iter().any(|(leaf, _)| *leaf == entry.path())
                && registration
                    .as_ref()
                    .is_none_or(|(leaf, _)| *leaf != entry.path())
            {
                return Err(io::Error::other(
                    "the unsealed download has an unknown entry",
                ));
            }
        }
        // The registration lock is acquired first and dropped last.
        for (leaf, file) in owned.into_iter().rev() {
            native::remove_download_entry(&self.directory, &leaf, &file)?;
        }
        if let Some((leaf, lease)) = registration {
            native::remove_download_entry(&self.directory, &leaf, &lease)?;
        }
        drop(check_staging_directory(path, &self.directory)?);
        drop(reopened);
        drop(self.directory);
        fs::remove_dir(path)
    }
}

fn check_staging_directory(path: &Path, expected: &File) -> io::Result<File> {
    let reopened = native::retain_private_directory(path)?;
    if native::observed_file_stamp(&reopened)?.identity
        != native::observed_file_stamp(expected)?.identity
    {
        return Err(io::Error::other(
            "download staging directory changed before removal",
        ));
    }
    Ok(reopened)
}

impl DownloadStaging {
    #[cfg(test)]
    pub(crate) fn allocate(
        destination: &Path,
    ) -> std::result::Result<(Self, File), StagingSetupFailure> {
        Self::allocate_with(
            destination,
            0,
            StagingQuota::default(),
            StagingAutoCleanup::Disabled,
        )
    }
    pub(crate) fn allocate_with(
        destination: &Path,
        total: u64,
        quota: StagingQuota,
        cleanup: StagingAutoCleanup,
    ) -> std::result::Result<(Self, File), StagingSetupFailure> {
        let parent = destination.parent().ok_or(Error::InvalidInput {
            reason: "the download destination must name a file within an existing directory",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("FilesClient::download_file_and_verify", Validate),
        })?;
        let output = destination.file_name().ok_or(Error::InvalidInput {
            reason: "the download destination must have a filename",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("FilesClient::download_file_and_verify", Validate),
        })?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|source| Error::RuntimeUnavailable {
            kind: crate::RuntimeUnavailableKind::Entropy,
            source: Some(crate::OpaqueError::new(
                source,
                crate::ErrorCategory::LocalSystem,
            )),
            context: crate::error::context!("FilesClient::download_file_and_verify", Dispatch),
        })?;
        let token = DownloadStagingToken::from_bytes(id);
        let id = DownloadStagingId(token.to_hex());
        let directory = id.directory(parent);
        let _lock = admit_staging(destination, total, false, quota, cleanup).map_err(|error| {
            StagingSetupFailure {
                error,
                staging_id: Some(token),
                rollback_complete: false,
            }
        })?;
        native::create_directory(&directory).map_err(|source| StagingSetupFailure {
            error: local("create the private download directory", source),
            staging_id: Some(token),
            rollback_complete: false,
        })?;
        // A failed registration precedes the body request.
        Self::register(directory, id, token, output)
    }

    fn register(
        directory: PathBuf,
        id: DownloadStagingId,
        token: DownloadStagingToken,
        output: &OsStr,
    ) -> std::result::Result<(Self, File), StagingSetupFailure> {
        const REGISTER: &str = "register the private download before receiving data";
        let mut owned = UnsealedStaging {
            directory: native::retain_private_directory(&directory).map_err(|source| {
                StagingSetupFailure {
                    error: local(REGISTER, source),
                    staging_id: Some(token),
                    rollback_complete: false,
                }
            })?,
            marker: None,
            payload: None,
            pending: None,
            anchor: false,
        };
        let (lease, file, registration) = match Self::seal(&directory, id, output, &mut owned) {
            Ok(sealed) => sealed,
            Err(error) => {
                // A new attempt is safe only after verifying and removing
                // the entries created by this attempt.
                let rollback_complete = owned.discard(&directory).is_ok();
                return Err(StagingSetupFailure {
                    error: local(REGISTER, error),
                    staging_id: Some(token),
                    rollback_complete,
                });
            }
        };
        Ok((
            Self {
                path: directory.join(PART),
                directory,
                directory_handle: owned.directory,
                lease: Arc::new(lease),
                handed_off: std::sync::Mutex::new(false),
                registration,
                token,
            },
            file,
        ))
    }

    pub(crate) fn token(&self) -> DownloadStagingToken {
        self.token
    }

    fn seal(
        directory: &Path,
        id: DownloadStagingId,
        output: &OsStr,
        owned: &mut UnsealedStaging,
    ) -> io::Result<(fs_safe::LockedFile, File, Registration)> {
        let parent = directory
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?;
        #[cfg(unix)]
        let parent_handle = File::open(parent)?;
        #[cfg(windows)]
        let parent_handle = native::open_observed_resource(&dunce::canonicalize(parent)?, true)?;
        let path = directory.join(PART);
        let lease = native::create_private(&directory.join(REGISTRATION))?;
        owned.marker = Some(native::observed_file_stamp(&lease)?.identity);
        let lease = fs_safe::LockedFile::exclusive(lease)?;
        let file = native::create_private(&path)?;
        let payload = native::observed_file_stamp(&file)?.identity;
        owned.payload = Some(payload);
        // The second link keeps the identity allocated across restarts, even if
        // the normal partial-file name is removed and replaced.
        fs::hard_link(&path, directory.join(FILE_ANCHOR))?;
        owned.anchor = true;
        let registration = Registration {
            version: 1,
            id: id.0,
            parent: native::observed_file_stamp(&parent_handle)?.identity,
            directory: native::observed_file_stamp(&owned.directory)?.identity,
            payload,
            output_name: encode_filename(output),
        };
        file.sync_all()?;
        (&*lease).write_all(&[WRITING])?;
        serde_json::to_writer(&*lease, &registration)?;
        lease.sync_all()?;
        #[cfg(unix)]
        {
            owned.directory.sync_all()?;
            parent_handle.sync_all()?;
        }
        Ok((lease, file, registration))
    }

    pub(crate) fn write_lease(&self) -> Arc<fs_safe::LockedFile> {
        self.lease.clone()
    }

    pub(crate) fn handoff(&self) -> Result<()> {
        self.mark(HANDED_OFF)
    }

    fn mark(&self, phase: u8) -> Result<()> {
        // A queued publication can wake after the async waiter hands the
        // staging back to its caller. Never overwrite that terminal handoff.
        let mut handed_off = self
            .handed_off
            .lock()
            .map_err(|_| staging_rejected("download lifecycle lock is unavailable"))?;
        if *handed_off {
            return Err(staging_rejected(
                "the download staging was handed to the caller",
            ));
        }
        let mut lease: &File = &self.lease;
        lease
            .rewind()
            .and_then(|()| lease.write_all(&[phase]))
            .and_then(|()| lease.sync_all())
            .map_err(|source| local("save the private download lifecycle", source))?;
        *handed_off = phase == HANDED_OFF;
        Ok(())
    }

    pub(crate) fn file_stamp(&self, file: &File, bytes: u64) -> Result<StagedFileStamp> {
        let stamp = native::observed_file_stamp(file)
            .map_err(|source| local("inspect the staged download handle", source))?;
        if stamp.bytes != bytes || stamp.links != 2 || stamp.identity != self.registration.payload {
            return Err(Error::PreconditionFailed {
                reason: "the private download file changed before verification",
                condition: crate::Precondition::TransferContract,
                context: crate::error::context!("FilesClient::download_file_and_verify", Preflight),
            });
        }
        Ok(StagedFileStamp(stamp))
    }

    pub(crate) fn verify_file_handle(&self, file: &File, expected: &StagedFileStamp) -> Result<()> {
        let opened = native::open_private(&self.path, true)
            .map_err(|source| local("reopen the private staged download", source))?;
        let original = native::observed_file_stamp(file)
            .map_err(|source| local("inspect the staged download handle", source))?;
        let current = native::observed_file_stamp(&opened)
            .map_err(|source| local("inspect the staged download path", source))?;
        if original != current || current != expected.0 {
            return Err(Error::PreconditionFailed {
                reason: "the private download file changed before publication",
                condition: crate::Precondition::TransferContract,
                context: crate::error::context!("FilesClient::download_file_and_verify", Preflight),
            });
        }
        Ok(())
    }

    pub(crate) fn prepare_to_publish(&self) -> Result<()> {
        self.mark(PUBLISHING)
    }

    pub(crate) fn publish(&self, destination: &Path) -> Result<()> {
        fs::hard_link(&self.path, destination).map_err(|source| {
            local(
                "publish the verified download without replacing a file",
                source,
            )
        })
    }

    pub(crate) fn remove_file(&self) -> Result<()> {
        fs::remove_file(&self.path)
            .map_err(|source| local("remove private download staging", source))
    }

    pub(crate) fn remove_directory(self) -> Result<()> {
        let remove = || -> io::Result<()> {
            fs::remove_file(self.directory.join(FILE_ANCHOR))?;
            drop(self.lease);
            fs::remove_file(self.directory.join(REGISTRATION))?;
            drop(self.directory_handle);
            fs::remove_dir(self.directory)
        };
        remove().map_err(|source| local("remove the private download directory", source))
    }
}

/// Maximum number of entries inspected in a bounded inventory.
#[derive(Clone, Copy, Debug)]
pub struct InventoryLimit(usize);
impl Default for InventoryLimit {
    fn default() -> Self {
        Self(DEFAULT_INVENTORY_LIMIT)
    }
}
impl InventoryLimit {
    /// Accept 1 through 1024 entries.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the requested count is outside 1 through 1,024.
    pub fn new(limit: usize) -> Result<Self> {
        if !(1..=MAX_INVENTORY_LIMIT).contains(&limit) {
            return Err(Error::InvalidInput {
                reason: "inventory limit must be between 1 and 1024",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!("InventoryLimit::new", Validate, Some("limit")),
            });
        }
        Ok(Self(limit))
    }
    /// Return the entry ceiling.
    pub fn get(self) -> usize {
        self.0
    }
}

/// Limits for inspecting private download staging entries.
#[derive(Clone, Copy, Default, Debug)]
pub struct DownloadStagingInspectOptions {
    limit: InventoryLimit,
}
impl DownloadStagingInspectOptions {
    /// Select the staging inventory ceiling.
    pub fn new(limit: InventoryLimit) -> Self {
        Self { limit }
    }
}

/// Inventory and minimum-age constraints for staging cleanup.
#[derive(Clone, Copy, Debug)]
pub struct DownloadStagingCleanupOptions {
    limit: InventoryLimit,
    min_age: Duration,
}
impl Default for DownloadStagingCleanupOptions {
    fn default() -> Self {
        Self {
            limit: InventoryLimit::default(),
            min_age: Duration::from_secs(60),
        }
    }
}
impl DownloadStagingCleanupOptions {
    /// Select the inventory ceiling and minimum age for reclamation.
    pub fn new(limit: InventoryLimit, min_age: Duration) -> Self {
        Self { limit, min_age }
    }
}

/// Bounded observations of staging below one trusted parent.
#[derive(Debug)]
#[non_exhaustive]
pub struct StagingInventory {
    /// Observed registrations and legacy entries.
    pub entries: Vec<DownloadStagingEntry>,
    /// Whether every index was examined.
    pub indexes_complete: bool,
    reserved: Option<u64>,
    limit: InventoryLimit,
}

fn staging_rejected(reason: &'static str) -> Error {
    Error::PreconditionFailed {
        reason,
        condition: crate::Precondition::TransferContract,
        context: crate::error::context!("FilesClient::download_file_and_verify", Preflight),
    }
}

fn reservation(total: u64, resumable: bool) -> Option<u64> {
    let wal = if resumable {
        total.min(checkpoint::BATCH_SIZE as u64)
    } else {
        0
    };
    total.checked_add(MAX_REGISTRATION)?.checked_add(wal)
}

const STAGING_TIMEOUT: Duration = Duration::from_secs(30);

struct StagingBudget {
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
}

// Scope the budget to the synchronous worker. Shared checkpoint helpers also
// serve live transfers, which have their own caller-controlled deadline.
tokio::task_local! {
    static STAGING_BUDGET: StagingBudget;
}

struct CancelStaging(Arc<AtomicBool>);
impl Drop for CancelStaging {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl StagingBudget {
    fn new(duration: Duration) -> Self {
        Self {
            deadline: Instant::now() + duration,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    fn run<T>(self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        STAGING_BUDGET.sync_scope(self, || {
            check_staging()?;
            let result = work();
            // Translate an interrupted native check even if admission would
            // normally classify a non-OS error as an unverified registration.
            check_staging()?;
            result
        })
    }
}

fn staging_expired() -> bool {
    STAGING_BUDGET
        .try_with(|budget| {
            budget.cancelled.load(Ordering::Acquire) || Instant::now() >= budget.deadline
        })
        .unwrap_or(false)
}

fn check_staging() -> Result<()> {
    if staging_expired() {
        return Err(Error::Timeout {
            operation: "manage private download staging",
            source: None,
            context: crate::error::context!("inspect_download_staging", Persist),
        });
    }
    Ok(())
}

pub(super) fn check_staging_io() -> io::Result<()> {
    if staging_expired() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn inspect(parent: &Path, options: DownloadStagingInspectOptions) -> Result<StagingInventory> {
    check_staging()?;
    let _parent = open_parent(parent)?;
    let entries = fs::read_dir(parent).map_err(|e| local("list private download staging", e))?;
    let mut inventory = StagingInventory {
        entries: Vec::new(),
        indexes_complete: true,
        reserved: Some(0),
        limit: options.limit,
    };
    for (number, entry) in entries.take(MAX_READ_DIR_HARD_CAP).enumerate() {
        check_staging()?;
        if number + 1 == MAX_READ_DIR_HARD_CAP {
            inventory.indexes_complete = false;
        }
        let entry = entry.map_err(|e| local("read the private staging list", e))?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|name| name.strip_prefix(PREFIX)) else {
            continue;
        };
        let Ok(id) = DownloadStagingId::parse(id) else {
            continue;
        };
        if inventory.entries.len() == options.limit.get() {
            inventory.indexes_complete = false;
            break;
        }
        let (state, bytes, charge) = match admission(parent, &entry.path(), false)? {
            Admission::Ready(owned) => (
                DownloadStagingState::Abandoned,
                Some(owned.bytes),
                reservation(owned.bytes, false),
            ),
            Admission::Checkpoint(bytes, total) => (
                DownloadStagingState::Checkpointed,
                bytes,
                reservation(total, true),
            ),
            Admission::Preserve(state, bytes) => (state, bytes, None),
            Admission::Missing => continue,
        };
        inventory.reserved = inventory
            .reserved
            .zip(charge)
            .and_then(|(sum, n)| sum.checked_add(n));
        inventory
            .entries
            .push(DownloadStagingEntry { id, state, bytes });
    }
    inventory
        .entries
        .sort_unstable_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    Ok(inventory)
}

fn require_complete(inventory: &StagingInventory) -> Result<()> {
    if !inventory.indexes_complete {
        return Err(Error::LimitExceeded {
            resource: crate::LimitResource::InventoryEntries,
            limit: inventory.limit.get(),
            context: crate::error::context!("inspect_download_staging", Preflight),
        });
    }
    Ok(())
}

fn reclaim_abandoned(parent: &Path, options: DownloadStagingCleanupOptions) -> Result<usize> {
    let inventory = inspect(parent, DownloadStagingInspectOptions::new(options.limit))?;
    require_complete(&inventory)?;
    let mut removed = 0;
    for entry in inventory.entries {
        check_staging()?;
        if removed == 8 {
            break;
        }
        if entry.state != DownloadStagingState::Abandoned {
            continue;
        }
        let path = entry.id.directory(parent);
        // Recheck phase, identity, links and age while holding the removal lease.
        if let Admission::Ready(owned) = checked_admission(parent, &path, true)
            .map_err(|e| local("verify abandoned staging", e))?
        {
            if !owned.writing {
                continue;
            }
            let mut newest = owned
                .lease
                .metadata()
                .and_then(|m| m.modified())
                .map_err(|e| local("inspect staging registration age", e))?;
            if let Some(part) = &owned.part {
                newest = newest.max(
                    part.metadata()
                        .and_then(|m| m.modified())
                        .map_err(|e| local("inspect staging payload age", e))?,
                );
            }
            if SystemTime::now()
                .duration_since(newest)
                .is_ok_and(|age| age >= options.min_age)
            {
                owned
                    .remove(&path)
                    .map_err(|e| local("remove abandoned staging", e))?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

pub(crate) fn admit_staging(
    destination: &Path,
    total: u64,
    resumable: bool,
    quota: StagingQuota,
    cleanup: StagingAutoCleanup,
) -> Result<Option<fs_safe::LockedFile>> {
    let parent = destination
        .parent()
        .ok_or_else(|| staging_rejected("missing download parent"))?;
    let lock = if quota.enabled() {
        if destination
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| {
                // Case-insensitive volumes can fold Unicode letters and ligatures to ASCII.
                #[cfg(windows)]
                let name = name.trim_end_matches([' ', '.']);
                name.chars()
                    .flat_map(char::to_uppercase)
                    .flat_map(char::to_lowercase)
                    .eq(QUOTA_LOCK.chars())
            })
        {
            return Err(staging_rejected(
                "the download destination is reserved for the staging quota lock",
            ));
        }
        let path = parent.join(QUOTA_LOCK);
        let file = match native::open_existing_private_writable(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Creating the lock is itself a write. Only the later locked scan can authorize admission.
                require_complete(&inspect(parent, DownloadStagingInspectOptions::default())?)?;
                native::open_private(&path, false)
                    .map_err(|e| local("create staging quota lock", e))?
            }
            Err(e) => return Err(local("open staging quota lock", e)),
        };
        if native::observed_file_stamp(&file)
            .map_err(|e| local("check staging quota lock", e))?
            .links
            != 1
        {
            return Err(staging_rejected("staging quota lock has extra links"));
        }
        Some(
            fs_safe::LockedFile::exclusive(file)
                .map_err(|e| local("lock staging quota", e.into()))?,
        )
    } else {
        None
    };
    if let StagingAutoCleanup::Conservative { min_age } = cleanup {
        StagingBudget::new(Duration::from_secs(2)).run(|| {
            reclaim_abandoned(
                parent,
                DownloadStagingCleanupOptions::new(InventoryLimit::default(), min_age),
            )
        })?;
    }
    let inventory = inspect(parent, DownloadStagingInspectOptions::default())?;
    require_complete(&inventory)?;
    if inventory.entries.len() == DEFAULT_INVENTORY_LIMIT {
        return Err(staging_rejected(
            "download staging inventory has no room for a new entry",
        ));
    }
    let charge = if quota.max_total_bytes().is_some() {
        inventory
            .reserved
            .zip(reservation(total, resumable))
            .and_then(|(used, new)| used.checked_add(new))
            .ok_or_else(|| staging_rejected("staging commitments cannot be measured"))?
    } else {
        0
    };
    quota.check(charge, inventory.entries.len() + 1)?;
    Ok(lock)
}

async fn staging_task<T: Send + 'static>(
    entry: &'static crate::ErrorLocation,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let context = || crate::ErrorContext::new(entry, crate::ErrorStage::Persist);
    crate::error::require_runtime(context())?;
    let budget = StagingBudget::new(STAGING_TIMEOUT);
    let deadline = budget.deadline.into();
    let _cancel = CancelStaging(budget.cancelled.clone());
    let worker = tokio::task::spawn_blocking(super::blocking_work(entry, move || budget.run(work)));
    tokio::time::timeout_at(deadline, worker)
        .await
        .map_err(|_| Error::Timeout {
            operation: "manage private download staging",
            source: None,
            context: context(),
        })?
        .map_err(|source| Error::task_failed(source, context()))?
}

/// Inspect staging under an explicitly trusted destination parent.
///
/// A bounded scan can return `Ok` with `indexes_complete == false`. Check
/// this flag before concluding that an unlisted registration is absent.
///
/// # Errors
///
/// Returns `LocalIo` for filesystem failures or `TaskFailed` if the staging worker fails.
/// Returns `Timeout` when the 30-second budget including queue time expires.
pub async fn inspect_download_staging(
    parent: crate::LocalAbsolutePath,
    options: DownloadStagingInspectOptions,
) -> Result<StagingInventory> {
    let parent = parent.into_path_buf();
    staging_task(
        &const { crate::ErrorLocation::new("inspect_download_staging", None) },
        move || inspect(&parent, options),
    )
    .await
}

/// Reclaim a single abandoned registration under its exclusive lease.
///
/// # Errors
///
/// Returns `LocalIo` for filesystem failures or `TaskFailed` if the staging worker fails. The
/// operation requires verified staging ownership.
/// Returns `Timeout` when the 30-second budget including queue time expires.
pub async fn reclaim_download_staging(
    parent: crate::LocalAbsolutePath,
    id: &DownloadStagingId,
) -> Result<DownloadStagingReclaim> {
    let parent = parent.into_path_buf();
    let id = id.clone();
    staging_task(
        &const { crate::ErrorLocation::new("reclaim_download_staging", None) },
        move || reclaim_entry(&parent, &id),
    )
    .await
}

/// Discard only the checkpoint bound to this absolute output.
///
/// # Errors
///
/// Returns `DownloadCheckpointRejected` if the binding cannot be verified, `LocalIo` for
/// filesystem errors or `TaskFailed` if the worker fails.
/// Returns `Timeout` when the 30-second budget including queue time expires.
pub async fn discard_download_checkpoint(
    destination: crate::LocalAbsolutePath,
    receipt: &checkpoint::DownloadCheckpoint,
) -> Result<DownloadStagingReclaim> {
    discard_download_checkpoint_async(destination.as_path(), receipt).await
}

pub(crate) async fn discard_download_checkpoint_async(
    destination: &Path,
    receipt: &checkpoint::DownloadCheckpoint,
) -> Result<DownloadStagingReclaim> {
    let output = destination.to_owned();
    let receipt = receipt.clone();
    staging_task(
        &const { crate::ErrorLocation::new("discard_download_checkpoint", None) },
        move || checkpoint::discard_download_checkpoint(&output, &receipt),
    )
    .await
}

/// Reclaim eligible abandoned registrations after a complete bounded scan.
///
/// # Errors
///
/// Returns `LocalIo` for filesystem failures or `TaskFailed` if the staging worker fails.
/// An incomplete scan stops cleanup before removal with `LimitExceeded`
/// for `LimitResource::InventoryEntries`.
/// Returns `Timeout` when the 30-second budget including queue time expires.
pub async fn reclaim_abandoned_download_staging(
    parent: crate::LocalAbsolutePath,
    options: DownloadStagingCleanupOptions,
) -> Result<usize> {
    let parent = parent.into_path_buf();
    staging_task(
        &const { crate::ErrorLocation::new("reclaim_abandoned_download_staging", None) },
        move || reclaim_abandoned(&parent, options),
    )
    .await
}

/// Read the registered and legacy staging entries under one destination parent.
///
/// Inspect only a trusted, caller-controlled parent. The inventory observes
/// ownership through the operating system. States may change immediately
/// after the call. Unverified and caller-retained entries need manual review.
#[cfg(test)]
fn inspect_entries(destination_parent: &Path) -> Result<Vec<DownloadStagingEntry>> {
    let inventory = inspect(
        destination_parent,
        DownloadStagingInspectOptions::new(InventoryLimit::new(DEFAULT_INVENTORY_LIMIT)?),
    )?;
    require_complete(&inventory)?;
    Ok(inventory.entries)
}

/// Explicitly reclaim one abandoned verified download in a trusted destination parent.
///
/// This only changes registered staging that still belongs to the specified
/// operation, under its exclusive lock. It protects active and caller-retained
/// entries, older entries without a registration, and a published destination.
/// If another program may change this private directory, coordinate with it
/// before reclaiming. A local I/O error can interrupt reclamation. Inspect the
/// same identifier before retrying and preserve any unverified files.
fn reclaim_entry(
    destination_parent: &Path,
    id: &DownloadStagingId,
) -> Result<DownloadStagingReclaim> {
    let _parent = open_parent(destination_parent)?;
    let directory = id.directory(destination_parent);
    match admission(destination_parent, &directory, true)? {
        Admission::Missing => Ok(DownloadStagingReclaim::Missing),
        Admission::Checkpoint(..) => Ok(DownloadStagingReclaim::Preserved(
            DownloadStagingState::Checkpointed,
        )),
        Admission::Preserve(state, _) => Ok(DownloadStagingReclaim::Preserved(state)),
        Admission::Ready(owned) => {
            owned
                .remove(&directory)
                .map_err(|source| local("reclaim the abandoned download staging", source))?;
            Ok(DownloadStagingReclaim::Reclaimed)
        }
    }
}

fn open_parent(path: &Path) -> Result<File> {
    if !path.is_absolute() {
        return Err(Error::InvalidInput {
            reason: "the download staging parent must be an absolute directory",
            issue: crate::InputIssue::Format,
            context: crate::error::context!("reclaim_download_staging", Validate, Some("parent")),
        });
    }
    native::download_parent(path)
        .map_err(|source| local("open the caller's download staging parent", source))
}

enum Admission {
    Ready(OwnedStaging),
    Checkpoint(Option<u64>, u64),
    Preserve(DownloadStagingState, Option<u64>),
    Missing,
}

struct OwnedStaging {
    writing: bool,
    directory: File,
    lease: fs_safe::LockedFile,
    part: Option<File>,
    anchor: Option<File>,
    bytes: u64,
}

impl OwnedStaging {
    fn remove(self, path: &Path) -> io::Result<()> {
        if let Some(part) = self.part {
            native::remove_download_entry(&self.directory, &path.join(PART), &part)?;
        }
        if let Some(anchor) = self.anchor {
            native::remove_download_entry(&self.directory, &path.join(FILE_ANCHOR), &anchor)?;
        }
        let reopened = check_staging_directory(path, &self.directory)?;
        native::remove_download_entry(&self.directory, &path.join(REGISTRATION), &self.lease)?;
        drop(self.lease);
        drop(reopened);
        drop(self.directory);
        check_staging_io()?;
        fs::remove_dir(path)
    }
}

fn admission(parent: &Path, path: &Path, for_removal: bool) -> Result<Admission> {
    match checked_admission(parent, path, for_removal) {
        Ok(decision) => Ok(decision),
        Err(source)
            if source.raw_os_error().is_none() || source.kind() == io::ErrorKind::NotFound =>
        {
            Ok(Admission::Preserve(DownloadStagingState::Unverified, None))
        }
        Err(source) => Err(local("inspect private staging registration", source)),
    }
}

fn checked_admission(parent: &Path, path: &Path, for_removal: bool) -> io::Result<Admission> {
    let directory = match native::retain_private_directory(path) {
        Ok(directory) => directory,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(Admission::Missing),
        Err(source) => return Err(source),
    };
    let registration_path = path.join(REGISTRATION);
    let lease = if for_removal {
        match native::open_download_removal(&registration_path) {
            Ok(file) => file,
            #[cfg(windows)]
            Err(source) if native::download_registration_busy(&registration_path, &source) => {
                return Ok(Admission::Preserve(DownloadStagingState::Active, None));
            }
            Err(source) => return Err(source),
        }
    } else {
        native::open_existing_private_writable(&registration_path)?
    };
    check_staging_io()?;
    let lease = match fs_safe::LockedFile::exclusive(lease) {
        Ok(lease) => lease,
        Err(source) => {
            if matches!(source, std::fs::TryLockError::WouldBlock) {
                return Ok(Admission::Preserve(DownloadStagingState::Active, None));
            }
            return Err(source.into());
        }
    };
    let control = native::observed_file_stamp(&lease)?;
    if control.links != 1 || control.bytes > MAX_REGISTRATION {
        return Err(io::Error::other(
            "invalid download registration length or link count",
        ));
    }
    let mut read = (&*lease).take(MAX_REGISTRATION);
    let mut phase = [0];
    read.read_exact(&mut phase)?;
    if phase == [checkpoint::MAGIC] {
        return checkpoint::inventory(parent, path, directory, lease);
    }
    let registered: Registration = serde_json::from_reader(read)?;
    let id = DownloadStagingId::parse(&registered.id)
        .map_err(|_| io::Error::other("invalid registered operation identifier"))?;
    if registered.version != 1
        || id.directory(parent) != path
        || native::observed_file_stamp(&native::open_observed_resource(parent, true)?)?.identity
            != registered.parent
        || native::observed_file_stamp(&directory)?.identity != registered.directory
    {
        return Err(io::Error::other(
            "download registration does not match its directory",
        ));
    }
    if phase == [HANDED_OFF] {
        return Ok(Admission::Preserve(
            DownloadStagingState::RetainedByCaller,
            None,
        ));
    }
    if !matches!(phase[0], WRITING | PUBLISHING) {
        return Err(io::Error::other("unknown download registration phase"));
    }
    for entry in fs::read_dir(path)? {
        check_staging_io()?;
        let name = entry?.file_name();
        if name != PART && name != FILE_ANCHOR && name != REGISTRATION {
            return Err(io::Error::other(
                "download staging contains an unregistered entry",
            ));
        }
    }
    let mut published_link = false;
    if phase == [PUBLISHING] {
        let filename = decode_filename(&registered.output_name)?;
        let output = parent.join(filename);
        published_link = match native::open_observed_resource(&output, false) {
            Ok(file) => native::observed_file_stamp(&file)?.identity == registered.payload,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
    }
    let part = open_payload(&path.join(PART), for_removal)?;
    let anchor = open_payload(&path.join(FILE_ANCHOR), for_removal)?;
    let expected_links =
        u64::from(part.is_some()) + u64::from(anchor.is_some()) + u64::from(published_link);
    let mut bytes = 0;
    for file in [&part, &anchor].into_iter().flatten() {
        let stamp = native::observed_file_stamp(file)?;
        if stamp.identity != registered.payload || stamp.links != expected_links {
            return Err(io::Error::other(
                "download staging payload identity or links changed",
            ));
        }
        bytes = stamp.bytes;
    }
    if part.is_some() && anchor.is_none() {
        return Err(io::Error::other("download staging custody link is missing"));
    }
    Ok(Admission::Ready(OwnedStaging {
        writing: phase == [WRITING],
        directory,
        lease,
        part,
        anchor,
        bytes,
    }))
}

fn open_payload(path: &Path, for_removal: bool) -> io::Result<Option<File>> {
    let opened = if for_removal {
        native::open_download_removal(path)
    } else {
        native::open_private(path, true)
    };
    match opened {
        Ok(file) => Ok(Some(file)),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(source),
    }
}

#[cfg(unix)]
fn encode_filename(value: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    value.as_bytes().to_vec()
}

#[cfg(windows)]
fn encode_filename(value: &OsStr) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    value.encode_wide().flat_map(u16::to_le_bytes).collect()
}

fn decode_filename(value: &[u8]) -> io::Result<OsString> {
    #[cfg(unix)]
    let decoded = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(value.to_vec())
    };
    #[cfg(windows)]
    let decoded = {
        use std::os::windows::ffi::OsStringExt;
        let (pairs, remainder) = value.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(io::Error::other(
                "invalid native download filename encoding",
            ));
        }
        let wide: Vec<_> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        OsString::from_wide(&wide)
    };
    let mut components = Path::new(&decoded).components();
    if matches!(components.next(), Some(Component::Normal(name)) if name == decoded)
        && components.next().is_none()
    {
        return Ok(decoded);
    }
    Err(io::Error::other("invalid registered download filename"))
}

fn local(operation: &'static str, source: io::Error) -> Error {
    Error::local_io(
        operation,
        source,
        crate::error::context!("reclaim_download_staging", Persist),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_lock_never_claims_the_download_destination() -> Result<()> {
        for name in [
            QUOTA_LOCK,
            ".VERYSYNC-STAGING-QUOTA.LOCK",
            ".very\u{17f}ync-\u{fb06}aging-quota.loc\u{212a}",
        ] {
            let temp = tempfile::tempdir().unwrap();
            let output = temp.path().join(name);
            for existing in [false, true] {
                let original = existing.then(|| {
                    native::create_private(&output)
                        .unwrap()
                        .write_all(b"keep")
                        .unwrap();
                    let file = native::open_private(&output, true).unwrap();
                    native::observed_file_stamp(&file).unwrap()
                });
                for limit in [1, u64::MAX] {
                    let quota = StagingQuota::new(Some(limit), None)?;
                    assert!(DownloadStaging::allocate_with(
                        &output,
                        10,
                        quota,
                        StagingAutoCleanup::Disabled
                    )
                    .is_err());
                    assert!(
                        admit_staging(&output, 10, true, quota, StagingAutoCleanup::Disabled)
                            .is_err()
                    );
                    assert_eq!(
                        fs::read_dir(temp.path()).unwrap().count(),
                        usize::from(existing)
                    );
                    if let Some(stamp) = &original {
                        let file = native::open_private(&output, true).unwrap();
                        assert_eq!(&native::observed_file_stamp(&file).unwrap(), stamp);
                        assert_eq!(fs::read(&output).unwrap(), b"keep");
                    } else {
                        assert!(!output.exists());
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn quota_checks_inventory_before_creation_and_serializes_admission() -> Result<()> {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path();
        let output = parent.join("output");
        let quota = StagingQuota::new(None, Some(1))?;
        let admit = || admit_staging(&output, 10, false, quota, StagingAutoCleanup::Disabled);
        let lock = admit()?.unwrap();
        assert!(matches!(admit(), Err(Error::LocalIo { .. })));
        let active = DownloadStaging::allocate(&output).map_err(|f| f.error)?;
        drop(lock);
        let two = StagingQuota::new(None, Some(2))?;
        drop(admit_staging(
            &output,
            u64::MAX,
            false,
            two,
            StagingAutoCleanup::Disabled,
        )?);
        let bytes = StagingQuota::new(Some(u64::MAX), None)?;
        assert!(matches!(
            admit_staging(&output, 1, false, bytes, StagingAutoCleanup::Disabled),
            Err(Error::PreconditionFailed { .. })
        ));
        drop(active);
        assert!(matches!(
            admit(),
            Err(Error::LimitExceeded {
                resource: crate::LimitResource::InventoryEntries,
                limit: 1,
                ..
            })
        ));

        let full = tempfile::tempdir().unwrap();
        for n in 0..=DEFAULT_INVENTORY_LIMIT {
            native::create_directory(&full.path().join(format!("{PREFIX}{n:032x}"))).unwrap();
        }
        assert!(!inspect(full.path(), DownloadStagingInspectOptions::default())?.indexes_complete);
        assert!(admit_staging(
            &full.path().join("output"),
            10,
            false,
            quota,
            StagingAutoCleanup::Disabled
        )
        .is_err());
        assert!(!full.path().join(QUOTA_LOCK).exists());
        Ok(())
    }

    #[test]
    fn expired_or_cancelled_staging_preserves_abandoned_files() -> Result<()> {
        let root = tempfile::tempdir().expect("staging fixture");
        let (staging, file) =
            DownloadStaging::allocate(&root.path().join("output")).map_err(|f| f.error)?;
        let directory = staging.directory.clone();
        let id = DownloadStagingId(staging.token().to_hex());
        drop((staging, file));
        let expired = StagingBudget::new(Duration::ZERO);
        assert!(matches!(
            expired.run(|| reclaim_entry(root.path(), &id)),
            Err(Error::Timeout { .. })
        ));
        let budget = StagingBudget::new(STAGING_TIMEOUT);
        let cancel = CancelStaging(budget.cancelled.clone());
        let result = budget.run(|| {
            let Admission::Ready(owned) = admission(root.path(), &directory, true)? else {
                panic!("fixture must be reclaimable");
            };
            drop(cancel);
            owned
                .remove(&directory)
                .map_err(|error| local("remove staging", error))
        });
        assert!(matches!(result, Err(Error::Timeout { .. })));
        assert!(directory.join(REGISTRATION).is_file() && directory.join(PART).is_file());
        assert_eq!(
            reclaim_entry(root.path(), &id)?,
            DownloadStagingReclaim::Reclaimed
        );
        Ok(())
    }

    #[test]
    fn reclaim_requires_a_busy_lease_to_report_active() -> Result<()> {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path();
        let (active, file) =
            DownloadStaging::allocate(&parent.join("output")).map_err(|f| f.error)?;
        let id = DownloadStagingId(active.token().to_hex());
        let marker = active.directory.join(REGISTRATION);
        assert_eq!(
            reclaim_entry(parent, &id)?,
            DownloadStagingReclaim::Preserved(DownloadStagingState::Active)
        );
        drop((active, file));
        #[cfg(windows)]
        let _unlocked = native::open_existing_private_writable(&marker).unwrap();
        #[cfg(windows)]
        let expected = windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32;
        #[cfg(unix)]
        let expected = {
            // Unix does not deny deletion for open writers. Exercise a real unlocked open failure.
            fs::remove_file(&marker).unwrap();
            std::os::unix::fs::symlink(&marker, &marker).unwrap();
            libc::ELOOP
        };
        assert!(matches!(reclaim_entry(parent, &id),
            Err(Error::LocalIo { source, .. }) if source.raw_os_error() == Some(expected)));
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn download_registration_rolls_back_after_a_real_windows_parent_sharing_refusal() -> Result<()>
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::ERROR_SHARING_VIOLATION,
            Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_WRITE,
            },
        };

        let root = tempfile::tempdir().unwrap();
        let sentinel = root.path().join("ordinary-file");
        fs::write(&sentinel, b"keep this file").unwrap();
        let directory = root.path().join("controlled-staging");
        native::create_directory(&directory).unwrap();
        let held_parent = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(root.path())
            .unwrap();
        let token = DownloadStagingToken::from_bytes([0x42; 16]);
        let id = DownloadStagingId(token.to_hex());
        let Err(failure) =
            DownloadStaging::register(directory.clone(), id, token, OsStr::new("selected"))
        else {
            panic!("the held directory must reject a new shared reader");
        };
        assert_eq!(failure.staging_id, Some(token));
        let Error::LocalIo {
            operation, source, ..
        } = failure.error
        else {
            panic!("Windows sharing refusal must preserve its original I/O cause");
        };
        assert_eq!(
            operation,
            "register the private download before receiving data"
        );
        assert_eq!(source.raw_os_error(), Some(ERROR_SHARING_VIOLATION as i32));
        assert!(failure.rollback_complete);
        drop(held_parent);
        assert!(!directory.exists());
        assert_eq!(fs::read(sentinel).unwrap(), b"keep this file");
        eprintln!("Windows registration control: os_code=32 rollback=true sentinel_preserved=true");
        Ok(())
    }

    #[test]
    fn failed_registration_removes_only_its_original_private_entries() -> Result<()> {
        for change in ["owned", "replaced", "unexpected"] {
            let root = tempfile::tempdir().unwrap();
            let directory = root.path().join("pending");
            native::create_directory(&directory).unwrap();
            let marker = native::create_private(&directory.join(REGISTRATION)).unwrap();
            let part = native::create_private(&directory.join(PART)).unwrap();
            fs::hard_link(directory.join(PART), directory.join(FILE_ANCHOR)).unwrap();
            let failed = UnsealedStaging {
                directory: native::retain_private_directory(&directory).unwrap(),
                marker: Some(native::observed_file_stamp(&marker).unwrap().identity),
                payload: Some(native::observed_file_stamp(&part).unwrap().identity),
                pending: None,
                anchor: true,
            };
            drop((marker, part));
            if change == "replaced" {
                fs::rename(directory.join(PART), root.path().join("previous")).unwrap();
                fs::write(directory.join(PART), b"replacement must remain").unwrap();
            }
            if change == "unexpected" {
                fs::write(directory.join("sentinel"), b"sentinel must remain").unwrap();
            }
            let result = failed.discard(&directory);
            if change == "owned" {
                result.unwrap();
                assert!(!directory.exists());
            } else {
                result.unwrap_err();
                assert!(directory.join(REGISTRATION).exists());
                assert!(directory.join(FILE_ANCHOR).exists());
                if change == "replaced" {
                    assert_eq!(
                        fs::read(directory.join(PART)).unwrap(),
                        b"replacement must remain"
                    );
                } else {
                    assert_eq!(
                        fs::read(directory.join("sentinel")).unwrap(),
                        b"sentinel must remain"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn reclaim_preserves_a_file_published_before_the_writer_ended() -> Result<()> {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("selected.bin");
        let (staging, mut file) =
            DownloadStaging::allocate(&target).map_err(|failure| failure.error)?;
        file.write_all(b"published sample").unwrap();
        staging.prepare_to_publish()?;
        staging.publish(&target)?;
        // Keep both open file descriptions alive as a concurrent fork would.
        #[cfg(unix)]
        let _writer_copy = staging.lease.try_clone().unwrap();
        #[cfg(unix)]
        let directory = staging.directory.clone();
        drop((file, staging));
        #[cfg(unix)]
        let _probe_copy = {
            let Admission::Ready(probe) = admission(root.path(), &directory, false)? else {
                panic!("writer did not release the registration");
            };
            probe.lease.try_clone().unwrap()
        };
        let inventory = inspect_entries(root.path())?;
        assert_eq!(inventory[0].state, DownloadStagingState::Abandoned);
        assert_eq!(
            reclaim_entry(root.path(), &inventory[0].id)?,
            DownloadStagingReclaim::Reclaimed
        );
        assert_eq!(fs::read(&target).unwrap(), b"published sample");
        assert!(inspect_entries(root.path())?.is_empty());
        Ok(())
    }

    #[test]
    fn reclaim_preserves_replacements_moved_registrations_extra_links_and_legacy_files(
    ) -> Result<()> {
        for change in ["replaced", "renamed", "linked", "legacy"] {
            let root = tempfile::tempdir().unwrap();
            let (staging, mut file) = DownloadStaging::allocate(&root.path().join("selected.bin"))
                .map_err(|failure| failure.error)?;
            file.write_all(b"original").unwrap();
            let path = staging.path.clone();
            let mut directory = staging.directory.clone();
            drop((file, staging));
            match change {
                "replaced" => {
                    fs::rename(&path, directory.join("old-name")).unwrap();
                    fs::write(&path, b"replacement").unwrap();
                }
                "renamed" => {
                    let other = root.path().join(format!("{PREFIX}{}", "1".repeat(32)));
                    fs::rename(directory, &other).unwrap();
                    directory = other;
                }
                "linked" => {
                    fs::hard_link(&path, root.path().join("a-link-we-did-not-make")).unwrap()
                }
                "legacy" => fs::remove_file(directory.join(REGISTRATION)).unwrap(),
                _ => unreachable!(),
            }
            let inventory = inspect_entries(root.path())?;
            assert_eq!(inventory.len(), 1);
            assert_eq!(
                inventory[0].state,
                DownloadStagingState::Unverified,
                "{change}"
            );
            assert_eq!(
                reclaim_entry(root.path(), &inventory[0].id)?,
                DownloadStagingReclaim::Preserved(DownloadStagingState::Unverified)
            );
            let expected = if change == "replaced" {
                &b"replacement"[..]
            } else {
                &b"original"[..]
            };
            assert_eq!(fs::read(directory.join(PART)).unwrap(), expected);
        }
        Ok(())
    }
}

/// On-disk checkpoint protocol. Blocking operations run under one registration lease.
pub(crate) mod checkpoint {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::SeekFrom;

    pub(super) const MAGIC: u8 = 2;
    pub(super) const PENDING: &str = "pending.batch";
    pub(crate) const BATCH_SIZE: usize = 4 * 1024 * 1024;
    const HEADER: usize = 8192;
    const SLOT: usize = 4096;
    const _: () = assert!(HEADER + 2 * SLOT == MAX_REGISTRATION as usize);
    type Hash = [u8; 32];

    /// A portable, fixed-size receipt for one sealed download. Keep it private.
    /// It contains no paths, credentials or remote metadata.
    #[derive(Clone, Eq, PartialEq)]
    pub struct DownloadCheckpoint([u8; 49]);

    impl fmt::Debug for DownloadCheckpoint {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("DownloadCheckpoint([REDACTED])")
        }
    }

    fn header_digest(raw: &[u8]) -> Hash {
        Sha256::new()
            .chain_update(b"verysync/download/header/v2\0")
            .chain_update(raw)
            .finalize()
            .into()
    }

    impl DownloadCheckpoint {
        /// Parse the exact receipt format. Opening the staging verifies its binding.
        ///
        /// # Errors
        ///
        /// Returns `DownloadCheckpointRejected` if the bytes do not form a valid checkpoint.
        pub fn from_bytes(bytes: &[u8]) -> crate::Result<Self> {
            let invalid = || Error::DownloadCheckpointRejected {
                issue: CheckpointIssue::Invalid,
                source: None,
                context: crate::error::context!(
                    "DownloadCheckpoint::from_bytes",
                    Validate,
                    Some("bytes")
                ),
            };
            let raw: [u8; 49] = bytes.try_into().map_err(|_| invalid())?;
            if raw[0] != MAGIC {
                return Err(invalid());
            }
            Ok(Self(raw))
        }

        /// Save these bytes unchanged before receiving any data.
        pub fn as_bytes(&self) -> &[u8; 49] {
            &self.0
        }

        /// Identify the corresponding private directory in staging inventory.
        pub fn staging_id(&self) -> DownloadStagingId {
            DownloadStagingId(self.token().to_hex())
        }

        pub(crate) fn token(&self) -> DownloadStagingToken {
            let mut bytes = [0; 16];
            bytes.copy_from_slice(&self.0[1..17]);
            DownloadStagingToken::from_bytes(bytes)
        }

        fn new(token: DownloadStagingToken, header: &[u8]) -> Self {
            let mut raw = [0; 49];
            raw[0] = MAGIC;
            raw[1..17].copy_from_slice(token.as_bytes());
            raw[17..].copy_from_slice(&header_digest(header));
            Self(raw)
        }
    }

    /// Why a resumable download could not enter the requested operation.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[non_exhaustive]
    pub enum CheckpointIssue {
        /// The private directory is missing.
        Missing,
        /// Another operation holds the registration lock.
        Active,
        /// The receipt, source or destination belongs to a different operation.
        Mismatch,
        /// The registration, private entries or verified prefix failed validation.
        Invalid,
        /// Publication has already begun. Inspect the destination before cleanup.
        PublicationPending,
    }

    impl fmt::Display for CheckpointIssue {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(match self {
                Self::Missing => "The download staging directory is missing.",
                Self::Active => "Another operation holds the download checkpoint.",
                Self::Mismatch => "The download checkpoint does not match this operation.",
                Self::Invalid => "The download checkpoint could not be verified.",
                Self::PublicationPending => {
                    "Download publication has begun. Check the destination before cleanup."
                }
            })
        }
    }
    #[derive(Debug)]
    struct CheckpointFailure {
        issue: CheckpointIssue,
        source: Option<io::Error>,
    }

    impl fmt::Display for CheckpointFailure {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            self.issue.fmt(f)
        }
    }
    impl std::error::Error for CheckpointFailure {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.source.as_ref().map(|e| e as _)
        }
    }
    pub(crate) fn failure(issue: CheckpointIssue, source: Option<io::Error>) -> io::Error {
        let kind = match issue {
            CheckpointIssue::Missing => io::ErrorKind::NotFound,
            CheckpointIssue::Active => io::ErrorKind::WouldBlock,
            CheckpointIssue::Mismatch => io::ErrorKind::InvalidInput,
            CheckpointIssue::Invalid => io::ErrorKind::InvalidData,
            CheckpointIssue::PublicationPending => io::ErrorKind::Other,
        };
        io::Error::new(kind, CheckpointFailure { issue, source })
    }
    fn invalid() -> io::Error {
        failure(CheckpointIssue::Invalid, None)
    }
    fn mismatch() -> io::Error {
        failure(CheckpointIssue::Mismatch, None)
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Header {
        id: String,
        parent: native::FileIdentity,
        directory: native::FileIdentity,
        registration: native::FileIdentity,
        payload: native::FileIdentity,
        pending: native::FileIdentity,
        output_name: Vec<u8>,
        total: u64,
        sha256: Hash,
        limit: u64,
        source: Hash,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
    pub(crate) enum Phase {
        Transferring,
        PublicationPending,
        CleanupPending,
    }

    #[derive(Clone, Copy, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Progress {
        generation: u64,
        phase: Phase,
        c: u64,
        d: u64,
        hash_c: Hash,
        hash_d: Hash,
    }

    impl Progress {
        fn initial() -> Self {
            let empty = Sha256::digest([]).into();
            Self {
                generation: 0,
                phase: Phase::Transferring,
                c: 0,
                d: 0,
                hash_c: empty,
                hash_d: empty,
            }
        }

        fn validate(&self, header: &Header, index: usize) -> io::Result<()> {
            if self.generation == 0
                || (self.generation - 1) % 2 != index as u64
                || self.d > header.total
                || (self.c == 0 && self.hash_c != Self::initial().hash_c)
            {
                return Err(invalid());
            }
            let valid = match self.phase {
                Phase::Transferring => {
                    self.c < self.d
                        && self.d - self.c <= BATCH_SIZE as u64
                        && self.generation <= self.c + 1
                        && self.c <= (self.generation - 1).saturating_mul(BATCH_SIZE as u64)
                }
                Phase::PublicationPending | Phase::CleanupPending => {
                    let terminal_records = if self.phase == Phase::CleanupPending {
                        2
                    } else {
                        1
                    };
                    let Some(batches) = self.generation.checked_sub(terminal_records) else {
                        return Err(invalid());
                    };
                    batches <= header.total
                        && header.total <= batches.saturating_mul(BATCH_SIZE as u64)
                        && self.c == header.total
                        && self.d == header.total
                        && self.hash_c == header.sha256
                        && self.hash_d == header.sha256
                }
            };
            if !valid {
                return Err(invalid());
            }
            Ok(())
        }

        fn follows(&self, previous: &Self) -> bool {
            previous.generation.checked_add(1) == Some(self.generation)
                && self.c == previous.d
                && self.hash_c == previous.hash_d
                && matches!(
                    (previous.phase, self.phase),
                    (
                        Phase::Transferring,
                        Phase::Transferring | Phase::PublicationPending
                    ) | (Phase::PublicationPending, Phase::CleanupPending)
                )
        }
    }

    // Each region is independently checksummed. Canonical re-encoding also
    // rejects nonzero padding, alternate encodings and unknown nested fields.
    fn encode<const N: usize>(value: &impl Serialize) -> io::Result<[u8; N]> {
        let mut raw = [0; N];
        raw[0] = MAGIC;
        let body = serde_json::to_vec(value)?;
        if body.len() > N - 35 {
            return Err(invalid());
        }
        raw[1..3].copy_from_slice(&(body.len() as u16).to_le_bytes());
        raw[3..3 + body.len()].copy_from_slice(&body);
        let checksum = Sha256::digest(&raw[..N - 32]);
        raw[N - 32..].copy_from_slice(&checksum);
        Ok(raw)
    }

    fn decode<T: serde::de::DeserializeOwned + Serialize, const N: usize>(
        raw: &[u8; N],
    ) -> io::Result<T> {
        let length = u16::from_le_bytes([raw[1], raw[2]]) as usize;
        if raw[0] != MAGIC || length > N - 35 {
            return Err(invalid());
        }
        let value = serde_json::from_slice(&raw[3..3 + length]).map_err(|_| invalid())?;
        if encode::<N>(&value)? != *raw {
            return Err(invalid());
        }
        Ok(value)
    }

    fn progress(mut file: &File, header: &Header) -> io::Result<Progress> {
        if file.metadata()?.len() != MAX_REGISTRATION {
            return Err(invalid());
        }
        file.seek(SeekFrom::Start(HEADER as u64))?;
        let mut pair = [Progress::initial(); 2];
        for (index, slot) in pair.iter_mut().enumerate() {
            let mut raw = [0; SLOT];
            file.read_exact(&mut raw)?;
            if raw != [0; SLOT] {
                *slot = decode(&raw)?;
                slot.validate(header, index)?;
            }
        }
        pair.sort_by_key(|p| p.generation);
        if pair[1].generation != 0 && !pair[1].follows(&pair[0]) {
            return Err(invalid());
        }
        Ok(pair[1])
    }

    fn identity(file: &File) -> io::Result<native::FileIdentity> {
        Ok(native::observed_file_stamp(file)?.identity)
    }

    struct RegistrationHandles {
        directory: File,
        lease: fs_safe::LockedFile,
    }

    struct Registered {
        // Release both handles on scan cancellation. On Windows an open
        // directory handle alone can prevent a subsequent discard.
        handles: Option<RegistrationHandles>,
        header: Header,
        path: PathBuf,
        destination: PathBuf,
    }

    impl Registered {
        fn handles(&self) -> io::Result<&RegistrationHandles> {
            self.handles.as_ref().ok_or_else(invalid)
        }

        fn read(
            parent: &Path,
            path: &Path,
            directory: File,
            lease: fs_safe::LockedFile,
            binding: Option<(&Path, &DownloadCheckpoint)>,
        ) -> io::Result<Self> {
            let stamp = native::observed_file_stamp(&lease)?;
            if stamp.links != 1 || !(HEADER as u64..=MAX_REGISTRATION).contains(&stamp.bytes) {
                return Err(invalid());
            }
            let mut raw = [0; HEADER];
            (&*lease).rewind()?;
            (&*lease).read_exact(&mut raw)?;
            let header: Header = decode(&raw)?;
            let id = DownloadStagingId::parse(&header.id).map_err(|_| invalid())?;
            let output = decode_filename(&header.output_name)?;
            let destination = parent.join(&output);
            parent_path(&destination)?;
            if id.directory(parent) != path
                || header.total > header.limit
                || (header.total == 0 && header.sha256 != Progress::initial().hash_d)
                || header.registration != stamp.identity
                || header.directory != identity(&directory)?
                || header.parent != identity(&native::download_parent(parent)?)?
                || header.payload == header.pending
                || header.registration == header.payload
                || header.registration == header.pending
            {
                return Err(invalid());
            }
            if let Some((requested, receipt)) = binding {
                let digest = header_digest(&raw);
                if receipt.0[17..] != digest[..]
                    || receipt.staging_id() != id
                    || requested.file_name() != Some(&output)
                {
                    return Err(mismatch());
                }
            }
            Ok(Self {
                handles: Some(RegistrationHandles { directory, lease }),
                header,
                path: path.to_owned(),
                destination,
            })
        }

        fn open(
            destination: &Path,
            receipt: &DownloadCheckpoint,
            removal: bool,
        ) -> io::Result<Self> {
            let parent = parent_path(destination)?;
            let path = receipt.staging_id().directory(parent);
            let directory = native::retain_private_directory(&path).map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    failure(CheckpointIssue::Missing, Some(err))
                } else {
                    err
                }
            })?;
            let marker = path.join(REGISTRATION);
            let file = if removal {
                #[cfg(windows)]
                let file = native::open_download_removal(&marker).map_err(|err| {
                    if native::download_registration_busy(&marker, &err) {
                        failure(CheckpointIssue::Active, Some(err))
                    } else {
                        err
                    }
                })?;
                #[cfg(unix)]
                let file = native::open_download_removal(&marker)?;
                file
            } else {
                native::open_existing_private_writable(&marker)?
            };
            check_staging_io()?;
            let lease = fs_safe::LockedFile::exclusive(file).map_err(|err| match err {
                fs::TryLockError::WouldBlock => failure(CheckpointIssue::Active, Some(err.into())),
                fs::TryLockError::Error(err) => err,
            })?;
            Self::read(
                parent,
                &path,
                directory,
                lease,
                Some((destination, receipt)),
            )
        }

        fn published(&self) -> io::Result<bool> {
            #[cfg(windows)]
            let opened = native::download_output(&self.destination);
            #[cfg(unix)]
            let opened = native::open_observed_resource(&self.destination, false);
            match opened {
                Ok(file) => Ok(identity(&file)? == self.header.payload),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(err) => Err(err),
            }
        }

        fn leaves(&self, phase: Phase, removal: bool) -> io::Result<Leaves> {
            for entry in fs::read_dir(&self.path)? {
                check_staging_io()?;
                let name = entry?.file_name();
                if ![REGISTRATION, PART, FILE_ANCHOR, PENDING]
                    .iter()
                    .any(|known| name == *known)
                {
                    return Err(invalid());
                }
            }
            let part = open_payload(&self.path.join(PART), removal)?;
            let anchor = open_payload(&self.path.join(FILE_ANCHOR), removal)?;
            let pending = open_payload(&self.path.join(PENDING), removal)?;
            if let Some(file) = &pending {
                let stamp = native::observed_file_stamp(file)?;
                if stamp.identity != self.header.pending
                    || stamp.links != 1
                    || (!removal && stamp.bytes > self.header.total.min(BATCH_SIZE as u64))
                {
                    return Err(invalid());
                }
            }
            let count = u64::from(part.is_some()) + u64::from(anchor.is_some());
            if !removal && phase != Phase::CleanupPending && (count != 2 || pending.is_none()) {
                return Err(invalid());
            }
            let mut bytes = None;
            for file in [&part, &anchor].into_iter().flatten() {
                let stamp = native::observed_file_stamp(file)?;
                if stamp.identity != self.header.payload || stamp.links < count {
                    return Err(invalid());
                }
                if stamp.links != count
                    && phase != Phase::CleanupPending
                    && !(phase == Phase::PublicationPending
                        && stamp.links == count + 1
                        && self.published()?)
                {
                    return Err(invalid());
                }
                bytes = Some(stamp.bytes);
            }
            Ok(Leaves {
                part,
                anchor,
                pending,
                bytes,
            })
        }
    }

    pub(crate) fn parent_path(destination: &Path) -> io::Result<&Path> {
        let output = destination
            .file_name()
            .ok_or_else(mismatch)?
            .as_encoded_bytes();
        let raw = destination.as_os_str().as_encoded_bytes();
        // Path::file_name normalizes trailing separators and dot components.
        // The original target must end with the actual output leaf.
        if !destination.is_absolute()
            || raw.contains(&0)
            || raw
                .strip_suffix(output)
                .and_then(|prefix| prefix.last())
                .is_none_or(|separator| !std::path::is_separator(char::from(*separator)))
        {
            return Err(mismatch());
        }
        #[cfg(windows)]
        if output.contains(&b':') || matches!(output.last(), Some(b'.' | b' ')) {
            return Err(mismatch());
        }
        destination.parent().ok_or_else(mismatch)
    }

    struct Leaves {
        part: Option<File>,
        anchor: Option<File>,
        pending: Option<File>,
        bytes: Option<u64>,
    }

    pub(super) fn inventory(
        parent: &Path,
        path: &Path,
        directory: File,
        lease: fs_safe::LockedFile,
    ) -> io::Result<Admission> {
        let registered = Registered::read(parent, path, directory, lease, None)?;
        let current = progress(&registered.handles()?.lease, &registered.header)?;
        let leaves = registered.leaves(current.phase, false)?;
        if leaves
            .bytes
            .is_some_and(|len| !(current.c..=current.d).contains(&len))
        {
            return Err(invalid());
        }
        Ok(Admission::Checkpoint(leaves.bytes, registered.header.total))
    }

    pub(crate) fn checkpoint_error(operation: &'static str, err: io::Error) -> Error {
        match err.downcast::<CheckpointFailure>() {
            Ok(failure) => Error::DownloadCheckpointRejected {
                issue: failure.issue,
                source: failure
                    .source
                    .filter(|e| crate::internal::http::pure_os_error(e).is_some()),
                context: crate::error::context!("FilesClient::download_from_checkpoint", Preflight),
            },
            Err(source) => local(operation, source),
        }
    }

    /// Discard one checkpoint under its exclusive lock, using the original absolute
    /// destination and a trusted, caller-controlled parent. Never removes the output.
    /// A damaged progress record permits only private, unshared payload links.
    /// Inspect staging again after an I/O failure before attempting further cleanup.
    /// In latency-sensitive async contexts or on slow filesystems, invoke this
    /// function inside [`tokio::task::spawn_blocking`].
    pub fn discard_download_checkpoint(
        destination: &Path,
        receipt: &DownloadCheckpoint,
    ) -> Result<DownloadStagingReclaim> {
        let owned = match Registered::open(destination, receipt, true)
            .map_err(|err| checkpoint_error("verify the download checkpoint before removal", err))
        {
            Ok(owned) => owned,
            Err(Error::DownloadCheckpointRejected {
                issue: CheckpointIssue::Missing,
                ..
            }) => return Ok(DownloadStagingReclaim::Missing),
            Err(Error::DownloadCheckpointRejected {
                issue: CheckpointIssue::Active,
                ..
            }) => {
                return Ok(DownloadStagingReclaim::Preserved(
                    DownloadStagingState::Active,
                ))
            }
            Err(err) => return Err(err),
        };
        discard(owned).map_err(|err| checkpoint_error("remove private checkpoint staging", err))?;
        Ok(DownloadStagingReclaim::Reclaimed)
    }

    fn discard(owned: Registered) -> io::Result<()> {
        // Progress can only relax link admission. Damage never authorizes
        // external links and never prevents cleanup of a private-only payload.
        let phase = match progress(&owned.handles()?.lease, &owned.header) {
            Ok(current) => current.phase,
            Err(err) if err.kind() == io::ErrorKind::InvalidData => Phase::Transferring,
            Err(err) => return Err(err),
        };
        let leaves = owned.leaves(phase, true)?;
        let RegistrationHandles { directory, lease } = owned.handles.ok_or_else(invalid)?;
        drop(check_staging_directory(&owned.path, &directory)?);
        if let Some(pending) = leaves.pending {
            native::remove_download_entry(&directory, &owned.path.join(PENDING), &pending)?;
        }
        OwnedStaging {
            writing: false,
            directory,
            lease,
            part: leaves.part,
            anchor: leaves.anchor,
            bytes: 0,
        }
        .remove(&owned.path)
    }

    // The client supplies authenticated metadata. Length-prefix each original
    // component instead of joining or normalizing remote path syntax.
    pub(crate) fn source_fingerprint(
        device: &crate::DeviceId,
        target_os: &str,
        path: &crate::files::ResourcePath,
    ) -> Hash {
        let mut hash = Sha256::new().chain_update(b"verysync/download/source/v2\0");
        let style = match path.style {
            crate::PathStyle::Unix => "unix",
            crate::PathStyle::Windows => "windows",
        };
        for field in [
            device.as_str(),
            crate::BASELINE_ENGINE_VERSION,
            target_os,
            style,
            path.volume.as_str(),
        ]
        .into_iter()
        .chain(path.components.iter().map(String::as_str))
        {
            hash.update((field.len() as u64).to_le_bytes());
            hash.update(field.as_bytes());
        }
        hash.finalize().into()
    }

    mod writer {
        use super::*;

        #[derive(PartialEq)]
        enum AdmissionStep {
            VerifySource,
            Writing,
            Preflighted,
            Linking,
            ReconcilePublication,
            ReopenRequired,
        }

        // Keep the very same WAL handle and prefix hash across remote verification.
        struct Replay {
            file: File,
            stamp: native::FileStamp,
            prefix: Sha256,
        }

        impl Replay {
            fn scan(
                &mut self,
                part: &mut File,
                written: u64,
                append: bool,
                cancelled: &mut impl FnMut() -> bool,
            ) -> io::Result<Sha256> {
                if native::observed_file_stamp(&self.file)? != self.stamp {
                    return Err(invalid());
                }
                self.file.rewind()?;
                let mut hash = self.prefix.clone();
                let mut buffer = [0; 64 * 1024];
                let (batch, overlap) = buffer.split_at_mut(32 * 1024);
                let mut offset = 0;
                while offset < self.stamp.bytes {
                    if cancelled() {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    let n = (self.stamp.bytes - offset).min(batch.len() as u64) as usize;
                    self.file.read_exact(&mut batch[..n])?;
                    hash.update(&batch[..n]);
                    let existing = written.saturating_sub(offset).min(n as u64) as usize;
                    if append {
                        part.write_all(&batch[existing..n])?;
                    } else {
                        part.read_exact(&mut overlap[..existing])?;
                        if overlap[..existing] != batch[..existing] {
                            return Err(invalid());
                        }
                    }
                    offset += n as u64;
                }
                if native::observed_file_stamp(&self.file)? != self.stamp {
                    return Err(invalid());
                }
                Ok(hash)
            }
        }

        pub(crate) struct Session {
            owned: Registered,
            current: Progress,
            digest: Sha256,
            replay: Option<Replay>,
            stamp: native::FileStamp,
            // Only a complete, independently read payload can skip the next scan.
            verified: Option<native::FileStamp>,
            step: AdmissionStep,
        }

        pub(crate) fn prepare(
            destination: &Path,
            total: u64,
            sha256: Hash,
            limit: u64,
            source: Hash,
        ) -> std::result::Result<DownloadCheckpoint, StagingSetupFailure> {
            const OP: &str = "seal the private download checkpoint";
            let parent = parent_path(destination).map_err(|e| local(OP, e))?;
            if total > limit || (total == 0 && sha256 != Progress::initial().hash_d) {
                return Err(local(OP, invalid()).into());
            }
            let parent_handle = native::download_parent(parent).map_err(|e| local(OP, e))?;
            let mut bytes = [0; 16];
            getrandom::fill(&mut bytes).map_err(|source| Error::RuntimeUnavailable {
                kind: crate::RuntimeUnavailableKind::Entropy,
                source: Some(crate::OpaqueError::new(
                    source,
                    crate::ErrorCategory::LocalSystem,
                )),
                context: crate::error::context!("discard_download_checkpoint", Dispatch),
            })?;
            let token = DownloadStagingToken::from_bytes(bytes);
            let id = DownloadStagingId(token.to_hex());
            let path = id.directory(parent);
            let failure = |err| StagingSetupFailure {
                error: local(OP, err),
                staging_id: Some(token),
                rollback_complete: false,
            };
            native::create_directory(&path).map_err(failure)?;
            let mut owned = UnsealedStaging {
                directory: native::retain_private_directory(&path).map_err(failure)?,
                marker: None,
                payload: None,
                pending: None,
                anchor: false,
            };
            let seal = || -> io::Result<DownloadCheckpoint> {
                let registration = native::create_private(&path.join(REGISTRATION))?;
                let marker = identity(&registration)?;
                owned.marker = Some(marker);
                let lease = fs_safe::LockedFile::exclusive(registration)?;
                let payload = native::create_private(&path.join(PART))?;
                let payload_id = identity(&payload)?;
                owned.payload = Some(payload_id);
                fs::hard_link(path.join(PART), path.join(FILE_ANCHOR))?;
                owned.anchor = true;
                let pending = native::create_private(&path.join(PENDING))?;
                let pending_id = identity(&pending)?;
                owned.pending = Some(pending_id);
                let header = Header {
                    id: id.0,
                    parent: identity(&parent_handle)?,
                    directory: identity(&owned.directory)?,
                    registration: marker,
                    payload: payload_id,
                    pending: pending_id,
                    output_name: encode_filename(destination.file_name().ok_or_else(mismatch)?),
                    total,
                    sha256,
                    limit,
                    source,
                };
                if identity(&native::download_parent(parent)?)? != header.parent {
                    return Err(mismatch());
                }
                drop(check_staging_directory(&path, &owned.directory)?);
                let raw = encode::<HEADER>(&header)?;
                payload.sync_all()?;
                pending.sync_all()?;
                (&*lease).write_all(&raw)?;
                (&*lease).write_all(&[0; 2 * SLOT])?;
                lease.sync_all()?;
                #[cfg(unix)]
                {
                    owned.directory.sync_all()?;
                    parent_handle.sync_all()?;
                }
                Ok(DownloadCheckpoint::new(token, &raw))
            };
            seal().map_err(|err| StagingSetupFailure {
                rollback_complete: owned.discard(&path).is_ok(),
                ..failure(err)
            })
        }

        fn hash_prefix(
            file: &mut File,
            digest: &mut Sha256,
            mut remaining: u64,
            cancelled: &mut impl FnMut() -> bool,
        ) -> io::Result<()> {
            if remaining == 0 {
                return Ok(());
            }
            let mut buffer = [0; 64 * 1024];
            while remaining > 0 {
                if cancelled() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                let size = remaining.min(buffer.len() as u64) as usize;
                let read = file.read(&mut buffer[..size])?;
                if read == 0 {
                    return Err(invalid());
                }
                digest.update(&buffer[..read]);
                #[cfg(test)]
                probe::record_hash(read);
                remaining -= read as u64;
                if cancelled() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
            }
            Ok(())
        }

        impl Session {
            /// Validate local data without changing it. Recheck the remote source
            /// before calling confirm_source, even when only a suffix is missing.
            /// Notify the caller of either terminal phase before inspecting any payload.
            pub(crate) fn reopen_with(
                destination: &Path,
                receipt: &DownloadCheckpoint,
                source: Hash,
                publication: impl FnOnce(Phase) -> io::Result<()>,
                mut cancelled: impl FnMut() -> bool,
            ) -> io::Result<Self> {
                let owned = Registered::open(destination, receipt, false)?;
                if owned.header.source != source {
                    return Err(mismatch());
                }
                let current = progress(&owned.handles()?.lease, &owned.header)?;
                if current.phase != Phase::Transferring {
                    publication(current.phase)?;
                    if current.phase == Phase::CleanupPending {
                        return Err(failure(CheckpointIssue::PublicationPending, None));
                    }
                }
                let leaves = owned.leaves(current.phase, false)?;
                let mut file = leaves.part.ok_or_else(invalid)?;
                let stamp = native::observed_file_stamp(&file)?;
                let len = stamp.bytes;
                if !(current.c..=current.d).contains(&len) {
                    return Err(invalid());
                }
                let mut replay = None;
                let mut digest = Sha256::new();
                hash_prefix(&mut file, &mut digest, current.c, &mut cancelled)?;
                if digest.clone().finalize()[..] != current.hash_c {
                    return Err(invalid());
                }
                if len == current.d {
                    hash_prefix(&mut file, &mut digest, len - current.c, &mut cancelled)?;
                } else {
                    let pending = leaves.pending.ok_or_else(invalid)?;
                    let wal = native::observed_file_stamp(&pending)?;
                    if wal.bytes != current.d - current.c
                        || wal.identity != owned.header.pending
                        || wal.links != 1
                    {
                        return Err(invalid());
                    }
                    let mut reader = Replay {
                        file: pending,
                        stamp: wal,
                        prefix: digest,
                    };
                    digest = reader.scan(&mut file, len - current.c, false, &mut cancelled)?;
                    replay = Some(reader);
                }
                if digest.clone().finalize()[..] != current.hash_d
                    || native::observed_file_stamp(&file)? != stamp
                {
                    return Err(invalid());
                }
                let verified = (len == owned.header.total).then_some(stamp);
                Ok(Self {
                    owned,
                    verified,
                    current,
                    digest,
                    replay,
                    stamp,
                    step: AdmissionStep::VerifySource,
                })
            }

            pub(crate) fn phase(&self) -> Phase {
                self.current.phase
            }
            pub(crate) fn offset(&self) -> u64 {
                self.current.d
            }
            pub(crate) fn limit(&self) -> u64 {
                self.owned.header.limit
            }
            pub(crate) fn expected(&self) -> (u64, Hash) {
                (self.owned.header.total, self.owned.header.sha256)
            }
            pub(crate) fn digest(&self) -> Hash {
                self.current.hash_d
            }

            fn expected_links(&self) -> u64 {
                if self.phase() == Phase::PublicationPending && self.step != AdmissionStep::Linking
                {
                    3
                } else {
                    2
                }
            }

            fn payload(&self, write: bool) -> io::Result<File> {
                let path = self.owned.path.join(PART);
                let file = if write {
                    native::open_existing_private_writable(&path)?
                } else {
                    native::open_private(&path, true)?
                };
                if native::observed_file_stamp(&file)? != self.stamp
                    || self.stamp.links != self.expected_links()
                {
                    return Err(invalid());
                }
                Ok(file)
            }

            fn sync_payload(&mut self, file: File) -> io::Result<()> {
                #[cfg(test)]
                probe::observe(probe::Point::PayloadSync)?;
                file.sync_all()?;
                // Windows can finalize the write timestamp when the last
                // writer closes. Compare subsequent reads to that stable stamp.
                drop(file);
                let file = native::open_private(&self.owned.path.join(PART), true)?;
                let stamp = native::observed_file_stamp(&file)?;
                if stamp.identity != self.owned.header.payload
                    || stamp.links != self.expected_links()
                    || stamp.bytes != self.current.d
                {
                    return Err(invalid());
                }
                self.stamp = stamp;
                Ok(())
            }

            /// After remote verification, admit either transfer or reconciliation
            /// of an already linked output. A failed barrier requires reopening.
            pub(crate) fn confirm_source(&mut self, total: u64, sha256: Hash) -> io::Result<()> {
                if self.expected() != (total, sha256) {
                    return Err(mismatch());
                }
                if self.step != AdmissionStep::VerifySource {
                    return Err(invalid());
                }
                let admitted = match self.phase() {
                    Phase::Transferring => AdmissionStep::Writing,
                    Phase::PublicationPending if self.owned.published()? => {
                        AdmissionStep::ReconcilePublication
                    }
                    _ => return Err(invalid()),
                };
                // A predecessor may have exited after either write but before
                // sync_all. Even a complete, verified prefix can be cache-only.
                // Reestablish both barriers before WAL reuse or publication.
                self.step = AdmissionStep::ReopenRequired;
                if self.current.generation > 0 {
                    self.sync_registration()?;
                }
                if self.current.d > 0 || admitted == AdmissionStep::ReconcilePublication {
                    let mut file = self.payload(true)?;
                    if let Some(mut replay) = self.replay.take() {
                        file.seek(SeekFrom::Start(self.stamp.bytes))?;
                        let digest = replay.scan(
                            &mut file,
                            self.stamp.bytes - self.current.c,
                            true,
                            &mut || false,
                        )?;
                        if digest.finalize()[..] != self.current.hash_d {
                            return Err(invalid());
                        }
                    }
                    self.sync_payload(file)?;
                }
                self.step = admitted;
                Ok(())
            }

            fn sync_registration(&self) -> io::Result<()> {
                #[cfg(test)]
                probe::observe(probe::Point::RegistrationSync)?;
                self.owned.handles()?.lease.sync_all()
            }

            fn record(&mut self, next: Progress) -> io::Result<()> {
                let index = ((next.generation - 1) % 2) as usize;
                next.validate(&self.owned.header, index)?;
                if !next.follows(&self.current) {
                    return Err(invalid());
                }
                let raw = encode::<SLOT>(&next)?;
                let mut lease = &*self.owned.handles()?.lease;
                lease.seek(SeekFrom::Start((HEADER + index * SLOT) as u64))?;
                lease.write_all(&raw)?;
                self.sync_registration()?;
                self.current = next;
                Ok(())
            }

            /// A failure after starting a write consumes admission. Reopen and
            /// reconcile before continuing, even if the local append failed.
            pub(crate) fn commit(
                &mut self,
                batch: &[u8],
                cancelled: impl Fn() -> bool,
            ) -> io::Result<()> {
                if self.step != AdmissionStep::Writing
                    || batch.is_empty()
                    || batch.len() > BATCH_SIZE
                {
                    return Err(invalid());
                }
                let d = self
                    .current
                    .d
                    .checked_add(batch.len() as u64)
                    .filter(|d| *d <= self.owned.header.total)
                    .ok_or_else(invalid)?;
                let mut file = self.payload(true)?;
                let mut pending =
                    native::open_existing_private_writable(&self.owned.path.join(PENDING))?;
                let stamp = native::observed_file_stamp(&pending)?;
                if stamp.identity != self.owned.header.pending || stamp.links != 1 {
                    return Err(invalid());
                }
                let mut digest = self.digest.clone();
                digest.update(batch);
                let next = Progress {
                    generation: self.current.generation.checked_add(1).ok_or_else(invalid)?,
                    phase: Phase::Transferring,
                    c: self.current.d,
                    d,
                    hash_c: self.current.hash_d,
                    hash_d: digest.clone().finalize().into(),
                };
                self.step = AdmissionStep::ReopenRequired;
                if cancelled() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                #[cfg(test)]
                probe::observe(probe::Point::WalReuse)?;
                pending.set_len(0)?;
                pending.write_all(batch)?;
                pending.sync_all()?;
                if cancelled() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.record(next)?;
                file.seek(SeekFrom::Start(next.c))?;
                file.write_all(batch)?;
                self.sync_payload(file)?;
                self.digest = digest;
                self.step = AdmissionStep::Writing;
                Ok(())
            }

            /// Verify the actual bytes and destination before the caller's
            /// cancellation gate. The link itself remains no-replacement.
            /// Return true if the payload was reread after source admission.
            pub(crate) fn preflight_with(
                &mut self,
                mut cancelled: impl FnMut() -> bool,
            ) -> io::Result<bool> {
                if self.step != AdmissionStep::Writing
                    || (self.offset(), self.digest()) != self.expected()
                {
                    return Err(invalid());
                }
                self.step = AdmissionStep::ReopenRequired;
                let mut file = self.payload(true)?;
                let rescanned = self.verified != Some(self.stamp);
                if rescanned {
                    let mut digest = Sha256::new();
                    if let Err(err) =
                        hash_prefix(&mut file, &mut digest, self.offset(), &mut cancelled)
                    {
                        drop(file);
                        drop(self.owned.handles.take());
                        return Err(err);
                    }
                    if digest.finalize()[..] != self.digest() {
                        return Err(invalid());
                    }
                }
                file.sync_all()?;
                drop(file);
                self.check_publication()?;
                self.step = AdmissionStep::Preflighted;
                Ok(rescanned)
            }

            fn check_publication(&self) -> io::Result<()> {
                self.payload(false)?;
                self.checked_parent()?;
                match fs::symlink_metadata(&self.owned.destination) {
                    Ok(_) => Err(io::ErrorKind::AlreadyExists.into()),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                }
            }

            fn checked_parent(&self) -> io::Result<File> {
                let parent = native::download_parent(parent_path(&self.owned.destination)?)?;
                if identity(&parent)? != self.owned.header.parent {
                    return Err(mismatch());
                }
                drop(check_staging_directory(
                    &self.owned.path,
                    &self.owned.handles()?.directory,
                )?);
                Ok(parent)
            }

            fn terminal(&mut self, phase: Phase) -> io::Result<()> {
                let generation = self.current.generation.checked_add(1).ok_or_else(invalid)?;
                self.record(Progress {
                    generation,
                    phase,
                    c: self.current.d,
                    hash_c: self.current.hash_d,
                    ..self.current
                })
            }

            pub(crate) fn begin_publication(&mut self) -> io::Result<()> {
                if self.step != AdmissionStep::Preflighted {
                    return Err(invalid());
                }
                self.step = AdmissionStep::ReopenRequired;
                self.check_publication()?;
                self.terminal(Phase::PublicationPending)?;
                self.step = AdmissionStep::Linking;
                Ok(())
            }

            /// One attempt only. The asynchronous caller handles bounded Windows
            /// sharing violations with its existing cancellation/deadline budget.
            pub(crate) fn link(&self) -> io::Result<()> {
                if self.step != AdmissionStep::Linking {
                    return Err(invalid());
                }
                let parent = self.checked_parent()?;
                let _source = self.payload(false)?;
                native::link_download(
                    &self.owned.handles()?.directory,
                    &self.owned.path.join(PART),
                    &parent,
                    &self.owned.destination,
                )
            }

            /// Reconcile a successful link under the lease before releasing it.
            /// Use discard_download_checkpoint after this consumes the writer.
            pub(crate) fn finish_publication(mut self) -> io::Result<()> {
                if !matches!(
                    self.step,
                    AdmissionStep::Linking | AdmissionStep::ReconcilePublication
                ) || !self.owned.published()?
                {
                    return Err(invalid());
                }
                let parent = self.checked_parent()?;
                if self.step == AdmissionStep::ReconcilePublication {
                    self.payload(false)?;
                }
                #[cfg(unix)]
                parent.sync_all()?;
                #[cfg(windows)]
                drop(parent);
                self.terminal(Phase::CleanupPending)
            }
        }
    }
    pub(crate) use writer::{prepare, Session};
    #[cfg(test)]
    mod probe {
        use super::*;
        use std::cell::RefCell;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(super) enum Point {
            RegistrationSync,
            PayloadSync,
            WalReuse,
        }

        #[derive(Default)]
        struct Trace {
            hashed: usize,
            events: Vec<Point>,
            fail: Option<Point>,
            exit: Option<Point>,
        }

        thread_local! {
            static TRACE: RefCell<Trace> = RefCell::default();
        }

        pub(super) fn arm(fail: Option<Point>, exit: Option<Point>) {
            TRACE.with(|trace| {
                *trace.borrow_mut() = Trace {
                    hashed: 0,
                    events: Vec::new(),
                    fail,
                    exit,
                }
            });
        }

        pub(super) fn record_hash(bytes: usize) {
            TRACE.with(|trace| trace.borrow_mut().hashed += bytes);
        }

        pub(super) fn hashed() -> usize {
            TRACE.with(|trace| trace.borrow().hashed)
        }

        pub(super) fn events() -> Vec<Point> {
            TRACE.with(|trace| std::mem::take(&mut trace.borrow_mut().events))
        }

        pub(super) fn observe(point: Point) -> io::Result<()> {
            TRACE.with(|trace| {
                let mut trace = trace.borrow_mut();
                trace.events.push(point);
                if trace.exit == Some(point) {
                    std::process::exit(51);
                }
                if trace.fail == Some(point) {
                    return Err(io::Error::other("injected checkpoint sync failure"));
                }
                Ok(())
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use probe::Point::{PayloadSync, RegistrationSync, WalReuse};
        const SOURCE: Hash = [7; 32];

        fn setup(root: &Path, data: &[u8]) -> (PathBuf, DownloadCheckpoint, Session) {
            let destination = root.join("output");
            let hash = Sha256::digest(data).into();
            let limit = 100.max(data.len() as u64);
            let receipt = prepare(&destination, data.len() as u64, hash, limit, SOURCE)
                .unwrap_or_else(|failure| panic!("{}", failure.error));
            let mut session =
                Session::reopen_with(&destination, &receipt, SOURCE, |_| Ok(()), || false).unwrap();
            assert_eq!(session.limit(), limit);
            session.confirm_source(data.len() as u64, hash).unwrap();
            (destination, receipt, session)
        }

        #[test]
        fn replay_preserves_cumulative_hash_and_rejects_changes_between_passes() {
            let root = tempfile::tempdir().unwrap();
            let mut data = vec![1; 70_000];
            data.extend(vec![2; 150_000]);
            let (output, receipt, mut session) = setup(root.path(), &data);
            session.commit(&data[..70_000], || false).unwrap();
            session.commit(&data[70_000..], || false).unwrap();
            drop(session);
            let dir = receipt.staging_id().directory(root.path());
            let part = dir.join(PART);
            let wal = dir.join(PENDING);
            let reopen =
                || Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false).unwrap();
            let hash: Hash = Sha256::digest(&data).into();
            fs::write(&part, &data[..144_000]).unwrap();
            let interrupted = reopen();
            #[cfg(unix)]
            let mut interrupted = interrupted;
            #[cfg(unix)]
            {
                fs::write(&wal, vec![3; 150_000]).unwrap();
                assert!(interrupted.confirm_source(data.len() as u64, hash).is_err());
                assert_eq!(fs::metadata(&part).unwrap().len(), 144_000);
            }
            drop(interrupted);
            fs::write(&wal, &data[70_000..]).unwrap();
            let mut session = reopen();
            session.confirm_source(data.len() as u64, hash).unwrap();
            assert_eq!(fs::read(&part).unwrap(), data);
            assert_eq!(session.digest(), hash);
            drop(session);
            fs::write(&wal, b"no replay needed").unwrap();
            let mut complete = reopen();
            complete.confirm_source(data.len() as u64, hash).unwrap();
            assert_eq!(complete.digest(), hash);
        }

        #[test]
        fn checkpoint_bridge_only_exposes_pure_io_leaves() {
            for source in [
                io::Error::from_raw_os_error(2),
                io::Error::other("private wrapper"),
            ] {
                let os = source.raw_os_error();
                let error = checkpoint_error(
                    "read checkpoint",
                    failure(CheckpointIssue::Missing, Some(source)),
                );
                assert!(matches!(
                    error,
                    Error::DownloadCheckpointRejected {
                        issue: CheckpointIssue::Missing,
                        ..
                    }
                ));
                assert_eq!(error.io_error().and_then(io::Error::raw_os_error), os);
                assert_eq!(std::error::Error::source(&error).is_some(), os.is_some());
            }
        }

        #[tokio::test]
        async fn staging_commitments_count_one_payload_and_preserve_checkpoint_errors() {
            let root = tempfile::tempdir().unwrap();
            let (output, receipt, session) = setup(root.path(), &[1; 2048]);
            assert_eq!(
                crate::managed::discard_download_checkpoint(
                    crate::LocalAbsolutePath::parse(&output).unwrap(),
                    &receipt
                )
                .await
                .unwrap(),
                DownloadStagingReclaim::Preserved(DownloadStagingState::Active)
            );
            drop(session);
            let inventory = inspect_download_staging(
                crate::LocalAbsolutePath::parse(root.path()).unwrap(),
                DownloadStagingInspectOptions::default(),
            )
            .await
            .unwrap();
            assert_eq!(inventory.reserved, Some(MAX_REGISTRATION + 4096));
            let required = 2 * MAX_REGISTRATION + 4096 + 100;
            let admit = |max| {
                let quota = StagingQuota::new(Some(max), Some(2)).unwrap();
                admit_staging(&output, 100, false, quota, StagingAutoCleanup::Disabled)
            };
            assert!(matches!(
                admit(required - 1),
                Err(Error::LimitExceeded {
                    resource: crate::LimitResource::StagingBytes,
                    ..
                })
            ));
            drop(admit(required).expect("exact-fit staging admission failed"));
            assert_eq!(
                crate::managed::discard_download_checkpoint(
                    crate::LocalAbsolutePath::parse(&output).unwrap(),
                    &receipt
                )
                .await
                .unwrap(),
                DownloadStagingReclaim::Reclaimed
            );
            let err = Registered::open(&output, &receipt, false).err().unwrap();
            let bridge = err.downcast::<CheckpointFailure>().unwrap();
            assert_eq!(bridge.issue, CheckpointIssue::Missing);
            assert!(bridge.source.unwrap().raw_os_error().is_some());
            assert_eq!(
                crate::managed::discard_download_checkpoint(
                    crate::LocalAbsolutePath::parse(&output).unwrap(),
                    &receipt
                )
                .await
                .unwrap(),
                DownloadStagingReclaim::Missing
            );
        }

        #[test]
        fn discard_distinguishes_active_mismatched_and_invalid_checkpoints() {
            let root = tempfile::tempdir().unwrap();
            let (output, receipt, session) = setup(root.path(), b"x");
            assert_eq!(
                discard_download_checkpoint(&output, &receipt).unwrap(),
                DownloadStagingReclaim::Preserved(DownloadStagingState::Active)
            );
            drop(session);
            let mut wrong = receipt.clone();
            wrong.0[17] ^= 1;
            assert!(matches!(
                discard_download_checkpoint(&output, &wrong),
                Err(Error::DownloadCheckpointRejected {
                    issue: CheckpointIssue::Mismatch,
                    ..
                })
            ));
            let stranger = receipt.staging_id().directory(root.path()).join("stranger");
            fs::write(&stranger, b"keep").unwrap();
            assert!(matches!(
                discard_download_checkpoint(&output, &receipt),
                Err(Error::DownloadCheckpointRejected {
                    issue: CheckpointIssue::Invalid,
                    ..
                })
            ));
            assert_eq!(fs::read(&stranger).unwrap(), b"keep");
            fs::remove_file(stranger).unwrap();
            discard_download_checkpoint(&output, &receipt).unwrap();
        }

        #[cfg(windows)]
        #[test]
        fn unlocked_registration_handle_preserves_windows_sharing_error() -> io::Result<()> {
            use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
            let root = tempfile::tempdir()?;
            let (output, receipt, writer) = setup(root.path(), b"x");
            drop(writer);
            let marker = receipt
                .staging_id()
                .directory(root.path())
                .join(REGISTRATION);
            let held = native::open_existing_private_writable(&marker)?;
            let Err(Error::LocalIo { source, .. }) = discard_download_checkpoint(&output, &receipt)
            else {
                panic!("an unlocked handle is not an active checkpoint");
            };
            assert_eq!(source.raw_os_error(), Some(ERROR_SHARING_VIOLATION as i32));
            drop(held);
            discard_download_checkpoint(&output, &receipt).unwrap();
            Ok(())
        }

        #[test]
        fn terminal_phase_precedes_reads_and_cleanup_needs_no_payload() -> io::Result<()> {
            for remove_part in [true, false] {
                let root = tempfile::tempdir()?;
                let (output, receipt, mut writer) = setup(root.path(), b"abc");
                writer.commit(b"abc", || false)?;
                writer.preflight_with(|| false)?;
                writer.begin_publication()?;
                writer.link()?;
                drop(writer);
                let notified = std::cell::Cell::new(None);
                let mut writer = Session::reopen_with(
                    &output,
                    &receipt,
                    SOURCE,
                    |phase| {
                        notified.set(Some(phase));
                        Ok(())
                    },
                    || {
                        assert_eq!(notified.get(), Some(Phase::PublicationPending));
                        false
                    },
                )?;
                assert_eq!(notified.take(), Some(Phase::PublicationPending));
                let (total, hash) = writer.expected();
                writer.confirm_source(total, hash)?;
                assert!(writer.link().is_err());
                writer.finish_publication()?;
                if remove_part {
                    fs::remove_file(receipt.staging_id().directory(root.path()).join(PART))?;
                } else {
                    fs::write(&output, b"changed")?;
                }
                let error = Session::reopen_with(
                    &output,
                    &receipt,
                    SOURCE,
                    |phase| {
                        notified.set(Some(phase));
                        Ok(())
                    },
                    || panic!("cleanup must not scan the payload"),
                )
                .err()
                .unwrap();
                assert_eq!(notified.get(), Some(Phase::CleanupPending));
                assert_eq!(
                    error.downcast::<CheckpointFailure>().unwrap().issue,
                    CheckpointIssue::PublicationPending
                );
                discard_download_checkpoint(&output, &receipt).unwrap();
                assert_eq!(
                    fs::read(output)?,
                    if remove_part {
                        b"abc".as_slice()
                    } else {
                        b"changed"
                    }
                );
            }
            Ok(())
        }

        #[test]
        fn interrupted_scans_release_the_lease_before_reading_the_whole_payload() -> io::Result<()>
        {
            let root = tempfile::tempdir()?;
            let data = vec![42; 1024 * 1024];
            let (output, receipt, mut writer) = setup(root.path(), &data);
            writer.commit(&data, || false)?;
            probe::arm(None, None);
            let cancel_after_read = || probe::hashed() > 0;
            let err = writer.preflight_with(cancel_after_read).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Interrupted);
            assert!((1..data.len()).contains(&probe::hashed()));
            assert!(writer.begin_publication().is_err());
            probe::arm(None, None);
            let err = Session::reopen_with(
                &output,
                &receipt,
                SOURCE,
                |_| panic!("unexpected publication"),
                cancel_after_read,
            )
            .err()
            .unwrap();
            assert_eq!(err.kind(), io::ErrorKind::Interrupted);
            assert!((1..data.len()).contains(&probe::hashed()));
            probe::arm(None, None);
            let mut recovered =
                Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false)?;
            assert_eq!(probe::hashed(), data.len());
            recovered.confirm_source(data.len() as u64, Sha256::digest(&data).into())?;
            assert!(!recovered.preflight_with(|| false)?);
            assert_eq!(probe::hashed(), data.len());
            drop(recovered);
            assert_eq!(
                discard_download_checkpoint(&output, &receipt).unwrap(),
                DownloadStagingReclaim::Reclaimed
            );
            drop(writer);
            Ok(())
        }

        #[test]
        fn publication_rechecks_destination_before_recording_intent() -> io::Result<()> {
            let root = tempfile::tempdir()?;
            let (output, receipt, mut writer) = setup(root.path(), b"x");
            writer.commit(b"x", || false)?;
            writer.preflight_with(|| false)?;
            fs::write(&output, b"keep")?;
            assert_eq!(
                writer.begin_publication().unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert!(writer.link().is_err());
            drop(writer);
            assert_eq!(
                Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false)?.phase(),
                Phase::Transferring
            );
            assert_eq!(fs::read(output)?, b"keep");
            Ok(())
        }

        #[test]
        fn full_payload_rejects_consistent_slots_with_a_false_prefix_hash() -> io::Result<()> {
            let root = tempfile::tempdir()?;
            let (output, receipt, mut writer) = setup(root.path(), b"ab");
            writer.commit(b"a", || false)?;
            writer.commit(b"b", || false)?;
            drop(writer);
            let directory = receipt.staging_id().directory(root.path());
            let mut file = native::open_existing_private_writable(&directory.join(REGISTRATION))?;
            for index in 0..2 {
                let start = SeekFrom::Start((HEADER + index * SLOT) as u64);
                file.seek(start)?;
                let mut raw = [0; SLOT];
                file.read_exact(&mut raw)?;
                let mut slot: Progress = decode(&raw)?;
                if index == 0 {
                    slot.hash_d[0] ^= 1;
                } else {
                    slot.hash_c[0] ^= 1;
                }
                file.seek(start)?;
                file.write_all(&encode::<SLOT>(&slot)?)?;
            }
            drop(file);
            let owned = Registered::open(&output, &receipt, false)?;
            let current = progress(&owned.handles()?.lease, &owned.header)?;
            assert_eq!(current.hash_d, Hash::from(Sha256::digest(b"ab")));
            drop(owned);
            let error = Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false)
                .err()
                .unwrap();
            assert_eq!(
                error.downcast::<CheckpointFailure>().unwrap().issue,
                CheckpointIssue::Invalid
            );
            Ok(())
        }

        #[test]
        fn crash_recovery_syncs_before_wal_reuse_or_publication() -> io::Result<()> {
            const ROLE: &str = "VERYSYNC_CHECKPOINT_EXIT_BEFORE_SYNC";
            if let Some(role) = std::env::var_os(ROLE) {
                let root = std::env::current_dir()?;
                let receipt = DownloadCheckpoint::from_bytes(&fs::read(root.join("receipt"))?)
                    .map_err(io::Error::other)?;
                let mut writer = Session::reopen_with(
                    &root.join("output"),
                    &receipt,
                    SOURCE,
                    |_| Ok(()),
                    || false,
                )?;
                let (total, hash) = writer.expected();
                writer.confirm_source(total, hash)?;
                let point = match role.to_str() {
                    Some("slot") => RegistrationSync,
                    Some("payload") => PayloadSync,
                    _ => return Err(invalid()),
                };
                probe::arm(None, Some(point));
                writer.commit(b"abc", || false)?;
                panic!("the child missed the requested crash point");
            }

            for (data, role) in [
                (b"abc".as_slice(), "payload"),
                (b"abcdef", "payload"),
                (b"abc", "slot"),
            ] {
                let root = tempfile::tempdir()?;
                let (output, receipt, writer) = setup(root.path(), data);
                drop(writer);
                fs::write(root.path().join("receipt"), receipt.as_bytes())?;
                let child = std::process::Command::new(std::env::current_exe()?)
                    .args(["--exact", "managed::transfer_staging::checkpoint::tests::crash_recovery_syncs_before_wal_reuse_or_publication"])
                    .current_dir(root.path())
                    .env(ROLE, role)
                    .output()?;
                assert_eq!(child.status.code(), Some(51), "{child:?}");
                let path = receipt.staging_id().directory(root.path()).join(PART);
                let before = if role == "slot" {
                    b"".as_slice()
                } else {
                    b"abc"
                };
                probe::arm(None, None);
                let mut writer =
                    Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false)?;
                assert_eq!(writer.offset(), 3);
                assert!(writer.confirm_source(data.len() as u64, [0; 32]).is_err());
                assert!(probe::events().is_empty());
                assert_eq!(fs::read(&path)?, before);
                writer.confirm_source(data.len() as u64, Sha256::digest(data).into())?;
                assert_eq!(fs::read(&path)?, b"abc");
                if data.len() == 6 {
                    writer.commit(b"def", || false)?;
                    assert_eq!(
                        probe::events(),
                        [
                            RegistrationSync,
                            PayloadSync,
                            WalReuse,
                            RegistrationSync,
                            PayloadSync
                        ]
                    );
                } else {
                    assert_eq!(probe::events(), [RegistrationSync, PayloadSync]);
                }
                writer.preflight_with(|| false)?;
                writer.begin_publication()?;
                assert_eq!(probe::events(), [RegistrationSync]);
                writer.link()?;
                writer.finish_publication()?;
                discard_download_checkpoint(&output, &receipt).unwrap();
                assert_eq!(fs::read(output)?, data);
            }
            Ok(())
        }

        #[test]
        fn failed_recovery_barriers_require_a_new_lease() -> io::Result<()> {
            for failure in [RegistrationSync, PayloadSync] {
                for length in [1, 3] {
                    let root = tempfile::tempdir()?;
                    let (output, receipt, mut writer) = setup(root.path(), b"abcdef");
                    writer.commit(b"abc", || false)?;
                    drop(writer);
                    let directory = receipt.staging_id().directory(root.path());
                    let part = directory.join(PART);
                    native::open_existing_private_writable(&part)?.set_len(length)?;
                    let mut writer =
                        Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false)?;
                    let (total, hash) = writer.expected();
                    probe::arm(Some(failure), None);
                    assert_eq!(
                        writer.confirm_source(total, hash).unwrap_err().kind(),
                        io::ErrorKind::Other
                    );
                    if failure == RegistrationSync {
                        assert_eq!(probe::events(), [RegistrationSync]);
                        assert_eq!(fs::metadata(&part)?.len(), length);
                    } else {
                        assert_eq!(probe::events(), [RegistrationSync, PayloadSync]);
                        assert_eq!(fs::read(&part)?, b"abc");
                    }
                    probe::arm(None, None);
                    assert!(writer.confirm_source(total, hash).is_err());
                    assert!(writer.commit(b"def", || false).is_err());
                    assert!(writer.preflight_with(|| false).is_err());
                    assert!(writer.begin_publication().is_err());
                    assert!(writer.link().is_err());
                    assert!(probe::events().is_empty());
                    assert_eq!(fs::read(directory.join(PENDING))?, b"abc");
                    drop(writer);
                    discard_download_checkpoint(&output, &receipt).unwrap();
                }
            }
            Ok(())
        }

        #[test]
        fn recovered_publication_requires_confirmed_durable_data() -> io::Result<()> {
            let root = tempfile::tempdir()?;
            let (output, receipt, mut writer) = setup(root.path(), b"abc");
            writer.commit(b"abc", || false)?;
            writer.preflight_with(|| false)?;
            writer.begin_publication()?;
            writer.link()?;
            drop(writer);
            probe::arm(None, None);
            assert!(
                Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false)?
                    .finish_publication()
                    .is_err()
            );
            assert!(probe::events().is_empty());
            for failure in [Some(RegistrationSync), Some(PayloadSync), None] {
                let mut writer =
                    Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false)?;
                assert_eq!(writer.phase(), Phase::PublicationPending);
                let (total, hash) = writer.expected();
                probe::arm(failure, None);
                assert!(writer.confirm_source(total, [0; 32]).is_err());
                assert!(probe::events().is_empty());
                let result = writer.confirm_source(total, hash);
                assert!(writer.link().is_err());
                if failure.is_some() {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
                    assert!(writer.finish_publication().is_err());
                } else {
                    result?;
                    writer.finish_publication()?;
                    assert_eq!(
                        probe::events(),
                        [RegistrationSync, PayloadSync, RegistrationSync]
                    );
                }
            }
            discard_download_checkpoint(&output, &receipt).unwrap();
            assert_eq!(fs::read(output)?, b"abc");
            Ok(())
        }

        #[test]
        fn empty_file_publishes_across_directories_and_survives_discard() {
            let root = tempfile::tempdir().unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
            }
            let (output, receipt, mut session) = setup(root.path(), b"");
            assert_eq!(session.offset(), 0);
            assert!(session.commit(&[], || false).is_err());
            session.preflight_with(|| false).unwrap();
            session.begin_publication().unwrap();
            session.link().unwrap();
            drop(session);
            let session =
                Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false).unwrap();
            assert_eq!(session.phase(), Phase::PublicationPending);
            assert_eq!(
                native::observed_file_stamp(&File::open(&output).unwrap())
                    .unwrap()
                    .links,
                3
            );
            drop(session);
            assert_eq!(
                discard_download_checkpoint(&output, &receipt).unwrap(),
                DownloadStagingReclaim::Reclaimed
            );
            assert_eq!(fs::read(output).unwrap(), b"");
        }

        #[test]
        fn half_append_is_repaired_only_after_source_confirmation() {
            let root = tempfile::tempdir().unwrap();
            let (output, receipt, mut session) = setup(root.path(), b"abcdef");
            session.commit(b"ab", || false).unwrap();
            session.commit(b"cdef", || false).unwrap();
            drop(session);
            let directory = receipt.staging_id().directory(root.path());
            let part = directory.join(PART);
            native::open_existing_private_writable(&part)
                .unwrap()
                .set_len(4)
                .unwrap();
            let mut session =
                Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false).unwrap();
            assert!(session.confirm_source(6, [9; 32]).is_err());
            assert_eq!(fs::read(&part).unwrap(), b"abcd");
            session
                .confirm_source(6, Sha256::digest(b"abcdef").into())
                .unwrap();
            assert_eq!(fs::read(&part).unwrap(), b"abcdef");
            session.preflight_with(|| false).unwrap();
            session.begin_publication().unwrap();
            session.link().unwrap();
            session.finish_publication().unwrap();
            let moved = root.path().join("moved");
            fs::rename(&output, &moved).unwrap();
            fs::hard_link(&moved, root.path().join("extra")).unwrap();
            fs::remove_file(&part).unwrap();
            fs::remove_file(directory.join(PENDING)).unwrap();
            discard_download_checkpoint(&output, &receipt).unwrap();
            assert!(!directory.exists());
            assert_eq!(fs::read(moved).unwrap(), b"abcdef");
        }

        #[test]
        fn torn_slot_blocks_reopen_but_private_discard_needs_no_content_hash() {
            let root = tempfile::tempdir().unwrap();
            let (output, receipt, mut session) = setup(root.path(), b"abcdef");
            session.commit(b"abc", || false).unwrap();
            session.commit(b"def", || false).unwrap();
            drop(session);
            let directory = receipt.staging_id().directory(root.path());
            let mut marker =
                native::open_existing_private_writable(&directory.join(REGISTRATION)).unwrap();
            marker
                .seek(SeekFrom::Start((HEADER + SLOT + 12) as u64))
                .unwrap();
            marker.write_all(&[0xff]).unwrap();
            drop(marker);
            fs::write(directory.join(PART), b"broken").unwrap();
            assert!(Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false).is_err());
            assert_eq!(
                inspect_entries(root.path()).unwrap()[0].state,
                DownloadStagingState::Unverified
            );
            let foreign = root.path().join("foreign");
            fs::hard_link(directory.join(PART), &foreign).unwrap();
            assert!(discard_download_checkpoint(&output, &receipt).is_err());
            fs::remove_file(foreign).unwrap();
            discard_download_checkpoint(&output, &receipt).unwrap();
            assert!(!directory.exists());
        }

        #[test]
        fn inventory_and_reclaim_preserve_v2_and_refuse_substitutions() {
            let root = tempfile::tempdir().unwrap();
            let (output, receipt, session) = setup(root.path(), b"a");
            assert_eq!(
                inspect_entries(root.path()).unwrap()[0].state,
                DownloadStagingState::Active
            );
            drop(session);
            assert_eq!(
                reclaim_entry(root.path(), &receipt.staging_id()).unwrap(),
                DownloadStagingReclaim::Preserved(DownloadStagingState::Checkpointed)
            );
            assert_eq!(
                DownloadCheckpoint::from_bytes(receipt.as_bytes()).unwrap(),
                receipt
            );
            assert!(DownloadCheckpoint::from_bytes(&receipt.as_bytes()[..48]).is_err());
            assert!(
                Session::reopen_with(&output, &receipt, [0; 32], |_| Ok(()), || false).is_err()
            );
            assert!(discard_download_checkpoint(&root.path().join("other"), &receipt).is_err());
            let mut other = receipt.clone();
            other.0[48] ^= 1;
            assert!(discard_download_checkpoint(&output, &other).is_err());
            let path = receipt.staging_id().directory(root.path());
            let unexpected = path.join("extra");
            fs::write(&unexpected, b"x").unwrap();
            assert!(discard_download_checkpoint(&output, &receipt).is_err());
            fs::remove_file(unexpected).unwrap();
            fs::remove_file(path.join(PENDING)).unwrap();
            assert!(Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false).is_err());
            assert!(!path.join(PENDING).exists());
            discard_download_checkpoint(&output, &receipt).unwrap();
        }

        #[test]
        fn link_never_overwrites_a_destination_created_after_preflight() {
            let root = tempfile::tempdir().unwrap();
            let (output, receipt, mut session) = setup(root.path(), b"x");
            session.commit(b"x", || false).unwrap();
            session.preflight_with(|| false).unwrap();
            session.begin_publication().unwrap();
            fs::write(&output, b"keep").unwrap();
            assert_eq!(
                session.link().unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            drop(session);
            discard_download_checkpoint(&output, &receipt).unwrap();
            assert_eq!(fs::read(output).unwrap(), b"keep");
        }

        #[test]
        fn interrupted_wal_cannot_advance_or_reuse_a_writer() {
            let root = tempfile::tempdir().unwrap();
            let (output, receipt, mut session) = setup(root.path(), b"abc");
            session.commit(b"a", || false).unwrap();
            let calls = std::cell::Cell::new(0);
            let err = session
                .commit(b"bc", || {
                    calls.set(calls.get() + 1);
                    calls.get() == 2
                })
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Interrupted);
            assert!(session
                .confirm_source(3, Sha256::digest(b"abc").into())
                .is_err());
            drop(session);
            let session =
                Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false).unwrap();
            assert_eq!(session.offset(), 1);
            drop(session);
            discard_download_checkpoint(&output, &receipt).unwrap();
        }

        #[test]
        fn partial_append_rejects_changed_overlap_and_wal_suffix() {
            let root = tempfile::tempdir().unwrap();
            let (output, receipt, mut session) = setup(root.path(), b"abc");
            session.commit(b"abc", || false).unwrap();
            drop(session);
            let directory = receipt.staging_id().directory(root.path());
            fs::write(directory.join(PART), b"x").unwrap();
            assert!(Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false).is_err());
            fs::write(directory.join(PART), b"a").unwrap();
            fs::write(directory.join(PENDING), b"abd").unwrap();
            assert!(Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false).is_err());
            assert_eq!(fs::read(directory.join(PART)).unwrap(), b"a");
            discard_download_checkpoint(&output, &receipt).unwrap();
        }

        #[test]
        fn conflicting_valid_slots_never_authorize_an_external_link() {
            let root = tempfile::tempdir().unwrap();
            let (output, receipt, mut session) = setup(root.path(), b"ab");
            session.commit(b"a", || false).unwrap();
            session.commit(b"b", || false).unwrap();
            drop(session);
            let directory = receipt.staging_id().directory(root.path());
            let mut file =
                native::open_existing_private_writable(&directory.join(REGISTRATION)).unwrap();
            let start = SeekFrom::Start((HEADER + SLOT) as u64);
            file.seek(start).unwrap();
            let mut raw = [0; SLOT];
            file.read_exact(&mut raw).unwrap();
            let mut slot: Progress = decode(&raw).unwrap();
            slot.hash_c[0] ^= 1;
            file.seek(start).unwrap();
            file.write_all(&encode::<SLOT>(&slot).unwrap()).unwrap();
            drop(file);
            assert!(Session::reopen_with(&output, &receipt, SOURCE, |_| Ok(()), || false).is_err());
            fs::hard_link(directory.join(PART), &output).unwrap();
            assert!(discard_download_checkpoint(&output, &receipt).is_err());
            fs::remove_file(&output).unwrap();
            discard_download_checkpoint(&output, &receipt).unwrap();
        }

        #[cfg(unix)]
        #[test]
        fn parent_alias_is_resolved_but_cannot_be_redirected() {
            let root = tempfile::tempdir().unwrap();
            let alias = root.path().join("alias");
            std::os::unix::fs::symlink(root.path(), &alias).unwrap();
            let (output, receipt, mut session) = setup(&alias, b"");
            session.preflight_with(|| false).unwrap();
            session.begin_publication().unwrap();
            let other = tempfile::tempdir().unwrap();
            fs::remove_file(&alias).unwrap();
            std::os::unix::fs::symlink(other.path(), &alias).unwrap();
            assert!(session.link().is_err());
            assert!(!output.exists());
            drop(session);
            discard_download_checkpoint(&root.path().join("output"), &receipt).unwrap();
        }

        #[test]
        fn source_hash_preserves_remote_components_and_style() {
            use crate::{
                files::{ResourcePath, ResourceVolumeId},
                DeviceId, PathStyle,
            };
            let device = DeviceId::parse(&["AAAAAAA"; 8].join("-")).unwrap();
            let fingerprint = |style, first, second| {
                let path = ResourcePath::root(ResourceVolumeId::parse("volume").unwrap(), style)
                    .child(&crate::PathSegment::parse(first).expect("first component"))
                    .unwrap()
                    .child(&crate::PathSegment::parse(second).expect("second component"))
                    .unwrap();
                source_fingerprint(&device, "linux", &path)
            };
            let original = fingerprint(PathStyle::Unix, "ab", "c");
            assert_ne!(original, fingerprint(PathStyle::Unix, "a", "bc"));
            assert_ne!(original, fingerprint(PathStyle::Windows, "ab", "c"));
        }
    }
}

#[cfg(all(test, unix))]
#[test]
fn direct_output_removes_only_an_unchanged_private_file() -> io::Result<()> {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let temp = tempfile::tempdir()?;
    let root = native::private_test_directory(temp.path());
    let path = root.join("output");
    let mut output = DirectOutput::create(path.clone())?;
    output.write(b"partial")?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    drop(output);
    assert!(!path.try_exists()?);
    let mut output = DirectOutput::create(path.clone())?;
    fs::rename(&path, root.join("moved"))?;
    fs::write(&path, b"replacement")?;
    assert!(output.discard().is_err());
    assert_eq!(fs::read(&path)?, b"replacement");
    let mut output = DirectOutput::create(root.join("changed"))?;
    fs::write(root.join("changed"), b"other writer")?;
    assert!(output.discard().is_err());
    let alias = temp.path().join("alias");
    symlink(&root, &alias)?;
    assert!(DirectOutput::create(alias.join("escape")).is_err());
    let mut shared = DirectOutput::create(root.join("shared"))?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
    assert!(shared.discard().is_err());
    assert!(root.join("shared").try_exists()?);
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn staging_cleanup_requires_a_complete_scan_and_an_exclusive_writing_lease() -> Result<()> {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("output");
    let allocate = || DownloadStaging::allocate(&output).map_err(|f| f.error);
    let (retained, retained_file) = allocate()?;
    retained.handoff()?;
    assert!(retained.prepare_to_publish().is_err());
    drop((retained, retained_file));
    let (active, file) = allocate()?;
    let (publishing, other) = allocate()?;
    publishing.prepare_to_publish()?;
    let pending = publishing.directory.clone();
    drop((publishing, other));
    for _ in 0..9 {
        drop(allocate()?);
    }
    let short = DownloadStagingCleanupOptions::new(InventoryLimit::new(1)?, Duration::ZERO);
    let error =
        reclaim_abandoned_download_staging(crate::LocalAbsolutePath::parse(root.path())?, short)
            .await
            .unwrap_err();
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: crate::LimitResource::InventoryEntries,
            limit: 1,
            ..
        }
    ));
    assert_eq!(
        error.location().entry(),
        "reclaim_abandoned_download_staging"
    );
    assert_eq!(error.location().parameter(), None);
    assert_eq!(error.stage(), crate::ErrorStage::Preflight);
    assert!(pending.exists());

    assert_eq!(inspect_entries(root.path())?.len(), 12);
    assert_eq!(
        reclaim_abandoned_download_staging(
            crate::LocalAbsolutePath::parse(root.path())?,
            DownloadStagingCleanupOptions::default()
        )
        .await?,
        0
    );
    let cleanup = DownloadStagingCleanupOptions::new(InventoryLimit::default(), Duration::ZERO);
    assert_eq!(
        reclaim_abandoned_download_staging(crate::LocalAbsolutePath::parse(root.path())?, cleanup)
            .await?,
        8
    );
    assert!(pending.is_dir() && active.directory.is_dir());
    let id = DownloadStagingId(active.token().to_hex());
    drop((active, file));
    assert_eq!(
        reclaim_download_staging(crate::LocalAbsolutePath::parse(root.path())?, &id).await?,
        DownloadStagingReclaim::Reclaimed
    );
    assert!(InventoryLimit::new(0).is_err() && InventoryLimit::new(1025).is_err());
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn staging_io_failures_retain_the_public_operation() -> Result<()> {
    let root = tempfile::tempdir().unwrap();
    let missing = crate::LocalAbsolutePath::new(root.path().join("missing"))?;
    let receipt = checkpoint::DownloadCheckpoint::from_bytes(&[checkpoint::MAGIC; 49])?;
    let id = receipt.staging_id();
    let directory = id.directory(root.path());
    native::create_directory(&directory).unwrap();
    let output = crate::LocalAbsolutePath::new(root.path().join("output"))?;
    for (error, entry) in [
        (
            inspect_download_staging(missing.clone(), Default::default())
                .await
                .unwrap_err(),
            "inspect_download_staging",
        ),
        (
            reclaim_download_staging(missing.clone(), &id)
                .await
                .unwrap_err(),
            "reclaim_download_staging",
        ),
        (
            reclaim_abandoned_download_staging(missing, Default::default())
                .await
                .unwrap_err(),
            "reclaim_abandoned_download_staging",
        ),
        (
            discard_download_checkpoint(output, &receipt)
                .await
                .unwrap_err(),
            "discard_download_checkpoint",
        ),
    ] {
        assert!(matches!(error, Error::LocalIo { .. }), "{error:?}");
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), None);
        assert_eq!(error.stage(), crate::ErrorStage::Persist);
        assert!(std::error::Error::source(&error).is_some());
    }
    assert!(directory.is_dir());
    Ok(())
}
