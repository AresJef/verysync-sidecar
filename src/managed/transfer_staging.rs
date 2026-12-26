//! Private local staging for a single authenticated file download.

use std::{
    ffi::{OsStr, OsString},
    fmt,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use crate::internal::fs_safe;
use serde::{Deserialize, Serialize};

use super::native;
use crate::{DownloadStagingToken, Error, Result};

const PREFIX: &str = ".verysync-download-";
const PART: &str = "download.part";
const FILE_ANCHOR: &str = "payload.anchor";
const REGISTRATION: &str = "registration";
const MAX_REGISTRATION: u64 = 16 * 1024;
const WRITING: u8 = b'W';
const PUBLISHING: u8 = b'P';
const HANDED_OFF: u8 = b'H';

/// Opaque identifier for one verified download, usable after process restart.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct DownloadStagingId(String);

impl DownloadStagingId {
    /// Parse the identifier returned by the staging inventory.
    pub fn parse(id: &str) -> Result<Self> {
        if id.len() != 32
            || !id
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::InvalidPath {
                reason: "invalid download staging identifier",
            });
        }
        Ok(Self(id.to_owned()))
    }

    /// Return the portable identifier, without any local paths or remote data.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn directory(&self, parent: &Path) -> PathBuf {
        parent.join(format!("{PREFIX}{}", self.as_str()))
    }
}

impl fmt::Display for DownloadStagingId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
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
                && !registration
                    .as_ref()
                    .is_some_and(|(leaf, _)| *leaf == entry.path())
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
    pub(crate) fn allocate(
        destination: &Path,
    ) -> std::result::Result<(Self, File), StagingSetupFailure> {
        let parent = destination.parent().ok_or(Error::InvalidPath {
            reason: "the download destination must name a file within an existing directory",
        })?;
        let output = destination.file_name().ok_or(Error::InvalidPath {
            reason: "the download destination must have a filename",
        })?;
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| Error::ManagedFailure {
            reason: "could not create a private transfer identifier",
        })?;
        let token = DownloadStagingToken::from_bytes(id);
        let id = DownloadStagingId(token.to_string());
        let directory = id.directory(parent);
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
        let mut lease: &File = &self.lease;
        lease
            .rewind()
            .and_then(|()| lease.write_all(&[phase]))
            .and_then(|()| lease.sync_all())
            .map_err(|source| local("save the private download lifecycle", source))
    }

    pub(crate) fn file_stamp(&self, file: &File, bytes: u64) -> Result<StagedFileStamp> {
        let stamp = native::observed_file_stamp(file)
            .map_err(|source| local("inspect the staged download handle", source))?;
        if stamp.bytes != bytes || stamp.links != 2 || stamp.identity != self.registration.payload {
            return Err(Error::ResourceTransferRejected {
                reason: "the private download file changed before verification",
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
            return Err(Error::ResourceTransferRejected {
                reason: "the private download file changed before publication",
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

/// Read the registered and legacy staging entries under one destination parent.
///
/// Inspect only a trusted, caller-controlled parent. The inventory observes
/// ownership through the operating system. States may change immediately
/// after the call. Unverified and caller-retained entries need manual review.
pub fn inspect_download_staging(destination_parent: &Path) -> Result<Vec<DownloadStagingEntry>> {
    let _parent = open_parent(destination_parent)?;
    let entries = fs::read_dir(destination_parent)
        .map_err(|source| local("list private download staging", source))?;
    let mut inventory = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| local("read the private staging list", source))?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|name| name.strip_prefix(PREFIX)) else {
            continue;
        };
        let Ok(id) = DownloadStagingId::parse(id) else {
            continue;
        };
        let (state, bytes) = match admission(destination_parent, &entry.path(), false) {
            Admission::Ready(owned) => (DownloadStagingState::Abandoned, Some(owned.bytes)),
            Admission::Preserve(state, bytes) => (state, bytes),
            Admission::Missing => continue,
        };
        inventory.push(DownloadStagingEntry { id, state, bytes });
    }
    inventory.sort_unstable_by(|left, right| left.id.as_str().cmp(right.id.as_str()));
    Ok(inventory)
}

/// Explicitly reclaim one abandoned verified download in a trusted destination parent.
///
/// This only changes registered staging that still belongs to the specified
/// operation, under its exclusive lock. It protects active and caller-retained
/// entries, older entries without a registration, and a published destination.
/// If another program may change this private directory, coordinate with it
/// before reclaiming. A local I/O error can interrupt reclamation. Inspect the
/// same identifier before retrying and preserve any unverified files.
pub fn reclaim_download_staging(
    destination_parent: &Path,
    id: &DownloadStagingId,
) -> Result<DownloadStagingReclaim> {
    let _parent = open_parent(destination_parent)?;
    let directory = id.directory(destination_parent);
    match admission(destination_parent, &directory, true) {
        Admission::Missing => Ok(DownloadStagingReclaim::Missing),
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
        return Err(Error::InvalidPath {
            reason: "the download staging parent must be an absolute directory",
        });
    }
    native::download_parent(path)
        .map_err(|source| local("open the caller's download staging parent", source))
}

enum Admission {
    Ready(OwnedStaging),
    Preserve(DownloadStagingState, Option<u64>),
    Missing,
}

struct OwnedStaging {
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
        fs::remove_dir(path)
    }
}

fn admission(parent: &Path, path: &Path, for_removal: bool) -> Admission {
    match checked_admission(parent, path, for_removal) {
        Ok(decision) => decision,
        Err(_) => Admission::Preserve(DownloadStagingState::Unverified, None),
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
        native::open_download_removal(&registration_path)?
    } else {
        native::open_existing_private_writable(&registration_path)?
    };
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
        if let Ok(file) = native::open_observed_resource(&output, false) {
            if native::observed_file_stamp(&file)?.identity == registered.payload {
                published_link = true;
            }
        }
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
    Error::LocalIo { operation, source }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let id = DownloadStagingId(token.to_string());
        let Err(failure) =
            DownloadStaging::register(directory.clone(), id, token, OsStr::new("selected"))
        else {
            panic!("the held directory must reject a new shared reader");
        };
        assert_eq!(failure.staging_id, Some(token));
        let Error::LocalIo { operation, source } = failure.error else {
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
            let Admission::Ready(probe) = admission(root.path(), &directory, false) else {
                panic!("writer did not release the registration");
            };
            probe.lease.try_clone().unwrap()
        };
        let inventory = inspect_download_staging(root.path())?;
        assert_eq!(inventory[0].state, DownloadStagingState::Abandoned);
        assert_eq!(
            reclaim_download_staging(root.path(), &inventory[0].id)?,
            DownloadStagingReclaim::Reclaimed
        );
        assert_eq!(fs::read(&target).unwrap(), b"published sample");
        assert!(inspect_download_staging(root.path())?.is_empty());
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
            let inventory = inspect_download_staging(root.path())?;
            assert_eq!(inventory.len(), 1);
            assert_eq!(
                inventory[0].state,
                DownloadStagingState::Unverified,
                "{change}"
            );
            assert_eq!(
                reclaim_download_staging(root.path(), &inventory[0].id)?,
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
            f.write_str("DownloadCheckpoint([redacted])")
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
        pub fn from_bytes(bytes: &[u8]) -> std::result::Result<Self, DownloadCheckpointRejection> {
            let raw: [u8; 49] = bytes
                .try_into()
                .map_err(|_| DownloadCheckpointRejection::Invalid)?;
            if raw[0] != MAGIC {
                return Err(DownloadCheckpointRejection::Invalid);
            }
            Ok(Self(raw))
        }

        /// Save these bytes unchanged before receiving any data.
        pub fn as_bytes(&self) -> &[u8; 49] {
            &self.0
        }

        /// Identify the corresponding private directory in staging inventory.
        pub fn staging_id(&self) -> DownloadStagingId {
            DownloadStagingId(self.token().to_string())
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
    pub enum DownloadCheckpointRejection {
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

    impl fmt::Display for DownloadCheckpointRejection {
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
    impl std::error::Error for DownloadCheckpointRejection {}

    fn invalid() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            DownloadCheckpointRejection::Invalid,
        )
    }
    fn active() -> io::Error {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            DownloadCheckpointRejection::Active,
        )
    }

    fn mismatch() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            DownloadCheckpointRejection::Mismatch,
        )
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
                    io::Error::new(err.kind(), DownloadCheckpointRejection::Missing)
                } else {
                    err
                }
            })?;
            let marker = path.join(REGISTRATION);
            let file = if removal {
                #[cfg(windows)]
                let file = native::open_download_removal(&marker).map_err(|err| {
                    if native::download_registration_busy(&marker, &err) {
                        active()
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
            let lease = fs_safe::LockedFile::exclusive(file).map_err(|err| match err {
                fs::TryLockError::WouldBlock => active(),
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
                    || (!removal && stamp.bytes > BATCH_SIZE as u64)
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
        Ok(Admission::Preserve(
            DownloadStagingState::Checkpointed,
            leaves.bytes,
        ))
    }

    fn discard_error(operation: &'static str, err: io::Error) -> Error {
        match err
            .get_ref()
            .and_then(|e| e.downcast_ref::<DownloadCheckpointRejection>())
        {
            Some(&reason) => Error::DownloadCheckpointRejected { reason },
            None => local(operation, err),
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
            .map_err(|err| discard_error("verify the download checkpoint before removal", err))
        {
            Ok(owned) => owned,
            Err(Error::DownloadCheckpointRejected {
                reason: DownloadCheckpointRejection::Missing,
            }) => return Ok(DownloadStagingReclaim::Missing),
            Err(Error::DownloadCheckpointRejected {
                reason: DownloadCheckpointRejection::Active,
            }) => {
                return Ok(DownloadStagingReclaim::Preserved(
                    DownloadStagingState::Active,
                ))
            }
            Err(err) => return Err(err),
        };
        discard(owned).map_err(|err| discard_error("remove private checkpoint staging", err))?;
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

        pub(crate) struct Session {
            owned: Registered,
            current: Progress,
            digest: Sha256,
            missing: Vec<u8>,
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
            getrandom::fill(&mut bytes).map_err(|_| Error::ManagedFailure {
                reason: "could not create a private transfer identifier",
            })?;
            let token = DownloadStagingToken::from_bytes(bytes);
            let id = DownloadStagingId(token.to_string());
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
            let mut buffer = vec![0; 128 * 1024];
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
                        return Err(io::Error::other(
                            DownloadCheckpointRejection::PublicationPending,
                        ));
                    }
                }
                let leaves = owned.leaves(current.phase, false)?;
                let mut file = leaves.part.ok_or_else(invalid)?;
                let stamp = native::observed_file_stamp(&file)?;
                let len = stamp.bytes;
                if !(current.c..=current.d).contains(&len) {
                    return Err(invalid());
                }
                let mut missing = Vec::new();
                let mut digest = Sha256::new();
                hash_prefix(&mut file, &mut digest, current.c, &mut cancelled)?;
                if digest.clone().finalize()[..] != current.hash_c {
                    return Err(invalid());
                }
                if len == current.d {
                    hash_prefix(&mut file, &mut digest, len - current.c, &mut cancelled)?;
                } else {
                    let mut pending = leaves.pending.ok_or_else(invalid)?;
                    let size = current.d - current.c;
                    if pending.metadata()?.len() != size {
                        return Err(invalid());
                    }
                    let mut batch = vec![0; size as usize];
                    pending.read_exact(&mut batch)?;
                    digest.update(&batch);
                    let written = (len - current.c) as usize;
                    let mut overlap = vec![0; written];
                    file.read_exact(&mut overlap)?;
                    if overlap != batch[..written] {
                        return Err(invalid());
                    }
                    batch.drain(..written);
                    missing = batch;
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
                    missing,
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
            #[cfg(test)]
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
                    if !self.missing.is_empty() {
                        file.seek(SeekFrom::Start(self.stamp.bytes))?;
                        file.write_all(&self.missing)?;
                    }
                    self.sync_payload(file)?;
                    self.missing.clear();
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
                    reason: DownloadCheckpointRejection::Mismatch
                })
            ));
            let stranger = receipt.staging_id().directory(root.path()).join("stranger");
            fs::write(&stranger, b"keep").unwrap();
            assert!(matches!(
                discard_download_checkpoint(&output, &receipt),
                Err(Error::DownloadCheckpointRejected {
                    reason: DownloadCheckpointRejection::Invalid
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
                    error.downcast::<DownloadCheckpointRejection>().unwrap(),
                    DownloadCheckpointRejection::PublicationPending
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
                error.downcast::<DownloadCheckpointRejection>().unwrap(),
                DownloadCheckpointRejection::Invalid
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
                inspect_download_staging(root.path()).unwrap()[0].state,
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
                inspect_download_staging(root.path()).unwrap()[0].state,
                DownloadStagingState::Active
            );
            drop(session);
            assert_eq!(
                reclaim_download_staging(root.path(), &receipt.staging_id()).unwrap(),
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
                    .child(first)
                    .unwrap()
                    .child(second)
                    .unwrap();
                source_fingerprint(&device, "linux", &path)
            };
            let original = fingerprint(PathStyle::Unix, "ab", "c");
            assert_ne!(original, fingerprint(PathStyle::Unix, "a", "bc"));
            assert_ne!(original, fingerprint(PathStyle::Windows, "ab", "c"));
        }
    }
}
