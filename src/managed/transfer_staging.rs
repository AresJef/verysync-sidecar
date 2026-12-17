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
    anchor: bool,
}

impl UnsealedStaging {
    fn discard(self, path: &Path) -> io::Result<()> {
        let reopened = check_staging_directory(path, &self.directory)?;
        let links = if self.anchor { 2 } else { 1 };
        let expected = [
            (REGISTRATION, self.marker, 1),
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
    native::open_observed_resource(path, true)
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
        let mut chunks = value.chunks_exact(2);
        let wide: Vec<_> = chunks
            .by_ref()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        if !chunks.remainder().is_empty() {
            return Err(io::Error::other(
                "invalid native download filename encoding",
            ));
        }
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
