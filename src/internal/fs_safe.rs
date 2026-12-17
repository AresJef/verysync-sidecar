use crate::{managed::native, Error};
use std::{
    fs::{self, File, TryLockError},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

pub(crate) fn try_lock_exclusive(file: &File) -> Result<(), TryLockError> {
    file.try_lock()
}
pub(crate) fn try_lock_shared(file: &File) -> Result<(), TryLockError> {
    file.try_lock_shared()
}
pub(crate) fn unlock(file: &File) -> io::Result<()> {
    file.unlock()
}
/// A fork or dup can keep the open file description alive after close.
/// Only the acquiring process may release its lock explicitly.
pub(crate) struct LockedFile {
    file: File,
    owner_process: u32,
}

impl LockedFile {
    pub(crate) fn exclusive(file: File) -> Result<Self, TryLockError> {
        try_lock_exclusive(&file)?;
        Ok(Self::from_locked(file))
    }

    pub(crate) fn shared(file: File) -> Result<Self, TryLockError> {
        try_lock_shared(&file)?;
        Ok(Self::from_locked(file))
    }

    pub(crate) fn from_locked(file: File) -> Self {
        Self {
            file,
            owner_process: std::process::id(),
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn simulate_inherited_copy(&mut self) {
        self.owner_process = std::process::id().wrapping_add(1);
    }
}

impl std::ops::Deref for LockedFile {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        if self.owner_process == std::process::id() {
            let _ = unlock(&self.file);
        }
    }
}

pub(crate) fn windows_sharing_retry_delay(error: &Error, retries: usize) -> Option<Duration> {
    #[cfg(windows)]
    {
        sharing_retry_delay(error, retries)
    }
    #[cfg(not(windows))]
    {
        let _ = (error, retries);
        None
    }
}

#[cfg(any(windows, test))]
pub(crate) fn sharing_retry_delay(error: &Error, retries: usize) -> Option<Duration> {
    match error {
        Error::LocalIo { source, .. } => sharing_delay(source, retries),
        _ => None,
    }
}

#[cfg(any(windows, test))]
pub(crate) fn sharing_delay(source: &io::Error, retries: usize) -> Option<Duration> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const DELAYS_MS: [u64; 8] = [10, 25, 50, 100, 200, 400, 600, 1000];
    if source.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
        return DELAYS_MS.get(retries).copied().map(Duration::from_millis);
    }
    None
}

pub(crate) fn nonce() -> io::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| io::Error::other("private file randomness unavailable"))?;
    Ok(super::hex_digest::encode_lower(&bytes))
}

pub(crate) fn open_private(path: &Path) -> io::Result<File> {
    let file = native::open_private(path, true)?;
    if native::observed_file_stamp(&file)?.links != 1 {
        return Err(io::Error::other("private control has multiple links"));
    }
    Ok(file)
}

/// A freshly created file in the caller's already admitted private directory.
pub(crate) struct PrivateStage {
    path: PathBuf,
    identity: native::FileIdentity,
    cleanup: bool,
}
impl PrivateStage {
    pub(crate) fn create(directory: &Path) -> io::Result<(Self, File)> {
        let path = directory.join(format!(".verysync-sidecar-{}.tmp", nonce()?));
        let file = native::create_private(&path)?;
        let identity = native::observed_file_stamp(&file)?.identity;
        Ok((
            Self {
                path,
                identity,
                cleanup: true,
            },
            file,
        ))
    }

    pub(crate) fn write(destination: &Path, data: &[u8]) -> io::Result<Self> {
        let directory = destination
            .parent()
            .ok_or_else(|| io::Error::other("missing private directory"))?;
        let (stage, mut file) = Self::create(directory)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(stage)
    }
    pub(crate) fn reopen(&self) -> io::Result<File> {
        let file = open_private(&self.path)?;
        if native::observed_file_stamp(&file)?.identity != self.identity {
            return Err(io::Error::other("private staging file changed"));
        }
        Ok(file)
    }
    pub(crate) fn replace(mut self, destination: &Path) -> io::Result<()> {
        self.reopen()?;
        fs::rename(&self.path, destination)?;
        self.cleanup = false;
        Ok(())
    }
    #[cfg(feature = "download")]
    pub(crate) fn publish_new(mut self, destination: &Path) -> io::Result<()> {
        self.reopen()?;
        fs::hard_link(&self.path, destination)?;
        self.cleanup = false;
        self.remove_owned()
    }
    fn remove_owned(&self) -> io::Result<()> {
        let file = native::open_private(&self.path, true)?;
        if native::observed_file_stamp(&file)?.identity != self.identity {
            return Err(io::Error::other("private staging file changed"));
        }
        drop(file);
        fs::remove_file(&self.path)
    }
}
impl Drop for PrivateStage {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = self.remove_owned();
        }
    }
}

#[cfg(feature = "download")]
pub(crate) struct DownloadStage<'a> {
    directory: &'a native::Directory,
    name: PathBuf,
    identity: native::FileIdentity,
    cleanup: bool,
}
#[cfg(feature = "download")]
impl<'a> DownloadStage<'a> {
    pub(crate) fn create(
        directory: &'a native::Directory,
        name: PathBuf,
    ) -> io::Result<(Self, File)> {
        let file = directory.create_private_file_in(&name)?;
        let identity = native::observed_file_stamp(&file)?.identity;
        Ok((
            Self {
                directory,
                name,
                identity,
                cleanup: true,
            },
            file,
        ))
    }
    pub(crate) fn temporary(directory: &'a native::Directory) -> io::Result<(Self, File)> {
        Self::create(
            directory,
            format!(".verysync-sidecar-{}.tmp", nonce()?).into(),
        )
    }
    pub(crate) fn remove(mut self) -> io::Result<()> {
        self.cleanup = false;
        self.directory.unlink_checked_in(&self.name, self.identity)
    }
    pub(crate) fn publish_new(self, destination: &Path) -> io::Result<native::FileIdentity> {
        self.publish_new_with_peers(destination, &[])
    }

    #[cfg(windows)]
    pub(crate) fn publish_new_with_peers(
        mut self,
        destination: &Path,
        peers: &[&native::Directory],
    ) -> io::Result<native::FileIdentity> {
        self.directory.verify()?;
        self.directory
            .rename_new_in_with_peers(&self.name, destination, self.identity, peers)?;
        self.cleanup = false;
        Ok(self.identity)
    }

    #[cfg(unix)]
    pub(crate) fn publish_new_with_peers(
        self,
        destination: &Path,
        _peers: &[&native::Directory],
    ) -> io::Result<native::FileIdentity> {
        self.directory.verify()?;
        let source = self.directory.checked_file(&self.name, self.identity)?;
        if native::observed_file_stamp(&source)?.links != 1 {
            return Err(io::Error::other("staged file has multiple links"));
        }
        drop(source);
        self.directory.link_new_in(&self.name, destination)?;
        self.directory.checked_file(destination, self.identity)?;
        let identity = self.identity;
        self.remove()?;
        Ok(identity)
    }
}
#[cfg(feature = "download")]
impl Drop for DownloadStage<'_> {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = self.directory.unlink_checked_in(&self.name, self.identity);
        }
    }
}

#[cfg(test)]
fn lock_exclusive(file: &File) -> io::Result<()> {
    file.lock()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn staged_file_substitution_is_neither_published_nor_deleted() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = native::private_test_directory(temp.path());
        let target = root.join("owned");
        let stage = PrivateStage::write(&target, b"pending")?;
        let private_path = stage.path.clone();
        fs::rename(&private_path, root.join("moved"))?;
        native::create_private(&private_path)?.write_all(b"foreign")?;
        assert!(stage.replace(&target).is_err());
        assert_eq!(fs::read(private_path)?, b"foreign");
        assert!(!target.exists());
        Ok(())
    }

    #[cfg(feature = "download")]
    #[test]
    fn immutable_publication_cannot_replace_existing_data() -> io::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = native::private_test_directory(temp.path());
        let path = root.join("record");
        PrivateStage::write(&path, b"first")?.publish_new(&path)?;
        let second = PrivateStage::write(&path, b"second")?;
        assert_eq!(
            second.publish_new(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&path)?, b"first");
        assert_eq!(fs::read_dir(root)?.count(), 1);
        Ok(())
    }

    #[test]
    fn independent_readers_exclude_a_writer() -> io::Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let second = file.reopen()?;
        let writer = file.reopen()?;
        try_lock_shared(file.as_file())?;
        try_lock_shared(&second)?;
        assert!(matches!(
            try_lock_exclusive(&writer),
            Err(TryLockError::WouldBlock)
        ));
        unlock(file.as_file())?;
        assert!(matches!(
            try_lock_exclusive(&writer),
            Err(TryLockError::WouldBlock)
        ));
        unlock(&second)?;
        lock_exclusive(&writer)?;
        assert!(matches!(
            try_lock_exclusive(file.as_file()),
            Err(TryLockError::WouldBlock)
        ));
        Ok(())
    }
    #[cfg(unix)]
    #[test]
    fn cloned_descriptors_share_lock_until_explicit_release() -> io::Result<()> {
        let path = tempfile::NamedTempFile::new()?;
        let owner = path.reopen()?;
        let copy = owner.try_clone()?;
        lock_exclusive(&owner)?;
        drop(owner);
        assert!(matches!(
            try_lock_exclusive(path.as_file()),
            Err(TryLockError::WouldBlock)
        ));
        unlock(&copy)?;
        try_lock_exclusive(path.as_file())?;
        Ok(())
    }
}
