//! Audited native boundaries; caller-global state is never changed.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(in crate::managed) use unix::create_direct_output;
#[cfg(unix)]
pub(crate) use unix::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(in crate::managed) use windows::create_direct_output;
#[cfg(windows)]
pub(crate) use windows::*;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, serde::Deserialize, serde::Serialize)]
pub(crate) struct FileIdentity {
    volume: u64,
    file: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct FileStamp {
    pub(crate) identity: FileIdentity,
    pub(in crate::managed) bytes: u64,
    pub(crate) links: u64,
    modified: [i64; 2],
    changed: [i64; 2],
}

#[cfg(test)]
pub(crate) fn private_test_directory(root: &std::path::Path) -> std::path::PathBuf {
    let path = root.join("private");
    create_directory(&path).unwrap();
    path
}

mod preparation {
    #[cfg(unix)]
    use std::fs::File;
    use std::{
        io,
        path::{Path, PathBuf},
    };

    pub(crate) struct Directory {
        pub(super) path: PathBuf,
        #[cfg(unix)]
        pub(super) file: File,
        #[cfg(windows)]
        pub(super) file: super::windows::PinnedHandle,
        #[cfg(windows)]
        pub(super) _ancestors: Vec<super::windows::PinnedHandle>,
    }

    impl Directory {
        pub(crate) fn verify_identity(&self) -> io::Result<()> {
            let current = Self::walk(&self.path)?;
            if current.identity()? != self.identity()? {
                return Err(io::Error::other("directory changed"));
            }
            Ok(())
        }

        #[cfg(feature = "download")]
        pub(crate) fn verify(&self) -> io::Result<()> {
            self.verify_identity()?;
            self.check_private()
        }
    }

    pub(super) fn leaf(name: &Path) -> io::Result<&std::ffi::OsStr> {
        #[cfg(windows)]
        {
            let bytes = name.as_os_str().as_encoded_bytes();
            if bytes.contains(&b':') || matches!(bytes.last(), Some(b'.' | b' ')) {
                return Err(io::Error::other("ambiguous Windows component"));
            }
        }
        name.file_name()
            .filter(|part| *part == name.as_os_str())
            .ok_or_else(|| io::Error::other("expected a single file name"))
    }
}
pub(crate) use preparation::Directory;
