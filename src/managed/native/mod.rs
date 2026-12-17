//! Audited native boundaries; caller-global state is never changed.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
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

#[cfg(feature = "download")]
mod preparation {
    #[cfg(unix)]
    use super::observed_file_stamp;
    use std::{
        fs::File,
        io,
        path::{Path, PathBuf},
    };

    pub(crate) struct Directory {
        pub(super) path: PathBuf,
        #[cfg(unix)]
        pub(super) file: File,
        #[cfg(windows)]
        pub(super) file: std::sync::Mutex<Option<File>>,
        #[cfg(windows)]
        pub(super) _ancestors: Vec<File>,
    }

    impl Directory {
        #[cfg(unix)]
        fn identity(&self) -> io::Result<super::FileIdentity> {
            Ok(observed_file_stamp(&self.file)?.identity)
        }

        pub(crate) fn verify(&self) -> io::Result<()> {
            let current = Self::walk(&self.path)?;
            if current.identity()? != self.identity()? {
                return Err(io::Error::other("preparation directory changed"));
            }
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
#[cfg(feature = "download")]
pub(crate) use preparation::Directory;
