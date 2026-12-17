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
