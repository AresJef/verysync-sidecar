"""Add an owned, real file-sharing control to the frozen baseline test module."""

import hashlib
from pathlib import Path
import sys


EXPECTED = "a1b6770f023bc920c6736f654446deb69e10b36db542f470f440833453419b12"
NEEDLE = b"mod tests {\n    use super::*;\n"
TEST = b"""
    #[cfg(windows)]
    #[test]
    fn windows_registration_baseline_has_one_real_share_refusal() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::ERROR_SHARING_VIOLATION,
            Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_WRITE},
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
            .open(root.path()).unwrap();
        let id = DownloadStagingId("00112233445566778899aabbccddeeff".into());
        let refusal = DownloadStaging::register(directory.clone(), id, OsStr::new("selected"));
        let Err(refusal) = refusal else { panic!("expected an owned sharing refusal"); };
        assert_eq!(refusal.raw_os_error(), Some(ERROR_SHARING_VIOLATION as i32));
        drop(held_parent);
        assert!(!directory.exists());
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep this file");
        eprintln!("Frozen registration baseline: os_code=32 attempts=1 removed=true sentinel_preserved=true");
    }
"""


def main():
    path = Path(sys.argv[1])
    body = path.read_bytes()
    if hashlib.sha256(body).hexdigest() != EXPECTED or body.count(NEEDLE) != 1:
        raise ValueError("refusing anything other than the frozen Windows staging module")
    path.write_bytes(body.replace(NEEDLE, NEEDLE + TEST, 1))


if __name__ == "__main__":
    main()
