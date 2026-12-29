//! Preview expired terminal receipts in an application-owned private directory.
//! Supply a Unix-seconds cutoff and review eligible IDs before applying deletion
//! to one ID. This example works entirely offline.

use serde::{Deserialize, Serialize};
use std::fs::TryLockError;
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use verysync_sidecar::operation::ControlOperationReceipt;

type ExampleResult<T> = Result<T, Box<dyn std::error::Error>>;
const LOCK: &str = "receipts.lock";
const STORE: &str = "receipts.json";
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RECORDS: usize = 128;
const USAGE: &str = "Usage: receipt_retention init PRIVATE_DIRECTORY\n       receipt_retention preview PRIVATE_DIRECTORY CUTOFF_UNIX_SECONDS\n       receipt_retention reopen PRIVATE_DIRECTORY ID\n       receipt_retention apply PRIVATE_DIRECTORY CUTOFF_UNIX_SECONDS ID";

#[derive(Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum State {
    Terminal,
    Unknown,
    Recovering,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    state: State,
    settled_at: Option<u64>,
    references: u32,
    receipt: serde_json::Value,
}

impl Record {
    fn receipt(&self) -> ExampleResult<ControlOperationReceipt> {
        Ok(ControlOperationReceipt::decode(&serde_json::to_vec(
            &self.receipt,
        )?)?)
    }

    fn expirable(&self, cutoff: u64) -> bool {
        self.state == State::Terminal
            && self.references == 0
            && self.settled_at.is_some_and(|time| time <= cutoff)
    }
}

fn main() -> ExitCode {
    if let Err(error) = run(std::env::args_os().skip(1).collect()) {
        eprintln!("{error}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run(args: Vec<std::ffi::OsString>) -> ExampleResult<()> {
    match args.as_slice() {
        [flag] if flag == "--help" => println!("{USAGE}"),
        [mode, path] if mode == "init" => initialize(Path::new(path))?,
        [mode, path, cutoff] if mode == "preview" => {
            let cutoff = validate_cutoff(cutoff)?;
            let _lease = lock(Path::new(path), false)?;
            let records = records(Path::new(path))?;
            let mut candidates = 0;
            for record in records.iter().filter(|record| record.expirable(cutoff)) {
                println!("Eligible terminal receipt: {}", record.receipt()?.id());
                candidates += 1;
            }
            println!(
                "Eligible receipts: {candidates}. Retained receipts: {}.",
                records.len() - candidates
            );
        }
        [mode, path, id] if mode == "reopen" => {
            let _ = reopen(Path::new(path), id)?;
        }
        [mode, path, cutoff, id] if mode == "apply" => {
            let cutoff = validate_cutoff(cutoff)?;
            let root = Path::new(path);
            let _lease = lock(root, true)?;
            let mut records = records(root)?;
            let mut found = None;
            for (position, record) in records.iter().enumerate() {
                if record.receipt()?.id() == id && record.expirable(cutoff) {
                    found = Some(position);
                    break;
                }
            }
            let index =
                found.ok_or("The selected receipt is missing or must still be retained.")?;
            records.remove(index);
            persist(root, &records)?;
            println!("Removed the selected expired terminal receipt.");
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn validate_cutoff(value: &std::ffi::OsStr) -> ExampleResult<u64> {
    value
        .to_str()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| "Use a cutoff in whole Unix seconds.".into())
}

fn absolute_directory(root: &Path) -> ExampleResult<()> {
    if !root.is_absolute()
        || root
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err("Select an absolute application-owned directory.".into());
    }
    Ok(())
}

fn initialize(root: &Path) -> ExampleResult<()> {
    absolute_directory(root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(root)?;
    }
    #[cfg(windows)]
    fs::create_dir(root)?;
    let _lease = create_private(&root.join(LOCK))?;
    persist(root, &[])
}

fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    meta.file_type().is_symlink()
}

fn open_regular(path: &Path, writable: bool) -> ExampleResult<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(writable);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || linked(&metadata) {
        return Err("The receipt store requires regular files without links.".into());
    }
    Ok(file)
}

fn lock(root: &Path, exclusive: bool) -> ExampleResult<File> {
    absolute_directory(root)?;
    let metadata = fs::symlink_metadata(root)?;
    if !metadata.is_dir() || linked(&metadata) {
        return Err("The selected receipt directory must be a regular directory.".into());
    }
    let file = open_regular(&root.join(LOCK), exclusive)?;
    let admitted = if exclusive {
        file.try_lock()
    } else {
        file.try_lock_shared()
    };
    if let Err(error) = admitted {
        if let TryLockError::Error(source) = error {
            return Err(source.into());
        }
        return Err(
            "The receipt store is in use. Keep the selected receipt and try again later.".into(),
        );
    }
    Ok(file)
}

fn reopen(root: &Path, id: &std::ffi::OsStr) -> ExampleResult<ControlOperationReceipt> {
    let _lease = lock(root, false)?;
    let receipt = records(root)?
        .into_iter()
        .map(|record| record.receipt())
        .collect::<ExampleResult<Vec<_>>>()?
        .into_iter()
        .find(|receipt| receipt.id() == id)
        .ok_or("The selected saved receipt was not found.")?;
    println!(
        "Recorded operation: {:?}. Original submission: {:?}.",
        receipt.kind(),
        receipt.submission()
    );
    Ok(receipt)
}

fn records(root: &Path) -> ExampleResult<Vec<Record>> {
    let mut bytes = Vec::new();
    open_regular(&root.join(STORE), false)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("The saved receipt list exceeds the example's size limit.".into());
    }
    let records: Vec<Record> = serde_json::from_slice(&bytes)
        .map_err(|_| "The saved receipt list could not be read. Preserve it for review.")?;
    if records.len() > MAX_RECORDS {
        return Err("The saved receipt list exceeds the example's record limit.".into());
    }
    let mut ids = BTreeSet::new();
    for record in &records {
        if !ids.insert(record.receipt()?.id().to_owned()) {
            return Err(
                "The receipt list has duplicate identifiers. Preserve it for review.".into(),
            );
        }
    }
    Ok(records)
}

fn persist(root: &Path, records: &[Record]) -> ExampleResult<()> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| "Could not allocate a private receipt checkpoint.")?;
    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let staged: PathBuf = root.join(format!("receipts-{suffix}.part"));
    let mut file = create_private(&staged)?;
    let result = (|| {
        let bytes = serde_json::to_vec(records)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&staged, root.join(STORE))?;
        #[cfg(unix)]
        File::open(root)?.sync_all()?;
        Ok(())
    })();
    let _ = fs::remove_file(&staged);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_expired_terminal_unreferenced_receipt_is_selected() -> ExampleResult<()> {
        let parent = tempfile::tempdir()?;
        let root = parent.path().join("store");
        initialize(&root)?;
        let entries = [
            (State::Terminal, Some(10), 0),
            (State::Terminal, Some(21), 0),
            (State::Terminal, Some(10), 1),
            (State::Recovering, Some(10), 0),
            (State::Unknown, None, 0),
        ]
        .into_iter()
        .enumerate()
        .map(|(index, (state, settled_at, references))| Record {
            state,
            settled_at,
            references,
            receipt: json_receipt(index),
        })
        .collect::<Vec<_>>();
        persist(&root, &entries)?;
        let before = fs::read(root.join(STORE))?;
        let selected = records(&root)?
            .into_iter()
            .filter(|record| record.expirable(20))
            .map(|record| record.receipt())
            .collect::<ExampleResult<Vec<_>>>()?;
        assert_eq!(selected.len(), 1);
        let original_id = selected[0].id();
        let attempt = || {
            run(vec![
                "apply".into(),
                root.clone().into_os_string(),
                "20".into(),
                original_id.into(),
            ])
        };
        {
            let _recovery = lock(&root, false)?;
            let other = std::thread::spawn({
                let root = root.clone();
                let id = original_id.to_owned();
                move || {
                    run(vec![
                        "apply".into(),
                        root.into_os_string(),
                        "20".into(),
                        id.into(),
                    ])
                    .is_err()
                }
            });
            assert!(other.join().unwrap());
            assert_eq!(fs::read(root.join(STORE))?, before);
        }
        let reopened = run(vec![
            "reopen".into(),
            root.clone().into_os_string(),
            original_id.into(),
        ]);
        assert!(reopened.is_ok());
        let child = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "tests::reopen_fixture_process",
                "--nocapture",
            ])
            .env("VERYSYNC_RECEIPT_TEST_STORE", &root)
            .env("VERYSYNC_RECEIPT_TEST_ID", original_id)
            .output()?;
        assert!(child.status.success());
        let output = std::str::from_utf8(&child.stdout)?;
        assert!(output.lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line).is_ok_and(|row| row["status"] == 200)
        }));
        assert!(!output.contains(original_id));
        assert_eq!(fs::read(root.join(STORE))?, before);
        attempt()?;
        assert_eq!(records(&root)?.len(), 4);
        assert!(attempt().is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires the receipt store and ID supplied by the retention test"]
    fn reopen_fixture_process() -> ExampleResult<()> {
        let root = std::env::var_os("VERYSYNC_RECEIPT_TEST_STORE")
            .ok_or("missing fixture receipt store")?;
        let id =
            std::env::var_os("VERYSYNC_RECEIPT_TEST_ID").ok_or("missing fixture receipt ID")?;
        use verysync_sidecar::operation::{ControlOperationKind, ControlSubmission};
        let receipt = reopen(Path::new(&root), &id)?;
        assert_eq!(receipt.kind(), ControlOperationKind::GuiListenerChange);
        assert_eq!(
            receipt.submission(),
            ControlSubmission::Acknowledged { status: 200 }
        );
        assert_eq!(receipt.response_status(), Some(200));
        println!(
            "{}",
            serde_json::json!({"status": receipt.response_status()})
        );
        Ok(())
    }

    fn json_receipt(index: usize) -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1,
            "operation_id": format!("{index:032x}"),
            "device_id": "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA",
            "version_fingerprint": vec![0u8; 32],
            "started_at_unix_millis": 1000,
            "elapsed_millis": 100,
            "submission": {"state":"acknowledged", "status":200},
            "response_status": 200,
            "intent": {"kind":"gui_listener_change", "unix":false, "fields":{"enabled":true}}
        })
    }
}
