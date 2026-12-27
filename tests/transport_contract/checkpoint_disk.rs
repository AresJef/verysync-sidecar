//! Independent v2 disk images using the Unix volume and inode representation.
use super::{one_entry, wait_for_writer, OwnedChild, TestResult, CHILD, CHILD_ROOT};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{symlink, DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use verysync_sidecar::managed::{
    discard_download_checkpoint, reclaim_download_staging, DownloadCheckpoint,
    DownloadStagingReclaim as Reclaim, DownloadStagingState as State,
};

const DATA: &[u8] = b"two synthetic batches";
const HEADER: usize = 8192;
const SLOT: usize = 4096;
const LEAVES: [&str; 3] = ["download.part", "payload.anchor", "pending.batch"];
type Hash = [u8; 32];

// Field order is part of the canonical on-disk JSON.
#[derive(Serialize, Debug, PartialEq)]
struct Identity {
    volume: u64,
    file: [u8; 16],
}

fn identity(path: &Path) -> io::Result<Identity> {
    let meta = fs::symlink_metadata(path)?;
    Ok(Identity {
        volume: meta.dev(),
        file: u128::from(meta.ino()).to_le_bytes(),
    })
}

#[derive(Serialize)]
struct Header {
    id: String,
    parent: Identity,
    directory: Identity,
    registration: Identity,
    payload: Identity,
    pending: Identity,
    output_name: &'static [u8],
    total: usize,
    sha256: Hash,
    limit: usize,
    source: Hash,
}

#[derive(Serialize)]
struct Progress {
    generation: u64,
    phase: &'static str,
    c: usize,
    d: usize,
    hash_c: Hash,
    hash_d: Hash,
}

fn slot(generation: u64, phase: &'static str, c: usize, d: usize) -> TestResult<Vec<u8>> {
    region(
        &Progress {
            generation,
            phase,
            c,
            d,
            hash_c: Sha256::digest(&DATA[..c]).into(),
            hash_d: Sha256::digest(&DATA[..d]).into(),
        },
        SLOT,
    )
}

fn region(value: &impl Serialize, size: usize) -> TestResult<Vec<u8>> {
    let body = serde_json::to_vec(value)?;
    assert!(body.len() <= size - 35);
    let mut raw = vec![2];
    raw.extend_from_slice(&u16::try_from(body.len())?.to_le_bytes());
    raw.extend(body);
    raw.resize(size - 32, 0);
    raw.extend_from_slice(&Sha256::digest(&raw));
    Ok(raw)
}

fn private_file(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

pub(super) fn hold_writer(root: &Path) -> TestResult {
    let phase = fs::read_to_string(root.join("checkpoint-phase"))?;
    let mut receipt = [0xab; 49];
    receipt[0] = 2;
    let id = "ab".repeat(16);
    let dir = root.join(format!(".verysync-download-{}", id.as_str()));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let marker = dir.join("registration");
    let mut lease = private_file(&marker)?;
    lease.try_lock()?;
    let [part, anchor, pending] = LEAVES.map(|name| dir.join(name));
    private_file(&part)?.write_all(DATA)?;
    fs::hard_link(&part, anchor)?;
    private_file(&pending)?.write_all(&DATA[4..])?;
    let n = DATA.len();
    let header = region(
        &Header {
            id,
            parent: identity(root)?,
            directory: identity(&dir)?,
            registration: identity(&marker)?,
            payload: identity(&part)?,
            pending: identity(&pending)?,
            output_name: b"output",
            total: n,
            sha256: Sha256::digest(DATA).into(),
            limit: n,
            source: [7; 32],
        },
        HEADER,
    )?;
    receipt[17..].copy_from_slice(
        &Sha256::new()
            .chain_update(b"verysync/download/header/v2\0")
            .chain_update(&header)
            .finalize(),
    );
    lease.write_all(&header)?;
    let transfer = slot(2, "Transferring", 4, n)?;
    let publish = slot(3, "PublicationPending", n, n)?;
    let slots = match phase.as_str() {
        "Transferring" => [slot(1, "Transferring", 0, 4)?, transfer],
        "PublicationPending" => [publish, transfer],
        "CleanupPending" => [publish, slot(4, "CleanupPending", n, n)?],
        _ => return Err("unknown fixture phase".into()),
    };
    for record in slots {
        lease.write_all(&record)?;
    }
    lease.sync_all()?;
    if phase == "Transferring" {
        fs::write(root.join("output"), b"unrelated")?;
    } else {
        fs::hard_link(part, root.join("output"))?;
    }
    private_file(&root.join("receipt"))?.write_all(&receipt)?;
    fs::rename(root.join("receipt"), root.join("writer-ready"))?;
    // Keep the registration locked until killed. EOF also releases it if the parent dies.
    io::stdin().read_exact(&mut [0])?;
    Err("unexpected input from parent".into())
}

struct Image {
    root: tempfile::TempDir,
    dir: PathBuf,
    output: PathBuf,
    receipt: DownloadCheckpoint,
}

impl Image {
    async fn crash(phase: &str) -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        fs::write(root.path().join("checkpoint-phase"), phase)?;
        let mut writer = OwnedChild(
            Command::new(std::env::current_exe()?)
                .args(["--ignored", "--exact", CHILD, "--nocapture"])
                .env(CHILD_ROOT, root.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()?,
        );
        wait_for_writer(&mut writer, &root.path().join("writer-ready"))?;
        let receipt = DownloadCheckpoint::from_bytes(&fs::read(root.path().join("writer-ready"))?)?;
        let dir = root.path().join(format!(
            ".verysync-download-{}",
            (receipt.staging_id().as_str())
        ));
        let output = root.path().join("output");
        let before = snapshot(root.path())?;
        let active = one_entry(root.path()).await?;
        assert_eq!(active.id, receipt.staging_id());
        assert_eq!(active.state, State::Active);
        assert_eq!(
            discard_download_checkpoint(
                verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
                &receipt
            )
            .await?,
            Reclaim::Preserved(State::Active)
        );
        assert_eq!(snapshot(root.path())?, before);
        writer.0.kill()?;
        assert!(!writer.0.wait()?.success());
        let lease = File::open(dir.join("registration"))?;
        lease.try_lock()?;
        drop(lease);
        let entry = one_entry(root.path()).await?;
        assert_eq!(entry.id, active.id);
        assert_eq!(entry.state, State::Checkpointed);
        assert_eq!(entry.bytes, Some(DATA.len() as u64));
        Ok(Self {
            root,
            dir,
            output,
            receipt,
        })
    }

    async fn preserve(&self, state: State) -> TestResult {
        let before = snapshot(self.root.path())?;
        assert_eq!(one_entry(self.root.path()).await?.state, state);
        assert_eq!(
            reclaim_download_staging(
                verysync_sidecar::LocalAbsolutePath::parse(self.root.path()).unwrap(),
                &self.receipt.staging_id()
            )
            .await?,
            Reclaim::Preserved(state)
        );
        assert_eq!(snapshot(self.root.path())?, before);
        Ok(())
    }

    async fn discard(self) -> TestResult {
        let mut expected = snapshot(self.root.path())?;
        expected.retain(|path, _| !path.starts_with(&self.dir));
        assert_eq!(
            discard_download_checkpoint(
                verysync_sidecar::LocalAbsolutePath::parse(&self.output).unwrap(),
                &self.receipt
            )
            .await?,
            Reclaim::Reclaimed
        );
        assert_eq!(snapshot(self.root.path())?, expected);
        self.root.close()?;
        Ok(())
    }
}

type Snapshot = std::collections::BTreeMap<PathBuf, (Identity, Hash)>;

fn snapshot(root: &Path) -> io::Result<Snapshot> {
    let mut entries = Snapshot::new();
    for child in fs::read_dir(root)? {
        let path = child?.path();
        let kind = fs::symlink_metadata(&path)?.file_type();
        let bytes = if kind.is_symlink() {
            fs::read_link(&path)?.into_os_string().into_encoded_bytes()
        } else if kind.is_dir() {
            entries.extend(snapshot(&path)?);
            Vec::new()
        } else {
            fs::read(&path)?
        };
        let id = identity(&path)?;
        entries.insert(path, (id, Sha256::digest(bytes).into()));
    }
    Ok(entries)
}

#[tokio::test]
async fn killed_writer_leaves_an_idle_checkpoint_only_its_receipt_can_discard() -> TestResult {
    let image = Image::crash("Transferring").await?;
    image.preserve(State::Checkpointed).await?;
    image.discard().await?;
    let image = Image::crash("Transferring").await?;
    // Inventory reports the byte extent even if the committed prefix no longer hashes correctly.
    let mut changed = DATA.to_vec();
    changed[0] ^= 1;
    fs::write(image.dir.join("download.part"), changed)?;
    image.preserve(State::Checkpointed).await?;
    image.discard().await
}

#[tokio::test]
async fn damaged_progress_preserves_legacy_reclaim_and_allows_private_discard() -> TestResult {
    for damage in [
        "torn",
        "truncated",
        "one flip",
        "two flips",
        "contradiction",
    ] {
        for missing_pending in [false, true] {
            let image = Image::crash("Transferring").await?;
            let marker = image.dir.join("registration");
            let mut raw = fs::read(&marker)?;
            let (first, second) = raw[HEADER..].split_at_mut(SLOT);
            match damage {
                "torn" => {
                    first[32..].fill(0);
                    second[32..].fill(0);
                }
                "truncated" => raw.truncate(HEADER),
                "one flip" => second[10] ^= 1,
                "two flips" => {
                    first[10] ^= 1;
                    second[10] ^= 1;
                }
                "contradiction" => {
                    // Both records validate separately but disagree about the batch boundary.
                    first.copy_from_slice(&slot(1, "Transferring", 0, 3)?);
                }
                _ => unreachable!(),
            }
            fs::write(marker, raw)?;
            if missing_pending {
                fs::remove_file(image.dir.join("pending.batch"))?;
            }
            image.preserve(State::Unverified).await?;
            image.discard().await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn published_third_link_survives_discard_with_its_original_inode_and_bytes() -> TestResult {
    let image = Image::crash("PublicationPending").await?;
    assert_eq!(fs::metadata(&image.output)?.nlink(), 3);
    assert_eq!(fs::read(&image.output)?, DATA);
    for name in ["download.part", "payload.anchor"] {
        assert_eq!(identity(&image.dir.join(name))?, identity(&image.output)?);
    }
    image.discard().await
}

#[tokio::test]
async fn cleanup_accepts_every_incomplete_leaf_set_after_output_changes() -> TestResult {
    for mask in 0..7 {
        for replace in [false, true] {
            let image = Image::crash("CleanupPending").await?;
            for (index, name) in LEAVES.iter().enumerate() {
                if mask & (1 << index) == 0 {
                    fs::remove_file(image.dir.join(name))?;
                }
            }
            if replace {
                let moved = image.root.path().join("moved");
                fs::rename(&image.output, &moved)?;
                fs::hard_link(&moved, image.root.path().join("another-link"))?;
                fs::write(&image.output, b"replacement")?;
                assert_eq!(fs::read(moved)?, DATA);
            } else {
                fs::remove_file(&image.output)?;
            }
            image.discard().await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn discard_rejects_unbound_or_shared_entries_before_removing_any_leaf() -> TestResult {
    for change in [
        "receipt",
        "unknown",
        "registration",
        "external",
        "symlink",
        "parent",
    ] {
        let phase = if change == "symlink" {
            "PublicationPending"
        } else {
            "Transferring"
        };
        let mut image = Image::crash(phase).await?;
        let outside = image.root.path().join("outside");
        let marker = image.dir.join("registration");
        match change {
            "receipt" => {
                let mut bytes = *image.receipt.as_bytes();
                bytes[17] ^= 1;
                image.receipt = DownloadCheckpoint::from_bytes(&bytes)?;
            }
            "unknown" => fs::write(image.dir.join("unknown"), b"keep")?,
            "registration" => fs::hard_link(marker, outside)?,
            "external" => {
                File::options()
                    .write(true)
                    .open(marker)?
                    .set_len(HEADER as u64)?;
                fs::hard_link(image.dir.join("download.part"), outside)?;
            }
            "symlink" => {
                fs::rename(&image.output, &outside)?;
                symlink(outside, &image.output)?;
            }
            "parent" => {
                fs::create_dir(&outside)?;
                fs::rename(&image.dir, outside.join(image.dir.file_name().unwrap()))?;
                image.output = outside.join("output");
                fs::write(&image.output, b"unrelated")?;
            }
            _ => unreachable!(),
        }
        let before = snapshot(image.root.path())?;
        assert!(
            discard_download_checkpoint(
                verysync_sidecar::LocalAbsolutePath::parse(&image.output).unwrap(),
                &image.receipt
            )
            .await
            .is_err(),
            "{change}"
        );
        assert_eq!(snapshot(image.root.path())?, before, "{change}");
        image.root.close()?;
    }
    Ok(())
}

// Model a crash just after persisting the publication intent for an empty file.
pub(super) fn mark_publication_pending(part: &Path) -> TestResult {
    use std::io::{Seek, SeekFrom};
    let mut marker = File::options()
        .write(true)
        .open(part.with_file_name("registration"))?;
    marker.seek(SeekFrom::Start(HEADER as u64))?;
    marker.write_all(&slot(1, "PublicationPending", 0, 0)?)?;
    marker.sync_all()?;
    Ok(())
}
