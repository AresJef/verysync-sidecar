use super::{options, ManagedInstance, TestResult};
#[allow(dead_code)]
#[path = "../common/private_fixture_directory.rs"]
mod private_fixture_directory;
use std::{fs, time::Duration};
use verysync_sidecar::{
    managed::apply_state_copy_cleanup, managed::inspect_state_copies,
    managed::preview_state_copy_cleanup, managed::StateBackup, managed::StateBackupOptions,
    managed::StateCopyKind, managed::StateCopyPolicy,
};

#[tokio::test]
async fn actual_state_copy_inventory_cleanup_preserves_independent_recovery() -> TestResult {
    let temporary = tempfile::Builder::new().prefix("vbr-").tempdir()?;
    let parent = tempfile::Builder::new()
        .prefix("copies-")
        .tempdir_in(temporary.path())?;
    let repository = parent.path();
    private_fixture_directory::protect_directory(repository)?;
    let timeout = Duration::from_secs(30);
    let mut instance = ManagedInstance::start(options(&temporary.path().join("c"))?).await?;
    let source_id = instance.client().instance().device_id.clone();
    let exit = instance
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));

    let mut snapshots = Vec::new();
    for name in ["old-a", "old-b", "new"] {
        let path = repository.join(name);
        let copy = instance
            .backup_state(StateBackupOptions::new(
                verysync_sidecar::LocalAbsolutePath::parse(&path).unwrap(),
            )?)
            .await?;
        let pin = copy.info().manifest_sha256;
        snapshots.push((path, pin));
    }
    assert!(instance
        .backup_state(
            StateBackupOptions::new(
                verysync_sidecar::LocalAbsolutePath::parse(repository.join("partial-bytes"))
                    .unwrap()
            )?
            .max_total_bytes(verysync_sidecar::ByteLimit::new(1).unwrap()),
        )
        .await
        .is_err());
    assert!(instance
        .backup_state(
            StateBackupOptions::new(
                verysync_sidecar::LocalAbsolutePath::parse(repository.join("partial-entries"))
                    .unwrap()
            )?
            .max_entries(1)?,
        )
        .await
        .is_err());

    let unknown = repository.join("unknown");
    fs::create_dir(&unknown)?;
    fs::write(unknown.join("sentinel"), b"keep this file")?;

    let mut forced = StateCopyPolicy::new();
    forced = forced.max_copies(0);
    let no_witness = preview_state_copy_cleanup(
        verysync_sidecar::LocalAbsolutePath::parse(repository).unwrap(),
        forced.clone(),
        None,
        verysync_sidecar::managed::InventoryLimit::new(64)?,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    assert_eq!(no_witness.removals().len(), 0);
    assert!(!no_witness.limits_satisfied);

    println!("private backup repository admitted and no-witness preview preserved all snapshots");
    let original_payload = fs::read(snapshots[2].0.join("data/setting.dat"))?;
    fs::write(
        snapshots[2].0.join("data/setting.dat"),
        b"corrupt replacement",
    )?;
    let opened = StateBackup::open(
        verysync_sidecar::LocalAbsolutePath::parse(&snapshots[2].0).unwrap(),
        snapshots[2].1,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    assert!(opened
        .verify_recovery(
            verysync_sidecar::LocalAbsolutePath::parse(repository.join("partial-restore")).unwrap(),
            verysync_sidecar::NonZeroTimeout::new(timeout).unwrap()
        )
        .await
        .is_err());
    assert!(snapshots[0].0.is_dir() && snapshots[1].0.is_dir());
    fs::write(snapshots[2].0.join("data/setting.dat"), &original_payload)?;
    let opened = StateBackup::open(
        verysync_sidecar::LocalAbsolutePath::parse(&snapshots[2].0).unwrap(),
        snapshots[2].1,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    let witness = opened
        .verify_recovery(
            verysync_sidecar::LocalAbsolutePath::parse(temporary.path().join("witness")).unwrap(),
            verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
        )
        .await?;
    assert_eq!(witness.device_id(), &source_id);
    assert_eq!(
        fs::read(witness.restored().join("setting.dat"))?,
        original_payload
    );
    assert_eq!(*witness.manifest_sha256(), snapshots[2].1);

    let inventory = inspect_state_copies(
        verysync_sidecar::LocalAbsolutePath::parse(repository).unwrap(),
        verysync_sidecar::managed::InventoryLimit::new(64)?,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    assert!(inventory.fully_listed);
    let count = |kind| {
        inventory
            .entries
            .iter()
            .filter(|item| item.kind == kind)
            .count()
    };
    assert_eq!(count(StateCopyKind::Snapshot), 3);
    assert_eq!(count(StateCopyKind::IncompleteSnapshot), 2);
    assert_eq!(count(StateCopyKind::IncompleteRestore), 1);
    assert_eq!(count(StateCopyKind::Unverified), 1);
    assert!(inventory
        .entries
        .iter()
        .all(|entry| entry.directory().exists()));

    forced = forced.include_incomplete(true);
    forced = forced.max_logical_bytes(1);
    let preview = preview_state_copy_cleanup(
        verysync_sidecar::LocalAbsolutePath::parse(repository).unwrap(),
        forced,
        Some(&witness),
        verysync_sidecar::managed::InventoryLimit::new(64)?,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    assert_eq!(preview.removals().len(), 5, "{preview:?}");
    assert!(preview.estimated_release_bytes > 0 && preview.estimated_retained_bytes > 0);
    assert!(!preview.limits_satisfied);
    assert!(inventory
        .entries
        .iter()
        .all(|entry| entry.directory().exists()));

    fs::write(
        snapshots[0].0.join("written-after-preview"),
        b"leave this data",
    )?;
    let cleanup = apply_state_copy_cleanup(
        preview,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    assert_eq!((cleanup.removed, cleanup.preserved), (4, 1), "{cleanup:?}");
    assert!(cleanup.error.is_none());
    assert_eq!(
        fs::read(snapshots[0].0.join("written-after-preview"))?,
        b"leave this data"
    );
    assert!(!snapshots[1].0.exists());
    assert!(snapshots[2].0.is_dir());
    assert_eq!(fs::read(unknown.join("sentinel"))?, b"keep this file");
    let keeper = StateBackup::open(
        verysync_sidecar::LocalAbsolutePath::parse(&snapshots[2].0).unwrap(),
        snapshots[2].1,
        verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
    )
    .await?;
    let confirmed = keeper
        .verify_recovery(
            verysync_sidecar::LocalAbsolutePath::parse(temporary.path().join("after-cleanup"))
                .unwrap(),
            verysync_sidecar::NonZeroTimeout::new(timeout).unwrap(),
        )
        .await?;
    assert_eq!(confirmed.device_id(), &source_id);
    assert_eq!(confirmed.verified_files(), witness.verified_files());

    println!("retention native snapshots=3 incomplete_backup=2 incomplete_restore=1         corrupted_replacement_rejected=true removed=4 changed_copy_preserved=1         unknown_preserved=1 keeper_restored_twice=true logical_bytes_released={}", cleanup.released_logical_bytes);
    drop(instance);
    parent.close()?;
    temporary.close()?;
    Ok(())
}
