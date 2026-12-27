//! Public selected execution, reverse data flow and real two-way conflicts.
use crate::managed_fixture;

use managed_fixture::{options, TestResult};
use std::{
    path::Path,
    time::{Duration, SystemTime},
};
use verysync_sidecar::{
    sync::CreateLocalSyncJob, sync::LocalSyncActionRange, sync::LocalSyncConflictPolicy,
    sync::LocalSyncConflictResolution, sync::LocalSyncConflictSide, sync::LocalSyncJobId,
    sync::LocalSyncMode, sync::LocalSyncPreview, sync::LocalSyncRun, sync::LocalSyncRunId,
    sync::LocalSyncSelection, *,
};

async fn analyze(core: &ManagedInstance, id: &LocalSyncJobId) -> TestResult<LocalSyncPreview> {
    let op = core.client().local_sync().start_preview(id).await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let status = core.client().local_sync().status(id).await?;
            assert_eq!(status.operation_id.as_ref(), Some(&op.id));
            assert!(status.last_error.as_deref().unwrap_or_default().is_empty());
            if status.state == "idle" {
                return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    let preview = core.client().local_sync().preview(id).await?;
    assert_eq!(preview.operation_id, op.id);
    assert_eq!(preview.scan_issue_count, 0);
    Ok(preview)
}
async fn finish(
    core: &ManagedInstance,
    id: &LocalSyncJobId,
    run: &LocalSyncRunId,
) -> TestResult<LocalSyncRun> {
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let result = core.client().local_sync().run(id).await?;
            assert_eq!(&result.id, run);
            if !result.finished.starts_with("0001-") {
                assert_eq!(result.summary.failed, 0);
                return Ok(result);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?
}
fn endpoints(
    a: &Path,
    b: &Path,
) -> Result<(
    verysync_sidecar::sync::StorageTarget,
    verysync_sidecar::sync::StorageTarget,
)> {
    Ok((
        verysync_sidecar::sync::StorageTarget::new(
            verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                verysync_sidecar::LocalAbsolutePath::parse(a).unwrap(),
            )),
            1,
            verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
        )?,
        verysync_sidecar::sync::StorageTarget::new(
            verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
                verysync_sidecar::LocalAbsolutePath::parse(b).unwrap(),
            )),
            1,
            verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
        )?,
    ))
}
async fn shut(mut core: ManagedInstance, identity: &DeviceId) -> TestResult {
    assert_eq!(&core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    Ok(())
}
#[tokio::test]
async fn public_selected_and_excluded_actions_leave_unselected_actual_files_untouched() -> TestResult
{
    let root = tempfile::Builder::new().prefix("vlsa-").tempdir()?.keep();
    let a = root.join("a");
    let b = root.join("b");
    std::fs::create_dir(&a)?;
    std::fs::create_dir(&b)?;
    for name in ["a.txt", "b.txt", "c.txt"] {
        std::fs::write(a.join(name), name.as_bytes())?;
    }
    std::fs::write(b.join("keep.bin"), b"destination-only")?;
    let core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let (ea, eb) = endpoints(&a, &b)?;
    let job = core
        .client()
        .local_sync()
        .create_job(
            &CreateLocalSyncJob::new(
                "selected actions",
                ea,
                eb,
                LocalSyncMode::MirrorAToB {
                    delete_extraneous: false,
                },
            )?
            .ignore_permissions(true),
        )
        .await?;
    let initial = analyze(&core, &job.job_id).await?;
    assert_eq!(initial.count, 3);
    let actions = core
        .client()
        .local_sync()
        .preview_actions(
            &job.job_id,
            &initial.id,
            verysync_sidecar::sync::OffsetPage::new(0, verysync_sidecar::PageSize::new(100)?)?,
        )
        .await?;
    let chosen = actions
        .iter()
        .find(|x| x.path == "a.txt")
        .ok_or("missing chosen action")?
        .id;
    let selection = LocalSyncSelection::including(vec![LocalSyncActionRange::single(chosen)])?;
    let totals = core
        .client()
        .local_sync()
        .selection_summary(&job.job_id, &initial.id, &selection)
        .await?;
    assert_eq!(totals.copy_files, 1);
    assert_eq!(totals.copy_bytes, 5);
    assert_eq!(totals.conflicts, 0);
    let empty = LocalSyncSelection::including(Vec::new())?;
    assert_eq!(
        core.client()
            .local_sync()
            .selection_summary(&job.job_id, &initial.id, &empty)
            .await?
            .copy_files,
        0
    );
    assert!(matches!(
        core.client()
            .local_sync()
            .run_preview(&job.job_id, &initial.id, &empty)
            .await,
        Err(Error::InvalidInput { .. })
    ));
    let outside = LocalSyncSelection::including(vec![LocalSyncActionRange::single(initial.count)])?;
    assert!(matches!(
        core.client()
            .local_sync()
            .run_preview(&job.job_id, &initial.id, &outside)
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(!b.join("a.txt").exists());
    let receipt = core
        .client()
        .local_sync()
        .run_preview(&job.job_id, &initial.id, &selection)
        .await?;
    assert_eq!(
        finish(&core, &job.job_id, &receipt.id)
            .await?
            .summary
            .completed,
        1
    );
    assert_eq!(std::fs::read(b.join("a.txt"))?, b"a.txt");
    assert!(!b.join("b.txt").exists() && !b.join("c.txt").exists());
    let next = analyze(&core, &job.job_id).await?;
    assert_ne!(next.id, initial.id);
    assert!(matches!(
        core.client()
            .local_sync()
            .selection_summary(&job.job_id, &initial.id, &selection)
            .await,
        Err(Error::InvalidInput { .. })
    ));
    let actions = core
        .client()
        .local_sync()
        .preview_actions(
            &job.job_id,
            &next.id,
            verysync_sidecar::sync::OffsetPage::new(0, verysync_sidecar::PageSize::new(100)?)?,
        )
        .await?;
    let excluded = actions
        .iter()
        .find(|x| x.path == "c.txt")
        .ok_or("missing excluded action")?
        .id;
    let selection = LocalSyncSelection::all_except(vec![LocalSyncActionRange::single(excluded)])?;
    assert_eq!(
        core.client()
            .local_sync()
            .selection_summary(&job.job_id, &next.id, &selection)
            .await?
            .copy_files,
        1
    );
    let receipt = core
        .client()
        .local_sync()
        .run_preview(&job.job_id, &next.id, &selection)
        .await?;
    assert_eq!(
        finish(&core, &job.job_id, &receipt.id)
            .await?
            .summary
            .completed,
        1
    );
    assert_eq!(std::fs::read(b.join("b.txt"))?, b"b.txt");
    assert!(!b.join("c.txt").exists());
    assert_eq!(std::fs::read(b.join("keep.bin"))?, b"destination-only");
    for name in ["a.txt", "b.txt", "c.txt"] {
        assert_eq!(std::fs::read(a.join(name))?, name.as_bytes());
    }
    let results = core
        .client()
        .local_sync()
        .run_results(
            &job.job_id,
            &receipt.id,
            verysync_sidecar::sync::OffsetPage::new(0, verysync_sidecar::PageSize::new(100)?)?,
        )
        .await?;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].path, "b.txt");
    shut(core, &identity).await?;
    println!(
        "public advanced selection evidence: {}",
        serde_json::json!({"actual_include_single_action":true,"actual_exclude_action":true,"actual_native_selected_copy_totals":true,"actual_empty_summary":true,"empty_and_outside_execution_refused_before_write":true,"stale_preview_refused":true,"actual_unselected_source_and_destination_retained":true,"actual_exact_result_identity":true,"actual_normal_same_identity_exit":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}
#[tokio::test]
async fn public_reverse_mirror_copies_b_to_a_and_preserves_extraneous_data() -> TestResult {
    let root = tempfile::Builder::new().prefix("vlsr-").tempdir()?.keep();
    let a = root.join("a");
    let b = root.join("b");
    std::fs::create_dir(&a)?;
    std::fs::create_dir(&b)?;
    std::fs::write(b.join("source.bin"), b"reverse source")?;
    std::fs::write(a.join("keep.bin"), b"reverse destination-only")?;
    let core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let (ea, eb) = endpoints(&a, &b)?;
    let job = core
        .client()
        .local_sync()
        .create_job(
            &CreateLocalSyncJob::new(
                "reverse",
                ea,
                eb,
                LocalSyncMode::MirrorBToA {
                    delete_extraneous: false,
                },
            )?
            .ignore_permissions(true),
        )
        .await?;
    let preview = analyze(&core, &job.job_id).await?;
    let actions = core
        .client()
        .local_sync()
        .preview_actions(
            &job.job_id,
            &preview.id,
            verysync_sidecar::sync::OffsetPage::new(0, verysync_sidecar::PageSize::new(100)?)?,
        )
        .await?;
    assert!(actions.iter().any(|x| x.path == "source.bin"
        && x.from.as_deref() == Some("b")
        && x.to.as_deref() == Some("a")));
    let receipt = core
        .client()
        .local_sync()
        .run_preview(
            &job.job_id,
            &preview.id,
            &verysync_sidecar::sync::LocalSyncSelection::all(),
        )
        .await?;
    finish(&core, &job.job_id, &receipt.id).await?;
    assert_eq!(std::fs::read(a.join("source.bin"))?, b"reverse source");
    assert_eq!(std::fs::read(b.join("source.bin"))?, b"reverse source");
    assert_eq!(
        std::fs::read(a.join("keep.bin"))?,
        b"reverse destination-only"
    );
    assert!(!b.join("keep.bin").exists());
    shut(core, &identity).await?;
    println!(
        "public reverse Local Sync evidence: {}",
        serde_json::json!({"actual_reverse_action_direction":true,"actual_b_to_a_payload":true,"actual_source_retained":true,"actual_destination_only_retained":true,"actual_no_unrequested_forward_copy":true,"actual_normal_same_identity_exit":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}
fn modified(path: &Path, seconds: u64) -> TestResult {
    let file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.set_times(
        std::fs::FileTimes::new()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)),
    )?;
    Ok(())
}
async fn conflict(policy: LocalSyncConflictPolicy) -> TestResult {
    let root = tempfile::Builder::new().prefix("vlsc-").tempdir()?.keep();
    let a = root.join("a");
    let b = root.join("b");
    std::fs::create_dir(&a)?;
    std::fs::create_dir(&b)?;
    for path in [&a, &b] {
        std::fs::write(path.join("shared.txt"), b"baseline")?;
        modified(&path.join("shared.txt"), 1700000000)?;
        if matches!(policy, LocalSyncConflictPolicy::Manual) {
            std::fs::write(path.join("separate.txt"), b"same baseline")?;
            modified(&path.join("separate.txt"), 1700000000)?;
        }
    }
    std::fs::write(a.join("from-a.bin"), b"a-only")?;
    std::fs::write(b.join("from-b.bin"), b"b-only")?;
    let core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let (ea, eb) = endpoints(&a, &b)?;
    let job = core
        .client()
        .local_sync()
        .create_job(
            &CreateLocalSyncJob::new(
                "two-way actual conflict",
                ea,
                eb,
                LocalSyncMode::Bidirectional {
                    conflict_policy: policy,
                },
            )?
            .ignore_permissions(true),
        )
        .await?;
    let initial = analyze(&core, &job.job_id).await?;
    let receipt = core
        .client()
        .local_sync()
        .run_preview(
            &job.job_id,
            &initial.id,
            &verysync_sidecar::sync::LocalSyncSelection::all(),
        )
        .await?;
    finish(&core, &job.job_id, &receipt.id).await?;
    assert_eq!(std::fs::read(a.join("from-b.bin"))?, b"b-only");
    assert_eq!(std::fs::read(b.join("from-a.bin"))?, b"a-only");
    let older_larger = b"older but substantially larger side A";
    let newer_smaller = b"new B";
    std::fs::write(a.join("shared.txt"), older_larger)?;
    std::fs::write(b.join("shared.txt"), newer_smaller)?;
    modified(&a.join("shared.txt"), 1700001000)?;
    modified(&b.join("shared.txt"), 1700002000)?;
    if matches!(policy, LocalSyncConflictPolicy::Manual) {
        std::fs::write(a.join("separate.txt"), b"independent original side A")?;
        std::fs::write(b.join("separate.txt"), b"independent original side B")?;
        modified(&a.join("separate.txt"), 1700001000)?;
        modified(&b.join("separate.txt"), 1700002000)?;
    }
    let preview = analyze(&core, &job.job_id).await?;
    let totals = core
        .client()
        .local_sync()
        .selection_summary(&job.job_id, &preview.id, &LocalSyncSelection::all())
        .await?;
    let (preview, expected) = match policy {
        LocalSyncConflictPolicy::Manual => {
            use verysync_sidecar::{
                sync::LocalSyncWorkflowOptions, OperationCompletion, OperationOptions,
            };
            assert_eq!(totals.conflicts, 2);
            assert_eq!(std::fs::read(a.join("shared.txt"))?, older_larger);
            assert_eq!(std::fs::read(b.join("shared.txt"))?, newer_smaller);
            let read_options = || {
                LocalSyncWorkflowOptions::new(
                    10,
                    OperationOptions::new(
                        verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
                    ),
                )
                .page_size(verysync_sidecar::PageSize::new(1).unwrap())
            };
            let missing = core
                .client()
                .local_sync()
                .resolve_conflict_and_verify(
                    &job.job_id,
                    &preview.id,
                    &LocalSyncConflictResolution::at_path(
                        &verysync_sidecar::RelativeSubpath::parse("absent.txt")?,
                        LocalSyncConflictSide::A,
                    )?,
                    read_options(),
                )
                .await?;
            assert!(!missing.write.dispatched && matches!(missing.original, Ok(None)));
            assert_eq!(missing.completion(), OperationCompletion::Completed);
            let scoped = core
                .client()
                .local_sync()
                .resolve_conflict_and_verify(
                    &job.job_id,
                    &preview.id,
                    &LocalSyncConflictResolution::at_path(
                        &verysync_sidecar::RelativeSubpath::parse("shared.txt")?,
                        LocalSyncConflictSide::A,
                    )?,
                    read_options(),
                )
                .await?;
            assert!(
                scoped.write.dispatched && scoped.write.response_complete,
                "{scoped:?}"
            );
            assert_eq!(scoped.selected_before, Some(1), "{scoped:?}");
            assert_eq!(scoped.selected_remaining, Some(0), "{scoped:?}");
            assert_eq!(scoped.all_remaining, Some(1), "{scoped:?}");
            let first = scoped
                .replacement
                .ok_or("missing verified replacement preview")?;
            assert_ne!(first.id, preview.id);
            assert_eq!(
                std::fs::read(a.join("separate.txt"))?,
                b"independent original side A"
            );
            assert_eq!(
                std::fs::read(b.join("separate.txt"))?,
                b"independent original side B"
            );
            let second = core
                .client()
                .local_sync()
                .resolve_conflict_and_verify(
                    &job.job_id,
                    &first.id,
                    &LocalSyncConflictResolution::at_path(
                        &verysync_sidecar::RelativeSubpath::parse("separate.txt")?,
                        LocalSyncConflictSide::A,
                    )?,
                    read_options(),
                )
                .await?;
            assert_eq!(second.all_remaining, Some(0), "{second:?}");
            let resolved = second
                .replacement
                .ok_or("second replacement not verified")?;
            assert_ne!(resolved.id, preview.id);
            assert_eq!(std::fs::read(a.join("shared.txt"))?, older_larger);
            assert_eq!(std::fs::read(b.join("shared.txt"))?, newer_smaller);
            assert_eq!(
                core.client()
                    .local_sync()
                    .selection_summary(&job.job_id, &resolved.id, &LocalSyncSelection::all())
                    .await?
                    .conflicts,
                0
            );
            println!("native conflict scope: two unresolved, one selected, one kept outside selection, both disks unchanged until explicit execution");
            (resolved, older_larger.as_slice())
        }
        LocalSyncConflictPolicy::Newer => {
            assert_eq!(totals.conflicts, 0);
            (preview, newer_smaller.as_slice())
        }
        LocalSyncConflictPolicy::Larger => {
            assert_eq!(totals.conflicts, 0);
            (preview, older_larger.as_slice())
        }
    };
    let receipt = core
        .client()
        .local_sync()
        .run_preview(
            &job.job_id,
            &preview.id,
            &verysync_sidecar::sync::LocalSyncSelection::all(),
        )
        .await?;
    finish(&core, &job.job_id, &receipt.id).await?;
    assert_eq!(std::fs::read(a.join("shared.txt"))?, expected);
    assert_eq!(std::fs::read(b.join("shared.txt"))?, expected);
    shut(core, &identity).await?;
    println!(
        "public two-way Local Sync evidence: {}",
        serde_json::json!({"policy":format!("{policy:?}"),"actual_initial_both_directions":true,"actual_simultaneous_different_changes":true,"actual_native_conflict_totals":true,"actual_winning_bytes_both_sides":true,"manual_resolution_preview_only_verified":if matches!(policy,LocalSyncConflictPolicy::Manual){Some(true)}else{None},"actual_normal_same_identity_exit":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}
#[tokio::test]
async fn public_two_way_newer_chooses_actual_newer_bytes() -> TestResult {
    conflict(LocalSyncConflictPolicy::Newer).await
}
#[tokio::test]
async fn public_two_way_larger_chooses_actual_larger_bytes() -> TestResult {
    conflict(LocalSyncConflictPolicy::Larger).await
}
#[tokio::test]
async fn public_two_way_manual_resolution_changes_only_preview_until_explicit_run() -> TestResult {
    conflict(LocalSyncConflictPolicy::Manual).await
}
