//! Public native Local Sync effects use one independent synthetic state root.
use crate::managed_fixture;

use managed_fixture::{options, TestResult};
use std::time::Duration;
use verysync_sidecar::{
    sync::CreateLocalSyncJob, sync::LocalSyncJobPatch, sync::LocalSyncMode, ManagedInstance,
    TargetPath,
};

#[tokio::test]
async fn local_sync_business_native_executes_reviewed_preview_and_reads_exact_run() -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        sync::LocalSyncActionRange, sync::LocalSyncRegistrationOutcome, sync::LocalSyncRunOutcome,
        sync::LocalSyncRunReceipt, sync::LocalSyncSelection, sync::LocalSyncWorkflowOptions,
        Client, ConnectOptions, OperationCompletion, OperationOptions,
    };
    let root = tempfile::Builder::new().prefix("vls-flow-").tempdir()?;
    let source = root.path().join("source");
    let target = root.path().join("target");
    std::fs::create_dir(&source)?;
    std::fs::create_dir(&target)?;
    let mut core = ManagedInstance::start(options(&root.path().join("c"))?).await?;
    let verified: TestResult = async {
        let one = b"fixed synthetic first payload";
        let two = b"fixed synthetic second payload that must stay unselected";
        std::fs::write(source.join("selected.txt"), one)?;
        std::fs::write(source.join("unselected.txt"), two)?;
        std::fs::write(target.join("outside.bin"), b"target sentinel")?;
        let registration = core.client().local_sync().create_job_and_verify(
            &CreateLocalSyncJob::new(
                "one explicit synthetic preview",
                verysync_sidecar::sync::StorageTarget::new(verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap())),1,verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault)?,
                verysync_sidecar::sync::StorageTarget::new(verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&target).unwrap())),1,verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault)?,
                LocalSyncMode::MirrorAToB { delete_extraneous:false },
            )?.ignore_permissions(true),
            OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap()),
        ).await?;
        assert_eq!(registration.outcome, LocalSyncRegistrationOutcome::CurrentMatches, "{registration:?}");
        assert!(registration.write.dispatched && registration.write.response_complete);
        let job = registration.observed.ok_or("the exact native job was not read back")?;
        let bounds = || LocalSyncWorkflowOptions::new(10, OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(24)).unwrap())).page_size(verysync_sidecar::PageSize::new(1).unwrap());
        let plan = core.client().local_sync().preview_and_verify(&job.job_id, bounds()).await?;
        assert_eq!(plan.completion(), OperationCompletion::Completed, "{plan:?}");
        assert_eq!(plan.actions.len(), 2);
        assert!(!target.join("selected.txt").exists());
        let exact = plan.preview.ok_or("native preview missing")?;
        assert_eq!(plan.initial?.id, exact.operation_id);
        let selected = plan.actions.iter().find(|action| action.path == "selected.txt").ok_or("selected action missing")?.id;
        let report = core.client()
            .local_sync().execute_preview(
                &job.job_id, &exact.id,
                &LocalSyncSelection::including(vec![LocalSyncActionRange::single(selected)])?,
                bounds(),
            ).await?;
        if report.outcome != LocalSyncRunOutcome::Completed {
            use std::error::Error as _;
            let original = report.initial.as_ref().and_then(|result| result.as_ref().err());
            let later = core.client().local_sync().run(&job.job_id).await?;
            println!("{}", serde_json::json!({
                "controlled_nanosecond_or_count_probe":true,
                "sdk_initial":original.map(ToString::to_string),
                "sdk_cause":original.and_then(|error|error.source()).map(ToString::to_string),
                "sdk_observation_error":report.observation_error.as_ref().map(ToString::to_string),
                "selected_count":1,"preview_count":2,"native_run_count":later.count,
                "elapsed_time_fields":[later.started,later.finished],
                "native_summary":[later.summary.completed,later.summary.failed,later.summary.skipped],
                "extra_field_names":later.extra.keys().collect::<Vec<_>>()
            }));
            return Err("the native Local Sync acknowledgement did not bind as expected".into());
        }
        assert!(report.write.dispatched && report.write.response_complete);
        let receipt = report.receipt.ok_or("native run was not bound")?;
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].action_id, selected);
        assert_eq!(report.results[0].path, "selected.txt");
        assert_eq!(report.terminal.as_ref().map(|run| run.summary.skipped), Some(1));
        assert_eq!(report.selected_summary.as_ref().map(|summary| summary.skipped), Some(0));
        assert_eq!(report.terminal.as_ref().map(|run| &run.id), Some(receipt.run()));
        let selected_source = Sha256::digest(std::fs::read(source.join("selected.txt"))?);
        let selected_target = Sha256::digest(std::fs::read(target.join("selected.txt"))?);
        assert_eq!(selected_source, Sha256::digest(one));
        assert_eq!(selected_target, selected_source);
        assert!(!target.join("unselected.txt").exists());
        assert_eq!(std::fs::read(target.join("outside.bin"))?, b"target sentinel");
        let private_bytes = receipt.encode()?;
        let reopened = LocalSyncRunReceipt::decode(&private_bytes)?;
        let borrowed = Client::connect(
            ConnectOptions::new(core.client().endpoint().clone(), core.client().admin().gui_authentication().await?.api_key()?)
                .expected_device_id(core.client().instance().device_id.clone()),
        ).await?;
        let observed = borrowed.local_sync().observe_execution(&reopened, bounds()).await?;
        assert_eq!(observed.outcome, LocalSyncRunOutcome::Completed, "{observed:?}");
        assert!(!observed.write.dispatched && observed.initial.is_none());
        assert_eq!(observed.results.len(), 1);
        assert_eq!(observed.receipt.as_ref().map(|receipt| receipt.run()), Some(receipt.run()));
        let unselected_source = std::fs::read(source.join("unselected.txt"))?;
        assert_eq!(unselected_source, two);
        assert!(!target.join("unselected.txt").exists());
        let sentinel = std::fs::read(target.join("outside.bin"))?;
        assert_eq!(sentinel, b"target sentinel");
        println!("native selected Local Sync evidence: {}", serde_json::json!({
            "selected_action_id": selected,
            "observed_result_action_id": observed.results[0].action_id,
            "selected_source_sha256": format!("{selected_source:x}"),
            "selected_target_sha256": format!("{selected_target:x}"),
            "unselected_source_sha256": format!("{:x}", Sha256::digest(&unselected_source)),
            "unselected_target_present": false,
            "target_sentinel_sha256": format!("{:x}", Sha256::digest(&sentinel)),
            "read_only_observation_dispatched_write": observed.write.dispatched,
        }));
        let next = core.client().local_sync().preview_and_verify(&job.job_id, bounds()).await?;
        assert_eq!(next.completion(), OperationCompletion::Completed, "{next:?}");
        let newer_plan = next.preview.ok_or("new native preview missing")?;
        let new = core.client()
            .local_sync().execute_preview(&job.job_id, &newer_plan.id, &LocalSyncSelection::all(), bounds()).await?;
        assert_eq!(new.outcome, LocalSyncRunOutcome::Completed, "{new:?}");
        let replaced = borrowed.local_sync().observe_execution(&reopened, bounds()).await?;
        assert_eq!(replaced.outcome, LocalSyncRunOutcome::Unconfirmed, "{replaced:?}");
        assert!(replaced.results.is_empty() && !replaced.write.dispatched);
        assert_eq!(Sha256::digest(std::fs::read(target.join("unselected.txt"))?), Sha256::digest(two));
        assert_eq!(std::fs::read(source.join("selected.txt"))?, one);
        println!("Checked Local Sync workflow: exact preview, two independent pages, one selected action, digest and sentinel preserved, reopened receipt zero writes, newer result never substituted for older run");
        Ok(())
    }.await;
    let exit = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced);
    root.close()?;
    println!("Checked Local Sync workflow: owned tree exited and fixture removed");
    verified
}

#[tokio::test]
async fn public_local_sync_preview_execution_and_registration_changes_preserve_actual_data(
) -> TestResult {
    use verysync_sidecar::{
        sync::LocalSyncRegistrationChange, Error, OperationCompletion, OperationOptions,
    };
    let root = tempfile::Builder::new()
        .prefix("vls-public-")
        .tempdir()?
        .keep();
    let source = root.join("source 中文 %");
    let target = root.join("target 中文 %");
    std::fs::create_dir_all(source.join("nested"))?;
    std::fs::create_dir_all(&target)?;
    let payload = b"synthetic public Local Sync payload";
    std::fs::write(source.join("nested").join("file %.txt"), payload)?;
    std::fs::write(target.join("keep.bin"), b"target-only sentinel")?;
    let a = verysync_sidecar::sync::StorageTarget::new(
        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
            verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap(),
        )),
        1,
        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
    )?;
    let b = verysync_sidecar::sync::StorageTarget::new(
        verysync_sidecar::sync::StorageBackend::Basic(TargetPath::local(
            verysync_sidecar::LocalAbsolutePath::parse(&target).unwrap(),
        )),
        1,
        verysync_sidecar::sync::NativeTimeoutOverride::NativeDefault,
    )?;
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    assert!(core.client().local_sync().health().await?.available);
    let config = core.client().local_sync().configuration().await?;
    assert_eq!(config.version, 1);
    assert!(config.jobs.is_empty());
    let probe = core
        .client()
        .local_sync()
        .probe_storage_endpoint(&a)
        .await?;
    assert!(probe.r#move && probe.atomic_replace && probe.preserves_mod_time);
    let listing = core
        .client()
        .local_sync()
        .browse_storage_endpoint(&a, &verysync_sidecar::folders::FolderScope::Root)
        .await?;
    assert!(listing
        .entries
        .iter()
        .any(|e| e.path == "nested" && e.directory));
    use verysync_sidecar::files::DirectoryTarget;
    for expect_write in [true, false] {
        let report = core
            .client()
            .files()
            .create_directory_and_verify(
                DirectoryTarget::LocalSync {
                    endpoint: &a,
                    parent: &verysync_sidecar::folders::FolderScope::Subpath(
                        verysync_sidecar::RelativeSubpath::parse("nested")?,
                    ),
                    name: &verysync_sidecar::files::PathSegment::parse("created 中文 %").unwrap(),
                },
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(
            report.completion(),
            OperationCompletion::Completed,
            "{report:?}"
        );
        assert_eq!(report.write.dispatched, expect_write);
        assert_eq!(report.original?.is_some(), expect_write);
    }
    println!("verified_directory_namespace=local-sync original_and_readback=true repeated_zero_write=true");
    assert!(source.join("nested").join("created 中文 %").is_dir());
    let options = CreateLocalSyncJob::new(
        "explicit synthetic job",
        a.clone(),
        b.clone(),
        LocalSyncMode::MirrorAToB {
            delete_extraneous: false,
        },
    )?
    .ignore_permissions(true);
    let job = core.client().local_sync().create_job(&options).await?;
    assert!(job.group.is_none());
    assert_eq!(core.client().local_sync().jobs().await?.len(), 1);
    assert!(!job.delete_extraneous && !job.sync_on_startup);
    assert_eq!(job.schedule_mode.as_deref(), Some("off"));
    assert_eq!(job.watch_changes, Some(false));
    assert!(!target.join("nested").exists());
    let initial = core.client().local_sync().status(&job.job_id).await?;
    assert_eq!(initial.state, "idle");
    assert!(initial.operation_id.is_none());
    let states = core.client().local_sync().statuses().await?;
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].job_id, job.job_id);
    let operation = core
        .client()
        .local_sync()
        .start_preview(&job.job_id)
        .await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let state = core.client().local_sync().status(&job.job_id).await?;
            assert_eq!(state.operation_id.as_ref(), Some(&operation.id));
            assert!(state.last_error.as_deref().unwrap_or_default().is_empty());
            if state.state == "idle" {
                break Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    let preview = core.client().local_sync().preview(&job.job_id).await?;
    assert_eq!(preview.operation_id, operation.id);
    assert_eq!(preview.scan_issue_count, 0);
    let actions = core
        .client()
        .local_sync()
        .preview_actions(
            &job.job_id,
            &preview.id,
            verysync_sidecar::sync::OffsetPage::new(0, verysync_sidecar::PageSize::new(100)?)?,
        )
        .await?;
    assert_eq!(actions.len() as u64, preview.count);
    assert!(actions.iter().any(|action| action.id == 0));
    assert!(actions
        .iter()
        .any(|action| action.kind == "copy" && action.path == "nested/file %.txt"));
    assert!(!target.join("nested").exists());
    let stale = verysync_sidecar::sync::LocalSyncPreviewId::parse("synthetic-stale-preview")?;
    assert!(matches!(
        core.client()
            .local_sync()
            .run_preview(
                &job.job_id,
                &stale,
                &verysync_sidecar::sync::LocalSyncSelection::all()
            )
            .await,
        Err(verysync_sidecar::Error::InvalidInput { .. })
    ));
    assert!(!target.join("nested").exists());
    let run = core
        .client()
        .local_sync()
        .run_preview(
            &job.job_id,
            &preview.id,
            &verysync_sidecar::sync::LocalSyncSelection::all(),
        )
        .await?;
    let completed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let snapshot = core.client().local_sync().run(&job.job_id).await?;
            assert_eq!(snapshot.id, run.id);
            if !snapshot.finished.starts_with("0001-") {
                break Ok::<_, Box<dyn std::error::Error + Send + Sync>>(snapshot);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    assert_eq!(completed.summary.failed, 0);
    assert_eq!(completed.summary.completed, preview.count);
    assert_eq!(
        std::fs::read(target.join("nested").join("file %.txt"))?,
        payload
    );
    assert_eq!(
        std::fs::read(source.join("nested").join("file %.txt"))?,
        payload
    );
    assert_eq!(
        std::fs::read(target.join("keep.bin"))?,
        b"target-only sentinel"
    );
    assert!(target.join("nested").join("created 中文 %").is_dir());
    let results = core
        .client()
        .local_sync()
        .run_results(
            &job.job_id,
            &run.id,
            verysync_sidecar::sync::OffsetPage::new(0, verysync_sidecar::PageSize::new(100)?)?,
        )
        .await?;
    assert_eq!(results.len() as u64, preview.count);
    assert!(results
        .iter()
        .any(|r| r.path == "nested/file %.txt" && r.bytes == Some(payload.len() as u64)));
    let history = core
        .client()
        .local_sync()
        .history(Some(&job.job_id), verysync_sidecar::ListPage::new(1, 100)?)
        .await?;
    assert_eq!(history.total, preview.count);
    assert!(history.records.iter().all(|r| r.job_id == job.job_id));
    let original = serde_json::to_value(&job)?;
    let patch = LocalSyncJobPatch::default().label("renamed explicit job");
    let change = LocalSyncRegistrationChange::Update {
        expected: &job,
        patch: &patch,
    };
    let updated = core
        .client()
        .local_sync()
        .change_registration_and_verify(
            change,
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert_eq!(
        updated.completion(),
        OperationCompletion::Completed,
        "{updated:?}"
    );
    assert!(updated.write.dispatched && updated.write.response_complete);
    let updated = updated
        .current
        .ok_or("verified native registration was missing")?;
    let mut expected = original;
    expected["label"] = serde_json::json!("renamed explicit job");
    assert_eq!(serde_json::to_value(&updated)?, expected);
    let current = core
        .client()
        .local_sync()
        .change_registration_and_verify(
            LocalSyncRegistrationChange::Update {
                expected: &updated,
                patch: &patch,
            },
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert!(!current.write.dispatched && current.original?.is_none());
    assert_eq!(current.requested_fields_match, Some(true));
    let stale = core
        .client()
        .local_sync()
        .change_registration_and_verify(
            LocalSyncRegistrationChange::Remove(&job),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(
        stale.original,
        Err(Error::StateChanged {
            kind: verysync_sidecar::operation::ChangeKind::Configuration,
            ..
        })
    ));
    assert!(!stale.write.dispatched);
    assert_eq!(
        serde_json::to_value(core.client().local_sync().job(&job.job_id).await?)?,
        expected
    );
    let grouped = core
        .client()
        .local_sync()
        .update_job(
            &job.job_id,
            &LocalSyncJobPatch::default().group("explicit group"),
        )
        .await?;
    assert!(grouped.requested_fields_match);
    expected["group"] = serde_json::json!("explicit group");
    assert_eq!(serde_json::to_value(&grouped.configuration)?, expected);
    let ungrouped = core
        .client()
        .local_sync()
        .update_job(&job.job_id, &LocalSyncJobPatch::default().clear_group())
        .await?;
    assert!(ungrouped.requested_fields_match && ungrouped.configuration.group.is_none());
    expected
        .as_object_mut()
        .ok_or("job serialization is not an object")?
        .remove("group");
    assert_eq!(serde_json::to_value(&ungrouped.configuration)?, expected);
    assert!(!format!("{job:?} {preview:?} {run:?} {a:?} {history:?}")
        .contains(source.to_str().ok_or("private source UTF8")?));
    for dispatch in [true, false] {
        let result = core
            .client()
            .local_sync()
            .change_registration_and_verify(
                LocalSyncRegistrationChange::Remove(&ungrouped.configuration),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(result.write.dispatched, dispatch);
        assert_eq!(
            result.completion(),
            OperationCompletion::Completed,
            "{result:?}"
        );
        assert_eq!(result.registration_present, Some(false));
    }
    println!("verified_sync_registration original_update=true current_update=true repeated_update_zero=true stale_remove_zero=true removal_verified=true repeat_removal_zero=true");
    assert!(core.client().local_sync().jobs().await?.is_empty());
    assert_eq!(
        std::fs::read(target.join("nested").join("file %.txt"))?,
        payload
    );
    assert_eq!(
        std::fs::read(target.join("keep.bin"))?,
        b"target-only sentinel"
    );
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    std::fs::remove_dir_all(root)?;
    println!(
        "public Local Sync basic evidence: {}",
        serde_json::json!({
        "actual_native_health_and_empty_config":true,"actual_basic_probe":true,
        "actual_browse_and_nested_mkdir":true,"actual_create_and_native_defaults":true,
        "actual_no_startup_schedule_watch_or_deletion_enabled":true,"actual_preview_operation_identity":true,
        "actual_preview_actions_with_zero_id":true,"actual_preview_does_not_copy":true,
        "actual_separate_run_identity_and_finish":true,"actual_completed_zero_failed_actions":true,
        "actual_nested_unicode_percent_data_and_source_retained":true,"actual_target_only_data_retained":true,
        "actual_paged_result_bytes":true,"actual_history_job_and_count":true,
        "actual_scoped_label_update_preserves_all_other_settings":true,"actual_private_debug":true,
        "actual_delete_registration_preserves_data":true,"actual_same_identity":true,
        "actual_nonempty_global_and_initial_idle_status":true,
        "actual_stale_preview_refused_without_data_change":true,
        "actual_optional_and_explicit_group_roundtrip":true,
        "actual_normal_owned_tree_exit":true})
    );
    Ok(())
}
