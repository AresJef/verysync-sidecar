//! Actual template inheritance and scoped advanced selections on owned data.
use super::*;
use verysync_sidecar::{
    folders::FolderAdvancedPatch, folders::FolderPullOrder, folders::FolderScanPatch,
};

#[tokio::test]
async fn native_advanced_template_and_folder_edits_preserve_data_and_remain_independent(
) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-folder-options-")
        .tempdir()?
        .keep();
    let mut core = ManagedInstance::start(options(&root.join("core"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let old = FolderId::parse("existing-options")?;
    let new = FolderId::parse("inherited-options")?;
    let old_path = root.join("existing");
    let new_path = root.join("inherited");
    for path in [&old_path, &new_path] {
        std::fs::create_dir(path)?;
        std::fs::write(
            path.join("sentinel.bin"),
            b"retained advanced synthetic data",
        )?;
    }
    let existing = core
        .client()
        .folders()
        .create(
            &CreateFolderOptions::new(
                old.clone(),
                TargetPath::local(
                    verysync_sidecar::LocalAbsolutePath::parse(old_path.clone()).unwrap(),
                ),
            )
            .paused(true),
        )
        .await?;
    let before = core.client().admin().configuration().await?;
    // Acknowledged legacy edits do not establish a programmable budget.
    for full_save in [false, true] {
        let body = if full_save {
            let mut document = core
                .client()
                .admin()
                .configuration()
                .await?
                .native_document()
                .clone();
            document["defaults"]["folder"]["pullerMaxPendingKiB"] = 8192.into();
            document
        } else {
            serde_json::json!({"pullerMaxPendingKiB":512})
        };
        let request = if full_save {
            RawRequest::new(RawMethod::Put, ["rest", "config"], RequestEffect::MayModify)?
        } else {
            RawRequest::new(
                RawMethod::Patch,
                ["rest", "config", "defaults", "folder"],
                RequestEffect::MayModify,
            )?
        }
        .json_body(&body)?;
        assert_eq!(core.client().raw_request(request).await?.status(), 200);
        assert_eq!(
            core.client()
                .admin()
                .folder_defaults()
                .await?
                .advanced_configuration()?
                .puller_max_pending_kib,
            Some(0)
        );
    }
    let advanced = FolderAdvancedPatch::default()
        .ignore_permissions(true)
        .auto_normalize(false)
        .minimum_disk_free(DiskFreeRequirement::new(0.25, DiskSpaceUnit::Megabytes)?)
        .copiers(3)
        .hashers(2)
        .ignore_delete(true)
        .puller_pause_seconds(17)
        .puller_delay_seconds(2)
        .max_conflicts(verysync_sidecar::folders::ConflictCopyLimit::Unlimited)
        .disable_sparse_files(true)
        .copy_ownership_from_parent(true)
        .modification_time_window_seconds(2)
        .max_concurrent_writes(4)
        .disable_fsync(false)
        .case_sensitive_filesystem(true)
        .junctions_as_directories(true)
        .sync_ownership(true)
        .send_ownership(true)
        .sync_extended_attributes(true)
        .send_extended_attributes(true)
        .block_indexing(true)
        .backup_only(true)
        .auto_repair_marker(false)
        .puller_session_enabled(false)
        .ants_puller_enabled(false)
        .ignore_live_photos(true)
        .tags(vec!["synthetic advanced template".into()]);
    let patch = FolderDefaultsPatch::default()
        .paused(true)
        .scan_configuration(
            FolderScanPatch::default()
                .rescan_interval_seconds(0)
                .watcher(false)
                .watcher_delay_seconds(0.5)
                .watcher_timeout_seconds(7)
                .progress_interval_seconds(
                    verysync_sidecar::folders::ScanProgressInterval::NativeDefault,
                )
                .disable_initial_scan(true),
        )
        .advanced_configuration(advanced.clone())
        .pull_order(FolderPullOrder::Alphabetic)
        .selective_enabled(false);
    let requested = serde_json::to_value(&patch)?;
    let updated = core
        .client()
        .admin()
        .change_preferences(
            verysync_sidecar::admin::PreferenceChange::FolderDefaults(&patch),
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
            ),
        )
        .await?;

    let Some(verysync_sidecar::admin::PreferenceReadback::FolderDefaults(updated_settings)) =
        &updated.current
    else {
        panic!("missing FolderDefaults readback");
    };
    if !updated
        .completion()
        .eq(&verysync_sidecar::OperationCompletion::Completed)
    {
        let actual = serde_json::to_value(updated_settings)?;
        for (key, value) in requested.as_object().ok_or("template patch absent")? {
            if key == "pullerMaxPendingKiB" {
                println!(
                    "native_pending_kib requested={} observed={}",
                    value,
                    actual.get(key).unwrap_or(&serde_json::Value::Null)
                );
            }
            println!(
                "native_template_selected_field_match key={key} matched={}",
                actual.get(key) == Some(value)
            );
        }
    }
    crate::preferences::assert_completed(&updated);
    assert_eq!(
        updated_settings.scan_configuration()?.watcher_delay_seconds,
        0.5
    );
    assert_eq!(
        updated_settings.scheduling_configuration()?.pull_order,
        FolderPullOrder::Alphabetic
    );
    assert!(!updated_settings.selective_configuration()?.enabled);
    assert_eq!(updated_settings.advanced_configuration()?.hashers, Some(2));
    let full = core.client().admin().configuration().await?;
    for section in ["gui", "devices", "ldap", "relayServer", "options"] {
        assert!(
            before.native_document()[section] == full.native_document()[section],
            "unrelated section changed"
        );
    }
    assert!(
        existing.extra == core.client().folders().get(&old).await?.extra,
        "existing advanced settings inherited template unexpectedly"
    );
    let inherited = core
        .client()
        .folders()
        .create(&CreateFolderOptions::new(
            new.clone(),
            TargetPath::local(
                verysync_sidecar::LocalAbsolutePath::parse(new_path.clone()).unwrap(),
            ),
        ))
        .await?;
    assert!(inherited.paused);
    for (key, value) in requested.as_object().ok_or("template patch absent")? {
        if key != "paused" {
            assert!(
                inherited.extra.get(key) == Some(value),
                "new folder did not inherit selected field: {key}"
            );
        }
    }
    assert_eq!(
        core.client()
            .sync()
            .folder_scan_configuration(&new)
            .await?
            .watcher_timeout_seconds,
        7
    );
    let changed = core
        .client()
        .folders()
        .update_advanced_configuration(
            &old,
            &FolderAdvancedPatch::default()
                .hashers(4)
                .copiers(5)
                .max_conflicts(verysync_sidecar::folders::ConflictCopyLimit::Copies(
                    std::num::NonZeroU32::new(3).unwrap(),
                )),
        )
        .await?;
    assert!(changed.requested_fields_match);
    assert_eq!(changed.configuration.hashers, Some(4));
    assert_eq!(
        core.client()
            .folders()
            .advanced_configuration(&new)
            .await?
            .hashers,
        Some(2)
    );
    assert_eq!(
        core.client()
            .admin()
            .folder_defaults()
            .await?
            .advanced_configuration()?
            .hashers,
        Some(2)
    );
    let mut snapshot = core.client().admin().configuration().await?;
    snapshot.set_folder_defaults(
        &FolderDefaultsPatch::default()
            .advanced_configuration(FolderAdvancedPatch::default().hashers(6)),
    )?;
    assert!(
        core.client()
            .admin()
            .replace_configuration(&snapshot)
            .await?
            .requested_fields_match
    );
    assert_eq!(
        core.client()
            .folders()
            .advanced_configuration(&new)
            .await?
            .hashers,
        Some(2)
    );
    let stopped = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(
        stopped.tree_stopped
            && stopped.state_released
            && !stopped.forced
            && stopped.code == Some(0)
    );
    crate::lifecycle::restart(&mut core).await?;
    assert_eq!(core.client().instance().device_id, identity);
    assert_eq!(
        core.client()
            .admin()
            .folder_defaults()
            .await?
            .advanced_configuration()?
            .hashers,
        Some(6)
    );
    assert_eq!(
        core.client()
            .folders()
            .advanced_configuration(&new)
            .await?
            .hashers,
        Some(2)
    );
    assert_eq!(
        core.client()
            .folders()
            .advanced_configuration(&old)
            .await?
            .hashers,
        Some(4)
    );
    for id in [&old, &new] {
        assert!(
            core.client()
                .folders()
                .remove_keep_files(id)
                .await?
                .configuration_absent
        );
    }
    for path in [&old_path, &new_path] {
        assert_eq!(
            std::fs::read(path.join("sentinel.bin"))?,
            b"retained advanced synthetic data"
        );
    }
    let stopped = core
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(
        stopped.tree_stopped
            && stopped.state_released
            && !stopped.forced
            && stopped.code == Some(0)
    );
    println!("native_advanced_folder_effects=17 selected_template_fields={} platform_metadata_effects_pending=true",requested.as_object().ok_or("template patch absent")?.len());
    Ok(())
}
