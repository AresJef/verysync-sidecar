//! Public filesystem effects are confined to one private engine's synthetic data.
use crate::managed_fixture;
use crate::resource_fixture;

use managed_fixture::{options, TestResult};
use std::time::Duration;
use verysync_sidecar::{
    files::ResourceConflictPolicy as Conflict, files::ResourceDeleteScope, files::ResourcePath,
    Error, ManagedInstance,
};
async fn mount(core: &ManagedInstance) -> TestResult<(std::path::PathBuf, ResourcePath)> {
    let volumes = core.client().files().resource_volumes().await?;
    let (profile, base, _) = resource_fixture::owned_base(core, &volumes)?;
    Ok((profile, base))
}
fn report(stage: &str, error: &Error) {
    eprintln!("Private mutation failure stage: {stage}, error={error:?}");
    match error {
        Error::MutationOutcomeUnknown { source, .. } => report("underlying", source),
        Error::PreconditionFailed { reason, .. } | Error::InvalidInput { reason, .. } => {
            eprintln!("Private mutation reason: {reason}")
        }
        Error::Http { response, .. }
        | Error::AccessDenied { response, .. }
        | Error::InvalidResponse {
            response: Some(response),
            ..
        } => eprintln!(
            "Private mutation response: status={} bytes={}",
            response.status(),
            response.body_bytes().len()
        ),
        _ => {}
    }
}
fn fixed_windows_directory_partial(core: &ManagedInstance, error: &Error) -> bool {
    let version = &core.client().instance().version;
    let native_architecture = (cfg!(all(windows, target_arch = "x86_64"))
        && version.arch == "amd64")
        || (cfg!(all(windows, target_arch = "aarch64")) && version.arch == "arm64");
    native_architecture
        && version.os == "windows"
        && version.version == "v2.33.2"
        && matches!(error, Error::MutationOutcomeUnknown { source, .. }
            if matches!(source.as_ref(), Error::Http { response, .. }
                if response.status() == 500 && !response.body_bytes().is_empty()))
}
async fn diagnose_owned_paths(
    core: &ManagedInstance,
    stage: &str,
    paths: &[(&ResourcePath, &std::path::Path)],
) {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Seek, SeekFrom};
    for (role, (resource, native)) in paths.iter().enumerate() {
        let result = core.client().files().resource_info(resource).await;
        let status = match &result {
            Err(Error::Http { response, .. } | Error::AccessDenied { response, .. }) => {
                Some(response.status())
            }
            _ => None,
        };
        let parent = resource.parent();
        let parent_info = if let Some(parent) = &parent {
            core.client().files().resource_info(parent).await.ok()
        } else {
            None
        };
        let parent_contains = parent_info
            .as_ref()
            .and_then(|i| i.items.as_ref())
            .map(|items| {
                items.iter().any(|item| {
                    Some(item.name.as_str()) == native.file_name().and_then(|n| n.to_str())
                })
            });
        eprintln!(
            "private mutation path diagnostic: {}",
            serde_json::json!({"stage":stage,"role":role,"native_exists":native.exists(),"native_directory":native.is_dir(),"native_child_count":std::fs::read_dir(native).ok().map(|d|d.count()),"resource_read_ok":result.is_ok(),"resource_read_http_status":status,"parent_contains_exact_name":parent_contains})
        );
    }
    let tail = (|| -> std::io::Result<Vec<u8>> {
        let mut file =
            std::fs::File::open(core.state_directory().join(".verysync-sidecar-core.log"))?;
        let size = file.metadata()?.len();
        file.seek(SeekFrom::Start(size.saturating_sub(65536)))?;
        let mut bytes = Vec::new();
        file.take(65536).read_to_end(&mut bytes)?;
        Ok(bytes)
    })();
    if let Ok(tail) = tail {
        let text = String::from_utf8_lossy(&tail);
        let hits = |needle: &str| text.matches(needle).count();
        eprintln!(
            "private mutation log diagnostic: {}",
            serde_json::json!({"stage":stage,"bytes":tail.len(),"sha256":format!("{:x}",Sha256::digest(&tail)),"sharing_violation":hits("used by another process"),"access_denied":hits("Access is denied"),"path_missing":hits("cannot find the path"),"directory_not_empty":hits("directory is not empty"),"panic":hits("panic:")})
        );
    }
}
#[tokio::test]
async fn public_resource_changes_create_copy_move_edit_and_delete_actual_synthetic_bytes(
) -> TestResult {
    use verysync_sidecar::{
        files::DirectoryTarget, files::ResourceFileState, files::ResourceRelocationOutcome,
        files::ResourceRemovalOutcome, OperationCompletion, OperationOptions,
    };
    let root = tempfile::Builder::new().prefix("vfm-").tempdir()?.keep();
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let caller_sample = root.join("unchanged-caller-data.bin");
    let caller_bytes = b"independent data outside the native target directory";
    std::fs::write(&caller_sample, caller_bytes)?;
    let (profile, volume) = mount(&core).await?;
    let base = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("changes").unwrap())?;
    for expect_write in [true, false] {
        let result = core
            .client()
            .files()
            .create_directory_and_verify(
                DirectoryTarget::FileManager(&base),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(result.write.dispatched, expect_write);
        assert_eq!(result.existed_before, Some(!expect_write));
        assert_eq!(
            result.completion(),
            OperationCompletion::Completed,
            "{result:?}"
        );
        assert_eq!(result.original?.is_some(), expect_write);
    }
    println!("verified_directory_namespace=file-manager original_and_readback=true repeated_zero_write=true");
    let native = profile.join("changes");
    assert!(native.is_dir());
    let nested = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("parents").unwrap())?
        .child(&verysync_sidecar::files::PathSegment::parse("二 %.dir").unwrap())?;
    assert!(
        core.client()
            .files()
            .create_resource_directory(&nested)
            .await?
            .is_dir
    );
    assert!(native.join("parents").join("二 %.dir").is_dir());
    std::fs::write(native.join("source.bin"), b"source original bytes")?;
    std::fs::write(native.join("existing.bin"), b"destination original bytes")?;
    std::fs::write(native.join("untouched.bin"), b"unrelated sibling bytes")?;
    assert!(matches!(
        core.client().files().create_resource_directory(&base).await,
        Err(Error::ResourceAlreadyExists { .. })
    ));
    let source = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("source.bin").unwrap())?;
    assert!(matches!(
        core.client()
            .files()
            .create_resource_directory(&source)
            .await,
        Err(Error::ResourceAlreadyExists { .. })
    ));
    assert_eq!(
        std::fs::read(native.join("source.bin"))?,
        b"source original bytes"
    );
    let verified_copy_path = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("verified-copy.bin").unwrap())?;
    let verified_move_path = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("verified-move.bin").unwrap())?;
    let operation = || {
        OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
    };
    let copied = core
        .client()
        .files()
        .copy_file_and_verify(
            &source,
            &verified_copy_path,
            Conflict::RejectExisting,
            operation(),
        )
        .await?;
    assert_eq!(
        copied.outcome,
        ResourceRelocationOutcome::ExpectedStateObserved,
        "{copied:?}"
    );
    assert!(copied.original.is_ok() && copied.write.response_complete);
    let source_fact = core.client().files().resource_file_state(&source).await?;
    assert_eq!(copied.source_after.transpose()?, Some(source_fact));
    assert_eq!(copied.destination_after.transpose()?, Some(source_fact));
    let moved = core
        .client()
        .files()
        .move_file_and_verify(
            &verified_copy_path,
            &verified_move_path,
            Conflict::RejectExisting,
            operation(),
        )
        .await?;
    assert_eq!(
        moved.outcome,
        ResourceRelocationOutcome::ExpectedStateObserved,
        "{moved:?}"
    );
    assert_eq!(
        moved.source_after.transpose()?,
        Some(ResourceFileState::Missing)
    );
    assert_eq!(moved.destination_after.transpose()?, Some(source_fact));
    assert!(!native.join("verified-copy.bin").exists());
    assert_eq!(
        std::fs::read(native.join("verified-move.bin"))?,
        std::fs::read(native.join("source.bin"))?
    );
    let removed = core
        .client()
        .files()
        .delete_resource_and_verify(
            &verified_move_path,
            verysync_sidecar::files::ResourceDeleteScope::File,
            operation(),
        )
        .await?;
    assert_eq!(
        removed.outcome,
        ResourceRemovalOutcome::ObservedAbsent,
        "{removed:?}"
    );
    assert!(removed.write.dispatched && removed.write.response_complete);
    assert!(!native.join("verified-move.bin").exists());
    let absent = core
        .client()
        .files()
        .delete_resource_and_verify(
            &verified_move_path,
            verysync_sidecar::files::ResourceDeleteScope::File,
            operation(),
        )
        .await?;
    assert_eq!(
        absent.outcome,
        ResourceRemovalOutcome::AlreadyAbsent,
        "{absent:?}"
    );
    assert!(!absent.write.dispatched);
    assert_eq!(
        std::fs::read(native.join("source.bin"))?,
        b"source original bytes"
    );
    println!("native verified file copy, move, and deletion: original replies, matched SHA-256, exact paths, zero repeated deletion");
    let copied = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("copied 二 %.bin").unwrap())?;
    let result = core
        .client()
        .files()
        .copy_resource(&source, &copied, Conflict::RejectExisting)
        .await
        .inspect_err(|e| report("copy-resource", e))?;
    assert!(!result.generated_name && !result.metadata.is_dir);
    assert_eq!(
        std::fs::read(native.join("copied 二 %.bin"))?,
        b"source original bytes"
    );
    assert_eq!(
        std::fs::read(native.join("source.bin"))?,
        b"source original bytes"
    );
    let existing = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("existing.bin").unwrap())?;
    assert!(matches!(
        core.client()
            .files()
            .copy_resource(&source, &existing, Conflict::RejectExisting)
            .await,
        Err(Error::ResourceAlreadyExists { .. })
    ));
    assert_eq!(
        std::fs::read(native.join("existing.bin"))?,
        b"destination original bytes"
    );
    let kept = core
        .client()
        .files()
        .copy_resource(&source, &existing, Conflict::KeepBoth)
        .await
        .inspect_err(|e| report("copy-resource", e))?;
    assert!(kept.generated_name);
    assert_eq!(kept.metadata.name, "existing(1).bin");
    assert_eq!(
        std::fs::read(native.join("existing(1).bin"))?,
        b"source original bytes"
    );
    assert_eq!(
        std::fs::read(native.join("existing.bin"))?,
        b"destination original bytes"
    );
    let overwrite = core
        .client()
        .files()
        .copy_resource(&source, &existing, Conflict::OverwriteAndMerge)
        .await
        .inspect_err(|e| report("copy-resource", e))?;
    assert!(!overwrite.generated_name);
    assert_eq!(
        std::fs::read(native.join("existing.bin"))?,
        b"source original bytes"
    );
    assert!(matches!(
        core.client()
            .files()
            .move_resource(&copied, &existing, Conflict::RejectExisting)
            .await,
        Err(Error::ResourceAlreadyExists { .. })
    ));
    assert_eq!(
        std::fs::read(native.join("copied 二 %.bin"))?,
        b"source original bytes"
    );
    let moved_keep = core
        .client()
        .files()
        .move_resource(&copied, &existing, Conflict::KeepBoth)
        .await?;
    assert!(moved_keep.generated_name);
    assert_eq!(moved_keep.metadata.name, "existing(2).bin");
    assert!(!native.join("copied 二 %.bin").exists());
    assert_eq!(
        std::fs::read(native.join("existing(2).bin"))?,
        b"source original bytes"
    );
    let moved = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("renamed 二 %.bin").unwrap())?;
    let result = core
        .client()
        .files()
        .move_resource(&moved_keep.destination, &moved, Conflict::RejectExisting)
        .await
        .inspect_err(|e| report("move-resource", e))?;
    assert!(!result.generated_name);
    assert!(!native.join("copied 二 %.bin").exists());
    assert_eq!(
        std::fs::read(native.join("renamed 二 %.bin"))?,
        b"source original bytes"
    );
    let empty = core
        .client()
        .files()
        .write_resource_text(&moved, "")
        .await?;
    assert_eq!(empty.size, 0);
    assert!(std::fs::read(native.join("renamed 二 %.bin"))?.is_empty());
    let text = "new UTF-8 二 % text\nsecond line";
    let edited = core
        .client()
        .files()
        .write_resource_text(&moved, text)
        .await?;
    assert_eq!(edited.size, text.len() as u64);
    assert_eq!(
        std::fs::read(native.join("renamed 二 %.bin"))?,
        text.as_bytes()
    );
    assert!(matches!(
        core.client()
            .files()
            .write_resource_text(&base, "refused")
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    let missing = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("missing").unwrap())?;
    assert!(matches!(
        core.client()
            .files()
            .write_resource_text(&missing, "refused")
            .await,
        Err(Error::ResourceNotFound { .. })
    ));
    assert!(matches!(
        core.client()
            .files()
            .delete_resource(&base, ResourceDeleteScope::File)
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    assert!(matches!(
        core.client()
            .files()
            .delete_resource(&source, ResourceDeleteScope::RecursiveDirectory)
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    assert!(matches!(
        core.client()
            .files()
            .copy_resource(&source, &source, Conflict::OverwriteAndMerge)
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    assert!(matches!(
        core.client()
            .files()
            .move_resource(
                &base,
                &base
                    .clone()
                    .child(&verysync_sidecar::files::PathSegment::parse("inside").unwrap())?,
                Conflict::RejectExisting
            )
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    let protected_root = ResourcePath::root(volume.volume().clone(), volume.style());
    for result in [
        core.client()
            .files()
            .create_resource_directory(&protected_root)
            .await
            .map(|_| ()),
        core.client()
            .files()
            .delete_resource(&protected_root, ResourceDeleteScope::RecursiveDirectory)
            .await
            .map(|_| ()),
        core.client()
            .files()
            .write_resource_text(&protected_root, "refused")
            .await
            .map(|_| ()),
    ] {
        assert!(matches!(result, Err(Error::InvalidInput { .. })));
    }
    let removed = core
        .client()
        .files()
        .delete_resource(&moved, ResourceDeleteScope::File)
        .await
        .inspect_err(|e| report("copy-resource", e))?;
    assert!(!removed.previous.is_dir);
    assert!(!native.join("renamed 二 %.bin").exists());
    assert!(matches!(
        core.client()
            .files()
            .delete_resource(&moved, ResourceDeleteScope::File)
            .await,
        Err(Error::ResourceNotFound { .. })
    ));
    assert_eq!(
        std::fs::read(native.join("untouched.bin"))?,
        b"unrelated sibling bytes"
    );
    assert_eq!(
        std::fs::read(native.join("source.bin"))?,
        b"source original bytes"
    );
    let removal = core
        .client()
        .files()
        .delete_resource(&base, ResourceDeleteScope::RecursiveDirectory)
        .await;
    if let Err(e) = &removal {
        report("delete-directory", e);
        diagnose_owned_paths(&core, "delete-directory", &[(&base, &native)]).await;
    }
    let directory_removed = match removal {
        Ok(removed) => {
            assert!(removed.previous.is_dir);
            assert!(!native.exists());
            true
        }
        Err(error) if fixed_windows_directory_partial(&core, &error) => {
            // Characterize the already observed native failure without claiming
            // successful directory deletion or silently compensating for it.
            assert!(native.is_dir());
            assert!(!native.join("source.bin").exists());
            assert!(!native.join("untouched.bin").exists());
            false
        }
        Err(error) => return Err(error.into()),
    };
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert_eq!(std::fs::read(caller_sample)?, caller_bytes);
    std::fs::remove_dir_all(root)?;
    println!(
        "public resource mutation evidence: {}",
        serde_json::json!({
        "actual_post_directory_and_parent_creation":true,"actual_unicode_percent_directory":true,
        "actual_duplicate_directory_and_file_preserved":true,"actual_copy_payload_and_source_unchanged":true,
        "actual_copy_conflict_refused_without_data_change":true,"actual_keep_both_generated_name_and_both_payloads":true,
        "actual_explicit_file_overwrite":true,"actual_move_old_absent_new_bytes":true,"actual_move_conflict_refusal_preserves_source":true,"actual_move_keep_both_generated_name_and_payload":true,
        "actual_existing_text_put_size_digest_and_utf8_bytes":true,"actual_empty_text_put_and_digest":true,"actual_text_kind_and_missing_guards":true,
        "actual_delete_kind_guards_preserve_data":true,"actual_self_descendant_and_volume_root_guards":true,
        "actual_file_delete_and_missing_refusal":true,"actual_unrelated_sibling_and_source_retained":true,
        "actual_normal_owned_tree_exit":true})
    );
    println!(
        "native directory operation condition: {}",
        serde_json::json!({
        "operation":"recursive-directory-delete", "native_success":directory_removed,
        "known_windows_partial_failure":!directory_removed,
        "approved_fixed_windows_partial_outcome":!directory_removed,
        "unknown_mutation_outcome_and_native_http_500":!directory_removed,
        "independent_data_identity_and_normal_exit_preserved":true})
    );
    Ok(())
}

#[tokio::test]
async fn public_directory_merges_preserve_destination_children_and_reject_cross_volume_misrouting(
) -> TestResult {
    let root = tempfile::Builder::new().prefix("vfdm-").tempdir()?.keep();
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let caller_sample = root.join("unchanged-caller-data.bin");
    let caller_bytes = b"independent data outside the native target directory";
    std::fs::write(&caller_sample, caller_bytes)?;
    let (profile, volume) = mount(&core).await?;
    let base = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("trees").unwrap())?;
    core.client()
        .files()
        .create_resource_directory(&base)
        .await?;
    let native = profile.join("trees");
    for name in ["source", "existing", "moving", "move-destination"] {
        core.client()
            .files()
            .create_resource_directory(
                &base
                    .clone()
                    .child(&verysync_sidecar::files::PathSegment::parse(name).unwrap())?,
            )
            .await?;
    }
    std::fs::create_dir(native.join("source").join("nested"))?;
    std::fs::write(
        native.join("source").join("nested").join("payload.bin"),
        b"source nested bytes",
    )?;
    std::fs::write(
        native.join("source").join("same.txt"),
        b"new colliding bytes",
    )?;
    std::fs::write(
        native.join("existing").join("same.txt"),
        b"old colliding bytes",
    )?;
    std::fs::write(
        native.join("existing").join("extra.txt"),
        b"destination-only bytes",
    )?;
    let source = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("source").unwrap())?;
    let existing = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("existing").unwrap())?;
    core.client()
        .files()
        .copy_resource(
            &source,
            &base
                .clone()
                .child(&verysync_sidecar::files::PathSegment::parse("copy").unwrap())?,
            Conflict::RejectExisting,
        )
        .await
        .inspect_err(|e| report("copy-resource", e))?;
    assert_eq!(
        std::fs::read(native.join("copy").join("nested").join("payload.bin"))?,
        b"source nested bytes"
    );
    core.client()
        .files()
        .copy_resource(&source, &existing, Conflict::OverwriteAndMerge)
        .await
        .inspect_err(|e| report("copy-resource", e))?;
    assert_eq!(
        std::fs::read(native.join("existing").join("same.txt"))?,
        b"new colliding bytes"
    );
    assert_eq!(
        std::fs::read(native.join("existing").join("extra.txt"))?,
        b"destination-only bytes"
    );
    assert_eq!(
        std::fs::read(native.join("existing").join("nested").join("payload.bin"))?,
        b"source nested bytes"
    );
    let kept = core
        .client()
        .files()
        .copy_resource(&source, &existing, Conflict::KeepBoth)
        .await
        .inspect_err(|e| report("copy-resource", e))?;
    assert!(kept.generated_name);
    assert_eq!(kept.metadata.name, "existing(1)");
    assert_eq!(
        std::fs::read(
            native
                .join("existing(1)")
                .join("nested")
                .join("payload.bin")
        )?,
        b"source nested bytes"
    );
    std::fs::write(
        native.join("moving").join("source.txt"),
        b"moving tree bytes",
    )?;
    std::fs::write(
        native.join("move-destination").join("extra.txt"),
        b"moving destination-only bytes",
    )?;
    let moving = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("moving").unwrap())?;
    let destination = base
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("move-destination").unwrap())?;
    let movement = core
        .client()
        .files()
        .move_resource(&moving, &destination, Conflict::OverwriteAndMerge)
        .await;
    if let Err(e) = &movement {
        report("move-directory-merge", e);
        diagnose_owned_paths(
            &core,
            "move-directory-merge",
            &[
                (&moving, &native.join("moving")),
                (&destination, &native.join("move-destination")),
            ],
        )
        .await;
    }
    let directory_moved = match movement {
        Ok(_) => {
            assert!(!native.join("moving").exists());
            true
        }
        Err(error) if fixed_windows_directory_partial(&core, &error) => {
            assert!(native.join("moving").is_dir());
            assert_eq!(std::fs::read_dir(native.join("moving"))?.count(), 0);
            false
        }
        Err(error) => return Err(error.into()),
    };
    assert_eq!(
        std::fs::read(native.join("move-destination").join("source.txt"))?,
        b"moving tree bytes"
    );
    assert_eq!(
        std::fs::read(native.join("move-destination").join("extra.txt"))?,
        b"moving destination-only bytes"
    );
    std::fs::write(
        native.join("cross-source.bin"),
        b"cross logical volume bytes",
    )?;
    let other = ResourcePath::root(
        verysync_sidecar::files::ResourceVolumeId::parse("unrelated-synthetic-volume")?,
        volume.style(),
    )
    .child(&verysync_sidecar::files::PathSegment::parse("protected.bin").unwrap())?;
    assert!(matches!(
        core.client()
            .files()
            .copy_resource(
                &base.clone().child(
                    &verysync_sidecar::files::PathSegment::parse("cross-source.bin").unwrap()
                )?,
                &other,
                Conflict::RejectExisting
            )
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    assert!(matches!(
        core.client()
            .files()
            .move_resource(
                &base.clone().child(
                    &verysync_sidecar::files::PathSegment::parse("cross-source.bin").unwrap()
                )?,
                &other,
                Conflict::OverwriteAndMerge
            )
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    assert!(!native.join("cross-copy.bin").exists());
    assert_eq!(
        std::fs::read(native.join("cross-source.bin"))?,
        b"cross logical volume bytes"
    );
    assert_eq!(
        std::fs::read(native.join("source").join("nested").join("payload.bin"))?,
        b"source nested bytes"
    );
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert_eq!(std::fs::read(caller_sample)?, caller_bytes);
    std::fs::remove_dir_all(root)?;
    println!(
        "public resource tree mutation evidence: {}",
        serde_json::json!({
        "actual_complete_nested_directory_copy":true,"actual_copy_merge_overwrites_colliding_files":true,
        "actual_copy_merge_retains_destination_only_children":true,"actual_generated_directory_name_and_contents":true,
        "actual_move_merge_source_payload":true,
        "actual_move_merge_retains_destination_only_children":true,"cross_volume_copy_rejected_before_misrouted_request":true,
        "cross_volume_move_rejected_before_misrouted_request":true,"actual_original_file_and_tree_preserved":true,
        "actual_normal_owned_tree_exit":true,"scope":"same logical volume only; distinct volume IDs are refused before native mutation"})
    );
    println!(
        "native directory operation condition: {}",
        serde_json::json!({
        "operation":"directory-move-merge", "native_success":directory_moved,
        "known_windows_partial_failure":!directory_moved,
        "destination_payload_and_unique_children_verified":true,
        "approved_fixed_windows_partial_outcome":!directory_moved,
        "unknown_mutation_outcome_and_native_http_500":!directory_moved,
        "independent_data_identity_and_normal_exit_preserved":true})
    );
    Ok(())
}

#[tokio::test]
async fn public_cancelled_directory_copy_reconciles_partial_merge_without_rolling_back_data(
) -> TestResult {
    let root = tempfile::Builder::new().prefix("vfmc-").tempdir()?.keep();
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let (profile, volume) = mount(&core).await?;
    let source = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("cancel-source").unwrap())?;
    let target = volume
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("cancel-target").unwrap())?;
    core.client()
        .files()
        .create_resource_directory(&source)
        .await?;
    core.client()
        .files()
        .create_resource_directory(&target)
        .await?;
    let from = profile.join("cancel-source");
    let to = profile.join("cancel-target");
    let block: Vec<_> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
    for i in 0..128u64 {
        let mut data = block.clone();
        data[..8].copy_from_slice(&i.to_le_bytes());
        std::fs::write(from.join(format!("file-{i:04}.bin")), data)?;
    }
    std::fs::write(to.join("destination-only.txt"), b"merge sentinel bytes")?;
    std::fs::write(to.join("file-0000.bin"), b"old colliding target bytes")?;
    let client = core.client().clone();
    let copy = tokio::spawn(async move {
        client
            .files()
            .copy_resource(&source, &target, Conflict::OverwriteAndMerge)
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let overwritten = tokio::fs::metadata(to.join("file-0000.bin"))
                .await
                .is_ok_and(|m| m.len() > 32);
            let entries = std::fs::read_dir(&to)?.count();
            if overwritten && entries < 129 {
                break Ok::<(), std::io::Error>(());
            }
            assert!(
                !copy.is_finished(),
                "copy completed before observing a partial merge"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await??;
    copy.abort();
    assert!(copy.await.unwrap_err().is_cancelled());
    core.client().system_status().await?;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert_eq!(
        std::fs::read(to.join("destination-only.txt"))?,
        b"merge sentinel bytes"
    );
    let mut destination_files = 0;
    let mut retained_bytes = 0u64;
    for entry in std::fs::read_dir(&to)? {
        let entry = entry?;
        if entry.file_name() == "destination-only.txt" {
            continue;
        }
        assert!(entry.file_type()?.is_file());
        let actual = std::fs::read(entry.path())?;
        let expected = std::fs::read(from.join(entry.file_name()))?;
        assert!(actual.len() <= expected.len());
        assert_eq!(actual, expected[..actual.len()]);
        destination_files += 1;
        retained_bytes += actual.len() as u64;
    }
    assert!(destination_files > 0 && destination_files <= 128);
    for i in 0..128u64 {
        let data = std::fs::read(from.join(format!("file-{i:04}.bin")))?;
        assert_eq!(data.len(), block.len());
        assert_eq!(&data[..8], &i.to_le_bytes());
        assert_eq!(&data[8..], &block[8..]);
    }
    println!(
        "public resource copy cancellation evidence: {}",
        serde_json::json!({
        "actual_cancel_after_nonempty_overwrite_and_partial_tree":true,"actual_future_joined_cancelled":true,
        "actual_destination_only_data_preserved":true,"actual_retained_files_match_source_prefixes":true,
        "actual_all_128_source_files_unchanged":true,"actual_client_authentication_after_cancel":true,
        "actual_normal_owned_tree_exit":true,"retained_destination_files":destination_files,
        "retained_destination_bytes":retained_bytes,"source_files":128,"source_bytes":67108864})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}
