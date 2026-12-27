//! Native picker locations, directory contents and explicit filesystem effects.
use super::managed_fixture::{options, TestResult};
use std::time::Duration;
use verysync_sidecar::{
    files::DirectoryTarget, Error, ManagedInstance, OperationCompletion, OperationOptions,
    TargetPath,
};

#[tokio::test]
async fn actual_target_directory_helpers_create_read_and_retain_only_explicit_synthetic_paths(
) -> TestResult {
    let root = tempfile::Builder::new().prefix("vsdirs-").tempdir()?.keep();
    let mut owner = ManagedInstance::start(options(&root.join("core"))?).await?;
    let data = root.join("synthetic & + % 测试");
    std::fs::create_dir(&data)?;
    std::fs::create_dir(data.join("child"))?;
    let sentinel = data.join("sample.txt");
    std::fs::write(&sentinel, b"native directory helpers preserve file bytes")?;
    let locations = owner.client().admin().target_directory_locations().await?;
    assert!(!locations.is_empty());
    for location in &locations {
        assert_eq!(
            location.path.style(),
            TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&data).unwrap()).style()
        );
        assert!(location.path.local_path().is_none());
        assert!(!location.path.to_protocol()?.is_empty());
        assert!(!location.title.is_empty());
    }
    let entries = owner
        .client()
        .admin()
        .target_directories(&TargetPath::local(
            verysync_sidecar::LocalAbsolutePath::parse(&data).unwrap(),
        ))
        .await?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "child");
    assert!(entries[0].is_directory);
    assert!(!format!("{:?}", entries[0]).contains("child"));
    let added = data.join("new & + % 测试");
    assert!(!added.exists());
    let requested = TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&added).unwrap());
    for expect_write in [true, false] {
        let report = owner
            .client()
            .files()
            .create_directory_and_verify(
                DirectoryTarget::NativePicker(&requested),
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
        assert_eq!(report.existed_before, Some(!expect_write));
        assert_eq!(report.write.dispatched, expect_write);
        assert_eq!(report.original?.is_some(), expect_write);
    }
    let existing_file =
        TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&sentinel).unwrap());
    let rejected = owner
        .client()
        .files()
        .create_directory_and_verify(
            DirectoryTarget::NativePicker(&existing_file),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(
        rejected.original,
        Err(Error::ResourceAlreadyExists { .. })
    ));
    assert!(!rejected.write.dispatched);
    assert!(added.is_dir());
    println!("verified_directory_namespace=native-picker originals_and_readback=true repeated_zero_write=true existing_file_zero_write=true");
    assert!(owner
        .client()
        .admin()
        .target_directories(&TargetPath::local(
            verysync_sidecar::LocalAbsolutePath::parse(&added).unwrap()
        ))
        .await?
        .is_empty());
    // Existing directories are native idempotent success; files are preserved.
    owner
        .client()
        .admin()
        .create_target_directory(&TargetPath::local(
            verysync_sidecar::LocalAbsolutePath::parse(&added).unwrap(),
        ))
        .await?;
    assert!(matches!(
        owner
            .client()
            .admin()
            .target_directories(&TargetPath::local(
                verysync_sidecar::LocalAbsolutePath::parse(&sentinel).unwrap()
            ))
            .await,
        Err(Error::Api { .. })
    ));
    assert!(matches!(
        owner
            .client()
            .admin()
            .create_target_directory(&TargetPath::local(
                verysync_sidecar::LocalAbsolutePath::parse(&sentinel).unwrap()
            ))
            .await,
        Err(Error::MutationOutcomeUnknown { .. })
    ));
    let absent = data.join("still-absent");
    assert!(matches!(
        owner
            .client()
            .admin()
            .target_directories(&TargetPath::local(
                verysync_sidecar::LocalAbsolutePath::parse(&absent).unwrap()
            ))
            .await,
        Err(Error::Api { .. })
    ));
    assert!(!absent.exists());
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"native directory helpers preserve file bytes"
    );
    assert!(owner.client().folders().list().await?.is_empty());
    let exit = crate::lifecycle::shutdown(&mut owner).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    assert!(added.is_dir());
    assert_eq!(
        std::fs::read(&sentinel)?,
        b"native directory helpers preserve file bytes"
    );
    std::fs::remove_dir_all(root)?;
    println!("native_target_directory_effects=11 actual_path_creation=true existing_file_retained=true no_sync_registration=true normal_owned_exit=true");
    Ok(())
}
