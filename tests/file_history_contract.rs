//! Synthetic file history contracts.

#[path = "common/mock_server.rs"]
pub mod mock_server;
use mock_server::*;
#[path = "file_history_contract/index_browse_contracts.rs"]
mod index_browse_contracts;
#[path = "file_history_contract/index_file_contracts.rs"]
mod index_file_contracts;
#[path = "file_history_contract/review_history_clock.rs"]
mod review_history_clock;

#[tokio::test]
async fn archive_restore_refuses_same_future_missing_or_unknown_target_clock_without_post(
) -> TestResult {
    use verysync_sidecar::{files::FileVersionRestore, FolderId, PathStyle, TargetPath};
    for clock in [
        Some("2026-11-14T08:00:00+08:00"),
        Some("2026-11-13T23:59:59Z"),
        None,
        Some("unknown native clock"),
    ] {
        let mut now = serde_json::json!({"myID":ID,"private":KEY});
        if let Some(clock) = clock {
            now["nowTime"] = clock.into();
        }
        let server=ScriptedServer::start(vec![
            linux_version(),identity(),identity(),
            Reply::json(serde_json::json!({"folders":[{"id":"private-restore","label":"","path":"/synthetic","paused":false}]})),Reply::json(now),
        ]).await?;
        let client = Client::connect(server.options()?).await?;
        let item = FileVersionRestore::new(
            TargetPath::remote(PathStyle::Unix, "file.txt")?,
            "2026-11-14T00:00:00Z",
        )?;
        let error = client
            .files()
            .restore_file_versions(&FolderId::parse("private-restore")?, &[item])
            .await
            .unwrap_err();
        assert!(matches!(error, Error::ArchiveRestorePrecondition { .. }));
        assert!(!format!("{error:?} {error}").contains(KEY));
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 5);
        assert!(!requests.iter().any(|r| r.starts_with("POST ")));
    }
    Ok(())
}

#[tokio::test]
async fn directory_preflight_refuses_file_scope_and_oversized_inventory_without_post() -> TestResult
{
    use verysync_sidecar::{
        files::DirectoryVersionOrder, files::VersionedDirectory, FolderId, PathStyle, TargetPath,
    };
    let id = FolderId::parse("bounded-native-restore")?;
    let version = serde_json::json!({"versionTime":"2026-11-14T00:00:00Z","modTime":"2026-11-13T00:00:00Z","size":3});
    let mut oversized = serde_json::Map::new();
    for i in 0..513 {
        oversized.insert(format!("f{i}.txt"), serde_json::json!([version.clone()]));
    }
    for (scope, listing) in [
        (
            VersionedDirectory::Path(TargetPath::remote(PathStyle::Unix, "file.txt")?),
            serde_json::json!({"file.txt":[version]}),
        ),
        (
            VersionedDirectory::FolderRoot,
            serde_json::Value::Object(oversized),
        ),
    ] {
        let identity =
            || Reply::json(serde_json::json!({"myID":ID,"nowTime":"2026-11-15T00:00:00Z"}));
        let folder = || {
            Reply::json(
                serde_json::json!({"folders":[{"id":id.as_str(),"label":"","path":"/synthetic","paused":false}]}),
            )
        };
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            folder(),
            identity(),
            folder(),
            Reply::json(listing),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        assert!(matches!(
            client
                .files()
                .restore_directory_versions(&id, &scope, DirectoryVersionOrder::Oldest)
                .await,
            Err(Error::ArchiveRestorePrecondition { .. })
        ));
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 7);
        assert!(!requests.iter().any(|r| r.starts_with("POST ")));
    }
    Ok(())
}

#[tokio::test]
async fn directory_version_restore_requires_explicit_root_and_native_items_body() -> TestResult {
    use verysync_sidecar::{
        files::DirectoryVersionOrder, files::VersionedDirectory, FolderId, PathStyle, TargetPath,
    };
    let identity = || Reply::json(serde_json::json!({"myID":ID,"nowTime":"2026-11-15T00:00:00Z"}));
    let id = FolderId::parse("directory versions")?;
    let folder = || {
        Reply::json(
            serde_json::json!({"folders":[{"id":id.as_str(),"path":"/synthetic","label":"","paused":false}]}),
        )
    };
    let version = serde_json::json!({"versionTime":"2026-11-14T00:00:00Z","modTime":"2026-11-13T00:00:00Z","size":12});
    let mut replies = vec![linux_version(), identity()];
    replies.extend([
        identity(),
        folder(),
        identity(),
        folder(),
        Reply::json(serde_json::json!({"root.txt":[version.clone()]})),
        identity(),
        Reply::json(serde_json::json!({})),
    ]);
    replies.extend([identity(), folder()]);
    for listing in [
        serde_json::json!({"nested":[]}),
        serde_json::json!({"nested/二 %":[]}),
        serde_json::json!({"nested/二 %/file.txt":[version]}),
    ] {
        replies.extend([identity(), folder(), Reply::json(listing)]);
    }
    replies.extend([
        identity(),
        Reply::json(serde_json::json!({"native-path":KEY})),
    ]);
    let server = ScriptedServer::start(replies).await?;
    let client = Client::connect(server.options()?).await?;
    for path in [".", "..", "/absolute", "nested/../escape"] {
        let scope = VersionedDirectory::Path(TargetPath::remote(PathStyle::Unix, path)?);
        assert!(matches!(
            client
                .files()
                .restore_directory_versions(&id, &scope, DirectoryVersionOrder::Oldest)
                .await,
            Err(Error::InvalidPath { .. })
        ));
    }
    let root = client
        .files()
        .restore_directory_versions(
            &id,
            &VersionedDirectory::FolderRoot,
            DirectoryVersionOrder::Oldest,
        )
        .await?;
    assert_eq!(root.error_count(), 0);
    let scope = VersionedDirectory::Path(TargetPath::remote(PathStyle::Unix, "nested/二 %")?);
    assert!(!format!("{scope:?}").contains("nested"));
    let result = client
        .files()
        .restore_directory_versions(&id, &scope, DirectoryVersionOrder::Newest)
        .await?;
    assert_eq!(result.error_count(), 1);
    assert!(!format!("{result:?}").contains(KEY));
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .filter(|r| r.starts_with("POST "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 2);
    let mut bodies = Vec::new();
    for request in &writes {
        let text = request.split("\r\n\r\n").nth(1).ok_or("body")?;
        bodies.push(serde_json::from_str::<serde_json::Value>(text)?);
    }
    assert!(writes
        .iter()
        .all(|r| r
            .starts_with("POST /prefix/rest/folder/versions/restore?folder=directory+versions ")));
    assert_eq!(
        bodies[0],
        serde_json::json!({"items":[{"path":".","action":"oldest"}]})
    );
    assert_eq!(
        bodies[1],
        serde_json::json!({"items":[{"path":"nested/二 %","action":"latest"}]})
    );
    Ok(())
}

#[tokio::test]
async fn version_policy_preserves_unknown_archive_settings_and_reports_stale_readback() -> TestResult
{
    use verysync_sidecar::{files::FolderVersioningPolicy, FolderId};
    let id = FolderId::parse("version folder %")?;
    let versioning = serde_json::json!({"type":"simple","params":{"keep":"9","cleanoutDays":"7","vendor":KEY},"cleanupIntervalS":3600,"fsPath":KEY,"fsType":"basic","vendorSecret":KEY});
    let folder = |v: serde_json::Value| {
        Reply::json(
            serde_json::json!({"folders":[{"id":id.as_str(),"path":"/synthetic","label":"","paused":false,"versioning":v}]}),
        )
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        folder(versioning.clone()),
        Reply::json(serde_json::json!({})),
        folder(versioning),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let result = client
        .files()
        .set_folder_versioning(
            &id,
            FolderVersioningPolicy::Trashcan {
                cleanout_days: 0,
                cleanup_interval_seconds: 7200,
            },
        )
        .await?;
    assert!(!result.requested_fields_match);
    assert_eq!(result.configuration.filesystem_path, KEY);
    assert!(!format!("{result:?}").contains(KEY));
    assert!(matches!(
        client
            .files()
            .set_folder_versioning(
                &id,
                FolderVersioningPolicy::Simple {
                    keep: 0,
                    cleanout_days: 0,
                    cleanup_interval_seconds: 3600
                }
            )
            .await,
        Err(Error::InvalidConfiguration { .. })
    ));
    let requests = server.finish().await?;
    let patches = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect::<Vec<_>>();
    assert_eq!(patches.len(), 1);
    let body: serde_json::Value =
        serde_json::from_str(patches[0].split("\r\n\r\n").nth(1).ok_or("body")?)?;
    assert_eq!(body["versioning"]["type"], "trashcan");
    assert_eq!(body["versioning"]["params"]["keep"], "9");
    assert_eq!(body["versioning"]["params"]["cleanoutDays"], "0");
    assert_eq!(body["versioning"]["params"]["vendor"], KEY);
    assert_eq!(body["versioning"]["fsPath"], KEY);
    assert_eq!(body["versioning"]["vendorSecret"], KEY);
    assert_eq!(body["versioning"]["cleanupIntervalS"], 7200);
    Ok(())
}

#[tokio::test]
async fn extended_versioners_and_remote_archive_location_keep_unknowns_and_unknown_outcomes(
) -> TestResult {
    use verysync_sidecar::{
        files::ExternalVersioningCommand, files::FolderVersioningPolicy,
        files::VersionArchiveLocation, FolderId, PathStyle, TargetPath,
    };
    let id = FolderId::parse("archive-policy")?;
    let folder = |versioning| {
        Reply::json(
            serde_json::json!({"folders":[{"id":id.as_str(),"label":"","path":"C:\\data","paused":false,"versioning":versioning}]}),
        )
    };
    let before = serde_json::json!({"type":"simple","params":{"keep":"9","native":KEY},"cleanupIntervalS":3600,"fsPath":"C:\\old","fsType":"basic","nativeSecret":KEY});
    let mut staggered = before.clone();
    staggered["type"] = "staggered".into();
    staggered["params"]["maxAge"] = "0".into();
    staggered["cleanupIntervalS"] = 7.into();
    let command = format!("\"target-program\" \"%FOLDER_PATH%\" \"%FILE_PATH%\" {KEY}");
    let mut external = staggered.clone();
    external["type"] = "external".into();
    external["params"]["command"] = command.clone().into();
    let archive = "\\\\owned-host\\share\\档案 %.bak";
    let mut located = external.clone();
    located["fsPath"] = archive.into();
    let server = ScriptedServer::start(vec![
        Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"})),
        identity(),
        identity(),
        folder(before),
        Reply::json(serde_json::json!({})),
        folder(staggered.clone()),
        identity(),
        folder(staggered),
        Reply::json(serde_json::json!({})),
        folder(external.clone()),
        identity(),
        folder(external),
        Reply::json(serde_json::json!({})),
        folder(located.clone()),
        identity(),
        folder(located),
        Reply::json(serde_json::json!({})),
        Reply::json(serde_json::json!({"folders":[]})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let update = client
        .files()
        .set_folder_versioning(
            &id,
            FolderVersioningPolicy::Staggered {
                max_age_seconds: 0,
                cleanup_interval_seconds: 7,
            },
        )
        .await?;
    assert!(update.requested_fields_match);
    let native = ExternalVersioningCommand::new(command.clone())?;
    assert_eq!(native.native_command(), command);
    assert!(!format!("{native:?}").contains(KEY));
    let update = client
        .files()
        .set_folder_versioning(&id, FolderVersioningPolicy::External { command: native })
        .await?;
    assert!(update.requested_fields_match);
    let location =
        VersionArchiveLocation::BasicDirectory(TargetPath::remote(PathStyle::Windows, archive)?);
    let update = client
        .files()
        .set_version_archive_location(&id, &location)
        .await?;
    assert!(update.requested_fields_match);
    assert!(!format!("{update:?} {location:?}").contains(KEY));
    assert!(matches!(
        client
            .files()
            .set_version_archive_location(&id, &VersionArchiveLocation::FolderDefault)
            .await,
        Err(Error::MutationOutcomeUnknown { .. })
    ));
    assert!(matches!(
        client
            .files()
            .set_version_archive_location(
                &id,
                &VersionArchiveLocation::BasicDirectory(TargetPath::remote(
                    PathStyle::Unix,
                    "/wrong-style"
                )?)
            )
            .await,
        Err(Error::InvalidPath { .. })
    ));
    for text in [
        "".to_owned(),
        "   ".to_owned(),
        "bad\ncommand".to_owned(),
        "x".repeat(8193),
    ] {
        assert!(ExternalVersioningCommand::new(text).is_err());
    }
    assert!(client
        .files()
        .set_folder_versioning(
            &id,
            FolderVersioningPolicy::Staggered {
                max_age_seconds: 0,
                cleanup_interval_seconds: 0
            }
        )
        .await
        .is_err());
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 4);
    for (index, request) in writes.iter().enumerate() {
        let body: serde_json::Value =
            serde_json::from_str(request.split("\r\n\r\n").nth(1).ok_or("body")?)?;
        assert_eq!(body["versioning"]["params"]["keep"], "9");
        assert_eq!(body["versioning"]["params"]["native"], KEY);
        assert_eq!(body["versioning"]["nativeSecret"], KEY);
        match index {
            0 => {
                assert_eq!(body["versioning"]["params"]["maxAge"], "0");
                assert_eq!(body["versioning"]["cleanupIntervalS"], 7);
            }
            1 => assert_eq!(body["versioning"]["params"]["command"], command),
            2 => assert_eq!(body["versioning"]["fsPath"], archive),
            3 => assert_eq!(body["versioning"]["fsPath"], ""),
            _ => unreachable!(),
        }
    }
    Ok(())
}

#[tokio::test]
async fn remote_version_archives_keep_native_uri_backend_and_private_policy() -> TestResult {
    use verysync_sidecar::{files::VersionArchiveLocation, FolderId};
    for scheme in ["ftp", "sftp"] {
        let id = FolderId::parse("remote-archive")?;
        let uri =
            format!("{scheme}://reader:{KEY}@archive.invalid/versions%20two?connectTimeout=5");
        let before = serde_json::json!({"type":"simple","params":{"keep":"3","native":KEY},
            "cleanupIntervalS":3600,"fsType":"basic","fsPath":"C:\\old","unknown":KEY});
        let mut after = before.clone();
        after["fsType"] = scheme.into();
        after["fsPath"] = uri.clone().into();
        let folder = |v| {
            Reply::json(serde_json::json!({"folders":[{"id":id.as_str(),
            "label":"","path":"C:\\data","paused":false,"versioning":v}]}))
        };
        let server = ScriptedServer::start(vec![
            Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"})),
            identity(),
            identity(),
            folder(before),
            Reply::json(serde_json::json!({})),
            folder(after),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let location = VersionArchiveLocation::remote_uri(&uri)?;
        assert!(!format!("{location:?}").contains(KEY));
        let update = client
            .files()
            .set_version_archive_location(&id, &location)
            .await?;
        assert!(update.requested_fields_match);
        assert!(!format!("{update:?}").contains(KEY));
        let invalid =
            VersionArchiveLocation::RemoteUri(url::Url::parse("https://archive.invalid/")?);
        assert!(matches!(
            client
                .files()
                .set_version_archive_location(&id, &invalid)
                .await,
            Err(Error::InvalidConfiguration { .. })
        ));
        let requests = server.finish().await?;
        let writes = requests
            .iter()
            .filter(|r| r.starts_with("PATCH "))
            .collect::<Vec<_>>();
        assert_eq!(writes.len(), 1);
        let body: serde_json::Value =
            serde_json::from_str(writes[0].split("\r\n\r\n").nth(1).ok_or("body")?)?;
        assert_eq!(body["versioning"]["fsType"], scheme);
        assert_eq!(body["versioning"]["fsPath"], uri);
        assert_eq!(body["versioning"]["params"]["native"], KEY);
        assert_eq!(body["versioning"]["unknown"], KEY);
    }
    for uri in [
        "https://archive.invalid/",
        "sftp:///",
        "ftp://archive.invalid/#private",
        "ftp://arc\nhive.invalid/",
    ] {
        assert!(VersionArchiveLocation::remote_uri(uri).is_err());
    }
    assert!(VersionArchiveLocation::remote_uri(format!(
        "sftp://archive.invalid/{}",
        "x".repeat(32769)
    ))
    .is_err());
    Ok(())
}

#[tokio::test]
async fn exact_version_restore_encodes_native_map_and_retains_partial_errors() -> TestResult {
    use verysync_sidecar::{files::FileVersionRestore, FolderId, PathStyle, TargetPath};
    let identity = || Reply::json(serde_json::json!({"myID":ID,"nowTime":"2026-11-15T00:00:00Z"}));
    let id = FolderId::parse("versions 中文")?;
    let server=ScriptedServer::start(vec![
        linux_version(),identity(),identity(),
        Reply::json(serde_json::json!({"folders":[{"id":id.as_str(),"label":"","path":"/synthetic","paused":false}]})),
        identity(),
        Reply::json(serde_json::json!({"nested/a 二 %.txt":null,"other.txt":KEY})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let timestamp = "2026-11-14T02:20:15+08:00";
    let item = FileVersionRestore::new(
        TargetPath::remote(PathStyle::Unix, "nested/a 二 %.txt")?,
        timestamp,
    )?;
    assert!(!format!("{item:?}").contains("nested"));
    for items in [vec![], vec![item.clone(), item.clone()]] {
        assert!(matches!(
            client.files().restore_file_versions(&id, &items).await,
            Err(Error::InvalidConfiguration { .. })
        ));
    }
    let bad =
        FileVersionRestore::new(TargetPath::remote(PathStyle::Unix, "../escape")?, timestamp)?;
    assert!(matches!(
        client.files().restore_file_versions(&id, &[bad]).await,
        Err(Error::InvalidPath { .. })
    ));
    let result = client.files().restore_file_versions(&id, &[item]).await?;
    assert_eq!(result.error_count(), 1);
    assert_eq!(result.0["other.txt"].as_deref(), Some(KEY));
    assert!(!format!("{result:?}").contains(KEY));
    let requests = server.finish().await?;
    let posts = requests
        .iter()
        .filter(|r| r.starts_with("POST "))
        .collect::<Vec<_>>();
    assert_eq!(posts.len(), 1);
    assert!(posts[0]
        .starts_with("POST /prefix/rest/folder/versions?folder=versions+%E4%B8%AD%E6%96%87 "));
    let body: serde_json::Value =
        serde_json::from_str(posts[0].split("\r\n\r\n").nth(1).ok_or("body")?)?;
    assert_eq!(body, serde_json::json!({"nested/a 二 %.txt":timestamp}));
    Ok(())
}

#[tokio::test]
async fn malformed_version_restore_ack_is_unknown_and_is_never_retried() -> TestResult {
    use verysync_sidecar::{files::FileVersionRestore, FolderId, PathStyle, TargetPath};
    let identity = || Reply::json(serde_json::json!({"myID":ID,"nowTime":"2026-11-15T00:00:00Z"}));
    let id = FolderId::parse("versioned")?;
    let server=ScriptedServer::start(vec![
        linux_version(),identity(),identity(),
        Reply::json(serde_json::json!({"folders":[{"id":id.as_str(),"label":"","path":"/synthetic","paused":false}]})),
        identity(),
        Reply::json(serde_json::json!([KEY])),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let item = FileVersionRestore::new(
        TargetPath::remote(PathStyle::Unix, "version.txt")?,
        "2026-11-14T00:00:00Z",
    )?;
    let error = client
        .files()
        .restore_file_versions(&id, &[item])
        .await
        .unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert_eq!(
        server
            .finish()
            .await?
            .iter()
            .filter(|r| r.starts_with("POST "))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn version_prefix_null_is_empty_while_malformed_shapes_and_timestamps_are_rejected(
) -> TestResult {
    use verysync_sidecar::{
        files::ArchivedFileVersion, files::FileVersionRestore, files::FolderVersionHistory,
        FolderId, PathStyle, TargetPath,
    };
    assert!(
        serde_json::from_value::<FolderVersionHistory>(serde_json::Value::Null)?
            .0
            .is_empty()
    );
    assert!(serde_json::from_value::<FolderVersionHistory>(serde_json::json!([KEY])).is_err());
    assert!(serde_json::from_value::<ArchivedFileVersion>(
        serde_json::json!({"versionTime":"t","modTime":"m","size":-1})
    )
    .is_err());
    assert!(
        FileVersionRestore::new(TargetPath::remote(PathStyle::Unix, "file")?, "bad\nvalue")
            .is_err()
    );
    let id = FolderId::parse("versioned")?;
    let server=ScriptedServer::start(vec![linux_version(),identity(),identity(),Reply::json(serde_json::json!({"folders":[{"id":id.as_str(),"path":"/synthetic","label":"","paused":false}]})),Reply::json(serde_json::Value::Null)]).await?;
    let client = Client::connect(server.options()?).await?;
    assert!(client
        .files()
        .folder_versions(&id, Some(&TargetPath::remote(PathStyle::Unix, "a 二%")?))
        .await?
        .0
        .is_empty());
    let requests = server.finish().await?;
    assert!(requests.last().is_some_and(|r| r.starts_with(
        "GET /prefix/rest/folder/versions/browse?folder=versioned&prefix=a+%E4%BA%8C%25 "
    )));
    Ok(())
}
