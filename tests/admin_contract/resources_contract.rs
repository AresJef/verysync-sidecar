//! Synthetic resources contracts.

use crate::mock_server;
use mock_server::*;
#[path = "resources_contract/gui_resource_contracts.rs"]
mod gui_resource_contracts;
#[path = "resources_contract/target_directory_contracts.rs"]
mod target_directory_contracts;

#[tokio::test]
async fn native_preview_preserves_binary_media_and_rejects_empty_or_non_image_success() -> TestResult
{
    use verysync_sidecar::{files::ResourcePath, files::ResourceVolumeId, PathStyle};
    let reply = |body: Vec<u8>, headers: String| Reply {
        status: 200,
        body,
        headers,
        delay: Duration::ZERO,
    };
    let image = b"\x89PNG\r\n\x1a\nsynthetic-contract-bytes".to_vec();
    let server = ScriptedServer::start(vec![
        linux_version(),
        mock_server::identity(),
        mock_server::identity(),
        reply(
            image.clone(),
            format!("Content-Type: image/png; private={KEY}\r\n"),
        ),
        mock_server::identity(),
        reply(Vec::new(), "Content-Type: image/png\r\n".into()),
        mock_server::identity(),
        reply(
            KEY.as_bytes().to_vec(),
            "Content-Type: text/plain\r\n".into(),
        ),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let path = ResourcePath::root(ResourceVolumeId::parse("image-volume")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("preview %.png").unwrap())?;
    let result = client.files().resource_thumbnail(&path).await?;
    assert_eq!(result.body_bytes(), image);
    assert!(result.media_type().contains(KEY));
    assert!(!format!("{result:?}").contains(KEY));
    assert!(matches!(
        client.files().resource_thumbnail(&path).await,
        Err(Error::InvalidResponse { .. })
    ));
    let error = client.files().resource_thumbnail(&path).await.unwrap_err();
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert!(matches!(error, Error::InvalidResponse { .. }));
    let requests = server.finish().await?;
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with(
                "GET /prefix/rest/f/api/preview/thumb/image-volume/preview%20%25.png?inline=true "
            ))
            .count(),
        3
    );
    Ok(())
}

#[tokio::test]
async fn unix_newline_resource_name_is_percent_encoded_without_normalization() -> TestResult {
    use verysync_sidecar::{files::ResourcePath, files::ResourceVolumeId, PathStyle};
    let server=ScriptedServer::start(vec![linux_version(),mock_server::identity(),mock_server::identity(),Reply::json(serde_json::json!({"path":"line\nbreak.txt","name":"line\nbreak.txt","size":4,"mode":420,"modified":"opaque","isDir":false}))]).await?;
    let client = Client::connect(server.options()?).await?;
    let path = ResourcePath::root(ResourceVolumeId::parse("mount")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("line\nbreak.txt").unwrap())?;
    client.files().resource_info(&path).await?;
    assert!(server
        .finish()
        .await?
        .last()
        .unwrap()
        .starts_with("GET /prefix/rest/f/api/resources/mount/line%0Abreak.txt "));
    Ok(())
}

#[tokio::test]
async fn known_provider_release_absence_is_typed_without_retry_or_erasing_other_failures(
) -> TestResult {
    let missing = b"couldn't find a release to download\n".to_vec();
    let http = |body: Vec<u8>| Reply {
        status: 500,
        body,
        headers: String::new(),
        delay: Duration::ZERO,
    };
    let server = ScriptedServer::start(vec![
        Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"arm64"})),
        mock_server::identity(),
        mock_server::identity(),
        http(missing.clone()),
        mock_server::identity(),
        http(missing.clone()),
        mock_server::identity(),
        http(format!("couldn't find a release to download but unknown: {KEY}").into_bytes()),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(
        matches!(client.upgrades().query_provider_once(verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap()).await.and_then(|report| report.result),Err(Error::UpgradeReleaseUnavailable { response, .. })if response.body_bytes()==missing)
    );
    assert!(
        matches!(client.upgrades().request_provider_upgrade(verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap()).await.and_then(|report| report.result),Err(Error::UpgradeReleaseUnavailable { response, .. })if response.status()==500)
    );
    let error = client
        .upgrades()
        .request_provider_upgrade(
            verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap(),
        )
        .await
        .and_then(|report| report.result)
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
        2
    );
    Ok(())
}

#[tokio::test]
async fn resource_paths_are_encoded_once_and_missing_checksums_keep_private_diagnostics(
) -> TestResult {
    use verysync_sidecar::{
        files::ResourceChecksum, files::ResourcePath, files::ResourceVolumeId, PathStyle,
    };
    let node = serde_json::json!({"path":"nested/二 ?%2e%2e.txt","name":"二 ?%2e%2e.txt","size":4,"mode":420,"modified":"unparsed-private-time","isDir":false,"checksums":{"sha256":"bad"},"private":KEY});
    let server = ScriptedServer::start(vec![
        linux_version(),
        mock_server::identity(),
        mock_server::identity(),
        Reply::json(node),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let path = ResourcePath::root(ResourceVolumeId::parse("mount ?%")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("nested").unwrap())?
        .child(&verysync_sidecar::files::PathSegment::parse("二 ?%2e%2e.txt").unwrap())?;
    let error = client
        .files()
        .resource_checksum(&path, ResourceChecksum::Sha256)
        .await
        .unwrap_err();
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert!(
        matches!(error,Error::InvalidResponse { response:Some(response),.. }if response.body_bytes().windows(KEY.len()).any(|s|s==KEY.as_bytes()))
    );
    let requests = server.finish().await?;
    assert!(requests.last().unwrap().starts_with("GET /prefix/rest/f/api/resources/mount%20%3F%25/nested/%E4%BA%8C%20%3F%252e%252e.txt?checksum=sha256 "));
    Ok(())
}

#[tokio::test]
async fn resource_selection_uses_root_route_and_nested_escaped_volume_relative_uris() -> TestResult
{
    use verysync_sidecar::{
        files::ResourceArchiveFormat, files::ResourcePath, files::ResourceTransferOptions,
        files::ResourceVolumeId, PathStyle,
    };
    let archive = b"PK synthetic opaque archive payload";
    let server=ScriptedServer::start(vec![
        linux_version(),identity(),
        identity(),Reply::json(serde_json::json!({"path":"/base","name":"base","size":0,"mode":493,"modified":"native-value","isDir":true,"items":[]})),
        identity(),Reply{status:200,body:archive.to_vec(),headers:"Content-Type: application/zip\r\n".into(),delay:Duration::ZERO},
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let base = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("base 二 %,dir").unwrap())?;
    let output = tempfile::tempdir()?.keep().join("selection.zip");
    let result = client
        .files()
        .download_selected_resources(
            &base,
            &[
                verysync_sidecar::RelativeSubpath::parse("reports/二%,x.txt").unwrap(),
                verysync_sidecar::RelativeSubpath::parse("line\nbreak.txt").unwrap(),
            ],
            ResourceArchiveFormat::Zip,
            &verysync_sidecar::LocalAbsolutePath::parse(&output).unwrap(),
            &ResourceTransferOptions::default(),
        )
        .await?;
    assert_eq!(std::fs::read(&output)?, archive);
    assert_eq!(result.bytes, archive.len() as u64);
    std::fs::remove_dir_all(output.parent().ok_or("output parent absent")?)?;
    let requests = server.finish().await?;
    let target = requests
        .last()
        .ok_or("missing selection request")?
        .split_whitespace()
        .nth(1)
        .ok_or("missing target")?;
    let uri = url::Url::parse(&format!("http://synthetic.invalid{target}"))?;
    assert_eq!(uri.path(), "/prefix/rest/f/api/raw/volume/");
    let query = uri
        .query_pairs()
        .into_owned()
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(query.get("files").map(String::as_str),Some("base%20%E4%BA%8C%20%25%2Cdir/reports/%E4%BA%8C%25%2Cx.txt,base%20%E4%BA%8C%20%25%2Cdir/line%0Abreak.txt"));
    Ok(())
}

#[tokio::test]
async fn resource_mutation_roots_and_cross_volume_ids_are_rejected_before_requests() -> TestResult {
    use verysync_sidecar::{
        files::ResourceConflictPolicy, files::ResourceDeleteScope, files::ResourcePath,
        files::ResourceVolumeId, PathStyle,
    };
    let server = ScriptedServer::start(vec![linux_version(), mock_server::identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let root = ResourcePath::root(ResourceVolumeId::parse("source-volume")?, PathStyle::Unix);
    let child = root
        .clone()
        .child(&verysync_sidecar::files::PathSegment::parse("file").unwrap())?;
    let other = ResourcePath::root(ResourceVolumeId::parse("other-volume")?, PathStyle::Unix)
        .child(&verysync_sidecar::files::PathSegment::parse("file").unwrap())?;
    assert!(matches!(
        client.files().create_resource_directory(&root).await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        client
            .files()
            .delete_resource(&root, ResourceDeleteScope::RecursiveDirectory)
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        client.files().write_resource_text(&root, "refused").await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        client
            .files()
            .copy_resource(&root, &child, ResourceConflictPolicy::RejectExisting)
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        client
            .files()
            .move_resource(&child, &root, ResourceConflictPolicy::RejectExisting)
            .await,
        Err(Error::InvalidInput { .. })
    ));
    assert!(matches!(
        client
            .files()
            .copy_resource(&child, &other, ResourceConflictPolicy::RejectExisting)
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    assert!(matches!(
        client
            .files()
            .move_resource(&child, &other, ResourceConflictPolicy::OverwriteAndMerge)
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn resource_copy_encodes_native_destination_uri_inside_query_and_reads_both_resources(
) -> TestResult {
    use verysync_sidecar::{
        files::ResourceConflictPolicy, files::ResourcePath, files::ResourceVolumeId, PathStyle,
    };
    let metadata = |name: &str| {
        Reply::json(
            serde_json::json!({"path":"/private/metadata","name":name,"size":5,"mode":420,"modified":"native-value","isDir":false}),
        )
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        identity(),
        metadata("from %.bin"),
        identity(),
        Reply {
            status: 404,
            body: b"not found".to_vec(),
            headers: String::new(),
            delay: Duration::ZERO,
        },
        Reply {
            status: 200,
            body: b"200 OK\n".to_vec(),
            headers: String::new(),
            delay: Duration::ZERO,
        },
        identity(),
        metadata("to 二 %.bin"),
        identity(),
        metadata("from %.bin"),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let root = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix);
    let result = client
        .files()
        .copy_resource(
            &root
                .clone()
                .child(&verysync_sidecar::files::PathSegment::parse("from %.bin").unwrap())?,
            &root.child(&verysync_sidecar::files::PathSegment::parse("to 二 %.bin").unwrap())?,
            ResourceConflictPolicy::RejectExisting,
        )
        .await?;
    assert_eq!(result.metadata.name, "to 二 %.bin");
    assert!(!result.generated_name);
    assert!(!format!("{result:?}").contains("from %"));
    assert!(!format!("{result:?}").contains("to 二"));
    let requests = server.finish().await?;
    let writes = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect::<Vec<_>>();
    assert_eq!(writes.len(), 1);
    let request = writes[0].lines().next().ok_or("missing request line")?;
    let target = request.split_whitespace().nth(1).ok_or("missing target")?;
    let uri = url::Url::parse(&format!("http://synthetic.invalid{target}"))?;
    assert_eq!(
        uri.path(),
        "/prefix/rest/f/api/resources/volume/from%20%25.bin"
    );
    let query = uri
        .query_pairs()
        .into_owned()
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        query.get("destination").map(String::as_str),
        Some("/volume/to%20%E4%BA%8C%20%25.bin")
    );
    assert_eq!(query.get("action").map(String::as_str), Some("copy"));
    assert_eq!(query.get("override").map(String::as_str), Some("false"));
    assert_eq!(query.get("rename").map(String::as_str), Some("false"));
    Ok(())
}

#[tokio::test]
async fn resource_keep_both_ambiguous_parent_changes_are_unknown_without_retries() -> TestResult {
    use verysync_sidecar::{
        files::ResourceConflictPolicy, files::ResourcePath, files::ResourceVolumeId, PathStyle,
    };
    let file = |name: &str| serde_json::json!({"path":"/private/metadata","name":name,"size":5,"mode":420,"modified":"native-value","isDir":false});
    let parent = |new: bool| {
        let mut items = vec![file("source.bin"), file("target.bin")];
        if new {
            items.push(file("target(1).bin"));
            items.push(file("concurrent.bin"));
        }
        Reply::json(
            serde_json::json!({"path":"/","name":"root","size":0,"mode":493,"modified":"native-value","isDir":true,"items":items}),
        )
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        identity(),
        Reply::json(file("source.bin")),
        identity(),
        Reply::json(file("target.bin")),
        identity(),
        parent(false),
        Reply {
            status: 200,
            body: b"200 OK\n".to_vec(),
            headers: String::new(),
            delay: Duration::ZERO,
        },
        identity(),
        parent(true),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let root = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix);
    assert!(
        matches!(client.files().copy_resource(&root.clone().child(&verysync_sidecar::files::PathSegment::parse("source.bin").unwrap())?,&root.child(&verysync_sidecar::files::PathSegment::parse("target.bin").unwrap())?,ResourceConflictPolicy::KeepBoth).await,Err(Error::MutationOutcomeUnknown { source,.. })if matches!(source.as_ref(),Error::PreconditionFailed { .. }))
    );
    assert_eq!(
        server
            .finish()
            .await?
            .iter()
            .filter(|r| r.starts_with("PATCH "))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn verified_file_relocation_reads_both_paths_after_one_lost_response() -> TestResult {
    use verysync_sidecar::{
        files::ResourceConflictPolicy, files::ResourceFileState, files::ResourcePath,
        files::ResourceRelocationOutcome, files::ResourceVolumeId, OperationOptions, PathStyle,
    };
    let version = linux_version;
    let generation = || Reply::json(serde_json::json!({"myID":ID, "startTime":"owned-generation"}));
    let file = |digest: &str| {
        Reply::json(serde_json::json!({
            "path":"/private/file","name":"selected","size":5,"mode":420,"modified":"native", "isDir":false,
            "checksums":{"sha256":digest.repeat(32)}
        }))
    };
    let missing = || Reply::status(404);
    for (case, moving, expected) in [
        (
            "copy",
            false,
            ResourceRelocationOutcome::ExpectedStateObserved,
        ),
        (
            "move",
            true,
            ResourceRelocationOutcome::ExpectedStateObserved,
        ),
        (
            "move retained original",
            true,
            ResourceRelocationOutcome::PartiallyObserved,
        ),
        (
            "copy different bytes",
            false,
            ResourceRelocationOutcome::CurrentStateDiffers,
        ),
        (
            "competing names",
            false,
            ResourceRelocationOutcome::Unconfirmed,
        ),
    ] {
        let parent = |after| {
            let items = if after {
                vec!["archive (1).bin", "outside.bin"]
            } else {
                Vec::new()
            };
            Reply::json(
                serde_json::json!({"path":"/","name":"root","size":0,"mode":493,
                "modified":"native","isDir":true,"items":items.into_iter().map(|name| {
                    serde_json::json!({"path":"/owned","name":name,"size":5,"mode":420,"modified":"native","isDir":false})
                }).collect::<Vec<_>>()}),
            )
        };
        let keep = case == "competing names";
        let mut replies = vec![
            version(),
            generation(),
            version(),
            generation(),
            generation(),
            generation(),
            file("11"),
            generation(),
            missing(),
        ];
        if keep {
            replies.extend([generation(), parent(false)]);
        }
        replies.extend([
            generation(),
            Reply::status(0),
            generation(),
            generation(),
            if case == "move" {
                missing()
            } else {
                file("11")
            },
            generation(),
            if keep {
                parent(true)
            } else if case == "copy different bytes" {
                file("22")
            } else {
                file("11")
            },
            generation(),
        ]);
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let root = ResourcePath::root(ResourceVolumeId::parse("volume")?, PathStyle::Unix);
        let from = root
            .clone()
            .child(&verysync_sidecar::files::PathSegment::parse("source.bin").unwrap())?;
        let to =
            root.child(&verysync_sidecar::files::PathSegment::parse("archive.bin").unwrap())?;
        let options = OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
        );
        let conflict = if keep {
            ResourceConflictPolicy::KeepBoth
        } else {
            ResourceConflictPolicy::RejectExisting
        };
        let report = if moving {
            client
                .files()
                .move_file_and_verify(&from, &to, conflict, options)
                .await?
        } else {
            client
                .files()
                .copy_file_and_verify(&from, &to, conflict, options)
                .await?
        };
        assert_eq!(report.outcome, expected, "{case} {report:?}");
        assert!(
            matches!(report.original, Err(Error::MutationOutcomeUnknown { .. })),
            "{case}"
        );
        assert_eq!(
            report.source_before,
            Some(ResourceFileState::Present {
                bytes: 5,
                sha256: [0x11; 32]
            })
        );
        if keep {
            assert!(report.destination.is_none());
        }
        let requests = server.finish().await?;
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("PATCH "))
                .count(),
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn verified_resource_removal_distinguishes_absence_partial_change_and_denial() -> TestResult {
    use verysync_sidecar::{
        files::ResourceDeleteScope, files::ResourcePath, files::ResourceRemovalOutcome,
        files::ResourceVolumeId, operation::OperationNextStep, operation::OperationObservation,
        OperationCompletion, OperationOptions, PathStyle,
    };
    let version = linux_version;
    let identity = || Reply::json(serde_json::json!({"myID":ID,"startTime":"observed"}));
    let missing = || Reply::status(404);
    let directory = |children: &[&str]| {
        Reply::json(serde_json::json!({
            "path":"/directory","name":"directory","size":0,"mode":0,"modified":"native","isDir":true,
            "items":children.iter().map(|name|serde_json::json!({
                "path":"/directory/item","name":name,"size":4,"mode":420,"modified":"native","isDir":false,
            })).collect::<Vec<_>>()
        }))
    };
    let file = |bytes: u64, digest: &str| {
        Reply::json(serde_json::json!({
            "path":"/directory","name":"directory","size":bytes,"mode":420,
            "modified":"two snapshots","isDir":false,"checksums":{"sha256":digest.repeat(32)},
        }))
    };
    for (case, outcome) in [
        ("absent", ResourceRemovalOutcome::AlreadyAbsent),
        ("lost-delete-reply", ResourceRemovalOutcome::ObservedAbsent),
        ("partial", ResourceRemovalOutcome::PartialDirectoryChange),
        ("permission", ResourceRemovalOutcome::Unconfirmed),
        ("same-name-file", ResourceRemovalOutcome::StillPresent),
    ] {
        let mut replies = vec![
            version(),
            identity(),
            version(),
            identity(),
            identity(),
            identity(),
            match case {
                "absent" => missing(),
                "same-name-file" => file(4, "11"),
                _ => directory(&["one", "two"]),
            },
            identity(),
        ];
        if case != "absent" {
            replies.extend([
                Reply::status(0),
                identity(),
                identity(),
                match case {
                    "lost-delete-reply" => missing(),
                    "partial" => directory(&["two"]),
                    "same-name-file" => file(7, "22"),
                    _ => Reply::status(403),
                },
            ]);
            if case != "permission" {
                replies.push(identity());
            }
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let path = ResourcePath::root(ResourceVolumeId::parse("v")?, PathStyle::Unix)
            .child(&verysync_sidecar::files::PathSegment::parse("directory").unwrap())?;
        let report = client
            .files()
            .delete_resource_and_verify(
                &path,
                if case == "same-name-file" {
                    ResourceDeleteScope::File
                } else {
                    ResourceDeleteScope::RecursiveDirectory
                },
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(report.outcome, outcome, "{case} {report:?}");
        assert_eq!(
            report.direct_children_removed,
            (case == "partial").then_some(1)
        );
        assert_eq!(report.write.dispatched, case != "absent");
        let summary = report.operation_summary();
        assert_eq!(summary.effect, outcome);
        if case == "partial" {
            assert_eq!(summary.completion, OperationCompletion::PartiallyCompleted);
            assert_eq!(summary.observation, OperationObservation::CurrentState);
        }
        if case == "permission" {
            assert_eq!(summary.next_step, OperationNextStep::CheckReadAccess);
            assert_eq!(summary.observation, OperationObservation::Unverified);
        }
        if case == "same-name-file" {
            let previous = report.before.as_ref().ok_or("missing earlier file")?;
            let remaining = report.remaining.as_ref().ok_or("missing occupied name")?;
            assert_eq!(previous.name, remaining.name);
            assert_ne!(previous.size, remaining.size);
            assert_eq!(summary.completion, OperationCompletion::GoalNotMet);
            assert_eq!(summary.observation, OperationObservation::CurrentState);
        }
        println!("workflow {case}: {}", summary.next_step);
        if case == "permission" {
            assert!(matches!(
                report.observation_error,
                Some(Error::AccessDenied { .. })
            ));
        }
        let requests = server.finish().await?;
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("DELETE "))
                .count(),
            usize::from(case != "absent")
        );
    }
    Ok(())
}
