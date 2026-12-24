//! Guarded native Local-API configuration proxy contracts, not licensed effects.
use super::*;
use verysync_sidecar::{
    admin::FolderDefaults, folders::CreateFolderOptions, folders::FolderConfig,
    folders::FolderPatch, local_api::LocalApiClient, *,
};
fn folder(label: &str) -> serde_json::Value {
    serde_json::json!({"id":"new-folder","label":label,"path":"/private/new","paused":false,"privateNativeField":KEY})
}
fn projection(present: bool) -> Reply {
    Reply::json(if present {
        serde_json::json!([{"id":"new-folder","path":"/private/new","paused":false}])
    } else {
        serde_json::json!([])
    })
}

fn defaults() -> TestResult<FolderDefaults> {
    Ok(serde_json::from_value(
        serde_json::json!({"label":"template","paused":false,"rescanIntervalS":600,"fsWatcherEnabled":false,"privateNativeField":KEY}),
    )?)
}
async fn read_configuration(value: serde_json::Value) -> TestResult<FolderConfig> {
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(value),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let configuration = client
        .folder_configuration(&FolderId::parse("new-folder")?)
        .await?;
    assert_eq!(server.finish().await?.len(), 4);
    Ok(configuration)
}

#[tokio::test]
async fn local_api_create_serializes_clones_through_readback_and_preserves_explicit_template(
) -> TestResult {
    use std::{
        future::{poll_fn, Future},
        task::Poll,
    };
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (competitor_tx, competitor_rx) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::with_controls(
        vec![
            linux_version(),
            identity(),
            identity(),
            projection(false),
            identity(),
            Reply::json(serde_json::Value::Null),
            identity(),
            Reply::json(folder("selected")),
            identity(),
            projection(true),
        ],
        None,
        Some((6, ready_tx, competitor_rx)),
    )
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let selected = CreateFolderOptions::new(
        FolderId::parse("new-folder")?,
        TargetPath::remote(PathStyle::Unix, "/private/new")?,
    )
    .label("selected");
    let template = defaults()?;
    let first_client = client.clone();
    let first_options = selected.clone();
    let first_template = template.clone();
    let first = tokio::spawn(async move {
        first_client
            .create_folder(&first_template, &first_options)
            .await
    });
    ready_rx.await?;
    let mut second = std::pin::pin!(client.create_folder(&template, &selected));
    let pending =
        poll_fn(|cx| Poll::Ready(matches!(second.as_mut().poll(cx), Poll::Pending))).await;
    assert!(pending);
    competitor_tx.send(()).map_err(|_| "missing body gate")?;
    assert_eq!(first.await??.label, "selected");
    assert!(matches!(
        second.await,
        Err(Error::FolderAlreadyExists { .. })
    ));
    let requests = server.finish().await?;
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("POST ")).count(),
        1
    );
    let post = &requests[5];
    assert!(post.starts_with("POST /prefix/rest/localapi/config/folders HTTP/1.1\r\n"));
    let body: serde_json::Value =
        serde_json::from_str(post.split_once("\r\n\r\n").ok_or("body missing")?.1)?;
    assert_eq!(body["label"], "selected");
    assert_eq!(body["path"], "/private/new");
    assert_eq!(body["id"], "new-folder");
    assert_eq!(body["privateNativeField"], KEY);
    assert_eq!(body["rescanIntervalS"], 600);
    assert!(requests
        .iter()
        .all(|r| !r.to_ascii_lowercase().contains("x-api-key:")));
    Ok(())
}

#[tokio::test]
async fn local_api_patch_is_scoped_and_failed_readback_stays_unknown_without_retry() -> TestResult {
    for label in [Some("changed"), Some("before"), None] {
        let readback = label.map_or_else(|| serde_json::json!({"id":"new-folder"}), folder);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let server = ScriptedServer::watch_for_extra_requests(
            vec![
                linux_version(),
                identity(),
                identity(),
                Reply::json(folder("before")),
                identity(),
                Reply::json(serde_json::Value::Null),
                identity(),
                Reply::json(readback),
            ],
            done_rx,
        )
        .await?;
        let operation: verysync_sidecar::Result<_> = async {
            let client = LocalApiClient::connect(options(&server)?).await?;
            client
                .update_folder(
                    &FolderId::parse("new-folder")?,
                    &FolderPatch::default().label("changed"),
                )
                .await
        }
        .await;
        let signalled = done_tx.send(());
        // Join before propagating setup or write failures. The script bounds each exchange.
        let requests = server.finish().await.map_err(|watch| {
            format!(
                "client error: {:?}, watcher: {watch}",
                operation.as_ref().err()
            )
        })?;
        signalled.map_err(|_| "watcher exited before client completion")?;
        let result = operation;
        if let Some(label) = label {
            let reply = result?;
            assert_eq!(reply.configuration.id.as_str(), "new-folder");
            assert_eq!(reply.requested_fields_match, label == "changed");
        } else {
            assert!(matches!(result, Err(Error::MutationOutcomeUnknown { .. })));
        }

        let patch = &requests[5];
        assert!(
            patch.starts_with("PATCH /prefix/rest/localapi/config/folders/new-folder HTTP/1.1\r\n")
        );
        let body: serde_json::Value =
            serde_json::from_str(patch.split_once("\r\n\r\n").ok_or("body missing")?.1)?;
        assert_eq!(body, serde_json::json!({"label":"changed"}));
        assert_eq!(
            requests.iter().filter(|r| r.starts_with("PATCH ")).count(),
            1
        );
    }
    Ok(())
}

fn wrong_folder() -> serde_json::Value {
    let mut value = folder("changed");
    value["id"] = "other-folder".into();
    value
}

fn assert_wrong_folder_error(error: &Error) {
    assert!(
        matches!(
            error,
            Error::FolderIdentityMismatch { expected, actual }
                if expected.as_str() == "new-folder" && actual.as_str() == "other-folder"
        ),
        "{error:?}"
    );
    let diagnostic = format!("{error} {error:?}");
    for private in [KEY, "new-folder", "other-folder"] {
        assert!(!diagnostic.contains(private));
    }
}

#[tokio::test]
async fn local_api_wrong_folder_identity_prevents_item_writes() -> TestResult {
    let expected = read_configuration(folder("changed")).await?;
    let id = &expected.id;
    for method in ["GET", "PATCH", "PUT", "DELETE"] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(wrong_folder()),
        ])
        .await?;
        let client = LocalApiClient::connect(options(&server)?).await?;
        let result = match method {
            "GET" => client.folder_configuration(id).await.map(|_| ()),
            "PATCH" => client
                .update_folder(id, &FolderPatch::default().label("changed"))
                .await
                .map(|_| ()),
            "PUT" => client
                .replace_folder_configuration(&expected)
                .await
                .map(|_| ()),
            "DELETE" => client.remove_folder_keep_files(id).await.map(|_| ()),
            _ => unreachable!(),
        };
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 4);
        assert!(requests.iter().all(|r| r.starts_with("GET ")));
        assert!(requests[3].starts_with("GET /prefix/rest/localapi/config/folders/new-folder "));
        assert_wrong_folder_error(
            &result.expect_err("a different folder is not the requested object"),
        );
        println!("Local-API wrong preflight ID: operation={method} writes=0");
    }
    Ok(())
}

#[tokio::test]
async fn local_api_wrong_folder_readback_is_uncertain_after_exactly_one_write() -> TestResult {
    let expected = read_configuration(folder("changed")).await?;
    let id = &expected.id;
    for action in ["POST", "PATCH", "PUT item", "PUT collection"] {
        let mut replies = vec![linux_version(), identity(), identity()];
        replies.push(match action {
            "POST" => projection(false),
            "PUT collection" => projection(true),
            _ => Reply::json(folder("before")),
        });
        replies.extend([identity(), Reply::json(serde_json::Value::Null), identity()]);
        if action == "PUT collection" {
            replies.extend([projection(true), identity()]);
        }
        replies.push(Reply::json(wrong_folder()));
        let server = ScriptedServer::start(replies).await?;
        let client = LocalApiClient::connect(options(&server)?).await?;
        let create = CreateFolderOptions::new(id.clone(), expected.path.clone()).label("changed");
        let result = match action {
            "POST" => client
                .create_folder(&defaults()?, &create)
                .await
                .map(|_| ()),
            "PATCH" => client
                .update_folder(id, &FolderPatch::default().label("changed"))
                .await
                .map(|_| ()),
            "PUT item" => client
                .replace_folder_configuration(&expected)
                .await
                .map(|_| ()),
            "PUT collection" => client
                .replace_folder_configurations(std::slice::from_ref(&expected))
                .await
                .map(|_| ()),
            _ => unreachable!(),
        };
        let requests = server.finish().await?;
        let writes: Vec<_> = requests.iter().filter(|r| !r.starts_with("GET ")).collect();
        assert_eq!(writes.len(), 1);
        assert!(requests
            .last()
            .ok_or("readback absent")?
            .starts_with("GET /prefix/rest/localapi/config/folders/new-folder "));
        let (route, body) = match action {
            "POST" => (
                "POST /prefix/rest/localapi/config/folders ",
                serde_json::json!({
                    "id":"new-folder","label":"changed","path":"/private/new","paused":false,
                    "rescanIntervalS":600,"fsWatcherEnabled":false,"privateNativeField":KEY
                }),
            ),
            "PATCH" => (
                "PATCH /prefix/rest/localapi/config/folders/new-folder ",
                serde_json::json!({"label":"changed"}),
            ),
            "PUT item" => (
                "PUT /prefix/rest/localapi/config/folders/new-folder ",
                folder("changed"),
            ),
            "PUT collection" => (
                "PUT /prefix/rest/localapi/config/folders ",
                serde_json::json!([folder("changed")]),
            ),
            _ => unreachable!(),
        };
        assert!(writes[0].starts_with(route));
        let sent: serde_json::Value =
            serde_json::from_str(writes[0].split_once("\r\n\r\n").ok_or("body missing")?.1)?;
        assert_eq!(sent, body);
        let error = result.expect_err("a matching field in another folder cannot verify a write");
        let Error::MutationOutcomeUnknown { source, .. } = error else {
            return Err(format!("unexpected write outcome: {error:?}").into());
        };
        assert_wrong_folder_error(&source);
        println!("Local-API wrong readback ID: operation={action} writes=1 outcome=unknown");
    }
    Ok(())
}

#[tokio::test]
async fn local_api_full_replacement_retains_private_fields_and_reports_native_mismatch(
) -> TestResult {
    let desired = read_configuration(folder("desired")).await?;
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(folder("before")),
        identity(),
        Reply::json(serde_json::Value::Null),
        identity(),
        Reply::json(folder("native-unchanged")),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let result = client.replace_folder_configuration(&desired).await?;
    assert!(!result.requested_fields_match);
    assert_eq!(result.configuration.label, "native-unchanged");
    let requests = server.finish().await?;
    assert!(
        requests[5].starts_with("PUT /prefix/rest/localapi/config/folders/new-folder HTTP/1.1\r\n")
    );
    let body: serde_json::Value =
        serde_json::from_str(requests[5].split_once("\r\n\r\n").ok_or("body missing")?.1)?;
    assert_eq!(body, folder("desired"));
    assert!(!format!("{result:?}").contains(KEY));
    Ok(())
}

#[tokio::test]
async fn local_api_collection_replacement_is_explicit_and_duplicate_ids_fail_before_write(
) -> TestResult {
    let config = read_configuration(folder("selected")).await?;
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        projection(true),
        identity(),
        Reply::json(serde_json::Value::Null),
        identity(),
        projection(false),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    assert!(matches!(
        client
            .replace_folder_configurations(&[config.clone(), config])
            .await,
        Err(Error::InvalidConfiguration { .. })
    ));
    let result = client.replace_folder_configurations(&[]).await?;
    assert!(
        result.configuration_ids_match
            && result.requested_fields_match
            && result.configurations.is_empty()
    );
    let requests = server.finish().await?;
    assert!(requests[5].starts_with("PUT /prefix/rest/localapi/config/folders HTTP/1.1\r\n"));
    assert_eq!(
        requests[5].split_once("\r\n\r\n").ok_or("body missing")?.1,
        "[]"
    );
    assert_eq!(requests.iter().filter(|r| r.starts_with("PUT ")).count(), 1);
    Ok(())
}

#[tokio::test]
async fn local_api_delete_has_no_file_flags_and_distinguishes_pending_configuration() -> TestResult
{
    for remains in [true, false] {
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(folder("before")),
            identity(),
            Reply::json(serde_json::Value::Null),
            identity(),
            projection(remains),
        ])
        .await?;
        let client = LocalApiClient::connect(options(&server)?).await?;
        let removal = client
            .remove_folder_keep_files(&FolderId::parse("new-folder")?)
            .await?;
        assert_eq!(removal.configuration_absent, !remains);
        assert_eq!(
            removal.previous_configuration.extra["privateNativeField"],
            KEY
        );
        let requests = server.finish().await?;
        assert!(requests[5]
            .starts_with("DELETE /prefix/rest/localapi/config/folders/new-folder HTTP/1.1\r\n"));
        assert!(requests[5].ends_with("\r\n\r\n"));
        assert_eq!(
            requests.iter().filter(|r| r.starts_with("DELETE ")).count(),
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn local_api_configuration_license_rejection_is_certain_and_never_writes() -> TestResult {
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"code":3001,"error":KEY})),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let error = client
        .remove_folder_keep_files(&FolderId::parse("new-folder")?)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::LicenseRequired { code: 3001, .. }));
    assert!(!format!("{error:?}").contains(KEY));
    assert!(server.finish().await?.iter().all(|r| r.starts_with("GET ")));
    Ok(())
}

#[tokio::test]
async fn local_api_full_collection_sends_caller_order_and_preserves_observed_readback_order(
) -> TestResult {
    let first = read_configuration(folder("first")).await?;
    let mut second = read_configuration(folder("second")).await?;
    second.id = FolderId::parse("z-folder")?;
    second.path = TargetPath::remote(PathStyle::Unix, "/private/other")?;
    let second_body = serde_json::json!({"id":"z-folder","label":"second","path":"/private/other","paused":false,"privateNativeField":KEY});
    let observed = serde_json::json!([{"id":"new-folder","path":"/private/new","paused":false},{"id":"z-folder","path":"/private/other","paused":false}]);
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        projection(false),
        identity(),
        Reply::json(serde_json::Value::Null),
        identity(),
        Reply::json(observed),
        identity(),
        Reply::json(folder("first")),
        identity(),
        Reply::json(second_body),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let result = client
        .replace_folder_configurations(&[second, first])
        .await?;
    assert!(result.configuration_ids_match && result.requested_fields_match);
    assert_eq!(
        result
            .configurations
            .iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>(),
        ["new-folder", "z-folder"]
    );
    let requests = server.finish().await?;
    let body: serde_json::Value =
        serde_json::from_str(requests[5].split_once("\r\n\r\n").ok_or("body missing")?.1)?;
    assert_eq!(body[0]["id"], "z-folder");
    assert_eq!(body[1]["id"], "new-folder");
    assert_eq!(body[0]["privateNativeField"], KEY);
    assert_eq!(requests.len(), 12);
    Ok(())
}
