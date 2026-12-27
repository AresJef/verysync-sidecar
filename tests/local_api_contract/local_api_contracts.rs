//! Synthetic Local-API transport boundaries; native effects have separate tests.
use super::*;
use verysync_sidecar::{
    local_api::LocalApiClient, raw::RawMethod, raw::RawRequest, raw::RequestEffect, DeviceId,
};

fn identity() -> Reply {
    Reply::json(serde_json::json!({"myID":ID,"alloc":0,"privateExtension":KEY}))
}
fn local_version() -> Reply {
    linux_version()
}
fn local_folders(paused: bool) -> Reply {
    Reply::json(
        serde_json::json!([{"id":"local-folder","path":"/private/target","paused":paused,"readWriteSecret":KEY,"peers":[]}]),
    )
}
fn no_ambient_auth(requests: &[String]) {
    for request in requests {
        let header = request
            .split_once("\r\n\r\n")
            .unwrap()
            .0
            .to_ascii_lowercase();
        for name in ["x-api-key:", "authorization:", "cookie:"] {
            assert!(!header.contains(name), "unexpected connection credential");
        }
    }
}

#[tokio::test]
async fn local_api_handshake_reads_status_without_gui_credentials_and_preserves_absence(
) -> TestResult {
    let server = ScriptedServer::start(vec![version("v2.33.2"), identity(), identity()]).await?;
    let client =
        LocalApiClient::connect(options(&server)?.expected_device_id(DeviceId::parse(ID)?)).await?;
    let status = client.system_status().await?;
    assert_eq!(status.memory_allocated_bytes, Some(0));
    assert_eq!(status.runtime_memory_bytes, None);
    assert_eq!(status.extra["privateExtension"], KEY);
    assert!(!format!("{client:?} {status:?}").contains(KEY));
    let requests = server.finish().await?;
    assert!(requests[0].starts_with("GET /prefix/rest/localapi/system/version HTTP/1.1\r\n"));
    assert!(requests[1].starts_with("GET /prefix/rest/localapi/system/status HTTP/1.1\r\n"));
    no_ambient_auth(&requests);
    Ok(())
}

#[tokio::test]
async fn local_api_disabled_response_is_not_license_denial_or_activation() -> TestResult {
    let mut disabled = Reply::json(serde_json::Value::Null);
    disabled.status = 404;
    let server = ScriptedServer::start(vec![disabled]).await?;
    let error = LocalApiClient::connect(options(&server)?)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Http { response, .. } if response.status() == 404));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 1);
    no_ambient_auth(&requests);
    Ok(())
}

#[tokio::test]
async fn local_api_raw_stays_under_prefix_encodes_components_and_preserves_native_status(
) -> TestResult {
    let mut native =
        Reply::json(serde_json::json!({"code":3001,"message":"Require Local-API License"}));
    native.status = 403;
    let server = ScriptedServer::start(vec![version("v2.33.2"), identity(), native]).await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let response = client
        .raw_request(
            RawRequest::new(
                RawMethod::Get,
                ["folders", "a/b%20"],
                RequestEffect::ReadOnly,
            )?
            .query("path", "a &b")?,
        )
        .await?;
    assert_eq!(response.status(), 403);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(response.body_bytes())?["code"],
        3001
    );
    let requests = server.finish().await?;
    assert!(requests[2]
        .starts_with("GET /prefix/rest/localapi/folders/a%2Fb%2520?path=a+%26b HTTP/1.1\r\n"));
    no_ambient_auth(&requests);
    Ok(())
}

#[tokio::test]
async fn local_api_changed_identity_prevents_raw_mutation() -> TestResult {
    let other = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let server = ScriptedServer::start(vec![
        version("v2.33.2"),
        identity(),
        Reply::json(serde_json::json!({"myID":other})),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    assert!(matches!(
        client
            .raw_request(RawRequest::new(
                RawMethod::Post,
                ["system", "shutdown"],
                RequestEffect::MayModify
            )?)
            .await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert_eq!(server.finish().await?.len(), 3);
    Ok(())
}

#[tokio::test]
async fn local_api_version_and_expected_identity_policies_are_enforced() -> TestResult {
    let server = ScriptedServer::start(vec![version("v99.0.0")]).await?;
    assert!(matches!(
        LocalApiClient::connect(options(&server)?).await,
        Err(Error::IncompatibleVersion { .. })
    ));
    assert_eq!(server.finish().await?.len(), 1);
    let server = ScriptedServer::start(vec![version("v99.0.0"), identity()]).await?;
    let client =
        LocalApiClient::connect(options(&server)?.version_policy(VersionPolicy::AllowUnverified))
            .await?;
    assert_eq!(
        client.instance().compatibility,
        VersionCompatibility::Unverified
    );
    assert_eq!(server.finish().await?.len(), 2);
    let server = ScriptedServer::start(vec![version("v2.33.2"), identity()]).await?;
    let other = DeviceId::parse("BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB")?;
    assert!(matches!(
        LocalApiClient::connect(options(&server)?.expected_device_id(other)).await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn local_api_response_limit_and_timeout_do_not_retry() -> TestResult {
    let server = ScriptedServer::start(vec![Reply::json(
        serde_json::json!({"oversized":"x".repeat(4096)}),
    )])
    .await?;
    assert!(matches!(
        LocalApiClient::connect(
            options(&server)?.response_limit(verysync_sidecar::ResponseLimit::new(128).unwrap())
        )
        .await,
        Err(Error::LimitExceeded { .. })
    ));
    assert_eq!(server.finish().await?.len(), 1);
    let mut slow = version("v2.33.2");
    slow.delay = Duration::from_millis(250);
    let server = ScriptedServer::start(vec![slow]).await?;
    assert!(matches!(
        LocalApiClient::connect(options(&server)?.request_timeout(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_millis(50)).unwrap()
        ))
        .await,
        Err(Error::Timeout { .. })
    ));
    assert_eq!(server.finish().await?.len(), 1);
    Ok(())
}

#[test]
fn local_api_options_reject_unbounded_limits_and_unix_transport() -> TestResult {
    let _endpoint = ManagementEndpoint::http("http://127.0.0.1:12345/")?;
    assert!(verysync_sidecar::NonZeroTimeout::new(Duration::ZERO).is_err());
    assert!(verysync_sidecar::ResponseLimit::new(0).is_err());
    #[cfg(unix)]
    assert!(LocalApiConnectOptions::new(ManagementEndpoint::unix_socket(
        verysync_sidecar::LocalAbsolutePath::parse(std::path::Path::new(
            "/private/tmp/synthetic-local-api.sock"
        ))
        .unwrap()
    )?)
    .is_err());
    Ok(())
}

#[tokio::test]
async fn local_api_typed_folder_projection_does_not_invent_a_gui_label_or_expose_secrets(
) -> TestResult {
    let server = ScriptedServer::start(vec![
        local_version(),
        identity(),
        identity(),
        local_folders(false),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let folders = client.folders().await?;
    assert_eq!(folders.len(), 1);
    assert_eq!(folders[0].path.to_protocol()?, "/private/target");
    assert!(folders[0].path.local_path().is_none());
    assert_eq!(folders[0].extra["readWriteSecret"], KEY);
    for debug in [
        format!("{:?}", folders[0]),
        format!("{:#?}", folders[0]),
        format!("{folders:?}"),
        format!("{folders:#?}"),
    ] {
        assert!(!debug.contains(KEY));
        assert!(!debug.contains("/private/target"));
        assert!(!debug.contains("readWriteSecret"));
    }
    assert!(!folders[0].extra.contains_key("label"));
    no_ambient_auth(&server.finish().await?);
    Ok(())
}

#[tokio::test]
async fn local_api_typed_license_envelopes_are_distinct_from_raw_and_http_denials() -> TestResult {
    use verysync_sidecar::{
        folders::FolderScope, folders::SelectiveAction, sync::ListPage, FolderId,
    };
    for operation in 0..3 {
        let replies = vec![
            local_version(),
            identity(),
            identity(),
            local_folders(false),
            identity(),
            Reply::json(serde_json::json!({"code":3001,"error":KEY})),
        ];
        let server = ScriptedServer::start(replies).await?;
        let client = LocalApiClient::connect(options(&server)?).await?;
        let id = FolderId::parse("local-folder")?;
        let error = match operation {
            0 => client
                .browse_folder(&id, &FolderScope::Root)
                .await
                .unwrap_err(),
            1 => client
                .folder_need(&id, ListPage::new(2, 25)?)
                .await
                .unwrap_err(),
            _ => client
                .request_selection(&id, &FolderScope::Root, SelectiveAction::RemoveFromAll)
                .await
                .unwrap_err(),
        };
        assert!(matches!(error, Error::LicenseRequired { code: 3001, .. }));
        assert!(!format!("{error:?} {error}").contains(KEY));
        let requests = server.finish().await?;
        let last = requests.last().ok_or("missing native request")?;
        match operation {
            0=>assert!(last.starts_with("GET /prefix/rest/localapi/folders/browser/local-folder/ HTTP/1.1\r\n")),
            1=>assert!(last.starts_with("GET /prefix/rest/localapi/folders/need/local-folder?page=2&perpage=25 HTTP/1.1\r\n")),
            _=>assert!(last.starts_with("POST /prefix/rest/localapi/folders/selective/local-folder/?selected=false&removefromall=true HTTP/1.1\r\n")),
        }
        no_ambient_auth(&requests);
    }
    Ok(())
}

#[tokio::test]
async fn local_api_scan_uses_encoded_target_subpath_and_requires_native_scanning_marker(
) -> TestResult {
    use verysync_sidecar::{folders::FolderScope, FolderId};
    for valid in [true, false] {
        let acknowledgement = if valid {
            serde_json::json!({"ok":"scanning"})
        } else {
            serde_json::json!({"ok":"unexpected"})
        };
        let server = ScriptedServer::start(vec![
            local_version(),
            identity(),
            identity(),
            local_folders(false),
            identity(),
            Reply::json(acknowledgement),
        ])
        .await?;
        let client = LocalApiClient::connect(options(&server)?).await?;
        let scope = FolderScope::Subpath(
            verysync_sidecar::RelativeSubpath::parse("nested/a b%file").unwrap(),
        );
        let result = client
            .request_scan(&FolderId::parse("local-folder")?, &scope)
            .await;
        if valid {
            assert_eq!(result?.response.status(), 200);
        } else {
            assert!(matches!(result, Err(Error::MutationOutcomeUnknown { .. })));
        }
        let requests = server.finish().await?;
        assert!(requests[5].starts_with("POST /prefix/rest/localapi/folders/scan/local-folder/nested%2Fa%20b%25file HTTP/1.1\r\n"));
        assert!(requests[5].ends_with("\r\n\r\n"));
        no_ambient_auth(&requests);
    }
    Ok(())
}

#[tokio::test]
async fn local_api_paused_or_invalid_scope_never_submits_a_scan() -> TestResult {
    use verysync_sidecar::{folders::FolderScope, FolderId};
    let server = ScriptedServer::start(vec![
        local_version(),
        identity(),
        identity(),
        local_folders(true),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let id = FolderId::parse("local-folder")?;
    let error = client
        .request_scan(&id, &FolderScope::Root)
        .await
        .unwrap_err();
    assert!(matches!(error, Error::ScanNotIdle { .. }));
    assert!(matches!(
        verysync_sidecar::RelativeSubpath::parse("../outside"),
        Err(Error::InvalidInput { .. })
    ));
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 4);
    let posts = requests
        .iter()
        .filter(|request| request.starts_with("POST "))
        .count();
    assert_eq!(posts, 0);
    let display = error.to_string();
    let debug = format!("{error:?}");
    let cause = std::error::Error::source(&error);
    assert!(cause.is_none());
    assert!(!format!("{display} {debug}").contains(KEY));
    println!(
        "candidate feedback: {}",
        serde_json::json!({
            "case":"paused-local-api-scan", "type":"ScanNotIdle", "display":display,
            "debug":debug, "cause":null, "scan_posts":posts, "requests":requests.len()
        })
    );
    assert!(display.contains("If it is paused"));
    assert!(display.contains("resume it only when you want scanning to continue"));
    assert!(display.contains("If it is busy"));
    assert_eq!(debug, format!("Error({display})"));
    Ok(())
}

#[tokio::test]
async fn local_api_native_device_projection_is_typed_and_keeps_names_private() -> TestResult {
    let server = ScriptedServer::start(vec![
        local_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!([{"deviceID":ID,"name":KEY}])),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let devices = client.devices().await?;
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_id.as_str(), ID);
    assert_eq!(devices[0].name, KEY);
    assert!(!format!("{devices:?}").contains(KEY));
    let requests = server.finish().await?;
    assert!(requests[3].starts_with("GET /prefix/rest/localapi/config/devices HTTP/1.1\r\n"));
    no_ambient_auth(&requests);
    Ok(())
}

#[tokio::test]
async fn local_api_plain_http_denial_and_future_envelopes_do_not_invent_entitlement_errors(
) -> TestResult {
    use verysync_sidecar::{sync::ListPage, FolderId};
    for status in [200, 403] {
        let mut response = Reply::json(serde_json::json!({"code":3002,"error":KEY}));
        response.status = status;
        let server = ScriptedServer::start(vec![
            local_version(),
            identity(),
            identity(),
            local_folders(false),
            identity(),
            response,
        ])
        .await?;
        let client = LocalApiClient::connect(options(&server)?).await?;
        let error = client
            .folder_need(&FolderId::parse("local-folder")?, ListPage::new(1, 10)?)
            .await
            .unwrap_err();
        if status == 403 {
            assert!(matches!(error, Error::AccessDenied { .. }));
        } else {
            assert!(matches!(error, Error::Api { .. }));
        }
        assert!(!format!("{error:?} {error}").contains(KEY));
        assert_eq!(server.finish().await?.len(), 6);
    }
    Ok(())
}

#[tokio::test]
async fn local_api_scan_and_selection_wait_for_the_shared_write_before_preflight() -> TestResult {
    use std::future::{poll_fn, Future};
    use std::task::Poll;
    use verysync_sidecar::{folders::FolderScope, folders::SelectiveAction, FolderId};

    for selection in [false, true] {
        let (body_started, start) = tokio::sync::oneshot::channel();
        let (competing_polled, polled) = tokio::sync::oneshot::channel();
        let new_projection = if selection {
            Reply::json(serde_json::json!([]))
        } else {
            local_folders(true)
        };
        let server = ScriptedServer::with_controls(
            vec![
                local_version(),
                identity(),
                identity(),
                Reply::json(serde_json::json!({"ok":"applied"})),
                identity(),
                new_projection,
            ],
            None,
            Some((4, body_started, polled)),
        )
        .await?;
        let client = LocalApiClient::connect(options(&server)?).await?;
        let changing = client.clone();
        let method = if selection {
            RawMethod::Delete
        } else {
            RawMethod::Patch
        };
        let task = tokio::spawn(async move {
            let request = RawRequest::new(
                method,
                ["config", "folders", "local-folder"],
                RequestEffect::MayModify,
            )?;
            let request = if selection {
                request
            } else {
                request.json_body(&serde_json::json!({"paused":true}))?
            };
            changing.raw_request(request).await
        });
        start.await?;
        let id = FolderId::parse("local-folder")?;
        let mut followup = std::pin::pin!(async {
            if selection {
                client
                    .request_selection(&id, &FolderScope::Root, SelectiveAction::Select)
                    .await
                    .map(drop)
            } else {
                client.request_scan(&id, &FolderScope::Root).await.map(drop)
            }
        });
        assert!(poll_fn(|cx| Poll::Ready(followup.as_mut().poll(cx).is_pending())).await);
        competing_polled
            .send(())
            .map_err(|_| "fixture closed before the competing poll")?;
        assert_eq!(task.await??.status(), 200);
        let error = followup.await.unwrap_err();
        if selection {
            assert!(matches!(error, Error::FolderNotFound { .. }));
        } else {
            assert!(matches!(error, Error::ScanNotIdle { .. }));
        }
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 6);
        assert!(requests[3].starts_with(if selection { "DELETE " } else { "PATCH " }));
        assert!(requests[5].starts_with("GET /prefix/rest/localapi/config/folders "));
        assert!(!requests.iter().any(|request| request.starts_with("POST ")));
    }

    let server = ScriptedServer::start(vec![
        local_version(),
        identity(),
        identity(),
        local_folders(false),
        identity(),
        Reply::json(serde_json::json!({"ok":"selected"})),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let selected = client
        .request_selection(
            &FolderId::parse("local-folder")?,
            &FolderScope::Root,
            SelectiveAction::Select,
        )
        .await?;
    assert_eq!(selected.response.status(), 200);
    assert_eq!(
        server
            .finish()
            .await?
            .iter()
            .filter(|request| request.starts_with("POST "))
            .count(),
        1
    );
    println!("Local-API clone ordering evidence: paused scan and removed selection sent zero POSTs; eligible selection sent one.");
    Ok(())
}

#[tokio::test]
async fn raw_modification_losing_its_reply_is_uncertain_and_never_replayed() -> TestResult {
    let server = ScriptedServer::start(vec![
        version("v2.33.2"),
        identity(),
        identity(),
        Reply::status(0),
    ])
    .await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let request = RawRequest::new(RawMethod::Post, ["fixture"], RequestEffect::MayModify)?;
    let error = client.raw_request(request).await.unwrap_err();
    assert!(error.is_outcome_unknown());
    assert!(matches!(error.operation_cause(), Error::Transport { .. }));
    assert!(!error.is_transient_read_error());
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 4);
    assert!(requests[3].starts_with("POST /prefix/rest/localapi/fixture "));
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("POST ")).count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn typed_controls_bound_refusals_while_raw_preserves_headers_and_body() -> TestResult {
    let refusal = |size| Reply {
        body: vec![b'x'; size],
        headers: "X-Private: first\r\nX-Private: second\r\n".into(),
        ..Reply::status(403)
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        refusal(4096),
        identity(),
        refusal(4097),
        identity(),
        refusal(8192),
    ])
    .await?;
    let client = LocalApiClient::connect(
        options(&server)?.response_limit(verysync_sidecar::ResponseLimit::new(4096)?),
    )
    .await?;
    for size in [4096, 4097, 8192] {
        let error = client.devices().await.unwrap_err();
        let response = error.response().ok_or("missing refusal")?;
        assert_eq!(response.status(), 403);
        assert_eq!(response.original_len(), Some(size));
        assert_eq!(response.body_bytes(), &[b'x'; 4096]);
        assert_eq!(response.is_body_complete(), size == 4096);
        assert_eq!(response.is_truncated(), size > 4096);
    }
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 8);
    for [status, devices] in requests[2..].as_chunks::<2>().0 {
        assert!(status.starts_with("GET /prefix/rest/localapi/system/status "));
        assert!(devices.starts_with("GET /prefix/rest/localapi/config/devices "));
    }

    let server = ScriptedServer::start(vec![linux_version(), identity(), refusal(8192)]).await?;
    let client = LocalApiClient::connect(options(&server)?).await?;
    let raw = client
        .raw_request(RawRequest::new(
            RawMethod::Get,
            ["config", "devices"],
            RequestEffect::ReadOnly,
        )?)
        .await?;
    assert_eq!(raw.status(), 403);
    assert_eq!(raw.body_bytes(), &[b'x'; 8192]);
    let values: Vec<_> = raw
        .headers()
        .filter_map(|(name, value)| (name == "x-private").then_some(value))
        .collect();
    assert_eq!(values, [b"first".as_slice(), b"second".as_slice()]);
    assert_eq!(server.finish().await?.len(), 3);
    Ok(())
}
