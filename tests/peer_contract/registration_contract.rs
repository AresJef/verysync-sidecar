//! Synthetic registration contracts.

use crate::mock_server;
use mock_server::*;
#[path = "registration_contract/device_options_contracts.rs"]
mod device_options_contracts;
#[path = "registration_contract/device_removal_contracts.rs"]
mod device_removal_contracts;

#[tokio::test]
async fn device_ignore_put_preserves_full_unknown_configuration_and_other_records() -> TestResult {
    use verysync_sidecar::DeviceId;
    let peer = DeviceId::parse("BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB")?;
    let other = serde_json::json!({"deviceID":"CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC-CCCCCCC","time":"2025-01-01T00:00:00Z","name":"private-name","address":"private-address","futureSecret":{"preserved":7}});
    let config = serde_json::json!({"version":54,"devices":[{"deviceID":ID,"futureDeviceField":{"keep":true}}],"remoteIgnoredDevices":[other.clone()],"gui":{"apiKey":KEY},"futureSetting":{"nested":[1,false,"private-value"]}});
    let mut readback = config.clone();
    readback["remoteIgnoredDevices"].as_array_mut().ok_or("missing ignore list")?.push(serde_json::json!({"deviceID":peer.as_str(),"time":"0001-01-01T00:00:00Z","name":"","address":""}));
    let server = ScriptedServer::start(vec![
        version("v2.33.2"),
        identity(),
        identity(),
        Reply::json(config.clone()),
        Reply::json(serde_json::Value::Null),
        Reply::json(readback),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(client.devices().ignore(&peer).await?.is_ignored);
    let requests = server.finish().await?;
    let puts: Vec<_> = requests.iter().filter(|v| v.starts_with("PUT ")).collect();
    assert_eq!(puts.len(), 1);
    assert!(puts[0].starts_with("PUT /prefix/rest/config HTTP/1.1\r\n"));
    let mut body: serde_json::Value =
        serde_json::from_str(puts[0].split_once("\r\n\r\n").ok_or("missing body")?.1)?;
    assert_eq!(body["remoteIgnoredDevices"][0], other);
    assert_eq!(
        body["remoteIgnoredDevices"][1],
        serde_json::json!({"deviceID":peer.as_str()})
    );
    body["remoteIgnoredDevices"] = config["remoteIgnoredDevices"].clone();
    assert_eq!(body, config);
    Ok(())
}

#[tokio::test]
async fn device_ignore_failed_readback_is_unknown_and_does_not_retry_full_put() -> TestResult {
    use verysync_sidecar::DeviceId;
    let peer = DeviceId::parse("BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB")?;
    let config = serde_json::json!({"devices":[{"deviceID":ID}],"remoteIgnoredDevices":[],"gui":{"apiKey":KEY}});
    let server = ScriptedServer::start(vec![
        version("v2.33.2"),
        identity(),
        identity(),
        Reply::json(config),
        Reply::json(serde_json::Value::Null),
        Reply::json(serde_json::json!({"devices":[],"remoteIgnoredDevices":"malformed"})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let error = client.devices().ignore(&peer).await.unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?} {error}").contains(KEY));
    assert_eq!(
        server
            .finish()
            .await?
            .iter()
            .filter(|v| v.starts_with("PUT "))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn pending_route_http_and_schema_errors_are_never_empty_snapshots() -> TestResult {
    for reply in [
        Reply {
            status: 404,
            body: b"missing route".to_vec(),
            headers: String::new(),
            delay: Duration::ZERO,
        },
        Reply::json(serde_json::json!({"folder":{"offeredBy":"malformed"}})),
    ] {
        let server = ScriptedServer::start(vec![version("v2.33.2"), identity(), reply]).await?;
        let client = Client::connect(server.options()?).await?;
        assert!(matches!(
            client.folders().pending_folders(None).await,
            Err(Error::Http { .. }) | Err(Error::InvalidResponse { .. })
        ));
        assert_eq!(server.finish().await?.len(), 3);
    }
    Ok(())
}

#[tokio::test]
async fn candidate_pending_device_dismissal_is_exact_and_has_no_implicit_ignore() -> TestResult {
    use verysync_sidecar::DeviceId;
    let peer = DeviceId::parse("BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB")?;
    let pending = serde_json::json!({peer.as_str():{"time":"2026-01-01T00:00:00Z","name":"private pending name","address":"private.invalid:1234","futureSecret":"private future value"}});
    let server = ScriptedServer::start(vec![
        version("v2.33.2"),
        identity(),
        identity(),
        Reply::json(pending),
        Reply::json(serde_json::Value::Null),
        Reply::json(serde_json::json!({})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(client.devices().dismiss_pending(&peer).await?.record_absent);
    let requests = server.finish().await?;
    let writes: Vec<_> = requests.iter().filter(|v| !v.starts_with("GET ")).collect();
    assert_eq!(writes.len(), 1);
    assert!(writes[0].starts_with(&format!(
        "DELETE /prefix/rest/cluster/pending/devices?device={} HTTP/1.1\r\n",
        peer.as_str()
    )));
    assert!(writes[0].ends_with("\r\n\r\n"));
    // Synthetic candidate wire evidence only; no nonempty native record claim.
    Ok(())
}

#[tokio::test]
async fn persistent_folder_ignore_preserves_other_entries_and_only_patches_that_field() -> TestResult
{
    use verysync_sidecar::{DeviceId, FolderId};
    let peer = DeviceId::parse("BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB")?;
    let folder = FolderId::parse("remote ?/#%")?;
    let other = serde_json::json!({"id":"other","label":"keep","time":"2025-01-01T00:00:00Z"});
    let mut unknown = other.clone();
    unknown["unknown"] = serde_json::json!({"preserved":7});
    let refused = ScriptedServer::start(vec![
        version("v2.33.2"),identity(),identity(),
        Reply::json(serde_json::json!({folder.as_str():{"offeredBy":{peer.as_str():{"time":"2026-01-01T00:00:00Z","label":"offered","receiveEncrypted":false,"remoteEncrypted":false}}}})),
        Reply::json(serde_json::json!({"devices":[{"deviceID":peer.as_str(),"ignoredFolders":[unknown]}]})),
    ]).await?;
    let client = Client::connect(refused.options()?).await?;
    assert!(matches!(
        client.folders().ignore_offer(&folder, &peer).await,
        Err(verysync_sidecar::Error::InvalidInput { .. })
    ));
    assert!(refused
        .finish()
        .await?
        .iter()
        .all(|request| request.starts_with("GET ")));
    let new =
        serde_json::json!({"id":folder.as_str(),"label":"offered","time":"2026-01-01T00:00:00Z"});
    let server=ScriptedServer::start(vec![
        version("v2.33.2"),identity(),identity(),
        Reply::json(serde_json::json!({folder.as_str():{"offeredBy":{peer.as_str():{"time":"2026-01-01T00:00:00Z","label":"offered","receiveEncrypted":false,"remoteEncrypted":false}}}})),
        Reply::json(serde_json::json!({"devices":[{"deviceID":peer.as_str(),"ignoredFolders":[other.clone()]}]})),
        Reply::json(serde_json::Value::Null),
        Reply::json(serde_json::json!({"devices":[{"deviceID":peer.as_str(),"ignoredFolders":[other.clone(),new.clone()]}]})),
        Reply::json(serde_json::json!({})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let result = client.folders().ignore_offer(&folder, &peer).await?;
    assert!(result.is_ignored && result.pending_offer_absent);
    let requests = server.finish().await?;
    let writes: Vec<_> = requests
        .iter()
        .filter(|v| v.starts_with("PATCH "))
        .collect();
    assert_eq!(writes.len(), 1);
    let body: serde_json::Value =
        serde_json::from_str(writes[0].split_once("\r\n\r\n").ok_or("missing body")?.1)?;
    assert_eq!(body, serde_json::json!({"ignoredFolders":[other,new]}));
    assert!(requests
        .iter()
        .filter(|v| v.contains("pending/folders?"))
        .all(|v| v.contains(&format!("device={}", peer.as_str()))));
    Ok(())
}

#[tokio::test]
async fn device_creation_preserves_unknown_defaults_and_rejects_cloned_duplicates() -> TestResult {
    use verysync_sidecar::{devices::CreateDeviceOptions, devices::DevicePatch, DeviceId};
    let peer = DeviceId::parse("BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB")?;
    let configured = serde_json::json!({"deviceID":peer.as_str(),"name":"Chosen peer","addresses":["dynamic"],"compression":"metadata","paused":true,"vendorDefault":{"retained":7}});
    let server = ScriptedServer::start(vec![
        version("v2.33.2"), identity(),
        identity(),
        Reply::json(serde_json::json!({"devices":[]})),
        Reply::json(serde_json::json!({"deviceID":"","name":"Default","addresses":["dynamic"],"compression":"metadata","paused":false,"vendorDefault":{"retained":7}})),
        Reply::json(serde_json::Value::Null),
        Reply::json(serde_json::json!({"devices":[configured.clone()]})),
        identity(),
        Reply::json(serde_json::json!({"devices":[configured]})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let options = CreateDeviceOptions::new(peer.clone())
        .settings(DevicePatch::default().name("Chosen peer").paused(true));
    assert!(
        client
            .devices()
            .create(&options)
            .await?
            .requested_fields_match
    );
    assert!(matches!(
        client.clone().devices().create(&options).await,
        Err(Error::DeviceAlreadyExists { .. })
    ));
    let requests = server.finish().await?;
    let posts: Vec<_> = requests.iter().filter(|v| v.starts_with("POST ")).collect();
    assert_eq!(posts.len(), 1);
    assert!(posts[0].starts_with("POST /prefix/rest/config/devices HTTP/1.1\r\n"));
    let body: serde_json::Value =
        serde_json::from_str(posts[0].split_once("\r\n\r\n").ok_or("missing body")?.1)?;
    assert_eq!(body["deviceID"], peer.as_str());
    assert_eq!(body["vendorDefault"]["retained"], 7);
    assert_eq!(body["addresses"], serde_json::json!(["dynamic"]));
    Ok(())
}

#[tokio::test]
async fn device_patch_reports_stale_values_and_rejects_wrong_target_before_write() -> TestResult {
    use verysync_sidecar::{devices::DevicePatch, DeviceId};
    let peer = DeviceId::parse("BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB")?;
    let configured = serde_json::json!({"deviceID":peer.as_str(),"name":"Old","addresses":["dynamic"],"compression":"metadata","paused":false});
    let server = ScriptedServer::start(vec![
        version("v2.33.2"),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"devices":[configured.clone()]})),
        Reply::json(serde_json::Value::Null),
        Reply::json(serde_json::json!({"devices":[configured]})),
        version("v2.33.2"),
        Reply::json(serde_json::json!({"myID":peer.as_str()})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(
        !client
            .devices()
            .update(&peer, &DevicePatch::default().name("New"))
            .await?
            .requested_fields_match
    );
    assert!(matches!(
        client
            .devices()
            .remove(
                &peer,
                verysync_sidecar::devices::DeviceRemovalMode::Direct,
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
            )
            .await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert!(matches!(
        client
            .devices()
            .remove(
                &DeviceId::parse(ID)?,
                verysync_sidecar::devices::DeviceRemovalMode::Direct,
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30))
                        .unwrap()
                )
            )
            .await,
        Err(Error::LocalDeviceProtected { .. })
    ));
    let requests = server.finish().await?;
    let patches: Vec<_> = requests
        .iter()
        .filter(|v| v.starts_with("PATCH "))
        .collect();
    assert_eq!(patches.len(), 1);
    assert!(patches[0].starts_with(&format!(
        "PATCH /prefix/rest/config/devices/{} HTTP/1.1\r\n",
        peer.as_str()
    )));
    let body: serde_json::Value =
        serde_json::from_str(patches[0].split_once("\r\n\r\n").ok_or("missing body")?.1)?;
    assert_eq!(body, serde_json::json!({"name":"New"}));
    assert!(!requests.iter().any(|v| v.starts_with("DELETE ")));
    Ok(())
}

#[tokio::test]
async fn device_delete_readback_failure_is_unknown_without_retry_or_file_flags() -> TestResult {
    use verysync_sidecar::DeviceId;
    let peer = DeviceId::parse("BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB")?;
    let configured = serde_json::json!({"deviceID":peer.as_str(),"name":"Peer","addresses":["dynamic"],"compression":"metadata","paused":false});
    let server = ScriptedServer::start(vec![
        version("v2.33.2"),
        identity(),
        version("v2.33.2"),
        identity(),
        Reply::json(serde_json::json!({"devices":[configured]})),
        version("v2.33.2"),
        identity(),
        Reply::json(serde_json::Value::Null),
        identity(),
        Reply::json(
            serde_json::json!({"devices":[],"folders":[{"id":"sample","devices":"malformed"}]}),
        ),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(
        matches!(client.devices().remove(&peer, verysync_sidecar::devices::DeviceRemovalMode::Direct, verysync_sidecar::OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(std::time::Duration::from_secs(30)).unwrap())).await,Err(Error::MutationOutcomeUnknown { source,.. }) if matches!(*source,Error::InvalidResponse { .. }))
    );
    let requests = server.finish().await?;
    let deletes: Vec<_> = requests
        .iter()
        .filter(|v| v.starts_with("DELETE "))
        .collect();
    assert_eq!(deletes.len(), 1);
    assert!(deletes[0].starts_with(&format!(
        "DELETE /prefix/rest/config/devices/{} HTTP/1.1\r\n",
        peer.as_str()
    )));
    assert!(deletes[0].ends_with("\r\n\r\n"));
    assert!(!deletes[0].to_ascii_lowercase().contains("content-type:"));
    Ok(())
}

#[tokio::test]
async fn status_reads_are_fresh_preserve_unknowns_and_encode_folder_ids() -> TestResult {
    use verysync_sidecar::{folders::FolderState, FolderId};
    let server=ScriptedServer::start(vec![
        version(verysync_sidecar::BASELINE_ENGINE_VERSION),
        identity(),
        Reply::json(serde_json::json!({"version":"v2.33.2","os":"synthetic-os","arch":"synthetic-arch","freshVendor":true})),
        Reply::json(serde_json::json!({"myID":ID,"vendorStatus":{"value":"sensitive-vendor-status"}})),
        Reply::json(serde_json::json!({"myID":ID,"uptime":7,"alloc":0,"cpuPercent":0,"goroutines":4})),
        Reply::json(serde_json::json!({"state":"future-hashing","localBytes":5,"vendorFolder":{"retained":true}})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let fresh_version = client.version().await?;
    assert_eq!(fresh_version.extra["freshVendor"], true);
    assert!(!client.instance().version.extra.contains_key("freshVendor"));
    let unknown = client.system_status().await?;
    assert_eq!(unknown.device_id.as_str(), ID);
    assert_eq!(unknown.uptime_seconds, None);
    assert_eq!(unknown.memory_allocated_bytes, None);
    assert_eq!(unknown.cpu_percent, None);
    assert_eq!(
        unknown.extra["vendorStatus"]["value"],
        "sensitive-vendor-status"
    );
    assert!(!format!("{unknown:?}").contains("sensitive-vendor-status"));
    let reported_zero = client.system_status().await?;
    assert_eq!(reported_zero.uptime_seconds, Some(7));
    assert_eq!(reported_zero.memory_allocated_bytes, Some(0));
    assert_eq!(reported_zero.cpu_percent, Some(0.0));
    let id = FolderId::parse("folder /?&中文")?;
    let status = client.folders().status(&id).await?;
    assert_eq!(
        status.state,
        Some(FolderState::Unknown("future-hashing".to_owned()))
    );
    assert_eq!(status.local_bytes, Some(5));
    assert_eq!(status.need_bytes, None);
    assert_eq!(status.extra["vendorFolder"]["retained"], true);
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 6);
    let path = requests[5].lines().next().ok_or("missing request line")?;
    assert!(path.starts_with("GET /prefix/rest/db/status?folder="));
    assert!(path.contains("folder+%2F%3F%26%E4%B8%AD%E6%96%87"));
    Ok(())
}

#[tokio::test]
async fn fresh_status_rejects_invalid_metrics_and_changed_identity() -> TestResult {
    let other = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let server = ScriptedServer::start(vec![
        version(verysync_sidecar::BASELINE_ENGINE_VERSION),
        identity(),
        Reply::json(serde_json::json!({"myID":ID,"alloc":-1})),
        Reply::json(serde_json::json!({"myID":other,"uptime":9})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert!(matches!(
        client.system_status().await,
        Err(Error::InvalidResponse { .. })
    ));
    assert!(matches!(
        client.system_status().await,
        Err(Error::IdentityMismatch { .. })
    ));
    server.finish().await?;
    Ok(())
}

#[tokio::test]
async fn create_folder_preserves_defaults_and_never_posts_over_an_existing_id() -> TestResult {
    use verysync_sidecar::{folders::CreateFolderOptions, FolderId, PathStyle, TargetPath};
    let configured = serde_json::json!({"id":"test-folder","label":"New label","path":"/synthetic/folder","paused":true,"vendorDefault":{"retained":7},"secret":"sensitive-folder-secret"});
    let server=ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[]})),
        Reply::json(serde_json::json!({"id":"","path":"","label":"Default","paused":false,"vendorDefault":{"retained":7},"secret":"sensitive-folder-secret"})),
        Reply { status:200,body:vec![],headers:String::new(),delay:Duration::ZERO },
        Reply::json(serde_json::json!({"folders":[configured.clone()]})),
        identity(),
        Reply::json(serde_json::json!({"folders":[configured]})),
    ]).await?;
    let client = Client::connect(server.options()?).await?;
    let options = CreateFolderOptions::new(
        FolderId::parse("test-folder")?,
        TargetPath::remote(PathStyle::Unix, "/synthetic/folder")?,
    )
    .label("New label")
    .paused(true);
    let created = client.folders().create(&options).await?;
    assert_eq!(created.id, *options.id());
    assert_eq!(created.extra["vendorDefault"]["retained"], 7);
    assert!(!format!("{created:?}").contains("sensitive-folder-secret"));
    assert!(matches!(
        client.folders().create(&options).await,
        Err(Error::FolderAlreadyExists { .. })
    ));
    let requests = server.finish().await?;
    let posts: Vec<_> = requests
        .iter()
        .filter(|request| request.starts_with("POST "))
        .collect();
    assert_eq!(posts.len(), 1);
    let body: serde_json::Value =
        serde_json::from_str(posts[0].split_once("\r\n\r\n").ok_or("missing body")?.1)?;
    assert_eq!(body["label"], "New label");
    assert_eq!(body["paused"], true);
    assert_eq!(body["vendorDefault"]["retained"], 7);
    assert_eq!(body["secret"], "sensitive-folder-secret");
    Ok(())
}

#[tokio::test]
async fn modifying_request_failure_has_an_explicit_unknown_outcome_without_retry() -> TestResult {
    use verysync_sidecar::{folders::CreateFolderOptions, FolderId, PathStyle, TargetPath};
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::watch_for_extra_requests(
        vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(serde_json::json!({"folders":[]})),
            Reply::json(serde_json::json!({"vendorDefault":true,"paused":false,"label":""})),
            Reply {
                status: 500,
                body: KEY.as_bytes().to_vec(),
                headers: String::new(),
                delay: Duration::ZERO,
            },
        ],
        done_rx,
    )
    .await?;
    let operation: verysync_sidecar::Result<_> = async {
        let client = Client::connect(server.options()?).await?;
        let options = CreateFolderOptions::new(
            FolderId::parse("uncertain-folder")?,
            TargetPath::remote(PathStyle::Unix, "/synthetic/uncertain")?,
        );
        client.folders().create(&options).await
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
    let error = operation.unwrap_err();
    assert!(matches!(error, Error::MutationOutcomeUnknown { .. }));
    assert!(!format!("{error:?}").contains(KEY));
    assert!(!error.to_string().contains(KEY));
    assert_eq!(
        requests
            .iter()
            .filter(|request| request.starts_with("POST "))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn folder_update_sends_only_requested_fields_and_reports_stale_readback() -> TestResult {
    use verysync_sidecar::{folders::FolderPatch, FolderId};
    let id = FolderId::parse("folder 中文 /?#%")?;
    let before = serde_json::json!({"id":id.as_str(),"label":"Before","path":"/synthetic","paused":false,"unknown":{"keep":[1,2]},"secret":"synthetic-folder-key"});
    let mut after = before.clone();
    after["label"] = serde_json::json!("After");
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[before]})),
        Reply::json(serde_json::json!({})),
        Reply::json(serde_json::json!({"folders":[after.clone()]})),
        identity(),
        Reply::json(serde_json::json!({"folders":[after.clone()]})),
        Reply::json(serde_json::json!({})),
        Reply::json(serde_json::json!({"folders":[after]})),
        identity(),
        Reply::json(serde_json::json!({"folders":[]})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let result = client
        .folders()
        .update(&id, &FolderPatch::default().label("After"))
        .await?;
    assert!(result.requested_fields_match);
    assert_eq!(
        result.configuration.extra["unknown"]["keep"],
        serde_json::json!([1, 2])
    );
    assert!(!format!("{result:?}").contains("synthetic-folder-key"));
    let pending = client.folders().set_paused(&id, true).await?;
    assert!(!pending.requested_fields_match);
    assert!(!pending.configuration.paused);
    assert!(matches!(
        client.folders().set_paused(&id, false).await,
        Err(Error::FolderNotFound { .. })
    ));
    assert!(matches!(
        client.folders().update(&id, &FolderPatch::default()).await,
        Err(Error::InvalidInput { .. })
    ));
    for unsafe_segment in [".", ".."] {
        assert!(matches!(
            client
                .folders()
                .set_paused(&FolderId::parse(unsafe_segment)?, true)
                .await,
            Err(Error::InvalidInput { .. })
        ));
    }
    let requests = server.finish().await?;
    let patches: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("PATCH "))
        .collect();
    assert_eq!(patches.len(), 2);
    let target = patches[0].lines().next().ok_or("missing request target")?;
    assert!(target.starts_with("PATCH /prefix/rest/config/folders/folder%20"));
    assert!(target.contains("%2F%3F%23%25"));
    let body = |r: &str| -> TestResult<serde_json::Value> {
        Ok(serde_json::from_str(
            r.split_once("\r\n\r\n").ok_or("missing body")?.1,
        )?)
    };
    assert_eq!(body(patches[0])?, serde_json::json!({"label":"After"}));
    assert_eq!(body(patches[1])?, serde_json::json!({"paused":true}));
    Ok(())
}

#[tokio::test]
async fn folder_remove_keep_files_checks_identity_existence_and_absence_readback() -> TestResult {
    use verysync_sidecar::FolderId;
    let id = FolderId::parse("remove 中文?#%")?;
    let other = serde_json::json!({"id":"other","label":"Retained","path":"/synthetic/other","paused":true});
    let target = serde_json::json!({"id":id.as_str(),"label":"Target","path":"/synthetic/target","paused":false,"unknown":{"keep":7}});
    let different = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[target,other.clone()]})),
        Reply::json(serde_json::json!({})),
        identity(),
        Reply::json(serde_json::json!({"folders":[other.clone()]})),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[other]})),
        Reply::json(serde_json::json!({"myID":different})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let removed = client.folders().remove_keep_files(&id).await?;
    assert!(removed.configuration_absent);
    assert_eq!(removed.previous_configuration.id, id);
    assert_eq!(removed.previous_configuration.extra["unknown"]["keep"], 7);
    assert!(matches!(
        client.folders().remove_keep_files(&id).await,
        Err(Error::FolderNotFound { .. })
    ));
    assert!(matches!(
        client
            .folders()
            .remove_keep_files(&FolderId::parse("other")?)
            .await,
        Err(Error::IdentityMismatch { .. })
    ));
    let requests = server.finish().await?;
    let deletes: Vec<_> = requests
        .iter()
        .filter(|r| r.starts_with("DELETE "))
        .collect();
    assert_eq!(deletes.len(), 1);
    let line = deletes[0].lines().next().ok_or("missing target")?;
    assert!(line.starts_with("DELETE /prefix/rest/config/folders/remove%20"));
    assert!(line.contains("%3F%23%25"));
    assert!(!line.contains('?'));
    assert_eq!(
        deletes[0]
            .split_once("\r\n\r\n")
            .ok_or("missing body boundary")?
            .1,
        ""
    );
    println!(
        "candidate feedback: {}",
        serde_json::json!({
            "case":"unregister-success", "configuration_absent":removed.configuration_absent,
            "original_deletes":deletes.len(), "replacement_deletes":0, "requests":requests.len()
        })
    );
    Ok(())
}

#[tokio::test]
async fn unregister_acknowledgment_does_not_invent_absence_when_id_is_still_visible() -> TestResult
{
    let target = serde_json::json!({"id":"still-visible","label":"Concurrent writer","path":"/synthetic","paused":true});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(serde_json::json!({"folders":[target.clone()]})),
        Reply::json(serde_json::json!({})),
        identity(),
        Reply::json(serde_json::json!({"folders":[target]})),
        identity(),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let result = client
        .folders()
        .remove_keep_files(&verysync_sidecar::FolderId::parse("still-visible")?)
        .await?;
    assert!(!result.configuration_absent);
    assert_eq!(
        server
            .finish()
            .await?
            .iter()
            .filter(|r| r.starts_with("DELETE "))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn unregister_reports_unknown_when_either_readback_identity_check_finds_a_replacement(
) -> TestResult {
    use verysync_sidecar::{DeviceId, FolderId};
    const REPLACEMENT: &str = "BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB-BBBBBBB";
    let id = FolderId::parse("retained")?;
    let data = tempfile::tempdir()?;
    let sample = data.path().join("sample.bin");
    std::fs::write(&sample, b"synthetic file that stays local")?;
    let folder = serde_json::json!({"id":id.as_str(),"label":"Retained","path":"/synthetic/target","paused":true});
    let same = mock_server::identity;
    for replace_after_snapshot in [false, true] {
        let mut old_replies = vec![
            linux_version(),
            same(),
            same(),
            Reply::json(serde_json::json!({"folders":[folder.clone()]})),
            Reply::json(serde_json::json!({})),
        ];
        if replace_after_snapshot {
            old_replies.push(same());
            old_replies.push(Reply::json(serde_json::json!({"folders":[]})));
        }
        let before_replacement = old_replies.len();
        let old = ScriptedServer::start(old_replies).await?;
        let replacement =
            ScriptedServer::start(vec![Reply::json(serde_json::json!({"myID":REPLACEMENT}))])
                .await?;
        let backend = |base: &str| -> TestResult<std::net::SocketAddr> {
            Ok(base
                .trim_start_matches("http://")
                .split('/')
                .next()
                .ok_or("missing endpoint")?
                .parse()?)
        };
        let original_address = backend(&old.base)?;
        let next_address = backend(&replacement.base)?;
        let front = http_wire::bind().await?;
        let endpoint = ManagementEndpoint::http(&format!("http://{}/prefix", front.local_addr()?))?;
        let bridge = tokio::spawn(async move {
            for index in 0..=before_replacement {
                let (mut caller, _) =
                    tokio::time::timeout(Duration::from_secs(5), front.accept()).await??;
                let address = if index < before_replacement {
                    original_address
                } else {
                    next_address
                };
                let mut peer = tokio::net::TcpStream::connect(address).await?;
                tokio::time::timeout(
                    Duration::from_secs(5),
                    tokio::io::copy_bidirectional(&mut caller, &mut peer),
                )
                .await??;
            }
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        });
        let client = Client::connect(ConnectOptions::new(endpoint, ApiKey::new(KEY)?)).await?;
        let error = client.folders().remove_keep_files(&id).await.unwrap_err();
        let Error::MutationOutcomeUnknown {
            operation: "read back unregistered folder",
            source,
            ..
        } = &error
        else {
            return Err("changed readback identity must remain an unknown mutation".into());
        };
        assert!(matches!(source.as_ref(),
            Error::IdentityMismatch { expected, actual, .. }
            if *expected == DeviceId::parse(ID)? && *actual == DeviceId::parse(REPLACEMENT)?
        ));
        bridge.await??;
        let sent = old.finish().await?;
        let received = replacement.finish().await?;
        assert_eq!(
            sent.iter()
                .filter(|line| line.starts_with("DELETE "))
                .count(),
            1
        );
        assert_eq!(received.len(), 1);
        assert!(received[0].starts_with("GET /prefix/rest/system/status "));
        assert!(received[0]
            .to_ascii_lowercase()
            .contains(&format!("x-api-key: {KEY}")));
        assert_eq!(std::fs::read(&sample)?, b"synthetic file that stays local");
        println!("Folder unregister evidence: replacement after_snapshot={replace_after_snapshot}, original DELETE count=1, replacement DELETE count=0, readback unknown, sample preserved.");
        assert_unregister_feedback(
            &error,
            if replace_after_snapshot {
                "unregister-identity-after-readback"
            } else {
                "unregister-identity-before-readback"
            },
            &sent,
            &received,
            true,
        );
    }
    Ok(())
}

#[tokio::test]
async fn unregister_readback_failure_remains_unknown_without_a_second_delete() -> TestResult {
    let same = mock_server::identity;
    let data = tempfile::tempdir()?;
    let sample = data.path().join("retained.bin");
    std::fs::write(&sample, b"synthetic file that stays local")?;
    let private_path = data.path().to_str().ok_or("synthetic path is not UTF-8")?;
    for acknowledged in [false, true] {
        let folder = serde_json::json!({"id":"retained","label":"Retained","path":private_path,"paused":true});
        let mut unavailable = Reply::json(serde_json::json!({
            "error":KEY, "cookie":"synthetic-cookie-value", "path":private_path
        }));
        unavailable.status = 503;
        let mut replies = vec![
            linux_version(),
            same(),
            same(),
            Reply::json(serde_json::json!({"folders":[folder]})),
        ];
        if acknowledged {
            replies.extend([Reply::json(serde_json::json!({})), same()]);
        }
        replies.push(unavailable);
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .folders()
            .remove_keep_files(&verysync_sidecar::FolderId::parse("retained")?)
            .await
            .unwrap_err();
        let operation = if acknowledged {
            "read back unregistered folder"
        } else {
            "unregister folder"
        };
        assert!(
            matches!(&error, Error::MutationOutcomeUnknown { operation: actual, source, .. }
            if *actual == operation && matches!(source.as_ref(), Error::Http { response, .. } if response.status() == 503))
        );
        let shown = format!(
            "{error} {error:?} {}",
            std::error::Error::source(&error).ok_or("missing HTTP cause")?
        );
        assert!(!shown.contains(private_path));
        assert_eq!(std::fs::read(&sample)?, b"synthetic file that stays local");
        let requests = server.finish().await?;
        assert_eq!(requests.len(), if acknowledged { 7 } else { 5 });
        assert_unregister_feedback(
            &error,
            if acknowledged {
                "unregister-readback-503"
            } else {
                "unregister-delete-503"
            },
            &requests,
            &[],
            acknowledged,
        );
    }
    Ok(())
}

fn assert_unregister_feedback(
    error: &Error,
    case: &str,
    original: &[String],
    replacement: &[String],
    acknowledged: bool,
) {
    let count_deletes = |requests: &[String]| {
        requests
            .iter()
            .filter(|request| request.starts_with("DELETE "))
            .count()
    };
    assert_eq!(count_deletes(original), 1);
    assert_eq!(count_deletes(replacement), 0);
    let cause = std::error::Error::source(error).expect("unregistration must preserve its cause");
    let display = error.to_string();
    let debug = format!("{error:?}");
    let shown = format!("{display} {debug} {cause}");
    for private in [KEY, "synthetic-cookie-value", "/synthetic/target"] {
        assert!(!shown.contains(private));
    }
    println!(
        "candidate feedback: {}",
        serde_json::json!({
            "case":case, "type":"MutationOutcomeUnknown", "display":display,
            "debug":debug, "cause":cause.to_string(), "cause_debug":format!("{cause:?}"),
            "original_deletes":count_deletes(original), "replacement_deletes":count_deletes(replacement),
            "original_requests":original.len(), "replacement_requests":replacement.len(),
            "sample_preserved":true
        })
    );
    assert_eq!(
        display.contains("acknowledged the request to unregister the folder"),
        acknowledged
    );
    if acknowledged {
        assert!(display.contains("We could not confirm whether the folder is still registered"));
        assert!(display.contains(
            "Check the folder list on that device before sending another removal request"
        ));
    }
    assert_eq!(debug, format!("Error({display})"));
}

#[tokio::test]
async fn extra_connection_before_completion_fails_the_watcher() -> TestResult {
    let (mut done_tx, done_rx) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::watch_for_extra_requests(Vec::new(), done_rx).await?;
    let probe = tokio::time::timeout(Duration::from_secs(5), async {
        let endpoint = url::Url::parse(&server.base)?;
        let address = endpoint.socket_addrs(|| None)?[0];
        let _extra = tokio::net::TcpStream::connect(address).await?;
        // The watcher must fail while completion is still withheld.
        done_tx.closed().await;
        TestResult::Ok(())
    })
    .await;
    let signalled = done_tx.send(());
    let observed = server.finish().await;
    probe??;
    assert_eq!(signalled, Err(()));
    let error = observed.unwrap_err();
    assert!(!error.is::<tokio::task::JoinError>());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn queued_write_at_completion_fails_the_watcher() -> TestResult {
    use std::io::Write;

    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::watch_for_extra_requests(Vec::new(), done_rx).await?;
    // Queue a complete request without letting the runtime deliver readiness first.
    let probe = (|| -> TestResult {
        let address = url::Url::parse(&server.base)?.socket_addrs(|| None)?[0];
        let limit = Duration::from_secs(5);
        let mut extra = std::net::TcpStream::connect_timeout(&address, limit)?;
        extra.set_write_timeout(Some(limit))?;
        extra.write_all(
            b"POST /prefix/replay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )?;
        drop(extra);
        Ok(())
    })();
    let signalled = done_tx.send(());
    let observed = server.finish().await;
    probe?;
    signalled.map_err(|_| "watcher exited before completion")?;
    assert!(observed.unwrap_err().is::<UnexpectedExtraRequest>());
    Ok(())
}
