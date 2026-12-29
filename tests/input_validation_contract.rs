//! Public validation boundaries, separated by how far a request may proceed.

#[path = "common/mock_server.rs"]
pub mod mock_server;
use mock_server::{identity, linux_version, Reply, ScriptedServer, TestResult, ID};
use verysync_sidecar::{
    admin::*, devices::*, files::ResourceVolumeId, folders::*, managed::*, network::*,
    operation::*, raw::*, sync::*, Client, DeviceId, Error, FolderId, ManagementEndpoint,
    ManagementTransport, NonZeroTimeout, PathStyle, RelativeSubpath, TargetPath,
};

fn invalid(error: Error, expected: InputIssue, entry: &str, parameter: Option<&str>) {
    assert_eq!(error.location().entry(), entry);
    assert_eq!(error.location().parameter(), parameter, "{entry}");
    assert_eq!(error.stage(), ErrorStage::Validate);
    let Error::InvalidInput { issue, .. } = error else {
        panic!("{entry}: {error:?}")
    };
    assert_eq!(issue, expected, "{entry}");
}

fn limited(error: Error, expected: LimitResource, bound: usize, entry: &str, parameter: &str) {
    assert_eq!(error.location().entry(), entry);
    assert_eq!(error.location().parameter(), Some(parameter));
    let Error::LimitExceeded {
        resource, limit, ..
    } = error
    else {
        panic!("{entry}: {error:?}")
    };
    assert_eq!((resource, limit), (expected, bound), "{entry}");
}

#[test]
fn empty_patches_fail_at_their_own_validation_boundary() {
    macro_rules! empty {
        ($issue:ident, $($patch:ident),+ ) => { $(
            invalid(
                $patch::default().validate().unwrap_err(),
                InputIssue::$issue,
                concat!(stringify!($patch), "::validate"),
                None,
            );
        )+ };
    }
    empty!(
        Missing,
        FolderPatch,
        FolderAdvancedPatch,
        FolderScanPatch,
        BandwidthPatch
    );
    empty!(
        Format,
        DevicePatch,
        DeviceAdvancedPatch,
        NetworkPatch,
        TransportPatch,
        RelayServerPatch,
        LocalSyncJobPatch,
        GuiListenerPatch,
        GuiPreferencesPatch,
        SystemPreferencesPatch,
        LdapPatch,
        CrashReportingPatch,
        GeneralOptionsPatch,
        FolderDefaultsPatch
    );
}

#[test]
fn opaque_identifiers_reject_invalid_spelling_and_hide_valid_values() -> TestResult {
    macro_rules! identifier {
        ($ty:ident,$bad:expr,$issue:ident,$param:literal,$valid:expr) => {{
            invalid(
                $ty::parse($bad).unwrap_err(),
                InputIssue::$issue,
                concat!(stringify!($ty), "::parse"),
                Some($param),
            );
            let id = $ty::parse($valid)?;
            let debug = format!("{id:?}");
            assert!(
                debug.contains("[REDACTED]") && !debug.contains($valid),
                "{}",
                stringify!($ty)
            );
        }};
    }
    identifier!(DeviceId, "bad", Format, "value", ID);
    identifier!(FolderId, "", Missing, "value", "private-folder");
    identifier!(DownloadStagingId, "bad", Format, "value", &"a".repeat(32));
    identifier!(ResourceVolumeId, "", Format, "value", "private-volume");
    identifier!(LocalSyncJobId, ".", Format, "value", "private-job");
    identifier!(LocalSyncPreviewId, "..", Format, "value", "private-preview");
    identifier!(LocalSyncRunId, "\0", Format, "value", "private-run");
    identifier!(
        LocalSyncOperationId,
        "",
        Format,
        "value",
        "private-operation"
    );
    Ok(())
}

#[test]
fn endpoint_path_scope_and_storage_constraints_are_pure() -> TestResult {
    invalid(
        ManagementEndpoint::http("invalid").unwrap_err(),
        InputIssue::Format,
        "ManagementEndpoint::http",
        Some("value"),
    );
    let endpoint = ManagementEndpoint::http("http://synthetic.invalid/")?;
    invalid(
        LoopbackEndpoint::new(endpoint).err().unwrap(),
        InputIssue::Format,
        "LoopbackEndpoint::new",
        Some("endpoint"),
    );
    invalid(
        NonZeroTimeout::new(std::time::Duration::ZERO).unwrap_err(),
        InputIssue::OutOfRange,
        "NonZeroTimeout::new",
        Some("duration"),
    );
    invalid(
        FolderScope::Root.exact().unwrap_err(),
        InputIssue::Forbidden,
        "FolderScope::exact",
        None,
    );
    for style in [PathStyle::Unix, PathStyle::Windows] {
        invalid(
            TargetPath::remote(style, "").unwrap_err(),
            InputIssue::Missing,
            "TargetPath::remote",
            Some("value"),
        );
        invalid(
            TargetPath::remote(style, "bad\0path").unwrap_err(),
            InputIssue::Forbidden,
            "TargetPath::remote",
            Some("value"),
        );
    }
    for transfers in [0, 33] {
        let backend = StorageBackend::Basic(TargetPath::remote(PathStyle::Unix, "/synthetic")?);
        invalid(
            StorageTarget::new(backend, transfers, NativeTimeoutOverride::NativeDefault)
                .unwrap_err(),
            InputIssue::OutOfRange,
            "StorageTarget::new",
            Some("transfers"),
        );
    }
    for mode in [
        LocalSyncMode::MirrorAToB {
            delete_extraneous: true,
        },
        LocalSyncMode::MirrorBToA {
            delete_extraneous: false,
        },
        LocalSyncMode::Bidirectional {
            conflict_policy: LocalSyncConflictPolicy::Manual,
        },
    ] {
        LocalSyncJobPatch::default().mode(mode).validate()?;
    }
    Ok(())
}

#[test]
fn request_components_headers_queries_bodies_and_roots_are_bounded() -> TestResult {
    let request = RawRequest::new(RawMethod::Get, ["x"; 64], RequestEffect::ReadOnly)?;
    let error = RawRequest::new(RawMethod::Get, ["x"; 65], RequestEffect::ReadOnly).unwrap_err();
    assert_eq!(error.location().index(), Some(64));
    limited(
        error,
        LimitResource::RawComponents,
        64,
        "RawRequest::new",
        "components",
    );
    let mut headers = request.clone();
    for n in 0..64 {
        headers = headers.header(&format!("x-{n}"), "v")?;
    }
    limited(
        headers
            .header("X-0", "replace")?
            .header("extra", "v")
            .unwrap_err(),
        LimitResource::InputItems,
        64,
        "RawRequest::header",
        "name",
    );
    let mut query = request.clone();
    for _ in 0..128 {
        query = query.query("k", "v")?;
    }
    limited(
        query.query("k", "v").unwrap_err(),
        LimitResource::InputItems,
        128,
        "RawRequest::query",
        "name",
    );
    let text = "x".repeat(16 * 1024);
    limited(
        request.clone().query("k", &text).unwrap_err(),
        LimitResource::RawQueryBytes,
        16384,
        "RawRequest::query",
        "value",
    );
    limited(
        request.clone().header("x", &text).unwrap_err(),
        LimitResource::RawHeaderBytes,
        16384,
        "RawRequest::header",
        "value",
    );
    let bytes = vec![0; 16 * 1024 * 1024 + 1];
    for (entry, result) in [
        (
            "ManagementTransport::trusted_certificate_der",
            ManagementTransport::default().trusted_certificate_der(&bytes),
        ),
        (
            "ManagementTransport::trusted_certificates_pem",
            ManagementTransport::default().trusted_certificates_pem(&bytes),
        ),
    ] {
        limited(
            result.unwrap_err(),
            LimitResource::InputBytes,
            bytes.len() - 1,
            entry,
            "bytes",
        );
    }
    limited(
        request.body(bytes).unwrap_err(),
        LimitResource::RawBodyBytes,
        16 * 1024 * 1024,
        "RawRequest::body",
        "bytes",
    );
    Ok(())
}

#[test]
fn receipt_limits_apply_to_raw_bytes_before_normalization() -> TestResult {
    let batch = DeliveryBatch::new(
        DeviceId::parse(ID)?,
        FolderId::parse("source")?,
        vec![DeliveryFile::new(
            &RelativeSubpath::parse("item")?,
            1,
            [0; 32],
        )?],
        [(
            DeviceId::parse(&ID.replace('A', "B"))?,
            FolderId::parse("target")?,
        )],
    )?;
    let oversized = [b' '; 8193];
    for (entry, error) in [
        (
            "DeliveryReceipt::decode",
            DeliveryReceipt::decode(&batch, &oversized).unwrap_err(),
        ),
        (
            "UpgradeReceipt::decode",
            UpgradeReceipt::decode(&oversized).unwrap_err(),
        ),
        (
            "ControlOperationReceipt::decode",
            ControlOperationReceipt::decode(&oversized).unwrap_err(),
        ),
    ] {
        limited(error, LimitResource::ReceiptBytes, 8192, entry, "bytes");
    }
    for (schema, bound) in [(1, 32768), (2, 448 * 1024)] {
        let mut wire = serde_json::json!({"schema":schema,"device":ID,"version_sha256":vec![0;32],"job":"job","preview":"preview","run":"run","started":"2026-01-01T00:00:00Z","selection_count":1,"preview_count":2});
        if schema == 2 {
            wire["selection"] = serde_json::json!({"all":false,"ranges":[[0,0]]});
        }
        let mut bytes = serde_json::to_vec(&wire)?;
        bytes.resize(bound, b' ');
        let encoded = LocalSyncRunReceipt::decode(&bytes)?.encode()?;
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&encoded)?, wire);
        bytes.push(b' ');
        limited(
            LocalSyncRunReceipt::decode(&bytes).unwrap_err(),
            LimitResource::ReceiptBytes,
            bound,
            "LocalSyncRunReceipt::decode",
            "bytes",
        );
    }
    Ok(())
}

#[tokio::test]
async fn registration_distinguishes_invalid_options_from_invalid_defaults() -> TestResult {
    use serde_json::json;
    let key = "synthetic-read-only";
    let mut replies = vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(json!({"validate":true,"id":"joined","perm":"ro","readOnlySecret":key})),
    ];
    for _ in 0..3 {
        replies.extend([
            identity(),
            Reply::json(json!({"folders":[]})),
            Reply::json(json!({"scanProgressIntervalS":-2,"label":"","paused":false})),
        ]);
    }
    let (finished, exited) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::watch_for_extra_requests(replies, exited).await?;
    let client = Client::connect(server.options()?).await?;
    let folders = client.folders();
    let share = folders.validate_share_key(&ShareKey::new(key)?).await?;
    let path = TargetPath::remote(PathStyle::Unix, "/synthetic/registration")?;
    let create = CreateFolderOptions::new(FolderId::parse("created")?, path.clone());
    let join = JoinFolderOptions::new(share, path);
    let operation = verysync_sidecar::OperationOptions::new(NonZeroTimeout::from_secs(5)?);
    let bad_create = create.clone().label("x".repeat(1025));
    let bad_join = join.clone().label("x".repeat(1025));
    for (entry, error) in [
        (
            "FoldersClient::create_and_verify",
            folders
                .create_and_verify(&bad_create, operation.clone())
                .await
                .unwrap_err(),
        ),
        (
            "FoldersClient::join_and_verify",
            folders
                .join_and_verify(&bad_join, operation.clone())
                .await
                .unwrap_err(),
        ),
        (
            "FoldersClient::join",
            folders.join(&bad_join).await.unwrap_err(),
        ),
    ] {
        limited(error, LimitResource::InputBytes, 1024, entry, "options");
    }
    let created = folders
        .create_and_verify(&create, operation.clone())
        .await?;
    let joined = folders.join_and_verify(&join, operation).await?;
    for (entry, error) in [
        (
            "FoldersClient::create_and_verify",
            created.original.unwrap().unwrap_err(),
        ),
        (
            "FoldersClient::join_and_verify",
            joined.original.unwrap().unwrap_err(),
        ),
        (
            "FoldersClient::join",
            folders.join(&join).await.unwrap_err(),
        ),
    ] {
        assert!(matches!(error, Error::InvalidInput { .. }));
        assert_eq!(error.stage(), ErrorStage::Validate);
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), None);
    }
    finished.send(()).map_err(|_| "traffic observer stopped")?;
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 13);
    assert!(requests.iter().all(|request| request.starts_with("GET ")));
    Ok(())
}

#[tokio::test]
async fn folder_index_and_defaults_withhold_response_text() -> TestResult {
    use serde_json::json;
    let secret = "synthetic-folder-credential";
    let mut defaults = Reply::json(json!({"readWriteSecret":secret}));
    defaults.status = 503;
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        Reply::json(json!({"folders":[{"readOnlySecret":secret}]})),
        identity(),
        Reply::json(json!({"folders":[]})),
        defaults,
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let options = CreateFolderOptions::new(
        FolderId::parse("matrix")?,
        TargetPath::remote(PathStyle::Unix, "/synthetic/matrix")?,
    );
    for (status, error) in [
        (200, client.folders().list().await.unwrap_err()),
        (503, client.folders().create(&options).await.unwrap_err()),
    ] {
        let response = error.response().unwrap();
        assert_eq!(response.status(), status);
        assert!(std::str::from_utf8(response.body_bytes())?.contains(secret));
        assert_eq!(response.safe_text_preview().as_str(), "[REDACTED]");
    }
    assert_eq!(server.finish().await?.len(), 6);
    Ok(())
}

#[tokio::test]
async fn folder_reads_attribute_invalid_remote_paths_to_the_response() -> TestResult {
    use serde_json::json;
    let id = FolderId::parse("configured")?;
    let reply = |path: &str| {
        Reply::json(json!({"folders":[{"id":id,"path":path,"label":"","paused":false}]}))
    };
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        reply(""),
        reply("bad\0path"),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    for (entry, error) in [
        (
            "FoldersClient::list",
            client.folders().list().await.unwrap_err(),
        ),
        (
            "FoldersClient::get",
            client.folders().get(&id).await.unwrap_err(),
        ),
    ] {
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), None);
        assert_eq!(error.stage(), ErrorStage::Receive);
        assert!(matches!(
            error,
            Error::InvalidResponse {
                issue: ResponseIssue::Decode,
                response: None,
                source: None,
                ..
            }
        ));
    }
    assert_eq!(server.finish().await?.len(), 4);
    Ok(())
}

#[tokio::test]
async fn whole_folder_scan_accepts_256_bytes_and_listing_preserves_legacy_ids() -> TestResult {
    use serde_json::json;
    let raw = "x".repeat(256);
    let id = FolderId::parse(&raw)?;
    let config = json!({"folders":[
        {"id":"..","label":"","path":"/legacy","paused":false},
        {"id":raw,"label":"","path":"/valid","paused":false}
    ]});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        Reply::json(config.clone()),
        identity(),
        Reply::json(config),
        Reply::json(json!({})),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    assert_eq!(client.folders().list().await?[0].id.as_str(), "..");
    client.folders().request_scan(&id).await?;
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 6);
    assert!(requests[5].starts_with(&format!("POST /prefix/rest/db/scan?folder={raw} ")));
    Ok(())
}

#[tokio::test]
async fn merged_folder_defaults_are_checked_before_post_and_readback_never_reposts() -> TestResult {
    use serde_json::json;
    let options = CreateFolderOptions::new(
        FolderId::parse("matrix")?,
        TargetPath::remote(PathStyle::Unix, "/synthetic/matrix")?,
    );
    for (template, writes) in [
        (
            json!({"type":"receive-encrypted","label":"","paused":false}),
            0,
        ),
        (
            json!({"scanProgressIntervalS":-2,"label":"","paused":false}),
            0,
        ),
        (json!({"label":"","paused":false}), 1),
    ] {
        let mut replies = vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(json!({"folders":[]})),
            Reply::json(template),
        ];
        if writes == 1 {
            replies.extend([
                Reply::json(json!({})),
                Reply::json(json!({"folders":false})),
            ]);
        }
        let (finished, exited) = tokio::sync::oneshot::channel();
        let server = ScriptedServer::watch_for_extra_requests(replies, exited).await?;
        let client = Client::connect(server.options()?).await?;
        let error = client.folders().create(&options).await.unwrap_err();
        finished.send(()).map_err(|_| "traffic observer stopped")?;
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 5 + 2 * writes);
        assert_eq!(
            requests.iter().filter(|r| !r.starts_with("GET ")).count(),
            writes
        );
        if writes == 0 {
            assert!(matches!(error, Error::InvalidInput { .. }));
            assert_eq!(error.location().entry(), "FoldersClient::create");
            assert_eq!(error.location().parameter(), None);
        } else {
            assert!(requests[5].starts_with("POST "));
            assert!(
                matches!(error,Error::MutationOutcomeUnknown{source,..} if matches!(*source,Error::InvalidResponse{..}))
            );
        }
    }
    Ok(())
}

#[cfg(feature = "download")]
#[test]
fn cache_and_archive_admission_share_mirror_and_inventory_limits() -> TestResult {
    use verysync_sidecar::{
        files::StagingAutoCleanup,
        releases::{official_programs, DownloadSourceUrl},
        DownloadOptions, LocalAbsolutePath, ProgramCache,
    };
    let path = LocalAbsolutePath::parse(if cfg!(windows) {
        r"C:\synthetic\target"
    } else {
        "/synthetic/target"
    })?;
    let asset = official_programs()?.remove(0);
    let archive = LocalArchiveOptions::new(asset.clone(), path.clone(), path.clone())?;
    assert!(!format!("{archive:?}").contains("synthetic"));
    let download = DownloadOptions::new(asset, path.clone())?;
    let cache = ProgramCache::new(path)?;
    let mirror = DownloadSourceUrl::parse("https://synthetic.invalid/archive")?;
    let mut executed = 0;
    for count in [16, 17] {
        let mirrors = vec![mirror.clone(); count];
        for (entry, result) in [
            (
                "DownloadOptions::fallback_sources",
                download.clone().fallback_sources(mirrors.clone()).map(drop),
            ),
            (
                "ProgramCache::fallback_sources",
                cache.clone().fallback_sources(mirrors.clone()).map(drop),
            ),
        ] {
            if count == 16 {
                result?;
            } else {
                limited(
                    result.unwrap_err(),
                    LimitResource::InputItems,
                    16,
                    entry,
                    "sources",
                );
            }
            executed += 1;
        }
    }
    assert_eq!(executed, 4);
    for value in [0, 1025] {
        invalid(
            InventoryLimit::new(value).unwrap_err(),
            InputIssue::OutOfRange,
            "InventoryLimit::new",
            Some("limit"),
        );
    }
    for value in [1, 1024] {
        assert_eq!(InventoryLimit::new(value)?.get(), value);
    }
    for (bytes, count, name) in [
        (Some(0), None, "max_total_bytes"),
        (None, Some(0), "max_generations"),
    ] {
        invalid(
            CacheQuota::new(bytes, count).unwrap_err(),
            InputIssue::OutOfRange,
            "CacheQuota::new",
            Some(name),
        );
    }
    assert!(!CacheQuota::default().enabled());
    assert!(CacheQuota::new(Some(1), Some(1))?.enabled());
    assert!(matches!(
        CacheAutoCleanup::default(),
        CacheAutoCleanup::Disabled
    ));
    assert!(matches!(
        StagingAutoCleanup::default(),
        StagingAutoCleanup::Disabled
    ));
    Ok(())
}

#[test]
fn byte_budgets_are_scoped_to_the_selected_event_consumer() -> TestResult {
    for (buffer, mib) in [
        (EventBuffer::Management, 16),
        (EventBuffer::LocalSync, 16),
        (EventBuffer::SharedRing, 32),
    ] {
        let max = mib * 1024 * 1024;
        for n in [65536, max] {
            assert_eq!(EventByteBudget::new(buffer, n)?.bytes_for(buffer)?, n);
        }
        invalid(
            EventByteBudget::new(buffer, 65535).err().unwrap(),
            InputIssue::OutOfRange,
            "EventByteBudget::new",
            Some("bytes"),
        );
        limited(
            EventByteBudget::new(buffer, max + 1).err().unwrap(),
            LimitResource::EventBytes,
            max,
            "EventByteBudget::new",
            "bytes",
        );
        if buffer != EventBuffer::Management {
            invalid(
                EventStreamPolicy::default()
                    .budget(EventByteBudget::default_for(buffer))
                    .err()
                    .unwrap(),
                InputIssue::Format,
                "EventStreamPolicy::budget",
                Some("budget"),
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn excessive_settings_and_invalid_local_patches_stop_at_the_handshake() -> TestResult {
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let patch = GuiListenerPatch::default();
    let changes: Vec<_> = (0..65)
        .map(|_| SettingsChange::GuiListener { patch: &patch })
        .collect();
    limited(
        client.preview_settings(&changes).await.err().unwrap(),
        LimitResource::InputItems,
        64,
        "Client::preview_settings",
        "changes",
    );
    invalid(
        client.preview_settings(&[]).await.err().unwrap(),
        InputIssue::Format,
        "Client::preview_settings",
        Some("changes"),
    );
    let id = LocalSyncJobId::parse("job")?;
    let error = client
        .local_sync()
        .update_job(&id, &LocalSyncJobPatch::default())
        .await
        .unwrap_err();
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.starts_with("GET ")));
    invalid(
        error,
        InputIssue::Format,
        "LocalSyncClient::update_job",
        Some("patch"),
    );
    Ok(())
}

#[test]
fn delivery_and_upgrade_receipts_round_trip_at_the_standard_frame_limit() -> TestResult {
    use verysync_sidecar::files::ResourceFileState;
    let recipient = DeviceId::parse(&ID.replace('A', "B"))?;
    let batch = DeliveryBatch::new(
        DeviceId::parse(ID)?,
        FolderId::parse("source")?,
        vec![DeliveryFile::new(
            &RelativeSubpath::parse("item")?,
            1,
            [0; 32],
        )?],
        [(recipient.clone(), FolderId::parse("target")?)],
    )?;
    let epoch = std::time::SystemTime::UNIX_EPOCH;
    let receipt = DeliveryReceipt::witnessed(
        &batch,
        recipient,
        0,
        epoch,
        epoch,
        ResourceFileState::Missing,
    )?;
    let encoded = receipt.encode()?;
    let mut bytes = encoded.clone();
    bytes.resize(8192, b' ');
    assert_eq!(DeliveryReceipt::decode(&batch, &bytes)?.encode()?, encoded);
    let mut upgrade = serde_json::to_vec(&serde_json::json!({
        "schema_version":1, "operation_id":vec![1u8;16],"device_id":ID,"action":"management_archive",
        "started_at_unix_millis":1000,"timeout_millis":10000,"elapsed_millis":0,
        "dispatch":{"stage":"preparing"},"outcome":"not_submitted","previous_program_sha256":vec![2;32],"target_program_sha256":vec![3;32]
    }))?;
    upgrade.resize(8192, b' ');
    let encoded = UpgradeReceipt::decode(&upgrade)?.encode()?;
    assert_eq!(UpgradeReceipt::decode(&encoded)?.operation_id(), [1; 16]);
    Ok(())
}

fn job_document(job: &LocalSyncJobId) -> serde_json::Value {
    serde_json::json!({
            "jobId":job.as_str(),"label":"old","group":"group",
            "sideA":{"fsType":"basic","uri":"/source","transfers":1},
            "sideB":{"fsType":"basic","uri":"/target","transfers":2},
            "mode":"mirror_a_to_b","enabled":true,"syncOnStartup":false,"deleteExtraneous":false,
            "scheduleMode":"off"
    })
}

#[tokio::test]
async fn registration_change_attributes_an_empty_patch_before_reading_the_job() -> TestResult {
    let expected = serde_json::from_value(job_document(&LocalSyncJobId::parse("private-job")?))?;
    let (finished, exited) = tokio::sync::oneshot::channel();
    let server =
        ScriptedServer::watch_for_extra_requests(vec![linux_version(), identity()], exited).await?;
    let client = Client::connect(server.options()?).await?;
    let change = LocalSyncRegistrationChange::Update {
        expected: &expected,
        patch: &LocalSyncJobPatch::default(),
    };
    let options = verysync_sidecar::OperationOptions::new(NonZeroTimeout::from_secs(5)?);
    let error = client
        .local_sync()
        .change_registration_and_verify(change, options)
        .await
        .unwrap_err();
    finished.send(()).map_err(|_| "traffic observer stopped")?;
    assert_eq!(server.finish().await?.len(), 2);
    invalid(
        error,
        InputIssue::Format,
        "LocalSyncClient::change_registration_and_verify",
        Some("change"),
    );
    Ok(())
}

#[tokio::test]
async fn invalid_merged_local_job_is_read_once_and_never_replaced() -> TestResult {
    let job = LocalSyncJobId::parse("private-job")?;
    let mut locations = Vec::new();
    for side in ["sideA", "sideB"] {
        let mut current = job_document(&job);
        current[side]["guest"] = true.into();
        let server = ScriptedServer::start(vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(current),
        ])
        .await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .local_sync()
            .update_job(&job, &LocalSyncJobPatch::default().label("new"))
            .await
            .unwrap_err();
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 4);
        assert!(requests.iter().all(|r| r.starts_with("GET ")));
        assert!(requests[3].contains("/rest/localsync/jobs/private-job "));
        assert!(matches!(error, Error::InvalidInput { .. }));
        locations.push((error.location().entry(), error.location().parameter()));
    }
    assert_eq!(locations, [("LocalSyncClient::update_job", None); 2]);
    Ok(())
}

#[tokio::test]
async fn peer_encryption_requires_one_association_and_redacts_nested_passwords() -> TestResult {
    use serde_json::json;
    let folder = FolderId::parse("matrix")?;
    let peer = DeviceId::parse(&ID.replace('A', "B"))?;
    let secret = "synthetic-nested-password";
    let password = FolderPeerEncryption::Set(EncryptionPassword::parse(secret)?);
    for count in [0, 2, 1] {
        let mut device = mock_server::complete_configuration_fixture()["devices"][0].clone();
        device["deviceID"] = peer.as_str().into();
        let peers = vec![json!({"deviceID":peer.as_str()}); count];
        let mut replies = vec![
            linux_version(),
            identity(),
            identity(),
            Reply::json(json!({"devices":[device]})),
            Reply::json(
                json!({"folders":[{"id":"matrix","path":"/matrix","label":"","paused":false,"devices":peers}]}),
            ),
        ];
        if count == 1 {
            let mut denied = Reply::status(403);
            denied.body = secret.as_bytes().to_vec();
            replies.push(denied);
        }
        let server = ScriptedServer::start(replies).await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .folders()
            .set_peer_encryption_password(&folder, &peer, &password)
            .await
            .unwrap_err();
        let requests = server.finish().await?;
        assert_eq!(requests.len(), 5 + usize::from(count == 1));
        assert!(requests[..5].iter().all(|r| r.starts_with("GET ")));
        assert_eq!(
            error.location().entry(),
            "FoldersClient::set_peer_encryption_password"
        );
        match count {
            0 => assert!(matches!(error, Error::FolderPeerNotAssociated { .. })),
            2 => assert!(matches!(
                error,
                Error::InvalidResponse {
                    issue: ResponseIssue::Decode,
                    ..
                }
            )),
            _ => {
                assert!(requests[5].starts_with("PATCH "));
                let body: serde_json::Value =
                    serde_json::from_str(requests[5].split_once("\r\n\r\n").unwrap().1)?;
                assert_eq!(body["devices"][0]["encryptionPassword"], secret);
                assert_eq!(error.http_status(), Some(403));
                let diagnostic = error.response().unwrap();
                assert_eq!(diagnostic.body_bytes(), secret.as_bytes());
                assert!(
                    !format!("{} {error} {error:?}", diagnostic.safe_text_preview())
                        .contains(secret)
                );
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn control_receipt_round_trips_without_dispatching_a_write() -> TestResult {
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let address = url::Url::parse(&server.base)?;
    let patch = GuiListenerPatch::default().address(GuiListenAddress::tcp(&format!(
        "127.0.0.1:{}",
        address.port().unwrap()
    ))?);
    let prepared = client.admin().prepare_gui_listener_change(&patch)?;
    let encoded = prepared.receipt().encode()?;
    let mut bytes = encoded.clone();
    bytes.resize(8192, b' ');
    assert_eq!(ControlOperationReceipt::decode(&bytes)?.encode()?, encoded);
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[test]
fn destination_credentials_and_authorities_share_exact_bounds() -> TestResult {
    use verysync_sidecar::{releases::DownloadSourceUrl, ApiKey, ManagementProxy};
    for authority in [
        "https://user:secret@synthetic.invalid",
        "https://synthetic.invalid:0",
    ] {
        let issue = if authority.ends_with(":0") {
            InputIssue::OutOfRange
        } else {
            InputIssue::Format
        };
        invalid(
            ManagementEndpoint::http(authority).unwrap_err(),
            issue,
            "ManagementEndpoint::http",
            Some("value"),
        );
        invalid(
            DownloadSourceUrl::parse(authority).unwrap_err(),
            issue,
            "DownloadSourceUrl::parse",
            Some("value"),
        );
        invalid(
            authority.parse::<DownloadSourceUrl>().unwrap_err(),
            issue,
            "DownloadSourceUrl::from_str",
            Some("value"),
        );
    }
    let long = format!("https://synthetic.invalid/{}", "x".repeat(4096));
    limited(
        ManagementEndpoint::http(&long).unwrap_err(),
        LimitResource::UrlBytes,
        4096,
        "ManagementEndpoint::http",
        "value",
    );
    limited(
        DownloadSourceUrl::parse(&long).unwrap_err(),
        LimitResource::UrlBytes,
        4096,
        "DownloadSourceUrl::parse",
        "value",
    );
    let text = "a".repeat(4097);
    ApiKey::new(&text[..4096])?;
    limited(
        ApiKey::new(&text).unwrap_err(),
        LimitResource::CredentialBytes,
        4096,
        "ApiKey::new",
        "value",
    );
    limited(
        OfficialAccountCredentials::new("user", &text).unwrap_err(),
        LimitResource::CredentialBytes,
        4096,
        "OfficialAccountCredentials::new",
        "password",
    );
    limited(
        EncryptionPassword::parse(&text).unwrap_err(),
        LimitResource::CredentialBytes,
        1024,
        "EncryptionPassword::parse",
        "value",
    );
    let proxy = ManagementProxy::new("http://synthetic.invalid")?;
    proxy.clone().basic_auth(&text[..4096], &text[..4096])?;
    for (username, password, parameter) in [
        (text.as_str(), "password", "username"),
        ("user", text.as_str(), "password"),
    ] {
        limited(
            proxy.clone().basic_auth(username, password).unwrap_err(),
            LimitResource::CredentialBytes,
            4096,
            "ManagementProxy::basic_auth",
            parameter,
        );
    }
    Ok(())
}

#[test]
fn runtime_and_native_configuration_limits_are_checked_without_io() -> TestResult {
    use verysync_sidecar::{ByteLimit, LocalAbsolutePath, ResponseLimit};
    let path = LocalAbsolutePath::parse(if cfg!(windows) {
        r"C:\private\state"
    } else {
        "/private/state"
    })?;
    let backup = StateBackupOptions::new(path)?;
    for entries in [0, 100001] {
        invalid(
            backup.clone().max_entries(entries).unwrap_err(),
            InputIssue::OutOfRange,
            "StateBackupOptions::max_entries",
            Some("entries"),
        );
    }
    for seconds in [0, 86401] {
        invalid(
            NonZeroTimeout::from_secs(seconds).unwrap_err(),
            InputIssue::OutOfRange,
            "NonZeroTimeout::from_secs",
            Some("seconds"),
        );
    }
    invalid(
        ByteLimit::new(0).unwrap_err(),
        InputIssue::OutOfRange,
        "ByteLimit::new",
        Some("bytes"),
    );
    invalid(
        ResponseLimit::new(0).unwrap_err(),
        InputIssue::OutOfRange,
        "ResponseLimit::new",
        Some("bytes"),
    );
    limited(
        ResponseLimit::new(32 * 1024 * 1024 + 1).unwrap_err(),
        LimitResource::ResponseBodyBytes,
        32 * 1024 * 1024,
        "ResponseLimit::new",
        "bytes",
    );
    Ok(())
}

#[cfg(feature = "tls")]
#[test]
fn root_certificate_count_cannot_be_reset_by_switching_input_format() -> TestResult {
    let mut roots = ManagementTransport::default();
    for _ in 0..64 {
        roots = roots.trusted_certificate_der(&[1])?;
    }
    limited(
        roots.trusted_certificates_pem(b"another").unwrap_err(),
        LimitResource::InputItems,
        64,
        "ManagementTransport::trusted_certificates_pem",
        "bytes",
    );
    Ok(())
}

#[tokio::test]
async fn local_storage_arguments_retain_the_callers_entry_and_parameter() -> TestResult {
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let local = client.local_sync();
    let target = |style, path| {
        StorageTarget::new(
            StorageBackend::Basic(TargetPath::remote(style, path)?),
            1,
            NativeTimeoutOverride::NativeDefault,
        )
    };
    let unix = target(PathStyle::Unix, "/data")?;
    let windows = target(PathStyle::Windows, r"C:\data")?;
    let options = CreateLocalSyncJob::new(
        "job",
        windows.clone(),
        unix.clone(),
        LocalSyncMode::MirrorAToB {
            delete_extraneous: false,
        },
    )?;
    let cases = [
        (
            "LocalSyncClient::create_job",
            "options",
            local.create_job(&options).await.unwrap_err(),
        ),
        (
            "LocalSyncClient::browse_storage_endpoint",
            "endpoint",
            local
                .browse_storage_endpoint(&windows, &FolderScope::Root)
                .await
                .unwrap_err(),
        ),
        (
            "LocalSyncClient::create_storage_directory",
            "target",
            local
                .create_storage_directory(
                    &windows,
                    &FolderScope::Root,
                    &verysync_sidecar::files::PathSegment::parse("name")?,
                )
                .await
                .unwrap_err(),
        ),
    ];
    assert_eq!(server.finish().await?.len(), 2);
    let mut mismatches = Vec::new();
    for (entry, parameter, error) in cases {
        assert!(
            matches!(
                error,
                Error::InvalidInput {
                    issue: InputIssue::Format,
                    ..
                }
            ),
            "{entry} {parameter}"
        );
        let actual = (error.location().entry(), error.location().parameter());
        if actual != (entry, Some(parameter)) {
            mismatches.push((entry, parameter, actual));
        }
    }
    assert!(
        mismatches.is_empty(),
        "expected entry and parameter, observed location: {mismatches:#?}"
    );
    Ok(())
}

#[test]
fn invalid_proxy_authority_is_attributed_to_the_proxy_address() {
    let error = verysync_sidecar::ManagementProxy::new("http://user:private@synthetic.invalid")
        .unwrap_err();
    invalid(
        error,
        InputIssue::Format,
        "ManagementProxy::new",
        Some("address"),
    );
}

#[tokio::test]
async fn remote_zero_port_is_rejected_before_device_reads_or_writes() -> TestResult {
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let peer = DeviceId::parse(&ID.replace('A', "B"))?;
    let patch = DevicePatch::default().addresses(vec!["tcp://127.0.0.1:0".into()]);
    let error = client
        .devices()
        .update(&peer, &patch)
        .await
        .expect_err("invalid remote port");
    assert_eq!(server.finish().await?.len(), 2);
    invalid(
        error,
        InputIssue::Format,
        "DevicesClient::update",
        Some("patch"),
    );
    Ok(())
}

#[tokio::test]
async fn direct_patch_submissions_reject_before_identity_or_configuration_reads() -> TestResult {
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let folder = FolderId::parse("private-folder")?;
    let peer = DeviceId::parse(&ID.replace('A', "B"))?;
    let errors = [
        (
            "FoldersClient::update",
            InputIssue::Missing,
            client
                .folders()
                .update(&folder, &FolderPatch::default())
                .await
                .err()
                .unwrap(),
        ),
        (
            "FoldersClient::update_advanced_configuration",
            InputIssue::Missing,
            client
                .folders()
                .update_advanced_configuration(&folder, &FolderAdvancedPatch::default())
                .await
                .err()
                .unwrap(),
        ),
        (
            "SyncClient::update_scan_configuration",
            InputIssue::Missing,
            client
                .sync()
                .update_scan_configuration(&folder, &FolderScanPatch::default())
                .await
                .err()
                .unwrap(),
        ),
        (
            "DevicesClient::update",
            InputIssue::Format,
            client
                .devices()
                .update(&peer, &DevicePatch::default())
                .await
                .err()
                .unwrap(),
        ),
    ];
    assert_eq!(server.finish().await?.len(), 2);
    for (entry, issue, error) in errors {
        invalid(error, issue, entry, Some("patch"));
    }
    Ok(())
}

#[tokio::test]
async fn pre_cancelled_operation_with_maximum_timeout_never_dispatches() -> TestResult {
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?)
        .await?
        .with_transient_read_retries();
    let (_sender, signal) = tokio::sync::watch::channel(true);
    let options = verysync_sidecar::OperationOptions::new(NonZeroTimeout::from_secs(86400)?)
        .without_read_retry()
        .cancel_wait_on(signal);
    let report = client.upgrades().query_provider(options).await?;
    assert!(report.first_failed_attempt.is_none());
    assert!(report.final_attempt.result.unwrap_err().is_cancelled());
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.starts_with("GET ")));
    Ok(())
}

#[tokio::test]
async fn folder_mutations_reject_legacy_and_oversized_ids_before_traffic() -> TestResult {
    let (finished, exited) = tokio::sync::oneshot::channel();
    let server =
        ScriptedServer::watch_for_extra_requests(vec![linux_version(), identity()], exited).await?;
    let client = Client::connect(server.options()?).await?;
    let path = TargetPath::remote(PathStyle::Unix, "one")?;
    let options = || {
        Ok::<_, Error>(verysync_sidecar::OperationOptions::new(
            NonZeroTimeout::from_secs(5)?,
        ))
    };
    for raw in [".", "..", &"x".repeat(257), &"\u{e9}".repeat(129)] {
        let id: FolderId = raw.parse()?;
        assert_eq!(
            serde_json::from_value::<FolderId>(serde_json::json!(raw))?,
            id
        );
        for (entry, parameter, error) in [
            (
                "FoldersClient::request_scan",
                "folder",
                client.folders().request_scan(&id).await.unwrap_err(),
            ),
            (
                "SyncClient::request_scan_subpaths",
                "folder",
                client
                    .sync()
                    .request_scan_subpaths(&id, std::slice::from_ref(&path))
                    .await
                    .unwrap_err(),
            ),
            (
                "SyncClient::update_scan_configuration",
                "folder",
                client
                    .sync()
                    .update_scan_configuration(&id, &FolderScanPatch::default().watcher(true))
                    .await
                    .unwrap_err(),
            ),
            (
                "SyncClient::scan_and_observe",
                "scope",
                client
                    .sync()
                    .scan_and_observe(ScanScope::Folder(id.clone()), options()?)
                    .await
                    .unwrap_err(),
            ),
            (
                "SyncClient::scan_and_observe",
                "scope",
                client
                    .sync()
                    .scan_and_observe(
                        ScanScope::Subpaths {
                            folder: id.clone(),
                            paths: vec![path.clone()],
                        },
                        options()?,
                    )
                    .await
                    .unwrap_err(),
            ),
            (
                "AdminClient::request_native_folder_open",
                "folder",
                client
                    .admin()
                    .request_native_folder_open(&id, NativeFolderOpenLocation::Folder)
                    .await
                    .unwrap_err(),
            ),
            (
                "AdminClient::request_folder_temporary_cleanup",
                "folder",
                client
                    .admin()
                    .request_folder_temporary_cleanup(&id)
                    .await
                    .unwrap_err(),
            ),
        ] {
            if raw.len() > 256 {
                limited(error, LimitResource::IdentifierBytes, 256, entry, parameter);
            } else {
                invalid(error, InputIssue::Format, entry, Some(parameter));
            }
        }
    }
    let id = FolderId::parse("valid")?;
    let paths = vec![path; 257];
    limited(
        client
            .sync()
            .request_scan_subpaths(&id, &paths)
            .await
            .unwrap_err(),
        LimitResource::InputItems,
        256,
        "SyncClient::request_scan_subpaths",
        "subpaths",
    );
    limited(
        client
            .sync()
            .scan_and_observe(ScanScope::Subpaths { folder: id, paths }, options()?)
            .await
            .unwrap_err(),
        LimitResource::InputItems,
        256,
        "SyncClient::scan_and_observe",
        "scope",
    );
    invalid(
        "a\nb".parse::<FolderId>().unwrap_err(),
        InputIssue::Forbidden,
        "FolderId::parse",
        Some("value"),
    );
    finished.send(()).map_err(|_| "traffic observer stopped")?;
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[test]
fn typed_patch_fields_keep_their_domain_limits_and_encoded_total() -> TestResult {
    let timeout = NativeTimeoutOverride::NativeDefault;
    let patch = LocalSyncJobPatch::default;
    for bytes in [1025, 4096] {
        let uri = format!("ftp://host/{}", "a".repeat(bytes - 11));
        let ftp = StorageRemoteUri::parse(StorageProtocol::Ftp, &uri)?;
        let target = StorageTarget::new(StorageBackend::Ftp(ftp), 1, timeout)?
            .credentials(&"u".repeat(bytes), &"p".repeat(bytes))?;
        patch()
            .target_a(target)
            .group("g".repeat(bytes))
            .validate()?;
        let url = format!("https://host/{}", "a".repeat(bytes - 13));
        CrashReportingPatch::default()
            .url(HttpUrl::parse(&url)?)
            .validate()?;
        let relay = format!("relay://host:42/{}", "a".repeat(bytes - 16));
        TransportPatch::default()
            .relay_addresses(vec![RelayUrl::parse(&relay)?])
            .validate()?;
        GuiCredentials::new("user", "p".repeat(bytes))?;
    }
    assert!(matches!(
        GuiCredentials::new("user", "p".repeat(4097)),
        Err(Error::LimitExceeded { limit: 4096, .. })
    ));
    let entries = vec![ExtendedAttributeRule::new("user.*", true)?; 512];
    let filter = ExtendedAttributeFilter::new(entries, 0, 0)?;
    let mut unknown = serde_json::to_value(&filter)?;
    unknown["future"] = true.into();
    assert!(matches!(
        FolderAdvancedPatch::default()
            .extended_attribute_filter(serde_json::from_value(unknown)?)
            .validate(),
        Err(Error::InvalidInput { .. })
    ));
    let long = ExtendedAttributeFilter::new(
        vec![ExtendedAttributeRule::new("x".repeat(4096), true)?],
        0,
        0,
    )?;
    FolderAdvancedPatch::default()
        .extended_attribute_filter(long)
        .validate()?;
    FolderAdvancedPatch::default()
        .extended_attribute_filter(filter)
        .validate()?;
    assert!(HttpUrl::parse(&format!("https://host/{}", "a".repeat(4097 - 13))).is_err());
    assert!(StorageRemoteUri::parse(
        StorageProtocol::Ftp,
        &format!("ftp://host/{}", "a".repeat(4097 - 11))
    )
    .is_err());
    for bytes in [1025, 32768] {
        let path = TargetPath::remote(PathStyle::Unix, format!("/{}", "a".repeat(bytes - 1)))?;
        GuiListenerPatch::default()
            .address(GuiListenAddress::unix_socket(path.clone())?)
            .validate()?;
        patch()
            .target_b(StorageTarget::new(StorageBackend::Basic(path), 1, timeout)?)
            .validate()?;
    }
    assert!(TargetPath::remote(PathStyle::Unix, format!("/{}", "a".repeat(32768))).is_err());
    let sftp = |bytes| {
        StorageTarget::new(
            StorageBackend::Sftp {
                uri: StorageRemoteUri::parse(StorageProtocol::Sftp, "sftp://host/data")?,
                key: Some(SftpPrivateKey::InlinePem("x".repeat(bytes))),
                channels: None,
                compression: None,
                insecure_tls: None,
            },
            1,
            timeout,
        )
    };
    patch()
        .target_a(sftp(65536)?)
        .target_b(sftp(65536)?)
        .validate()?;
    assert!(matches!(
        sftp(65537),
        Err(Error::LimitExceeded { limit: 65536, .. })
    ));
    patch().ignore_lines(vec!["x".into(); 1024]).validate()?;
    patch().ignore_lines(vec!["x".repeat(4096)]).validate()?;
    patch()
        .ignore_lines(vec!["x".repeat(4095); 16])
        .validate()?;
    for (lines, expected, bound) in [
        (vec![String::new(); 1025], LimitResource::InputItems, 1024),
        (vec!["x".repeat(4097)], LimitResource::InputBytes, 4096),
        (vec!["x".repeat(4096); 16], LimitResource::InputBytes, 65536),
    ] {
        assert!(
            matches!(patch().ignore_lines(lines).validate(),Err(Error::LimitExceeded{resource,limit,..}) if resource==expected && limit==bound)
        );
    }
    let calendar = |count| {
        LocalSyncCalendarRule::new(
            vec![1],
            (0..count)
                .map(|n| format!("{:02}:{:02}", n / 60, n % 60))
                .collect(),
        )
    };
    for count in [65, 1440] {
        patch()
            .schedule(LocalSyncSchedule::calendar(
                vec![calendar(count)?],
                ScheduleTimezone::target_local(),
            )?)
            .validate()?;
    }
    invalid(
        calendar(1441).unwrap_err(),
        InputIssue::Format,
        "LocalSyncCalendarRule::new",
        Some("times"),
    );
    assert!(matches!(
        patch()
            .schedule(LocalSyncSchedule::calendar(
                vec![calendar(1440)?; 32],
                ScheduleTimezone::target_local()
            )?)
            .validate(),
        Err(Error::LimitExceeded { limit: 262144, .. })
    ));
    assert!(matches!(
        patch().group("x".repeat(4097)).validate(),
        Err(Error::LimitExceeded { limit: 4096, .. })
    ));
    Ok(())
}

#[test]
fn folder_defaults_and_ldap_preserve_explicit_native_clears() -> TestResult {
    let defaults = FolderDefaultsPatch::default().clear_label();
    defaults.validate()?;
    assert_eq!(serde_json::to_value(defaults)?["label"], "");
    assert!(matches!(
        FolderDefaultsPatch::default().label("a\0b").validate(),
        Err(Error::InvalidInput { .. })
    ));
    let advanced = FolderAdvancedPatch::default()
        .max_conflicts(ConflictCopyLimit::Copies(std::num::NonZeroU32::MAX));
    assert!(matches!(
        advanced.validate(),
        Err(Error::InvalidInput {
            issue: InputIssue::OutOfRange,
            ..
        })
    ));
    assert!(matches!(
        FolderDefaultsPatch::default()
            .advanced_configuration(advanced)
            .validate(),
        Err(Error::InvalidInput {
            issue: InputIssue::OutOfRange,
            ..
        })
    ));
    let ldap = LdapPatch::default()
        .clear_address()
        .clear_bind_dn()
        .clear_search_base_dn()
        .clear_search_filter();
    ldap.validate()?;
    assert_eq!(
        serde_json::to_value(ldap)?,
        serde_json::json!({"address":"","bindDN":"","searchBaseDN":"","searchFilter":""})
    );
    Ok(())
}

#[tokio::test]
async fn empty_groups_stop_before_reads_and_explicit_clears_remove_mirror_policy() -> TestResult {
    let job = LocalSyncJobId::parse("job")?;
    let target = StorageTarget::new(
        StorageBackend::Basic(TargetPath::remote(PathStyle::Unix, "/source")?),
        1,
        NativeTimeoutOverride::NativeDefault,
    )?;
    let create = || {
        CreateLocalSyncJob::new(
            "label",
            target.clone(),
            target.clone(),
            LocalSyncMode::MirrorAToB {
                delete_extraneous: false,
            },
        )
    };
    invalid(
        create()?.group("").unwrap_err(),
        InputIssue::Format,
        "CreateLocalSyncJob::group",
        Some("group"),
    );
    limited(
        create()?.group("x".repeat(4097)).unwrap_err(),
        LimitResource::InputBytes,
        4096,
        "CreateLocalSyncJob::group",
        "group",
    );
    limited(
        create()?
            .ignore_lines(vec![String::new(); 1025])
            .unwrap_err(),
        LimitResource::InputItems,
        1024,
        "CreateLocalSyncJob::ignore_lines",
        "lines",
    );
    invalid(
        create()?.parallel_file_operations(0).unwrap_err(),
        InputIssue::Format,
        "CreateLocalSyncJob::parallel_file_operations",
        Some("operations"),
    );
    let (finished, exited) = tokio::sync::oneshot::channel();
    let server =
        ScriptedServer::watch_for_extra_requests(vec![linux_version(), identity()], exited).await?;
    let client = Client::connect(server.options()?).await?;
    invalid(
        client
            .local_sync()
            .update_job(&job, &LocalSyncJobPatch::default().group(""))
            .await
            .unwrap_err(),
        InputIssue::Format,
        "LocalSyncClient::update_job",
        Some("patch"),
    );
    finished.send(()).map_err(|_| "traffic observer stopped")?;
    assert_eq!(server.finish().await?.len(), 2);
    for (mode, wire) in [
        (
            LocalSyncMode::MirrorAToB {
                delete_extraneous: false,
            },
            "mirror_a_to_b",
        ),
        (
            LocalSyncMode::MirrorBToA {
                delete_extraneous: false,
            },
            "mirror_b_to_a",
        ),
    ] {
        for (previous, policy, matches) in [
            ("manual", None, true),
            ("newer", Some(serde_json::json!("")), true),
            ("larger", Some(serde_json::json!("")), true),
            ("manual", Some(serde_json::json!(null)), false),
            ("manual", Some(serde_json::json!(false)), false),
            ("manual", Some(serde_json::json!("manual")), false),
        ] {
            let mut original = job_document(&job);
            original["mode"] = "bisync".into();
            original["conflictPolicy"] = previous.into();
            let mut updated = job_document(&job);
            updated["mode"] = wire.into();
            updated
                .as_object_mut()
                .ok_or("job document")?
                .remove("group");
            let mut observed = updated.clone();
            if let Some(policy) = policy {
                observed["conflictPolicy"] = policy;
            }
            let server = ScriptedServer::start(vec![
                linux_version(),
                identity(),
                identity(),
                Reply::json(original),
                identity(),
                Reply::json(updated.clone()),
                identity(),
                Reply::json(observed),
            ])
            .await?;
            let client = Client::connect(server.options()?).await?;
            let patch = LocalSyncJobPatch::default().clear_group().mode(mode);
            let result = client.local_sync().update_job(&job, &patch).await?;
            assert_eq!(result.requested_fields_match, matches);
            let requests = server.finish().await?;
            let writes: Vec<_> = requests
                .iter()
                .filter(|request| request.starts_with("PUT "))
                .collect();
            assert_eq!(writes.len(), 1);
            let body: serde_json::Value =
                serde_json::from_str(writes[0].split_once("\r\n\r\n").ok_or("missing body")?.1)?;
            assert_eq!(body, updated);
        }
    }
    Ok(())
}

#[tokio::test]
async fn windows_basic_directory_inputs_fail_before_listing_or_writing() -> TestResult {
    use verysync_sidecar::files::{DirectoryTarget, PathSegment};
    let windows =
        Reply::json(serde_json::json!({"version":"v2.33.2","os":"windows","arch":"amd64"}));
    let (finished, exited) = tokio::sync::oneshot::channel();
    let server =
        ScriptedServer::watch_for_extra_requests(vec![windows, identity()], exited).await?;
    let client = Client::connect(server.options()?).await?;
    let target = StorageTarget::new(
        StorageBackend::Basic(TargetPath::remote(PathStyle::Windows, r"C:\data")?),
        1,
        NativeTimeoutOverride::NativeDefault,
    )?;
    for (scope, leaf, parameter) in [
        (FolderScope::Root, r"records\2026", "name"),
        (FolderScope::Root, "records:stream", "name"),
        (
            FolderScope::Subpath(RelativeSubpath::parse(r"records\2026")?),
            "reports",
            "parent",
        ),
        (
            FolderScope::Subpath(RelativeSubpath::parse(r"records\..\other")?),
            "reports",
            "parent",
        ),
        (
            FolderScope::Subpath(RelativeSubpath::parse("records/dir:stream")?),
            "reports",
            "parent",
        ),
    ] {
        let name = PathSegment::parse(leaf)?;
        if matches!(scope, FolderScope::Subpath(_)) {
            invalid(
                client
                    .local_sync()
                    .browse_storage_endpoint(&target, &scope)
                    .await
                    .unwrap_err(),
                InputIssue::Format,
                "LocalSyncClient::browse_storage_endpoint",
                Some("path"),
            );
        }
        invalid(
            client
                .local_sync()
                .create_storage_directory(&target, &scope, &name)
                .await
                .unwrap_err(),
            InputIssue::Format,
            "LocalSyncClient::create_storage_directory",
            Some(parameter),
        );
        let selected = DirectoryTarget::local_sync(&target, &scope, &name);
        let options = verysync_sidecar::OperationOptions::new(NonZeroTimeout::from_secs(5)?);
        invalid(
            client
                .files()
                .create_directory_and_verify(selected, options)
                .await
                .unwrap_err(),
            InputIssue::Format,
            "FilesClient::create_directory_and_verify",
            Some("target"),
        );
    }
    finished.send(()).map_err(|_| "traffic observer stopped")?;
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}
