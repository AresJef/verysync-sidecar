//! Consumer-side classification and evidence, including non-constructible diagnostic payloads.
use super::*;
use std::{error::Error as _, io};
use verysync_sidecar::{
    folders::IgnoreSnapshot,
    managed::{CheckpointIssue, DownloadStagingId, ManagedStateLock},
    operation::*,
    releases::{BuildVariant, ProgramArchitecture, ProgramOs},
    DeviceId, ErrorCategory, FolderId, ProgramTarget,
};

fn context() -> ErrorContext {
    let Error::InvalidInput { context, .. } = DeviceId::parse("").unwrap_err() else {
        panic!("expected invalid ID")
    };
    context
}

async fn connection_error(reply: Reply) -> TestResult<Error> {
    let server = ScriptedServer::start(vec![reply]).await?;
    let error = Client::connect(server.options()?).await.unwrap_err();
    assert_eq!(server.finish().await?.len(), 1);
    Ok(error)
}

async fn refusal() -> TestResult<ResponseDiagnostic> {
    let mut reply = Reply::status(403);
    reply.body = KEY.as_bytes().to_vec();
    let Error::AccessDenied { response, .. } = connection_error(reply).await? else {
        panic!("expected refusal")
    };
    Ok(response)
}

async fn decode_source() -> TestResult<OpaqueError> {
    let Error::InvalidResponse {
        source: Some(source),
        ..
    } = connection_error(Reply::json(serde_json::json!([]))).await?
    else {
        panic!("missing decode cause")
    };
    assert!(source.source().is_none());
    Ok(source)
}

fn local_timeout() -> Error {
    Error::Timeout {
        operation: KEY,
        source: None,
        context: context(),
    }
}

#[derive(Debug)]
pub(super) struct SaveFailure;
impl std::fmt::Display for SaveFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(KEY)
    }
}
impl std::error::Error for SaveFailure {}

fn check_contract(error: Error, category: ErrorCategory) {
    use OperationDiagnosticCause as Cause;
    assert_eq!(error.category(), category);
    assert_eq!(error.stage(), ErrorStage::Validate);
    assert_eq!(error.location().entry(), "DeviceId::parse");
    assert_eq!(error.location().parameter(), Some("value"));
    assert!(!error.is_transient_read_error());
    assert_eq!(
        error.is_access_refused(),
        matches!(
            error,
            Error::Authentication { .. }
                | Error::AccessDenied { .. }
                | Error::LicenseRequired { .. }
        )
    );
    assert_eq!(
        error.is_timeout(),
        matches!(
            error,
            Error::Timeout { .. } | Error::MutationOutcomeUnknown { .. }
        )
    );
    assert_eq!(
        error.is_cancelled(),
        matches!(error, Error::Cancelled { .. })
    );
    assert_eq!(
        error.is_callback_panic(),
        matches!(error, Error::CallbackPanicked { .. })
    );
    assert_eq!(
        error.is_outcome_unknown(),
        matches!(error, Error::MutationOutcomeUnknown { .. })
    );
    let status = match error {
        Error::Authentication { .. } => Some(401),
        Error::Http { .. }
        | Error::Api { .. }
        | Error::AccessDenied { .. }
        | Error::ShareKeyRejected { .. }
        | Error::LicenseRequired { .. }
        | Error::OfficialAccountRejected { .. }
        | Error::UpgradeReleaseUnavailable { .. } => Some(403),
        _ => None,
    };
    assert_eq!(error.http_status(), status);
    let dispatch = match &error {
        Error::MutationOutcomeUnknown { source, .. } => {
            assert!(std::ptr::eq(error.operation_cause(), source.as_ref()));
            Some(OperationDispatch::PossiblyDispatched)
        }
        _ => {
            assert!(std::ptr::eq(error.operation_cause(), &error));
            status.map(|_| OperationDispatch::Dispatched)
        }
    };
    assert_eq!(error.dispatch(), dispatch);
    assert_eq!(
        error.reply(),
        status.map(|code| OperationReply::HttpComplete { status: Some(code) })
    );
    assert_eq!(
        error.response().map(ResponseDiagnostic::body_bytes),
        status.filter(|s| *s == 403).map(|_| KEY.as_bytes())
    );
    assert!(error.process_diagnostic().is_none());
    assert!(error.secondary_error().is_none());
    let os = matches!(
        error,
        Error::LocalIo { .. } | Error::DownloadCheckpointRejected { .. }
    );
    assert_eq!(
        error.io_error().and_then(io::Error::raw_os_error),
        os.then_some(2)
    );
    if os {
        assert_eq!(
            error
                .source()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(2)
        );
    } else if matches!(error, Error::CallbackFailed { .. }) {
        assert!(error.source().unwrap().is::<SaveFailure>());
    } else if matches!(
        error,
        Error::EncodingFailed { .. } | Error::Transport { .. }
    ) {
        let source = error.source().unwrap();
        assert!(source.is::<OpaqueError>() && source.source().is_none());
    } else if matches!(
        error,
        Error::MutationOutcomeUnknown { .. } | Error::TlsCertificateRejected { .. }
    ) {
        assert!(error.source().unwrap().is::<Error>());
    } else {
        assert!(error.source().is_none());
    }
    let expected = match error {
        Error::Timeout { .. } | Error::MutationOutcomeUnknown { .. } => Cause::Timeout,
        Error::Cancelled { .. } => Cause::WaitCancelled,
        Error::LicenseRequired { .. } => Cause::License { code: 7 },
        Error::LocalIo { .. } => Cause::LocalIo,
        Error::IdentityMismatch { .. } => Cause::IdentityMismatch,
        Error::Transport { .. } => Cause::Transport,
        Error::LimitExceeded { .. } => Cause::ResponseLimit,
        _ => status.map_or(Cause::Other, |status| Cause::Http { status }),
    };
    assert_eq!(error.diagnostic_cause(), expected);
    assert!(!format!("{error} {error:#?}").contains(KEY));
}

#[tokio::test]
async fn every_public_variant_preserves_context_and_exposes_only_its_own_evidence() -> TestResult {
    let device = DeviceId::parse(ID)?;
    let folder = FolderId::parse(KEY)?;
    let Error::IncompatibleVersion { actual, .. } = connection_error(version("v99.0.0")).await?
    else {
        panic!("expected incompatible version")
    };
    let mut seen = std::collections::HashSet::new();
    macro_rules! cases {
        ($category:ident, $($variant:ident { $($field:ident : $value:expr),* $(,)? }),+ $(,)?) => { $(
            let error=Error::$variant{context:context(),$($field:$value,)*};
            assert!(seen.insert(std::mem::discriminant(&error)));
            check_contract(error,ErrorCategory::$category);
        )+ };
    }
    cases!(
        Input,
        InvalidInput {
            reason: KEY,
            issue: InputIssue::Format
        }
    );
    cases!(
        Limit,
        LimitExceeded {
            resource: LimitResource::ResponseHeaderCount,
            limit: 128
        }
    );
    cases!(
        Security,
        SafetyRejected {
            rule: SafetyRule::UnsafePath
        },
        TlsCertificateRejected {
            source: Box::new(local_timeout())
        },
        UnmanagedState {},
        LocalDeviceProtected {}
    );
    cases!(
        Precondition,
        PreconditionFailed {
            reason: KEY,
            condition: Precondition::BindingMismatch
        },
        ScanNotIdle {},
        FolderPaused { id: folder.clone() },
        FolderPeerNotAssociated {},
        FolderNotIgnored {},
        DeviceNotIgnored {},
        ConfiguredDeviceCannotBeIgnored { id: device.clone() },
        DownloadCheckpointRejected {
            issue: CheckpointIssue::Missing,
            source: Some(io::Error::from_raw_os_error(2))
        }
    );
    cases!(
        LocalSystem,
        RuntimeUnavailable {
            kind: RuntimeUnavailableKind::Entropy,
            source: None
        },
        TaskFailed { source: None },
        LocalIo {
            operation: KEY,
            source: io::Error::from_raw_os_error(2)
        },
        EncodingFailed {
            source: decode_source().await?
        },
        InternalInvariant {},
        InvalidArtifact {
            reason: KEY,
            kind: ArtifactKind::Cache,
            source: None
        },
        ManagedProcessExited {
            operation: KEY,
            code: Some(1),
            diagnostic: None
        },
        ManagedFailure { reason: KEY }
    );
    cases!(
        Callback,
        CallbackFailed {
            kind: CallbackKind::ControlCheckpoint,
            source: CallbackError::new(SaveFailure)
        },
        CallbackPanicked {
            kind: CallbackKind::LocalSyncReceipt
        }
    );
    cases!(
        Compatibility,
        UnsupportedTransport {
            kind: UnsupportedTransportKind::TlsFeatureDisabled
        },
        IncompatibleVersion { actual: actual },
        UnlistedProgramVersion {},
        UnsupportedProgramTarget {
            target: ProgramTarget::new(
                ProgramOs::Linux,
                ProgramArchitecture::Amd64,
                BuildVariant::Standard
            )
        }
    );
    cases!(
        Transport,
        Transport {
            operation: KEY,
            source: decode_source().await?
        },
        Http {
            response: refusal().await?
        },
        Api {
            operation: KEY,
            response: refusal().await?
        },
        InvalidResponse {
            operation: KEY,
            response: None,
            issue: ResponseIssue::Decode,
            source: None
        },
        ObservationLost {
            issue: ObservationIssue::Connection
        },
        IgnorePatternsRejected {
            snapshot: Box::new(IgnoreSnapshot {
                patterns: None,
                expanded_patterns: vec![],
                parse_error: Some(KEY.into()),
                extra: Default::default()
            })
        },
        OfficialAccountRejected {
            code: 1,
            response: refusal().await?
        }
    );
    cases!(
        Timeout,
        Timeout {
            operation: KEY,
            source: None
        }
    );
    cases!(Cancelled, Cancelled { operation: KEY });
    cases!(
        Authentication,
        Authentication { status: 401 },
        AccessDenied {
            response: refusal().await?
        },
        ShareKeyRejected {
            response: refusal().await?
        }
    );
    cases!(
        License,
        LicenseRequired {
            code: 7,
            response: refusal().await?
        }
    );
    cases!(
        OutcomeUnknown,
        MutationOutcomeUnknown {
            operation: KEY,
            source: Box::new(local_timeout())
        }
    );
    cases!(
        Conflict,
        IdentityMismatch {
            expected: device.clone(),
            actual: device.clone()
        },
        FolderIdentityMismatch {
            expected: folder.clone(),
            actual: folder.clone()
        },
        StateChanged {
            kind: ChangeKind::Configuration
        },
        ResourceAlreadyExists {},
        FolderAlreadyExists { id: folder.clone() },
        FolderPathAlreadyConfigured { id: folder.clone() },
        DeviceAlreadyExists { id: device.clone() },
        ShareAlreadyConfigured { id: folder.clone() },
        DownloadSourceChanged {
            staging_id: DownloadStagingId::parse(&"a".repeat(32))?,
            data_requests: 1
        },
        ManagedStateInUse {
            lock: ManagedStateLock::LibraryLease
        }
    );
    cases!(
        NotFound,
        ResourceNotFound {},
        FolderNotFound { id: folder },
        DeviceNotFound { id: device },
        PendingOfferNotFound {},
        CacheMiss {},
        UpgradeReleaseUnavailable {
            response: refusal().await?
        }
    );
    assert_eq!(seen.len(), 58);
    Ok(())
}

#[tokio::test]
async fn complete_and_truncated_refusals_keep_original_lengths_and_safe_previews() -> TestResult {
    for length in [4096, 4097] {
        let mut reply = Reply::status(403);
        let prefix = format!("\u{202e}\n{KEY}{}", "界".repeat(200));
        reply.body = prefix.into_bytes();
        reply.body.resize(length, b'x');
        let error = connection_error(reply).await?;
        let response = error.response().unwrap();
        assert_eq!(response.body_bytes().len(), 4096);
        assert_eq!(response.original_len(), Some(length as u64));
        assert_eq!(response.is_truncated(), length > 4096);
        assert_eq!(response.is_body_complete(), length == 4096);
        let preview = response.safe_text_preview();
        assert!(preview.is_truncated());
        assert!(preview.as_str().len() <= 512);
        assert!(!preview.as_str().contains(['\u{202e}', '\n']));
        assert!(!format!("{preview:?} {preview} {error} {error:?}").contains(KEY));
    }
    Ok(())
}

#[tokio::test]
async fn gui_login_keeps_one_refusal_and_one_secondary_body_failure() -> TestResult {
    use verysync_sidecar::{
        admin::{GuiCredentials, GuiLoginOptions, GuiSession},
        ResponseLimit,
    };
    for status in [401, 403] {
        let mut challenge = Reply::status(200);
        challenge.headers = format!("Set-Cookie: CSRF-Token-AAAAAAA={KEY}; Path=/prefix/\r\n");
        let mut refusal = Reply::status(status);
        refusal.body = KEY.as_bytes().to_vec();
        let server = ScriptedServer::start(vec![challenge, refusal]).await?;
        let options = GuiLoginOptions::new(
            ManagementEndpoint::http(&server.base)?,
            GuiCredentials::new("private-user", KEY)?,
        )
        .response_limit(ResponseLimit::new(16)?);
        let failure = GuiSession::login(options).await.unwrap_err();
        assert!(!format!("{failure:?} {failure}").contains(KEY));
        assert!(std::ptr::eq(
            failure.source().unwrap().downcast_ref::<Error>().unwrap(),
            failure.cause()
        ));
        assert!(std::ptr::eq(
            failure.rejection_body_error().unwrap(),
            failure.cause().secondary_error().unwrap()
        ));
        let error = Error::from(failure);
        assert!(error.is_access_refused() && !error.is_transient_read_error());
        assert_eq!(error.http_status(), Some(status));
        assert!(matches!(
            error.secondary_error(),
            Some(Error::LimitExceeded {
                resource: LimitResource::ResponseBodyBytes,
                limit: 16,
                ..
            })
        ));
        assert_eq!(server.finish().await?.len(), 2);
    }
    Ok(())
}

#[tokio::test]
async fn reflected_account_credentials_are_redacted_before_the_preview_cutoff() -> TestResult {
    use verysync_sidecar::admin::OfficialAccountCredentials;
    let user = "synthetic-private-account";
    let password = format!("{user}-longer-secret");
    let credentials = OfficialAccountCredentials::new(user, &password)?;
    for body in [
        format!("{user} {password} {KEY}"),
        format!("{}{password}", "x".repeat(507)),
        format!(
            "https://{user}:{password}{}@synthetic.invalid",
            "x".repeat(5000)
        ),
    ] {
        let mut denied = Reply::status(403);
        denied.body = body.as_bytes().to_vec();
        let server =
            ScriptedServer::start(vec![linux_version(), identity(), identity(), denied]).await?;
        let client = Client::connect(server.options()?).await?;
        let error = client
            .admin()
            .login_official_account(&credentials)
            .await
            .err()
            .ok_or("accepted refusal")?;
        assert_eq!(error.http_status(), Some(403));
        let response = error.response().unwrap();
        assert_eq!(
            response.body_bytes(),
            &body.as_bytes()[..body.len().min(4096)]
        );
        let preview = response.safe_text_preview();
        let formatted = format!("{preview} {preview:?} {error:?} {error} {credentials:?}");
        for secret in [user, "longer-secret", KEY, "synth"] {
            assert!(!formatted.contains(secret));
        }
        assert_eq!(server.finish().await?.len(), 4);
    }
    Ok(())
}

#[tokio::test]
async fn response_header_bytes_and_declared_body_are_checked_before_reading() -> TestResult {
    let mut oversized = Reply::status(200);
    oversized.headers = format!("X-Private: {}\r\n", "x".repeat(65536));
    let error = connection_error(oversized).await?;
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: LimitResource::ResponseHeaderBytes,
            limit: 65536,
            ..
        }
    ));
    assert_eq!(error.http_status(), Some(200));
    let mut short = Reply::status(200);
    short.headers = "Content-Length: 65537\r\n".into();
    let server = ScriptedServer::start(vec![short]).await?;
    let options = server
        .options()?
        .response_limit(verysync_sidecar::ResponseLimit::new(65536)?);
    let error = Client::connect(options).await.unwrap_err();
    assert!(matches!(
        error,
        Error::LimitExceeded {
            resource: LimitResource::ResponseBodyBytes,
            limit: 65536,
            ..
        }
    ));
    assert_eq!(error.http_status(), Some(200));
    assert_eq!(server.finish().await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn network_deadline_after_refusal_headers_keeps_an_opaque_non_retryable_cause() -> TestResult
{
    let (ready, arrived) = tokio::sync::oneshot::channel();
    let (release, waiting) = tokio::sync::oneshot::channel();
    let server =
        ScriptedServer::with_controls(vec![Reply::status(503)], None, Some((1, ready, waiting)))
            .await?;
    let options = server
        .options()?
        .request_timeout(verysync_sidecar::NonZeroTimeout::from_secs(1)?);
    let (error, observed) = tokio::join!(Client::connect(options), arrived);
    observed?;
    release.send(()).map_err(|_| "server body gate closed")?;
    let error = error.unwrap_err();
    assert!(error.is_timeout());
    assert_eq!(error.http_status(), Some(503));
    assert!(!error.is_transient_read_error());
    assert!(error.source().unwrap().is::<OpaqueError>());
    assert!(local_timeout().source().is_none());
    assert_eq!(server.finish().await?.len(), 1);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn missing_unix_socket_preserves_the_os_error_under_the_opaque_source() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let socket = verysync_sidecar::LocalAbsolutePath::parse(directory.path().join("absent.sock"))?;
    let options = ConnectOptions::new(ManagementEndpoint::unix_socket(socket)?, ApiKey::new(KEY)?);
    let error = Client::connect(options).await.unwrap_err();
    assert!(matches!(error, Error::Transport { .. }));
    let opaque = error
        .source()
        .unwrap()
        .downcast_ref::<OpaqueError>()
        .unwrap();
    let leaf = opaque
        .source()
        .unwrap()
        .downcast_ref::<io::Error>()
        .unwrap();
    assert_eq!(leaf.kind(), io::ErrorKind::NotFound);
    assert_eq!(opaque.io_error_kind(), Some(io::ErrorKind::NotFound));
    assert!(opaque.raw_os_error().is_some());
    assert!(leaf.source().is_none());
    Ok(())
}

#[tokio::test]
async fn public_handles_and_private_values_use_redaction_markers() -> TestResult {
    use verysync_sidecar::{
        folders::{CreateFolderOptions, EncryptionPassword, FolderPatch, FolderPeerEncryption},
        PathStyle, TargetPath,
    };
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let options = server.options()?;
    let client = Client::connect(options).await?;
    let path = TargetPath::remote(PathStyle::Unix, format!("/{KEY}"))?;
    let create = CreateFolderOptions::new(FolderId::parse(KEY)?, path.clone());
    let patch = FolderPatch::default().label(KEY);
    let password = FolderPeerEncryption::Set(EncryptionPassword::parse(KEY)?);
    let private_values = [
        format!("{client:?}"),
        format!("{:?}", client.instance()),
        format!("{:?}", client.instance().version),
        format!("{:?}", client.admin()),
        format!("{:?}", client.network()),
        format!("{:?}", client.files()),
        format!("{:?}", client.folders()),
        format!("{:?}", client.devices()),
        format!("{:?}", client.sync()),
        format!("{:?}", client.local_sync()),
        format!("{:?}", ApiKey::new(KEY)?),
        format!("{path:?}"),
        format!("{create:?}"),
        format!("{patch:?}"),
        format!("{password:?}"),
        format!(
            "{:?}",
            ManagementEndpoint::http(&format!("https://synthetic.invalid/{KEY}"))?
        ),
    ];
    for debug in private_values {
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(KEY) && !debug.contains(ID));
    }
    assert_eq!(server.finish().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn only_a_complete_native_no_release_response_maps_to_unavailable() -> TestResult {
    for size in [None, Some(4097)] {
        let mut refusal = Reply::status(500);
        refusal.body = b"couldn't find a release to download\n".to_vec();
        if let Some(bytes) = size {
            refusal.body.resize(bytes, b'x');
        }
        let server =
            ScriptedServer::start(vec![linux_version(), identity(), identity(), refusal]).await?;
        let client = Client::connect(server.options()?).await?;
        let result = client
            .upgrades()
            .query_provider_once(verysync_sidecar::NonZeroTimeout::from_secs(5)?)
            .await?;
        let failure = result.result.unwrap_err();
        assert_eq!(failure.http_status(), Some(500));
        assert_eq!(
            failure.response().unwrap().is_body_complete(),
            size.is_none()
        );
        assert_eq!(
            matches!(failure, Error::UpgradeReleaseUnavailable { .. }),
            size.is_none()
        );
        let traffic = server.finish().await?;
        assert_eq!(traffic.len(), 4);
        assert!(traffic.iter().all(|r| r.starts_with("GET ")));
    }
    Ok(())
}

#[tokio::test]
async fn repeated_snapshot_edits_preserve_unselected_nested_documents() -> TestResult {
    use verysync_sidecar::admin::GeneralOptionsPatch;
    let mut original = complete_configuration_fixture();
    original["options"]["unknown"] =
        serde_json::json!({"opaque":KEY.repeat(4096),"items":[1,null,{}]});
    let server = ScriptedServer::start(vec![
        linux_version(),
        identity(),
        identity(),
        Reply::json(original.clone()),
    ])
    .await?;
    let client = Client::connect(server.options()?).await?;
    let mut snapshot = client.admin().configuration().await?;
    for hours in [25, 26, 24] {
        snapshot
            .set_general_options(&GeneralOptionsPatch::default().keep_temporaries_hours(hours))?;
        original["options"]["keepTemporariesH"] = hours.into();
        assert_eq!(snapshot.native_document(), &original);
        assert!(!format!("{snapshot:?}").contains(KEY));
    }
    assert_eq!(server.finish().await?.len(), 4);
    Ok(())
}

#[tokio::test]
async fn reflected_sharing_credentials_are_masked_in_refusals_and_error_envelopes() -> TestResult {
    use verysync_sidecar::folders::ShareKey;
    for status in [403, 500, 200] {
        for (api, share, encoded, expected) in [
            (
                "synthetic-api",
                "synthetic-share",
                "denied synthetic-api synthetic-share",
                r#"{"error":"denied [REDACTED] [REDACTED]"}"#,
            ),
            (
                "xyzP",
                "PASSWORD",
                "xyzPASSWORD",
                r#"{"error":"[REDACTED]"}"#,
            ),
            ("fixture\"token", KEY, r#"fixture\"token"#, "[REDACTED]"),
            ("fixture\\token", KEY, r"fixture\\token", "[REDACTED]"),
            (KEY, "fixture&token", r"fixture\u0026token", "[REDACTED]"),
            ("fixture<token", KEY, r"fixture\u003ctoken", "[REDACTED]"),
            (KEY, "fixtureatoken", r"fixture\u0061token", "[REDACTED]"),
            ("fixture/token", KEY, r"fixture\/token", "[REDACTED]"),
        ] {
            // Preserve the exact JSON spelling sent by the peer.
            let reply = Reply {
                body: format!(r#"{{"error":"{encoded}"}}"#).into_bytes(),
                ..Reply::status(status)
            };
            let bytes = reply.body.clone();
            let server =
                ScriptedServer::start(vec![linux_version(), identity(), identity(), reply]).await?;
            let client = Client::connect(ConnectOptions::new(
                ManagementEndpoint::http(&server.base)?,
                ApiKey::new(api)?,
            ))
            .await?;
            let error = client
                .folders()
                .validate_share_key(&ShareKey::new(share)?)
                .await
                .unwrap_err();
            let diagnostic = error.response().ok_or("missing refusal evidence")?;
            assert_eq!(diagnostic.status(), status);
            assert_eq!(diagnostic.body_bytes(), bytes);
            assert_eq!(diagnostic.safe_text_preview().as_str(), expected);
            assert_eq!(server.finish().await?.len(), 4);
        }
    }
    Ok(())
}

#[tokio::test]
async fn checked_refusal_stops_at_the_prefix_even_when_the_declared_body_is_missing() -> TestResult
{
    let mut reply = Reply::status(500);
    reply.headers = "Content-Length: 8388608\r\n".into();
    reply.body = vec![b'x'; 4096];
    let error = connection_error(reply).await?;
    assert_eq!(
        error.reply(),
        Some(OperationReply::HttpHeaders { status: 500 })
    );
    let diagnostic = error.response().ok_or("missing truncated refusal")?;
    assert_eq!(diagnostic.original_len(), Some(8388608));
    assert_eq!(diagnostic.state(), PayloadState::Truncated);
    assert_eq!(diagnostic.body_bytes(), [b'x'; 4096]);
    assert_eq!(diagnostic.safe_text_preview().as_str(), "[REDACTED]");
    Ok(())
}

#[tokio::test]
async fn upgrade_deadline_retains_only_the_interrupted_response_headers() -> TestResult {
    use verysync_sidecar::managed::UpgradeDispatch;
    let (ready, arrived) = tokio::sync::oneshot::channel();
    let (release, waiting) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::with_controls(
        vec![linux_version(), identity(), identity(), Reply::status(503)],
        None,
        Some((4, ready, waiting)),
    )
    .await?;
    let client = Client::connect(
        server
            .options()?
            .request_timeout(verysync_sidecar::NonZeroTimeout::from_secs(10)?),
    )
    .await?;
    let (result, observed) = tokio::join!(
        client
            .upgrades()
            .query_provider_once(verysync_sidecar::NonZeroTimeout::from_secs(1)?),
        arrived
    );
    observed?;
    release.send(()).map_err(|_| "body gate closed")?;
    let report = result?;
    assert_eq!(
        report.receipt.dispatch(),
        UpgradeDispatch::Http {
            status: Some(503),
            complete: false
        }
    );
    let error = report.result.unwrap_err();
    assert_eq!(
        error.reply(),
        Some(OperationReply::HttpHeaders { status: 503 })
    );
    assert_eq!(error.http_status(), Some(503));
    assert!(error.is_timeout() && error.source().is_none() && !error.is_transient_read_error());
    assert_eq!(server.finish().await?.len(), 4);
    Ok(())
}

#[tokio::test]
async fn removal_deadlines_and_local_identity_report_the_callers_argument_before_writes(
) -> TestResult {
    use verysync_sidecar::{devices::DeviceRemovalMode, NonZeroTimeout, OperationOptions};

    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let peer = DeviceId::parse(&["BBBBBBB"; 8].join("-"))?;
    let local = DeviceId::parse(ID)?;
    let options = OperationOptions::new(NonZeroTimeout::from_secs(10)?);
    let disconnect = |timeout| DeviceRemovalMode::DisconnectFirst { timeout };
    let prepared = client
        .devices()
        .prepare_removal(&peer, disconnect(Duration::MAX))?;
    let deadlines = [
        (
            client
                .devices()
                .prepare_removal(&peer, disconnect(Duration::ZERO))
                .unwrap_err(),
            "DevicesClient::prepare_removal",
            "mode",
        ),
        (
            client
                .devices()
                .remove(&peer, disconnect(Duration::ZERO), options.clone())
                .await
                .unwrap_err(),
            "DevicesClient::remove",
            "mode",
        ),
        (
            client
                .devices()
                .remove(&peer, disconnect(Duration::MAX), options.clone())
                .await
                .unwrap_err(),
            "DevicesClient::remove",
            "mode",
        ),
        (
            client
                .devices()
                .execute_removal(prepared, None)
                .await
                .result
                .unwrap_err(),
            "DevicesClient::execute_removal",
            "operation",
        ),
    ];
    let protected = [
        (
            client
                .devices()
                .prepare_removal(&local, DeviceRemovalMode::Direct)
                .unwrap_err(),
            "DevicesClient::prepare_removal",
        ),
        (
            client
                .devices()
                .remove(&local, DeviceRemovalMode::Direct, options)
                .await
                .unwrap_err(),
            "DevicesClient::remove",
        ),
    ];
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 2);
    assert!(requests[0].starts_with("GET /prefix/rest/system/version "));
    assert!(requests[1].starts_with("GET /prefix/rest/system/status "));
    for (error, entry, parameter) in &deadlines {
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: InputIssue::OutOfRange,
                ..
            }
        ));
        assert_eq!(error.stage(), ErrorStage::Validate);
        assert_eq!(error.location().entry(), *entry);
        assert_eq!(error.location().parameter(), Some(*parameter));
    }
    for (error, entry) in protected {
        assert!(matches!(error, Error::LocalDeviceProtected { .. }));
        assert_eq!(error.stage(), ErrorStage::Preflight);
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), None);
    }
    Ok(())
}

#[tokio::test]
async fn mismatched_prepared_operations_name_the_execution_argument_without_writing() -> TestResult
{
    use verysync_sidecar::{admin::GuiListenerPatch, devices::DeviceRemovalMode};
    let server = ScriptedServer::start(vec![linux_version(), identity()]).await?;
    let client = Client::connect(server.options()?).await?;
    let peer = DeviceId::parse(&["BBBBBBB"; 8].join("-"))?;
    let removal = client
        .devices()
        .prepare_removal(&peer, DeviceRemovalMode::Direct)?;
    let listener = client
        .admin()
        .prepare_gui_listener_change(&GuiListenerPatch::default().enabled(true))?;
    let wrong_removal = client
        .devices()
        .execute_removal(listener, None)
        .await
        .result
        .unwrap_err();
    let wrong_listener = client
        .admin()
        .execute_gui_listener_change(removal, None)
        .await
        .result
        .unwrap_err();
    for (error, entry) in [
        (wrong_removal, "DevicesClient::execute_removal"),
        (wrong_listener, "AdminClient::execute_gui_listener_change"),
    ] {
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: InputIssue::Format,
                ..
            }
        ));
        assert_eq!(error.stage(), ErrorStage::Validate);
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), Some("operation"));
    }
    let requests = server.finish().await?;
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| request.starts_with("GET ")));
    Ok(())
}
