//! Pure managed inputs never execute programs or inspect an existing instance.

use std::path::PathBuf;
use std::time::Duration;
use verysync_sidecar::{Error, LocalProgram, ManagedOptions, ManagementEndpoint};

fn root() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/synthetic-managed-state")
    }
    #[cfg(windows)]
    {
        PathBuf::from(r"C:\synthetic-managed-state")
    }
}

#[test]
fn managed_inputs_are_explicit_native_values() -> verysync_sidecar::Result<()> {
    let state = root();
    let program = LocalProgram::new(state.join("program"))?.expected_sha256([7; 32]);
    let endpoint = ManagementEndpoint::http("http://127.0.0.1:43219")?;
    let options = ManagedOptions::new(program.clone(), &state, endpoint.clone())?;
    assert_eq!(options.state_directory(), state);
    assert_eq!(options.program().path(), program.path());
    assert_eq!(options.management_endpoint(), &endpoint);
    assert!(options.startup_timeout(Duration::ZERO).is_err());
    Ok(())
}

#[test]
fn managed_inputs_reject_ambient_or_remote_addresses() -> verysync_sidecar::Result<()> {
    assert!(LocalProgram::new("verysync").is_err());
    let program = LocalProgram::new(root().join("program"))?;
    for address in [
        "http://localhost:43219",
        "http://192.0.2.1:43219",
        "http://127.0.0.1:43219/proxy",
    ] {
        assert!(matches!(
            ManagedOptions::new(program.clone(), root(), ManagementEndpoint::http(address)?),
            Err(Error::InvalidConfiguration { .. })
        ));
    }
    assert!(ManagedOptions::new(
        program,
        "relative-state",
        ManagementEndpoint::http("http://127.0.0.1:43219")?
    )
    .is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn managed_socket_is_contained_in_the_dedicated_state() -> verysync_sidecar::Result<()> {
    let state = root();
    let program = LocalProgram::new(state.join("program"))?;
    let expected = ManagementEndpoint::unix_socket(state.join("gui.sock"))?;
    ManagedOptions::new(program.clone(), &state, expected)?;
    let outside = ManagementEndpoint::unix_socket("/synthetic-other/gui.sock")?;
    assert!(ManagedOptions::new(program, state, outside).is_err());
    Ok(())
}

#[test]
fn managed_https_is_explicit_and_requires_the_tls_feature() -> verysync_sidecar::Result<()> {
    let result = ManagedOptions::new(
        LocalProgram::new(root().join("program"))?,
        root(),
        ManagementEndpoint::http("https://127.0.0.1:43219/")?,
    );
    #[cfg(feature = "tls")]
    assert!(result.is_ok());
    #[cfg(not(feature = "tls"))]
    assert!(matches!(result, Err(Error::UnsupportedTransport { .. })));
    Ok(())
}

#[path = "common/ftp_events.rs"]
mod ftp_events;
#[path = "common/license_diagnostic.rs"]
mod license_diagnostic;
#[path = "common/mock_server.rs"]
pub mod mock_server;
#[path = "common/private_match.rs"]
mod private_match;
#[path = "common/ready.rs"]
mod ready;
#[path = "common/step_err.rs"]
mod step_err;

#[test]
fn reject_invalid_storage_evidence_and_hide_private_values() {
    let ready =
        serde_json::json!({"ready":true,"protocol":"sftp","loopback_only":true,"tls":false});
    assert!(ready::validate(&ready, "ftp", false).is_err());
    ready::validate(&ready, "sftp", false).unwrap();
    for text in ["{\n", "{}\n", "{\"owned_ftp_event\":\"authenticated\"}"] {
        assert!(ftp_events::parse(text).is_err());
    }
    assert!(
        ftp_events::parse("{\"owned_ftp_event\":\"authenticated\"}\n")
            .unwrap()
            .0
    );
    let mut uri = url::Url::parse("ftp://localhost").unwrap();
    uri.set_username("synthetic-user").unwrap();
    uri.set_password(Some("synthetic-password")).unwrap();
    for secret in [uri.as_str(), "synthetic key bytes", "synthetic pem bytes"] {
        let error =
            private_match::require(secret.as_bytes() == b"changed", "private field mismatch")
                .unwrap_err();
        assert_eq!(error, "private field mismatch");
    }
}

#[test]
fn strict_license_diagnostics_omit_settings_tokens_and_paths() -> mock_server::TestResult {
    let root = tempfile::tempdir()?;
    let config = rmpv::Value::Map(vec![(
        "4".into(),
        rmpv::Value::Map(vec![
            ("3".into(), "startup".into()),
            ("4".into(), "Pro".into()),
            ("6".into(), "expired".into()),
        ]),
    )]);
    rmpv::encode::write_value(
        &mut std::fs::File::create(root.path().join("setting.dat"))?,
        &config,
    )?;
    let sentinels = [
        "startup",
        "Pro",
        "expired",
        "abcdefghijklmnopqrstuvwxyz",
        "/tmp/private",
        r"C:\private",
        "https://private.invalid",
    ];
    let private_input = sentinels.join(" ");
    let body = serde_json::to_vec(
        &serde_json::json!({"error":format!("license required {private_input}"),"code":3000}),
    )?;
    let log = root.path().join(".verysync-sidecar-core.log");
    std::fs::write(&log, format!("{} {private_input}", "x".repeat(20000)))?;
    for persistent in [true, false] {
        let output = license_diagnostic::summary(root.path(), persistent, &body, 3000)?;
        assert!(output.contains("license required"));
        assert!(output.contains(if persistent {
            "core_log_bytes=0"
        } else {
            "core_log_bytes=16384"
        }));
        for token in sentinels {
            assert!(!output.contains(token));
        }
    }
    for invalid in [
        "[]",
        r#"["private",3000]"#,
        "null",
        "{",
        "{\"error\":\"private\",\"code\":3000,\"extra\":1}",
    ] {
        assert!(license_diagnostic::envelope(invalid.as_bytes(), 3000, &config).is_none());
    }
    #[cfg(unix)]
    {
        std::fs::remove_file(&log)?;
        std::os::unix::fs::symlink(root.path().join("setting.dat"), log)?;
        assert!(license_diagnostic::summary(root.path(), false, &body, 3000).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn step_context_omits_response_and_io_secrets() -> mock_server::TestResult {
    use mock_server::{Client, Reply, ScriptedServer};
    let sentinel = "https://private.invalid/synthetic-body-secret";
    let server = ScriptedServer::start(vec![Reply {
        body: sentinel.as_bytes().to_vec(),
        ..Reply::status(403)
    }])
    .await?;
    let failure = Client::connect(server.options()?).await.unwrap_err();
    server.finish().await?;
    let context = step_err::describe("startup", "canary", None, &failure);
    assert!(
        context.contains("status=403")
            && context.contains("route=unknown")
            && !context.contains(sentinel)
    );
    let local = Error::LocalIo {
        operation: "open",
        source: std::io::Error::other(sentinel),
    };
    assert!(!step_err::describe("startup", "core", None, &local).contains(sentinel));
    Ok(())
}

const KEY_SENTINEL: &str = "SYNTHETIC_PRIVATE_KEY_SENTINEL";

fn check_private_failure(error: &str, role: &str) {
    assert!(error == role, "unexpected private failure message");
    assert!(!error.contains(KEY_SENTINEL));
    assert!(!error.contains(&format!("{:?}", KEY_SENTINEL.as_bytes())));
}

#[test]
fn snapshot_mismatch_hides_unchanged_private_key() {
    let before = vec![b"original".to_vec(), KEY_SENTINEL.as_bytes().to_vec()];
    let mut after = before.clone();
    after[0] = b"changed".to_vec();
    let error = private_match::require(after == before, "primary snapshot mismatch").unwrap_err();
    check_private_failure(error, "primary snapshot mismatch");
}

#[test]
fn identical_helper_key_hides_both_private_values() {
    let primary = KEY_SENTINEL.as_bytes().to_vec();
    let helper = primary.clone();
    let error =
        private_match::require(helper != primary, "helper key matches primary").unwrap_err();
    check_private_failure(error, "helper key matches primary");
}

#[test]
fn sync_diagnostics_hide_unknown_folder_states() {
    use private_match::folder_state_label;
    use verysync_sidecar::folders::FolderState::*;
    for known in [
        Idle,
        Scanning,
        ScanWaiting,
        Syncing,
        SyncWaiting,
        Cleaning,
        CleanWaiting,
        Paused,
        Error,
    ] {
        assert_eq!(folder_state_label(&known), known.as_str());
    }
    let unknown = Unknown("SYNTHETIC_UNKNOWN_SENTINEL".into());
    assert!(folder_state_label(&unknown) == "unknown");
}

// Exercise the same failure callback with real SDK errors without starting a core.
async fn stage_failure(
    stage: &'static str,
    post: bool,
    reply: mock_server::Reply,
) -> mock_server::TestResult<Error> {
    use mock_server::{identity, linux_version, Client, ScriptedServer};
    let mut replies = Vec::new();
    let mut expected = vec!["GET /prefix/rest/system/version "];
    if !stage.ends_with("_start") {
        replies.extend([linux_version(), identity()]);
        expected.extend(["GET /prefix/rest/system/status "; 2]);
        if post {
            replies.push(identity());
            expected.push("POST /prefix/rest/system/shutdown ");
        }
    }
    replies.push(reply);
    let (done, exited) = tokio::sync::oneshot::channel();
    let server = ScriptedServer::watch_for_extra_requests(replies, exited).await?;
    let connected = Client::connect(server.options()?).await;
    let failure = match stage {
        "canary_start" | "retried_start" => connected.unwrap_err(),
        "canary_liveness" => connected?.system_status().await.unwrap_err(),
        "retried_shutdown" | "canary_shutdown" => {
            connected?.admin().request_shutdown().await.unwrap_err()
        }
        _ => unreachable!(),
    };
    done.send(())
        .map_err(|_| "loopback observer exited early")?;
    let requests = server.finish().await?;
    assert_eq!(requests.len(), expected.len());
    for (request, prefix) in requests.iter().zip(expected) {
        assert!(request.starts_with(prefix), "unexpected method or route");
    }
    Ok(failure)
}

#[tokio::test]
async fn five_managed_stages_redact_license_failures_without_retry() -> mock_server::TestResult {
    let root = tempfile::tempdir()?;
    std::fs::write(root.path().join("setting.dat"), [0x80])?;
    // Place the sentinel inside the first 256 characters of the retained 16 KiB.
    let mut tail = format!("access {KEY_SENTINEL} denied {}", "failed ".repeat(3000));
    tail.truncate(16 * 1024);
    std::fs::write(
        root.path().join(".verysync-sidecar-core.log"),
        format!("discarded prefix {tail}"),
    )?;
    for (stage, role, post) in [
        ("canary_start", "core", false),
        ("canary_liveness", "canary", false),
        ("retried_start", "core", false),
        ("retried_shutdown", "retried", false),
        ("retried_shutdown", "retried", true),
        ("canary_shutdown", "canary", false),
        ("canary_shutdown", "canary", true),
    ] {
        let reply = mock_server::Reply::json(serde_json::json!({
            "error":format!("license required {KEY_SENTINEL} {}", "failed ".repeat(100)),
            "code":3000
        }));
        let length = reply.body.len();
        let failure = stage_failure(stage, post, reply).await?;
        let omit_log = stage.starts_with("canary");
        let route = (stage == "canary_liveness").then_some("/rest/system/status");
        let output = stage_diagnostic(root.path(), omit_log, stage, role, route, &failure);
        assert!(output.starts_with(&format!("stage={stage} role={role} ")));
        assert!(output.contains(&format!("code=3000 body_len=Some({length})")));
        assert!(output.contains("envelope_error=license required [redacted]"));
        assert!(output.contains(if omit_log {
            "core_log_bytes=0 tail="
        } else {
            "core_log_bytes=16384 tail="
        }));
        let (envelope, log) = output.split_once(" core_log_bytes=").unwrap();
        assert!(envelope.split_once("envelope_error=").unwrap().1.len() <= 256);
        let snippet = log.split_once("tail=").unwrap().1;
        if omit_log {
            assert!(snippet.is_empty());
        } else {
            assert_eq!(snippet.len(), 256);
            assert!(snippet.starts_with("access [redacted] denied "));
        }
        assert!(!output.contains(KEY_SENTINEL));
        let missing = root.path().join(KEY_SENTINEL);
        let unavailable = stage_diagnostic(&missing, omit_log, stage, role, route, &failure);
        assert!(unavailable.ends_with("private diagnostic unavailable kind=NotFound"));
        assert!(!unavailable.contains(KEY_SENTINEL));
        assert!(matches!(failure, Error::LicenseRequired { code: 3000, .. }));
    }
    Ok(())
}

#[tokio::test]
async fn invalid_or_http_error_bodies_never_become_license_text() -> mock_server::TestResult {
    let root = tempfile::tempdir()?;
    std::fs::write(root.path().join("setting.dat"), [0x80])?;
    for (status, body) in [
        (200, r#"{"error":"license required SENTINEL""#),
        (200, r#"["license required SENTINEL",3000]"#),
        (
            200,
            r#"{"error":"license required SENTINEL","code":3000,"extra":1}"#,
        ),
        (503, r#"{"error":"license required SENTINEL","code":3000}"#),
    ] {
        let reply = mock_server::Reply {
            body: body.as_bytes().to_vec(),
            ..mock_server::Reply::status(status)
        };
        let failure = stage_failure("canary_liveness", false, reply).await?;
        assert!(!matches!(failure, Error::LicenseRequired { .. }));
        let output = stage_diagnostic(
            root.path(),
            true,
            "canary_liveness",
            "canary",
            Some("/rest/system/status"),
            &failure,
        );
        for forbidden in ["SENTINEL", "license required", "envelope_error="] {
            assert!(!output.contains(forbidden));
        }
    }
    Ok(())
}

fn stage_diagnostic(
    state: &std::path::Path,
    omit_log: bool,
    stage: &'static str,
    role: &'static str,
    route: Option<&'static str>,
    error: &Error,
) -> String {
    let context = step_err::describe(stage, role, route, error);
    license_diagnostic::stage_detail(state, omit_log, &context, error)
}

#[test]
fn process_exit_categories_use_only_fixed_labels() {
    for (bytes, category) in [
        (&b""[..], "empty"),
        (b" \r\n\t", "empty"),
        (b"WSAEADDRINUSE", "address_in_use"),
        (b"EADDRINUSE", "address_in_use"),
        (b"os.OpenFile: permission denied", "permission_denied"),
        (b"block file operation", "unknown"),
        (b"loaded setting.dat successfully", "unknown"),
        (b"decoded setting.dat ok", "unknown"),
        (b"failed to remove setting.dat.bak", "unknown"),
        (b"invalid old.setting.dat", "unknown"),
        (b"invalid old-setting.dat", "unknown"),
        (b"xsetting.dat failed", "unknown"),
        ("failed to remove \u{65e7}setting.dat".as_bytes(), "unknown"),
        ("failed to remove setting.dat\u{526f}\u{672c}".as_bytes(), "unknown"),
        ("invalid \u{e9}setting.dat".as_bytes(), "unknown"),
        ("invalid setting.dat\u{ff11}".as_bytes(), "unknown"),
        ("invalid \u{10400}setting.dat".as_bytes(), "unknown"),
        ("invalid setting.dat\u{10400}".as_bytes(), "unknown"),
        ("invalid /\u{65e7}/setting.dat".as_bytes(), "config_error"),
        ("invalid \u{201c}setting.dat\u{201d}".as_bytes(), "config_error"),
        (b"invalid \xffsetting.dat\xff", "config_error"),
        (b"\xffinvalid /dir/setting.dat: failed\xfe", "config_error"),
        (b"\xffinvalid \xc3\xa9setting.dat", "unknown"),
        (b"setting.dat_old failed", "unknown"),
        (b"setting.dat\rparse failed", "unknown"),
        (
            b"INFO loaded /private/state/setting.dat\nFATAL listen tcp 127.0.0.1:45123: bind failed: address already in use",
            "address_in_use",
        ),
        (
            b"INFO loaded setting.dat\nERROR leveldb manifest corrupt",
            "database_recovery",
        ),
        (b"failed to decode setting.dat", "config_error"),
        (b"setting.dat: decode failure", "config_error"),
        (b"failed to decode /tmp/dir/setting.dat", "config_error"),
        (br"C:\synthetic\state\setting.dat: invalid", "config_error"),
        (b"\xffPARSE SETTING.DAT", "config_error"),
        (b"setting.dat corrupt", "database_recovery+config_error"),
        (b"decode failure mentioning setting.dat", "config_error"),
        (b"resource temporarily unavailable", "unknown"),
        (
            b"open /private/leveldb/LOCK: resource temporarily unavailable",
            "database_lock+database_recovery",
        ),
        (br"open C:\synthetic\LOCK: try again", "database_lock"),
        (b"index-v0.14.0.db", "database_recovery"),
        (b"VerySync.LOCK", "database_lock"),
        (b"LevelDB corruption", "database_recovery"),
        (b"\xffAccess is denied\xfe", "permission_denied"),
        (b"ENOSPC", "resource_exhausted"),
        (b"XML syntax", "config_error"),
        (b"SIGSEGV", "panic_or_fatal"),
        (
            b"fatal error: bind: address already in use",
            "address_in_use+panic_or_fatal",
        ),
        (b"FATAL: EADDRINUSE", "address_in_use+panic_or_fatal"),
        (b"\xff\xfe", "unknown"),
    ] {
        assert_eq!(
            license_diagnostic::process_exit_summary(false, None, || Some(bytes)),
            format!(
                "process_exit_code=None process_diag_bytes={} process_diag_category={category}",
                bytes.len()
            )
        );
    }
}

#[test]
fn process_exit_classification_stops_at_64_kib() {
    let mut bytes = vec![b' '; 65_536 - b"EPERM".len()];
    bytes.extend_from_slice(b"EPERM ENOSPC");
    assert_eq!(
        license_diagnostic::process_exit_summary(false, Some(1), || Some(&bytes)),
        "process_exit_code=Some(1) process_diag_bytes=65543 process_diag_category=permission_denied"
    );
    bytes.insert(0, b'x');
    assert_eq!(
        license_diagnostic::process_exit_summary(false, Some(1), || Some(&bytes)),
        "process_exit_code=Some(1) process_diag_bytes=65544 process_diag_category=unknown"
    );
}

#[test]
fn private_process_output_never_enters_the_summary() {
    for (marker, category) in [("panic:", "panic_or_fatal"), ("unclassified", "unknown")] {
        let payload = format!(
            "{marker} {KEY_SENTINEL} /synthetic/private/dir/key.pem 127.0.0.1:45678 synthetic-user:synthetic-pass"
        );
        let bytes = Some(payload.as_bytes());
        assert_eq!(
            license_diagnostic::process_exit_summary(false, Some(1), || bytes),
            format!(
                "process_exit_code=Some(1) process_diag_bytes={} process_diag_category={category}",
                payload.len()
            )
        );
        assert_eq!(
            license_diagnostic::process_exit_summary(true, Some(1), || bytes),
            "process_exit_code=Some(1) process_diag=omitted"
        );
    }
}

#[test]
fn managed_exit_stage_distinguishes_missing_and_omitted_diagnostics() {
    let failure = Error::ManagedProcessExited {
        operation: "reach authenticated managed readiness",
        code: Some(1),
        diagnostic: None,
    };
    for (omit_log, expected) in [(false, "none"), (true, "omitted")] {
        assert_eq!(
            stage_diagnostic(&root(), omit_log, "managed_start", "core", None, &failure),
            format!("stage=managed_start role=core route=unknown error=ManagedProcessExited operation=reach authenticated managed readiness body_len=None process_exit_code=Some(1) process_diag={expected}")
        );
    }
}

#[test]
fn process_exit_tokens_require_identifier_boundaries() {
    for token in [
        "EADDRINUSE",
        "WSAEADDRINUSE",
        "EACCES",
        "EPERM",
        "EMFILE",
        "ENFILE",
        "ENOSPC",
        "ENOMEM",
        "flock",
        "fcntl",
        "lock file",
    ] {
        let input = format!("x{token} {token}2 _{token} {token}_");
        assert_eq!(
            license_diagnostic::process_exit_summary(false, None, || Some(input.as_bytes())),
            format!(
                "process_exit_code=None process_diag_bytes={} process_diag_category=unknown",
                input.len()
            ),
            "{token}"
        );
    }
}

#[test]
fn omitted_process_diagnostics_never_invoke_the_accessor() {
    let calls = std::cell::Cell::new(0);
    let diagnostic = || {
        calls.set(calls.get() + 1);
        Some(b"EPERM".as_slice())
    };
    assert_eq!(
        license_diagnostic::process_exit_summary(true, Some(1), diagnostic),
        "process_exit_code=Some(1) process_diag=omitted"
    );
    assert_eq!(calls.get(), 0);
    assert_eq!(
        license_diagnostic::process_exit_summary(false, Some(1), diagnostic),
        "process_exit_code=Some(1) process_diag_bytes=5 process_diag_category=permission_denied"
    );
    assert_eq!(calls.get(), 1);
}
