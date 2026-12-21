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

#[path = "file_history_engine/ftp_events.rs"]
mod ftp_events;
#[path = "managed_instance/license_diagnostic.rs"]
mod license_diagnostic;
#[path = "common/mock_server.rs"]
pub mod mock_server;
#[path = "file_history_engine/private_match.rs"]
mod private_match;
#[path = "file_history_engine/ready.rs"]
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
