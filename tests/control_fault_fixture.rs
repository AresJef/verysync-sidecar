//! Calibrate the witness independently of the new public control operations.

#[path = "common/env.rs"]
pub mod fixture_env;
#[path = "common/http_proxy.rs"]
pub mod http_proxy;
#[path = "common/private_peer_process.rs"]
pub mod private_peer_process;
pub use http_wire::net as test_net;
#[path = "common/control_fault_origin.rs"]
mod control_fault_origin;
use control_fault_origin::{
    assert_read_only, Delivery, Method, Origin, Phase, Response, Route, TestResult, Witness,
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use verysync_sidecar::{
    admin::GuiListenAddress, admin::GuiListenerPatch, ApiKey, Client, ConnectOptions, Error,
    ManagementEndpoint,
};

const KEY: &str = "synthetic-no-share-api-key";
const DEVICE: &str = "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA";
const BEFORE: &str = "127.0.0.1:44001";
const AFTER: &str = "127.0.0.1:44002";

#[tokio::test]
async fn independent_witness_separates_single_drop_and_readback_results() -> TestResult {
    for (apply, acknowledge) in [(true, false), (false, false), (true, true)] {
        let applied = Arc::new(AtomicBool::new(false));
        let witness = Witness::new();
        let state = Arc::clone(&applied);
        let origin = Origin::start("fixture", witness.clone(), move |_, request| {
            let state = Arc::clone(&state);
            async move {
                assert_eq!(
                    request.credential.as_ref().and_then(|v| v.to_str().ok()),
                    Some(KEY)
                );
                match (request.method, request.route) {
                    (Method::Get, Route::Version) => Response::json(&serde_json::json!({
                        "version":"v2.33.2", "os":"linux", "arch":"amd64"
                    })),
                    (Method::Get, Route::Identity) => Response::json(&serde_json::json!({
                        "myID":DEVICE
                    })),
                    (Method::Get, Route::Gui) => Response::json(&serde_json::json!({
                        "enabled":true, "authMode":"static", "user":"", "password":"",
                        "apiKey":KEY, "useTLS":false, "unixSocketPermissions":"",
                        "address":if state.load(Ordering::SeqCst) { AFTER } else { BEFORE }
                    })),
                    (Method::Patch, Route::Gui) => {
                        let submitted: serde_json::Value = serde_json::from_slice(&request.body)?;
                        assert_eq!(submitted, serde_json::json!({"address":AFTER}));
                        state.store(apply, Ordering::SeqCst);
                        if acknowledge {
                            Response::json(&serde_json::json!({}))
                        } else {
                            Ok(Response::drop_reply(Some(200)))
                        }
                    }
                    _ => Err("synthetic backend received an unexpected request".into()),
                }
            }
        })
        .await?;
        assert!(origin.address().ip().is_loopback());
        let options = || -> TestResult<ConnectOptions> {
            Ok(ConnectOptions::new(
                ManagementEndpoint::http(&origin.url())?,
                ApiKey::new(KEY)?,
            ))
        };
        let client = Client::connect(options()?).await?;
        let result = client
            .admin()
            .execute_gui_listener_change(
                client.admin().prepare_gui_listener_change(
                    &GuiListenerPatch::default().address(GuiListenAddress::tcp(AFTER)?),
                )?,
                None,
            )
            .await
            .result;
        if acknowledge {
            assert_eq!(result?.acknowledgement.status(), 200);
        } else {
            assert!(matches!(result, Err(Error::MutationOutcomeUnknown { .. })));
        }
        drop(client);
        witness.recovery()?;
        let recovery = Client::connect(options()?).await?;
        assert_eq!(
            recovery
                .admin()
                .gui_listener()
                .await?
                .address
                .tcp_authority(),
            Some(if apply { AFTER } else { BEFORE })
        );
        origin.finish().await?;
        let rows = witness.rows()?;
        let writes: Vec<_> = rows
            .iter()
            .filter(|row| row.method == Method::Patch)
            .collect();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].phase, Phase::Submission);
        assert_eq!(writes[0].backend_status, Some(200));
        assert_eq!(
            writes[0].delivery,
            if acknowledge {
                Delivery::ResponseSent
            } else {
                Delivery::DroppedAfterBackendResponse
            }
        );
        let reads: Vec<_> = rows
            .into_iter()
            .filter(|row| row.phase == Phase::Recovery)
            .collect();
        assert_read_only(&reads)?;
        let doc = serde_json::to_string(&reads)?;
        assert!(!doc.contains(KEY) && !doc.contains(BEFORE) && !doc.contains(AFTER));
    }
    Ok(())
}

#[tokio::test]
async fn independent_witness_detects_an_extra_write_and_a_get_with_side_effects() -> TestResult {
    let witness = Witness::new();
    let origin = Origin::start("fixture", witness.clone(), |_, _| async {
        Ok(Response::backend_disconnected())
    })
    .await?;
    witness.recovery()?;
    let client = reqwest::Client::builder().no_proxy().build()?;
    for (method, route) in [
        (reqwest::Method::PATCH, "rest/config/gui"),
        (reqwest::Method::GET, "rest/svc/folder/secret"),
    ] {
        let response = client
            .request(method, format!("{}{route}", origin.url()))
            .send()
            .await?;
        assert_eq!(response.status(), 405);
    }
    origin.finish().await?;
    let watched = witness.rows()?;
    assert_eq!(watched.len(), 2);
    assert!(watched
        .iter()
        .all(|row| row.delivery == Delivery::RejectedByFixture));
    for row in watched {
        assert!(assert_read_only(&[row]).is_err());
    }
    Ok(())
}

#[path = "common/concurrent_http.rs"]
pub mod concurrent_http;
#[path = "common/http_wire.rs"]
pub mod http_wire;
#[path = "common/wait.rs"]
mod wait;

#[tokio::test]
async fn bounded_frame_failures_and_idle_disconnects_are_distinct() -> TestResult {
    use std::{io::ErrorKind, time::Duration};
    use tokio::{io::AsyncWriteExt, net::TcpStream};
    let listener = http_wire::bind().await?;
    for (frame, expected) in [
        ("", None),
        ("GET /", Some(ErrorKind::UnexpectedEof)),
        (
            "POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nx",
            Some(ErrorKind::UnexpectedEof),
        ),
        (
            "GET / HTTP/1.1\r\nbroken\r\n\r\n",
            Some(ErrorKind::InvalidData),
        ),
        (
            "POST / HTTP/1.1\r\nContent-Length: 9000\r\n\r\n",
            Some(ErrorKind::InvalidData),
        ),
        ("GET", Some(ErrorKind::TimedOut)),
    ] {
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let (mut server, _) = listener.accept().await?;
        client.write_all(frame.as_bytes()).await?;
        if expected != Some(ErrorKind::TimedOut) {
            client.shutdown().await?;
        }
        let result = http_wire::request(&mut server, 128, Duration::from_millis(100)).await;
        match expected {
            None => assert!(result?.is_none()),
            Some(kind) => assert_eq!(result.unwrap_err().kind(), kind),
        }
    }
    http_wire::net::shutdown_best_effort(Err(ErrorKind::NotConnected.into()))?;
    assert!(http_wire::net::shutdown_best_effort(Err(ErrorKind::BrokenPipe.into())).is_err());
    let result = wait::wait_until(
        tokio::time::Instant::now() + Duration::from_millis(10),
        Duration::from_secs(1),
        "deadline",
        async || TestResult::Ok(None::<()>),
    )
    .await;
    assert_eq!(result.unwrap_err().to_string(), "deadline");
    Ok(())
}

#[tokio::test]
async fn finish_surfaces_handler_panic_and_malformed_frame() -> TestResult {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for request in ["GET / HTTP/1.1\r\n\r\n", "bad\r\n\r\n"] {
        let listener = http_wire::bind().await?;
        let address = listener.local_addr()?;
        let server = concurrent_http::ConcurrentHttpServer::start(listener, |_, _| async {
            panic!("synthetic handler panic")
        });
        let mut client = tokio::net::TcpStream::connect(address).await?;
        client.write_all(request.as_bytes()).await?;
        // Local write completion does not prove the server has received a frame.
        // Keep the peer open until rejection closes the connection.
        let ended =
            tokio::time::timeout(std::time::Duration::from_secs(3), client.read_u8()).await?;
        assert!(ended
            .as_ref()
            .is_err_and(http_wire::net::is_client_disconnect));
        let failure = server.finish().await.unwrap_err();
        if request.starts_with("GET ") {
            assert!(failure
                .downcast_ref::<tokio::task::JoinError>()
                .is_some_and(|e| e.is_panic()));
        } else {
            assert!(failure
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::InvalidData));
        }
    }
    Ok(())
}

#[path = "configuration_engine/admission_probe.rs"]
mod admission_probe;
#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[tokio::test]
async fn admission_retries_only_valid_incomplete_demand() -> TestResult {
    let root = tempfile::tempdir()?;
    let archive = root.path().join("sample.zip");
    let probe = async || {
        admission_probe::inspect_admission(test_scripts::python(), root.path(), &archive, 32768)
            .await
    };
    let bundle = |admitted: u32, waiting: u32, cap: u32| -> TestResult {
        let status = std::process::Command::new(test_scripts::python())
            .args([
                "-I",
                "-B",
                "-c",
                r#"
import runpy, sys
from pathlib import Path
factory = runpy.run_path(sys.argv[1])["bundle"]
admitted, waiting, cap = map(int, sys.argv[3:])
Path(sys.argv[2]).write_bytes(factory(admitted=admitted, waiting=waiting, cap=cap).getvalue())
"#,
            ])
            .arg(test_scripts::directory().join("test_inspect_incoming_admission.py"))
            .arg(&archive)
            .args([admitted.to_string(), waiting.to_string(), cap.to_string()])
            .status()?;
        assert!(status.success());
        Ok(())
    };
    for (admitted, waiting) in [(255, 1), (256, 0)] {
        let mut attempts = 0;
        let receipt = wait::wait_until(
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
            std::time::Duration::from_millis(1),
            "admission control timeout",
            async || {
                attempts += 1;
                match attempts {
                    1 => bundle(admitted, waiting, 32768)?,
                    2 => bundle(256, 1, 32768)?,
                    _ => panic!("saturated sample was not accepted"),
                }
                probe().await
            },
        )
        .await?;
        assert_eq!(attempts, 2);
        assert_eq!(receipt["admitted_callback_count"], 256);
        assert_eq!(receipt["waiting_for_admission_count"], 1);
    }
    bundle(257, 1, 32768)?;
    assert!(probe().await.is_err());
    bundle(255, 1, 65536)?;
    assert!(probe().await.is_err());
    std::fs::write(&archive, b"not a ZIP")?;
    assert!(probe().await.is_err());
    Ok(())
}

#[test]
fn private_peer_rejects_mismatched_or_unbounded_input() -> private_peer_process::TestResult {
    use private_peer_process::{observations, read_ready, OBSERVATION_LIMIT};
    let message = b"{\"protocol\":\"ldap\",\"ready\":true,\"loopback_only\":true}";
    assert!(read_ready(message.as_slice(), "ldap").is_err());
    let mut line = message.to_vec();
    line.resize(8191, b' ');
    line.push(b'\n');
    assert!(read_ready(line.as_slice(), "management").is_err());
    read_ready(line.as_slice(), "ldap")?;
    line.insert(0, b' ');
    assert!(read_ready(line.as_slice(), "ldap").is_err());
    let log = tempfile::NamedTempFile::new()?;
    log.as_file().set_len(OBSERVATION_LIMIT + 1)?;
    assert!(observations(log.path())
        .unwrap_err()
        .to_string()
        .contains("exceeded"));
    Ok(())
}

#[test]
fn fixture_digest_requires_exact_ascii_hex() {
    use fixture_env::decode_sha256;
    assert_eq!(decode_sha256(&"aB".repeat(32)).unwrap(), [0xab; 32]);
    for invalid in [
        "0".repeat(63),
        "1".repeat(65),
        "zz".repeat(32),
        format!("0é{}", "0".repeat(61)),
    ] {
        assert!(decode_sha256(&invalid).is_err());
    }
}
