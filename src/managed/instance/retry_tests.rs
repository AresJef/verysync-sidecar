//! Exercise the real management reads against a synthetic loopback peer.
use super::*;
use crate::{
    internal::retry::{ReadRetryBudget, ReadRetryExecutor},
    GuiCredentials, LocalProgram, ManagementEndpoint, OperationOptions, ReadRetryDecision,
    UpgradeDispatch,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::Instant,
};

const VERSION: &str = "GET /rest/system/version";
const STATUS: &str = "GET /rest/system/status";
const QUERY: &str = "GET /rest/system/upgrade";
const PATCH: &str = "PATCH /rest/config/gui";
const GUI: &str = "GET /rest/config/gui";
const LOGIN: &str = "POST /rest/noauth/auth/password";
const SHORT: Duration = Duration::from_millis(180);
const LONG: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
enum Fault {
    Complete(u16),
    Stall(u16),
    Eof(u16),
    Malformed,
    Drop,
}

struct Peer {
    client: Client,
    requests: Arc<Mutex<Vec<String>>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Peer {
    async fn start(route: &'static str, gui: bool, fault: Fault, outer: bool) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let records = requests.clone();
        let server = tokio::spawn(async move {
            let mut injected = false;
            let mut patched = false;
            let mut stalled = Vec::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 8192);
                    request.push(stream.read_u8().await.unwrap());
                }
                let request = std::str::from_utf8(&request).unwrap();
                let line = request
                    .lines()
                    .next()
                    .unwrap()
                    .strip_suffix(" HTTP/1.1")
                    .unwrap();
                for header in request.lines() {
                    if let Some(len) = header.to_ascii_lowercase().strip_prefix("content-length: ")
                    {
                        let mut body = vec![0; len.parse().unwrap()];
                        stream.read_exact(&mut body).await.unwrap();
                    }
                }
                let handshake_done = {
                    let mut log = records.lock().unwrap();
                    log.push(line.to_owned());
                    log.len() > 2
                };
                patched |= line == PATCH;
                if handshake_done && (!gui || patched) && line == route && !injected {
                    injected = true;
                    match fault {
                        Fault::Drop => (),
                        Fault::Malformed => stream.write_all(b"not-http\r\n\r\n").await.unwrap(),
                        Fault::Complete(code) | Fault::Stall(code) | Fault::Eof(code) => {
                            let header = format!("HTTP/1.1 {code} Response\r\nContent-Length: 2\r\nConnection: close\r\n\r\n");
                            stream.write_all(header.as_bytes()).await.unwrap();
                            match fault {
                                Fault::Complete(_) => stream.write_all(b"{}").await.unwrap(),
                                Fault::Stall(_) => stalled.push(stream),
                                _ => (),
                            }
                        }
                    }
                    continue;
                }
                let (cookie, body) = match line {
                    VERSION if patched => (
                        "",
                        r#"{"version":"v2.33.2","os":"linux","arch":"amd64","longVersion":"after GUI reload"}"#,
                    ),
                    VERSION => ("", r#"{"version":"v2.33.2","os":"linux","arch":"amd64"}"#),
                    STATUS => (
                        "",
                        r#"{"myID":"AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA","startTime":"generation-one"}"#,
                    ),
                    QUERY => (
                        "",
                        r#"{"running":"v2.33.2","latest":"v2.33.3","newer":true,"majorNewer":false}"#,
                    ),
                    GUI => (
                        "",
                        if patched {
                            r#"{"enabled":true,"authMode":"static","user":"synthetic-user","password":"synthetic-hash","apiKey":"synthetic-key","metricsWithoutAuth":false,"theme":"new","debugging":false,"insecureAdminAccess":false,"insecureSkipHostcheck":false,"insecureAllowFrameLoading":false,"sendBasicAuthPrompt":true,"sessionCookieDurationS":30,"sessionCookiePath":"/"}"#
                        } else {
                            r#"{"enabled":true,"authMode":"static","user":"synthetic-user","password":"synthetic-hash","apiKey":"synthetic-key","metricsWithoutAuth":false,"theme":"old","debugging":false,"insecureAdminAccess":false,"insecureSkipHostcheck":false,"insecureAllowFrameLoading":false,"sendBasicAuthPrompt":true,"sessionCookieDurationS":30,"sessionCookiePath":"/"}"#
                        },
                    ),
                    PATCH => ("", "{}"),
                    "GET /rest/system/config/insync" => ("", r#"{"configInSync":true}"#),
                    "GET /" => (
                        "Set-Cookie: CSRF-Token-AAAAAAA=synthetic-csrf; Path=/\r\n",
                        "{}",
                    ),
                    LOGIN => (
                        "Set-Cookie: sessionid-AAAAAAA=synthetic-session; Path=/\r\n",
                        "{}",
                    ),
                    _ => panic!("unexpected request {line}"),
                };
                let reply = format!("HTTP/1.1 200 OK\r\n{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len());
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let endpoint = ManagementEndpoint::http(&format!("http://{address}")).unwrap();
        let options = ConnectOptions::new(endpoint, ApiKey::new("synthetic-key").unwrap())
            .request_timeout(if outer { LONG } else { SHORT })
            .unwrap();
        let mut client = Client::connect(options)
            .await
            .unwrap()
            .with_transient_read_retries();
        // Isolate each case from concurrent tests using the same synthetic identity.
        client.read_retry_budget = Arc::new(ReadRetryBudget::default());
        Self {
            client,
            requests,
            server,
        }
    }

    fn count(&self, route: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|line| *line == route)
            .count()
    }

    fn verify(&self, decision: Option<ReadRetryDecision>, retry: bool) {
        assert!(!self.server.is_finished());
        assert_eq!(
            decision,
            Some(if retry {
                ReadRetryDecision::Permitted
            } else {
                ReadRetryDecision::CauseNotEligible
            })
        );
        assert_eq!(
            self.client.read_retry_budget.reservations(),
            usize::from(retry)
        );
    }
}

fn verify_timeout(error: &Error, outer: bool, deadline_operation: &str) {
    let Error::Timeout { operation } = error else {
        panic!("expected timeout, received {error:?}");
    };
    assert_eq!(*operation == deadline_operation, outer, "{error:?}");
}

async fn kernel(route: &'static str, fault: Fault, outer: bool) {
    let peer = Peer::start(route, false, fault, outer).await;
    let report = peer
        .client
        .upgrades()
        .query_provider(OperationOptions::new(if outer {
            Duration::from_millis(650)
        } else {
            LONG
        }))
        .await
        .unwrap();
    let retry = matches!(fault, Fault::Stall(200));
    peer.verify(report.retry_decision, retry);
    assert_eq!(peer.count(VERSION), 2 + usize::from(retry));
    assert_eq!(
        peer.count(QUERY),
        if route == QUERY {
            1 + usize::from(retry)
        } else {
            0
        }
    );
    assert_eq!(report.final_attempt.result.is_ok(), retry);
    if let Fault::Stall(status) = fault {
        let (receipt, error) = match &report.first_failed_attempt {
            Some(first) => (&first.receipt, &first.source),
            None => (
                &report.final_attempt.receipt,
                report.final_attempt.result.as_ref().unwrap_err(),
            ),
        };
        verify_timeout(error, outer, "check the kernel release");
        if route == QUERY {
            assert_eq!(
                receipt.dispatch(),
                UpgradeDispatch::Http {
                    status: Some(status),
                    complete: false
                }
            );
        }
    }
}

async fn gui(route: &'static str, fault: Fault, outer: bool) {
    let peer = Peer::start(route, true, fault, outer).await;
    let report = peer
        .client
        .admin()
        .change_gui_credentials(
            &GuiCredentials::new("synthetic-user", "synthetic-password").unwrap(),
            OperationOptions::new(Duration::from_secs(4)),
        )
        .await
        .unwrap();
    let retry = matches!(fault, Fault::Drop | Fault::Stall(200));
    peer.verify(report.retry_decision, retry);
    assert_eq!(peer.count(PATCH), 1);
    assert_eq!(report.reconnect_attempts, 1 + u8::from(retry));
    assert_eq!(peer.count(LOGIN), usize::from(retry));
    assert_eq!(peer.count("GET /"), usize::from(retry));
    if matches!(fault, Fault::Stall(_)) {
        let error = report
            .first_reconnect_error
            .as_ref()
            .or(report.observation_error.as_ref())
            .unwrap();
        verify_timeout(error, outer, "check local GUI credentials after update");
    }
    if retry {
        assert!(report.login.unwrap().is_ok());
    } else {
        assert!(report.login.is_none());
        assert_eq!(peer.requests.lock().unwrap().last().unwrap(), route);
        let requests = peer.requests.lock().unwrap();
        let after_patch = requests.iter().skip_while(|line| *line != PATCH).skip(1);
        assert_eq!(after_patch.filter(|line| *line == route).count(), 1);
    }
}

#[tokio::test]
async fn completed_refusals_protocol_errors_and_disconnects() {
    for fault in [
        Fault::Complete(401),
        Fault::Complete(403),
        Fault::Complete(500),
        Fault::Malformed,
        Fault::Eof(403),
        Fault::Drop,
    ] {
        kernel(QUERY, fault, false).await;
        gui(VERSION, fault, false).await;
    }
}

#[tokio::test]
async fn stalled_kernel_and_reconnect_responses() {
    for outer in [false, true] {
        let check = |code| {
            Box::pin(async move {
                tokio::join!(
                    kernel(QUERY, Fault::Stall(code), outer),
                    gui(VERSION, Fault::Stall(code), outer)
                );
            })
        };
        tokio::join!(
            check(401),
            check(403),
            check(500),
            check(200),
            kernel(VERSION, Fault::Stall(403), outer),
            kernel(STATUS, Fault::Stall(500), outer),
            gui(STATUS, Fault::Stall(403), outer),
            gui(GUI, Fault::Stall(500), outer)
        );
    }
}

#[tokio::test]
async fn stalled_owned_installation_identity_cannot_reserve_a_retry() {
    for outer in [false, true] {
        for code in [401, 403, 500] {
            let peer = Peer::start(STATUS, false, Fault::Stall(code), outer).await;
            let temp = tempfile::tempdir().unwrap();
            let owner = fixture_owner(&peer, &temp);
            let context = OperationOptions::new(LONG).start().unwrap();
            let mut attempts = 0;
            let deadline = if outer {
                Instant::now() + SHORT
            } else {
                context.deadline
            };
            let (headers, result) = owner
                .first_installation_identity(&context, deadline, &mut attempts)
                .await;
            let error = result.unwrap_err();
            verify_timeout(
                &error,
                outer,
                "check the running VerySync program before installation",
            );
            let decision = ReadRetryExecutor::reserve(
                owner.client(),
                true,
                context.deadline,
                Duration::ZERO,
                headers,
                &error,
            );
            peer.verify(decision.err(), false);
            assert_eq!(attempts, 1);
            assert_eq!(peer.count(STATUS), 2);
        }
    }
}

fn fixture_owner(peer: &Peer, temp: &tempfile::TempDir) -> ManagedInstance {
    let state = temp.path().join("state");
    // No process, executable or state is needed for the generation-bracketed reads.
    ManagedInstance {
        options: ManagedOptions::new(
            LocalProgram::new(temp.path().join("unused")).unwrap(),
            &state,
            peer.client.endpoint().clone(),
        )
        .unwrap()
        .with_transient_read_retries(),
        client: peer.client.clone(),
        info: ProgramInfo {
            sha256: [0; 32],
            version: "v2.33.2".into(),
        },
        state,
        pid: 0,
        _owner: mpsc::channel().0,
        exit: watch::channel(None).1,
        log_health: None,
        shutdown_admission: Arc::default(),
        state_ready_for_backup: false,
        generation: [1; 32],
        pending_startup: Arc::default(),
        cli_program: Arc::default(),
    }
}

#[tokio::test]
async fn borrowed_domains_share_one_client_and_gui_reload_reauthenticates_once() {
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let client = &peer.client;
    for borrowed in [
        client.admin().0,
        client.devices().0,
        client.files().0,
        client.folders().0,
        client.sync().0,
        client.local_sync().0,
        client.network().0,
        client.upgrades().0,
    ] {
        assert!(std::ptr::eq(client, borrowed));
    }
    let temp = tempfile::tempdir().unwrap();
    let mut owner = fixture_owner(&peer, &temp);
    let patch = crate::GuiPreferencesPatch::default().theme("new");
    let report = owner
        .change_preferences(
            crate::PreferenceChange::Gui(&patch),
            OperationOptions::new(LONG),
        )
        .await
        .unwrap();
    assert_eq!(report.matching_fields, Some(1), "{report:?}");
    let fresh = report.client.unwrap();
    assert!(client.instance().version.long_version.is_none());
    assert_eq!(
        owner.client().instance().version.long_version.as_deref(),
        Some("after GUI reload")
    );
    assert_eq!(peer.count(PATCH), 1);
    let requests = peer.requests.lock().unwrap().clone();
    let patch_index = requests.iter().position(|r| r == PATCH).unwrap();
    assert_eq!(
        requests[patch_index + 1..]
            .iter()
            .filter(|r| *r == VERSION)
            .count(),
        1
    );
    assert!(Arc::ptr_eq(
        &fresh.read_retry_budget,
        &client.read_retry_budget
    ));
    assert!(Arc::ptr_eq(
        &owner.client().read_retry_budget,
        &fresh.read_retry_budget
    ));
    let _guard = client.test_hold_write_gate().await;
    assert!(tokio::time::timeout(
        Duration::from_millis(20),
        owner.client().test_hold_write_gate()
    )
    .await
    .is_err());
}

#[tokio::test]
async fn owned_archive_receipt_binds_owner_and_target_before_archive_failure() {
    use sha2::{Digest, Sha256};
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let temp = tempfile::tempdir().unwrap();
    let mut owner = fixture_owner(&peer, &temp);
    std::fs::write(owner.selected_program().path(), b"synthetic program").unwrap();
    owner.info.sha256 = Sha256::digest(b"synthetic program").into();
    let target = crate::official_programs()
        .unwrap()
        .into_iter()
        .find(|p| {
            p.target()
                == crate::ProgramTarget::new(
                    crate::ProgramOs::Linux,
                    crate::ProgramArchitecture::Amd64,
                    crate::BuildVariant::Standard,
                )
        })
        .unwrap();
    let outcome = owner
        .upload_kernel_upgrade(
            temp.path().join("absent"),
            &target,
            OperationOptions::new(LONG),
        )
        .await
        .unwrap();
    assert!(outcome.result.is_err());
    assert_eq!(outcome.receipt.owner_generation(), Some(owner.generation));
    assert_eq!(
        outcome.receipt.previous_program_sha256(),
        Some(owner.info.sha256),
        "{:?}",
        outcome.result
    );
    assert!(outcome.receipt.target_program_sha256().is_some());
    assert_eq!(
        outcome.receipt.archive_sha256(),
        Some(target.archive_sha256())
    );
    assert_eq!(peer.requests.lock().unwrap().len(), 2);
}

// Exercise the real owner thread and state locks with a disposable process.
// The loopback peer supplies management responses independently of the script.
#[cfg(unix)]
#[tokio::test]
async fn restart_swaps_program_recovers_failed_generation_and_reconciles_stopped_cli() {
    use crate::managed::{native, state::StateLease, KernelUpgradeCommand};
    use rmpv::Value;
    use std::{fs, io::Write, os::unix::fs::PermissionsExt};
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    let lease = StateLease::acquire(&state).unwrap();
    let identity = peer.client.instance().device_id.as_str();
    let config = Value::Map(vec![
        ("1".into(), 54.into()),
        (
            "4".into(),
            Value::Map(vec![
                ("4".into(), "synthetic".into()),
                ("6".into(), "synthetic-private-key-for-tests".into()),
            ]),
        ),
        ("5".into(), Value::Map(vec![("77".into(), false.into())])),
        ("12".into(), Value::Map(vec![])),
    ]);
    let mut settings = Vec::new();
    rmpv::encode::write_value(&mut settings, &config).unwrap();
    for (name, bytes) in [
        ("key.pem", b"fixture".as_slice()),
        ("cert.pem", b"fixture"),
        (".verysync-sidecar-identity", identity.as_bytes()),
        (".verysync-sidecar-configured", b"1"),
        ("setting.dat", &settings),
        ("verysync.lock", b""),
    ] {
        native::create_private(&state.join(name))
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }
    drop(lease);
    let program = |name: &str| {
        let path = temp.path().join(name);
        let script = format!(
            r#"#!/bin/sh
# {name}
case "$1" in
version) echo 'verysync v2.33.2' ;;
device-id) echo '{identity}' ;;
serve) while [ ! -f stop ]; do /bin/sleep 0.03; done ;;
upgrade) /bin/cp "$0" "$0.next" && echo '# replaced' >> "$0.next" && /bin/mv "$0.next" "$0" ;;
*) exit 2 ;;
esac
"#
        );
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        LocalProgram::new(path).unwrap()
    };
    let options =
        ManagedOptions::new(program("first"), &state, peer.client.endpoint().clone()).unwrap();
    let mut owner = ManagedInstance::start(options).await.unwrap();
    let stop = state.join("stop");
    let configured = state.join(".verysync-sidecar-configured");
    fs::write(&stop, []).unwrap();
    assert_eq!(owner.wait_for_exit().await.unwrap().code, Some(0));
    fs::remove_file(&stop).unwrap();
    let ready = owner.generation;
    fs::write(&configured, b"0").unwrap();
    let failed = owner
        .restart(Some(program("second")), OperationOptions::new(LONG))
        .await
        .unwrap();
    assert!(failed.startup_error.is_some());
    assert!(owner.pending_startup.lock().unwrap().is_some());
    assert_eq!(ready, owner.generation);
    fs::write(&configured, b"1").unwrap();
    let retry = owner
        .restart(None, OperationOptions::new(LONG))
        .await
        .unwrap();
    assert!(retry.transition.is_some(), "{:?}", retry.startup_error);
    assert_ne!(ready, owner.generation);
    let previous = owner.program_info().sha256;
    fs::write(&stop, []).unwrap();
    assert_eq!(owner.wait_for_exit().await.unwrap().code, Some(0));
    fs::remove_file(&stop).unwrap();
    let cli = owner
        .run_cli_upgrade(KernelUpgradeCommand::Provider, None, LONG)
        .await
        .unwrap();
    assert_eq!(cli.result.unwrap().code, Some(0));
    let recovered = owner
        .restart(None, OperationOptions::new(LONG))
        .await
        .unwrap();
    assert!(
        recovered.transition.is_some(),
        "{:?}",
        recovered.startup_error
    );
    assert_ne!(previous, owner.program_info().sha256);
    fs::write(&stop, []).unwrap();
    assert_eq!(owner.wait_for_exit().await.unwrap().code, Some(0));
}
