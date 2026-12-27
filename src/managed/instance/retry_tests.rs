//! Exercise the real management reads against a synthetic loopback peer.
use super::*;
use crate::{
    internal::retry::{ReadRetryBudget, ReadRetryExecutor},
    GuiCredentials, LocalProgram, ManagementEndpoint, OperationOptions, ReadRetryDecision,
    UpgradeDispatch,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};

const VERSION: &str = "GET /rest/system/version";
const STATUS: &str = "GET /rest/system/status";
const QUERY: &str = "GET /rest/system/upgrade";
const SHUTDOWN: &str = "POST /rest/system/shutdown";
const PATCH: &str = "PATCH /rest/config/gui";
const GUI: &str = "GET /rest/config/gui";
const LOGIN: &str = "POST /rest/noauth/auth/password";
const SHORT: Duration = Duration::from_millis(500);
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
        let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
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
                    PATCH | SHUTDOWN => ("", "{}"),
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
            .request_timeout(crate::NonZeroTimeout::new(if outer { LONG } else { SHORT }).unwrap());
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
    let Error::Timeout { operation, .. } = error else {
        panic!("expected timeout, received {error:?}");
    };
    assert_eq!(*operation == deadline_operation, outer, "{error:?}");
}

async fn kernel(route: &'static str, fault: Fault, outer: bool) {
    let peer = Peer::start(route, false, fault, outer).await;
    let report = peer
        .client
        .upgrades()
        .query_provider(OperationOptions::new(
            crate::NonZeroTimeout::new(if outer {
                Duration::from_millis(650)
            } else {
                LONG
            })
            .unwrap(),
        ))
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
            OperationOptions::new(crate::NonZeroTimeout::new(Duration::from_secs(4)).unwrap()),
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
            let context = OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap())
                .start()
                .unwrap();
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
            LocalProgram::new(
                crate::LocalAbsolutePath::parse(temp.path().join("unused"))
                    .expect("absolute fixture path"),
            ),
            crate::LocalAbsolutePath::parse(&state).unwrap(),
            crate::managed::ManagedBindTarget::LoopbackHttp {
                endpoint: crate::managed::LoopbackEndpoint::new(peer.client.endpoint().clone())
                    .unwrap(),
                local_api: crate::managed::HttpLocalApiPolicy::Preserve,
            },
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
            OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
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
    use crate::managed::upgrade_observation::tests::{linux_program, mirror_spec, AMD64_DIGEST};
    use sha2::{Digest, Sha256};
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let temp = tempfile::tempdir().unwrap();
    let mut owner = fixture_owner(&peer, &temp);
    std::fs::write(owner.selected_program().path(), b"synthetic program").unwrap();
    owner.info.sha256 = Sha256::digest(b"synthetic program").into();
    let bundled = linux_program(crate::ProgramArchitecture::Amd64);
    let mirror = crate::OfficialProgram::from_pinned_manifest(mirror_spec(&bundled)).unwrap();
    for target in [bundled, mirror] {
        let outcome = owner
            .upload_kernel_upgrade(
                crate::LocalAbsolutePath::parse(temp.path().join("absent")).unwrap(),
                &target,
                OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
            )
            .await
            .unwrap();
        let error = outcome.result.as_ref().unwrap_err();
        assert!(matches!(error, Error::LocalIo { .. }), "{error:?}");
        assert_eq!(
            error.location().entry(),
            "ManagedInstance::upload_kernel_upgrade"
        );
        assert_eq!(error.location().parameter(), None);
        assert_eq!(outcome.receipt.owner_generation(), Some(owner.generation));
        assert_eq!(
            outcome.receipt.previous_program_sha256(),
            Some(owner.info.sha256),
            "{:?}",
            outcome.result
        );
        assert_eq!(
            outcome.receipt.target_program_sha256(),
            crate::internal::hex_digest::decode_fixed(AMD64_DIGEST)
        );
        assert_eq!(
            outcome.receipt.archive_sha256(),
            Some(target.archive_sha256())
        );
    }
    assert_eq!(peer.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn owned_archive_receipt_rejects_mismatched_targets_before_intent_or_dispatch() {
    use crate::managed::{
        upgrade_observation::tests::{linux_program, mirror_spec, AMD64_DIGEST},
        KernelInstallationOutcome, KernelUpgradeCommand, UpgradeCheckpointStage,
    };
    use crate::{releases::PinnedProgramSpec, OfficialProgram, ProgramArchitecture};
    use sha2::{Digest, Sha256};

    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let temp = tempfile::tempdir().unwrap();
    let mut owner = fixture_owner(&peer, &temp);
    let generation = owner.generation;
    let archive = temp.path().join("absent");
    std::fs::write(owner.selected_program().path(), b"synthetic program").unwrap();
    owner.info.sha256 = Sha256::digest(b"synthetic program").into();
    let mirror = mirror_spec(&linux_program(ProgramArchitecture::Amd64));
    let arm = mirror_spec(&linux_program(ProgramArchitecture::Arm64));
    let stages = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let options = || {
        let stages = stages.clone();
        OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()).save_upgrade_checkpoints(
            move |checkpoint| {
                stages.lock().unwrap().push(checkpoint.stage);
                std::future::ready(Ok::<_, std::io::Error>(()))
            },
        )
    };
    let invalid = [
        PinnedProgramSpec::new(
            mirror.version().clone(),
            mirror.target(),
            mirror.url().clone(),
            mirror.archive_bytes(),
            arm.archive_sha256().to_owned(),
            mirror.format(),
            mirror.executable_name().to_owned(),
        ),
        mirror.with_binary_sha256("00".repeat(32)),
    ]
    .map(|spec| OfficialProgram::from_pinned_manifest(spec).unwrap());

    for target in &invalid {
        let upload = owner
            .upload_kernel_upgrade(
                crate::LocalAbsolutePath::parse(&archive).unwrap(),
                target,
                options(),
            )
            .await
            .unwrap();
        assert!(matches!(upload.result, Err(Error::InvalidInput { .. })));
        assert_eq!(upload.receipt.dispatch(), UpgradeDispatch::Preparing);
        assert_eq!(upload.receipt.target_program_sha256(), None);
        let cli = owner
            .run_cli_upgrade(
                KernelUpgradeCommand::Provider,
                Some(target),
                crate::NonZeroTimeout::new(LONG).unwrap(),
            )
            .await
            .unwrap();
        assert!(matches!(cli.result, Err(Error::InvalidInput { .. })));
        assert_eq!(cli.receipt.dispatch(), UpgradeDispatch::Preparing);
        assert_eq!(cli.receipt.target_program_sha256(), None);
    }

    // Model a matching owner digest. Invalid pins must fail before reading the synthetic file.
    owner.info.sha256 = crate::internal::hex_digest::decode_fixed(AMD64_DIGEST).unwrap();
    for target in &invalid {
        let install = owner
            .install_kernel_upgrade(
                crate::LocalAbsolutePath::parse(&archive).unwrap(),
                target,
                options(),
            )
            .await
            .unwrap();
        let ready = owner
            .upgrade_kernel_and_wait_ready(
                crate::LocalAbsolutePath::parse(&archive).unwrap(),
                target,
                options(),
            )
            .await
            .unwrap();
        assert!(!ready.sdk_start_attempted);
        for report in [install, ready.installation] {
            assert_eq!(report.outcome, KernelInstallationOutcome::NotInstalled);
            assert_eq!(report.admission_attempts, 0);
            assert!(matches!(
                report.installation.result,
                Err(Error::InvalidInput { .. })
            ));
            assert_eq!(
                report.installation.receipt.dispatch(),
                UpgradeDispatch::Preparing
            );
            assert_eq!(report.installation.receipt.target_program_sha256(), None);
        }
    }
    assert_eq!(
        *stages.lock().unwrap(),
        vec![UpgradeCheckpointStage::RequestFinished; 4]
    );
    assert_eq!(owner.generation, generation);
    assert_eq!(peer.requests.lock().unwrap().len(), 2);
}

// Exercise the real owner thread and state locks with a disposable process.
// The loopback peer supplies management responses independently of the script.
#[cfg(unix)]
async fn running_owner(peer: &Peer) -> (tempfile::TempDir, ManagedInstance, LocalProgram) {
    use crate::managed::{native, state::StateLease};
    use rmpv::Value;
    use std::{fs, io::Write, os::unix::fs::PermissionsExt};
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
serve)
    while [ ! -f stop ]; do
        [ -d "$PWD" ] || exit 1
        if [ -f probe ]; then echo alive > observed; fi
        /bin/sleep 0.03
    done
    if [ -f crash ]; then
        /bin/cat < "crash-stdout" || exit 24
        echo 'synthetic crash' >&2
        exit 23
    fi
    if [ -s stop ]; then exit "$(/bin/cat stop)"; fi ;;
debug) exit 0 ;;
upgrade) if [ -f pause ]; then echo ready > entered; exec /bin/sleep 15; fi
/bin/cp "$0" "$0.next" && echo '# replaced' >> "$0.next" && /bin/mv "$0.next" "$0" ;;
*) exit 2 ;;
esac
"#
        );
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        LocalProgram::new(crate::LocalAbsolutePath::parse(path).expect("absolute fixture path"))
    };
    let options = ManagedOptions::new(
        program("first"),
        crate::LocalAbsolutePath::parse(&state).unwrap(),
        crate::managed::ManagedBindTarget::LoopbackHttp {
            endpoint: crate::managed::LoopbackEndpoint::new(peer.client.endpoint().clone())
                .unwrap(),
            local_api: crate::managed::HttpLocalApiPolicy::Preserve,
        },
    )
    .unwrap();
    let second = program("second");
    let owner = ManagedInstance::start(options).await.unwrap();
    (temp, owner, second)
}

#[cfg(unix)]
#[tokio::test]
async fn restart_swaps_program_recovers_failed_generation_and_reconciles_stopped_cli() {
    use crate::managed::KernelUpgradeCommand;
    use std::fs;
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let (_temp, mut owner, second) = running_owner(&peer).await;
    let state = owner.state_directory().to_owned();
    let stop = state.join("stop");
    let configured = state.join(".verysync-sidecar-configured");
    fs::write(&stop, []).unwrap();
    assert_eq!(owner.wait_for_exit().await.unwrap().code, Some(0));
    fs::remove_file(&stop).unwrap();
    let ready = owner.generation;
    fs::write(&configured, b"0").unwrap();
    let failed = owner
        .restart(
            Some(second),
            OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
        )
        .await
        .unwrap();
    assert!(failed.startup_error.is_some());
    assert!(owner.pending_startup.lock().unwrap().is_some());
    assert_eq!(ready, owner.generation);
    fs::write(&configured, b"1").unwrap();
    let retry = owner
        .restart(
            None,
            OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
        )
        .await
        .unwrap();
    assert!(retry.transition.is_some(), "{:?}", retry.startup_error);
    assert_ne!(ready, owner.generation);
    let previous = owner.program_info().sha256;
    fs::write(&stop, []).unwrap();
    assert_eq!(owner.wait_for_exit().await.unwrap().code, Some(0));
    fs::remove_file(&stop).unwrap();
    let cli = owner
        .run_cli_upgrade(
            KernelUpgradeCommand::Provider,
            None,
            crate::NonZeroTimeout::new(LONG).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cli.result.unwrap().code, Some(0));
    let recovered = owner
        .restart(
            None,
            OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
        )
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

#[cfg(unix)]
async fn stop_script(owner: &mut ManagedInstance) {
    let stop = owner.state_directory().join("stop");
    std::fs::write(&stop, []).unwrap();
    let exit = tokio::time::timeout(LONG, owner.wait_for_exit())
        .await
        .unwrap()
        .unwrap();
    assert!(exit.tree_stopped && exit.state_released && exit.code == Some(0));
    std::fs::remove_file(stop).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn stopped_database_commands_preserve_restart_and_distinguish_clean_records() {
    use crate::managed::{state::StateLease, DatabaseCommand};
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let (_temp, mut owner, _) = running_owner(&peer).await;
    stop_script(&mut owner).await;
    for (command, clean) in [
        (DatabaseCommand::ResetAll, false),
        (DatabaseCommand::Statistics, true),
    ] {
        let old = owner.control_generation();
        let exit = owner
            .run_database_command(command, crate::NonZeroTimeout::new(LONG).unwrap())
            .await
            .unwrap();
        assert!(exit.tree_stopped && exit.code == Some(0));
        let lease = StateLease::acquire_for_restart(owner.state_directory()).unwrap();
        let digest = owner.program_info().sha256;
        lease
            .require_stopped_generation(owner.generation, digest, false)
            .unwrap();
        assert_eq!(
            lease
                .require_stopped_generation(owner.generation, digest, true)
                .is_ok(),
            clean
        );
        if !clean {
            assert!(!owner.state_ready_for_backup);
        }
        drop(lease);
        let result = owner
            .restart(
                None,
                OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
            )
            .await
            .unwrap();
        assert!(result.transition.is_some(), "{:?}", result.startup_error);
        assert!(owner
            .shutdown_control_generation(&old, crate::NonZeroTimeout::new(LONG).unwrap())
            .await
            .is_err());
        assert_eq!(peer.count(SHUTDOWN), 0);
        stop_script(&mut owner).await;
        assert!(owner.state_ready_for_backup);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn timed_out_upgrade_reconciles_without_restoring_backup_eligibility() {
    use crate::managed::KernelUpgradeCommand;
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let (_temp, mut owner, _) = running_owner(&peer).await;
    stop_script(&mut owner).await;
    std::fs::write(owner.state_directory().join("pause"), []).unwrap();
    let operation = owner
        .run_cli_upgrade(
            KernelUpgradeCommand::Provider,
            None,
            crate::NonZeroTimeout::new(Duration::from_millis(600)).unwrap(),
        )
        .await
        .unwrap();
    assert!(operation.result.is_err());
    assert!(owner.state_directory().join("entered").exists());
    assert!(!owner.state_ready_for_backup);
    let result = owner
        .restart(
            None,
            OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
        )
        .await
        .unwrap();
    assert!(result.transition.is_some(), "{:?}", result.startup_error);
    stop_script(&mut owner).await;
}

#[cfg(unix)]
#[tokio::test]
async fn cancelled_upgrade_only_recovers_an_unchanged_program_after_reaping() {
    use crate::managed::{state::StateLease, KernelUpgradeCommand};
    use std::fs;
    for changed in [false, true] {
        let peer = Peer::start("unused", false, Fault::Drop, true).await;
        let (_temp, mut owner, second) = running_owner(&peer).await;
        stop_script(&mut owner).await;
        let state = owner.state_directory().to_owned();
        let selected = owner.selected_program().path().to_owned();
        fs::write(state.join("pause"), []).unwrap();
        let mut pending = Box::pin(owner.run_cli_upgrade(
            KernelUpgradeCommand::Provider,
            None,
            crate::NonZeroTimeout::new(LONG).unwrap(),
        ));
        tokio::select! {
            r = &mut pending => panic!("early completion {r:?}"),
            _ = async { while !state.join("entered").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }} => {}
        }
        if changed {
            fs::rename(second.path(), selected).unwrap();
        }
        drop(pending);
        let lease = tokio::time::timeout(LONG, async {
            loop {
                if let Ok(lease) = StateLease::acquire_for_restart(&state) {
                    break lease;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(!owner.state_ready_for_backup);
        assert_eq!(owner.cli_program.lock().unwrap().is_some(), !changed);
        assert!(lease
            .require_stopped_generation(owner.generation, owner.program_info().sha256, true)
            .is_err());
        drop(lease);
        let result = owner
            .restart(
                None,
                OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
            )
            .await
            .unwrap();
        assert!(result.startup_attempted);
        assert_eq!(
            result.transition.is_some(),
            !changed,
            "{:?}",
            result.startup_error
        );
        if changed {
            assert!(result.startup_error.is_some());
        } else {
            stop_script(&mut owner).await;
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn guarded_shutdown_keeps_both_exit_observations_and_original_errors() {
    for delay in [Some(100), Some(800), None] {
        let peer = Peer::start("unused", false, Fault::Drop, true).await;
        let (_temp, mut owner, _) = running_owner(&peer).await;
        let generation = owner.control_generation();
        let stop = owner.state_directory().join("stop");
        let budget = Duration::from_millis(if delay.is_some() { 1200 } else { 400 });
        let signal = async {
            if let Some(ms) = delay {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                std::fs::write(stop, []).unwrap();
            }
        };
        let (_, result) = tokio::join!(
            signal,
            owner.shutdown_control_generation(
                &generation,
                crate::NonZeroTimeout::new(budget).unwrap()
            )
        );
        assert_eq!(peer.count(SHUTDOWN), 1);
        if delay.is_some() {
            let exit = result.unwrap();
            assert_eq!(exit, owner.exit_snapshot().unwrap());
            assert!(
                exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0)
            );
        } else {
            assert!(matches!(result, Err(Error::Timeout { .. })), "{result:?}");
            stop_script(&mut owner).await;
        }
    }
    let peer = Peer::start(SHUTDOWN, false, Fault::Complete(403), true).await;
    let (_temp, mut owner, _) = running_owner(&peer).await;
    let result = owner
        .shutdown_control_generation(
            &owner.control_generation(),
            crate::NonZeroTimeout::new(LONG).unwrap(),
        )
        .await;
    assert!(
        matches!(result, Err(Error::AccessDenied { .. })),
        "{result:?}"
    );
    assert_eq!(peer.count(SHUTDOWN), 1);
    stop_script(&mut owner).await;
}

#[tokio::test]
async fn gui_preferences_respect_denials_deadlines_and_shared_retry_admission() {
    for (fault, enabled, outer) in [
        (Fault::Complete(403), false, false),
        (Fault::Drop, false, false),
        (Fault::Complete(403), true, false),
        (Fault::Complete(401), true, false),
        (Fault::Complete(500), true, false),
        (Fault::Malformed, true, false),
        (Fault::Stall(403), true, false),
        (Fault::Stall(500), true, true),
        (Fault::Stall(200), true, false),
        (Fault::Drop, true, false),
    ] {
        let peer = Peer::start(VERSION, true, fault, outer).await;
        let temp = tempfile::tempdir().unwrap();
        let mut owner = fixture_owner(&peer, &temp);
        let patch = crate::GuiPreferencesPatch::default().theme("new");
        let change = crate::PreferenceChange::Gui(&patch);
        let options = OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap());
        let report = if enabled {
            owner.change_preferences(change, options).await
        } else {
            peer.client
                .admin()
                .change_preferences(change, options.without_read_retry())
                .await
        }
        .unwrap();
        let retry = enabled && matches!(fault, Fault::Drop | Fault::Stall(200));
        assert_eq!(peer.count(PATCH), 1);
        let requests = peer.requests.lock().unwrap().clone();
        let after = requests.iter().skip_while(|r| *r != PATCH).skip(1);
        assert_eq!(
            after.filter(|r| *r == VERSION).count(),
            1 + usize::from(retry),
            "{fault:?} {report:?}"
        );
        assert_eq!(
            peer.client.read_retry_budget.reservations(),
            usize::from(retry)
        );
        if retry {
            assert_eq!(report.matching_fields, Some(1));
            assert!(report.observation_error.is_none());
            assert!(report.client.is_some());
            assert_eq!(
                owner.client().instance().device_id,
                peer.client.instance().device_id
            );
            assert_eq!(
                owner.client().instance().version.long_version.as_deref(),
                Some("after GUI reload")
            );
            assert!(Arc::ptr_eq(
                &owner.client().read_retry_budget,
                &peer.client.read_retry_budget
            ));
            let _guard = peer.client.test_hold_write_gate().await;
            assert!(tokio::time::timeout(
                Duration::from_millis(20),
                owner.client().test_hold_write_gate()
            )
            .await
            .is_err());
        } else {
            assert!(report.observation_error.is_some(), "{fault:?}");
            if matches!(fault, Fault::Complete(403)) {
                assert!(
                    matches!(report.observation_error, Some(Error::AccessDenied { .. })),
                    "{report:?}"
                );
            }
            assert!(report.client.is_none());
        }
    }
}

#[tokio::test]
async fn managed_workflow_frames_stay_bounded() {
    fn bounded<T: std::future::Future>(future: T) {
        let bytes = std::mem::size_of_val(&future);
        assert!(
            bytes <= 12 * 1024,
            "{} uses {bytes} bytes",
            std::any::type_name::<T>()
        );
    }
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let temp = tempfile::tempdir().unwrap();
    let mut owner = fixture_owner(&peer, &temp);
    let target = crate::official_programs().unwrap().remove(0);
    let options = || OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap());
    bounded(ManagedInstance::start(owner.options.clone()));
    bounded(owner.restart(None, options()));
    bounded(owner.shutdown(options()));
    bounded(owner.install_kernel_upgrade(
        crate::LocalAbsolutePath::parse(temp.path()).unwrap(),
        &target,
        options(),
    ));
    bounded(owner.upgrade_kernel_and_wait_ready(
        crate::LocalAbsolutePath::parse(temp.path()).unwrap(),
        &target,
        options(),
    ));
    bounded(owner.change_preferences(
        crate::PreferenceChange::Gui(&crate::GuiPreferencesPatch::default()),
        options(),
    ));
}

#[cfg(unix)]
fn signal_exit(stop: &Path, code: i32) {
    let pending = stop.with_extension("pending");
    std::fs::write(&pending, code.to_string()).unwrap();
    std::fs::rename(pending, stop).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn native_relaunch_exits_require_the_original_generation_program_and_identity() {
    use crate::{managed::StateBackupOptions, OperationCompletion};
    for code in [3, 4] {
        let peer = Peer::start("unused", false, Fault::Drop, true).await;
        let (temp, mut owner, _) = running_owner(&peer).await;
        let stop = owner.state_directory().join("stop");
        signal_exit(&stop, code);
        assert_eq!(owner.wait_for_exit().await.unwrap().code, Some(code));
        std::fs::remove_file(stop).unwrap();
        let backup = StateBackupOptions::new(
            crate::LocalAbsolutePath::parse(temp.path().join("backup")).unwrap(),
        )
        .unwrap();
        assert!(owner.backup_state(backup).await.is_err());
        let identity = owner.state_directory().join(".verysync-sidecar-identity");
        let original = std::fs::read(&identity).unwrap();
        for mismatch in ["generation", "program", "identity"] {
            let generation = owner.generation;
            let digest = owner.info.sha256;
            match mismatch {
                "generation" => owner.generation[0] ^= 1,
                "program" => owner.info.sha256[0] ^= 1,
                _ => std::fs::write(
                    &identity,
                    "BAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA",
                )
                .unwrap(),
            }
            let failed = owner
                .restart(
                    None,
                    OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
                )
                .await
                .unwrap();
            assert!(
                failed.startup_attempted && failed.startup_error.is_some(),
                "{mismatch}"
            );
            assert_eq!(failed.completion(), OperationCompletion::PartiallyCompleted);
            owner.generation = generation;
            owner.info.sha256 = digest;
            std::fs::write(&identity, &original).unwrap();
        }
        let report = owner
            .restart(
                None,
                OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap()),
            )
            .await
            .unwrap();
        assert!(!report.shutdown.request.dispatched);
        assert_eq!(
            report.completion(),
            OperationCompletion::Completed,
            "{report:?}"
        );
        stop_script(&mut owner).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn restart_refuses_force_crash_and_nonzero_shutdown_responses() {
    for code in [None, Some(1), Some(3), Some(4)] {
        let peer = Peer::start("unused", false, Fault::Drop, true).await;
        let (_temp, mut owner, _) = running_owner(&peer).await;
        let stop = owner.state_directory().join("stop");
        let dispatched = matches!(code, Some(3 | 4));
        if code.is_none() {
            assert!(
                owner
                    .force_stop(crate::NonZeroTimeout::new(LONG).unwrap())
                    .await
                    .unwrap()
                    .forced
            );
        } else if !dispatched {
            signal_exit(&stop, 1);
            assert_eq!(owner.wait_for_exit().await.unwrap().code, code);
        }
        let signal = async {
            if dispatched {
                tokio::time::timeout(LONG, async {
                    while peer.count(SHUTDOWN) == 0 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                signal_exit(&stop, code.unwrap());
            }
        };
        let (_, report) = tokio::join!(
            signal,
            owner.restart(
                None,
                OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap())
            )
        );
        let report = report.unwrap();
        assert_eq!(report.shutdown.request.dispatched, dispatched);
        assert_eq!(report.shutdown.confirmed_exit().unwrap().code, code);
        assert!(!report.startup_attempted && report.transition.is_none());
        assert_eq!(report.completion(), crate::OperationCompletion::GoalNotMet);
        assert!(report.startup_error.is_none());
        assert_eq!(
            report.operation_summary().next_step,
            crate::OperationNextStep::ReviewBeforeNewOperation
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn restart_interrupted_before_first_startup_poll() {
    use crate::{OperationCompletion, OperationNextStep, OperationPhase};
    use std::task::{Context, Wake, Waker};
    use tokio::sync::{mpsc, watch};

    enum Interrupt {
        Cancel(watch::Sender<bool>),
        Expire(Duration),
    }
    impl Wake for Interrupt {
        fn wake(self: std::sync::Arc<Self>) {
            match &*self {
                Self::Cancel(sender) => {
                    sender.send_replace(true);
                }
                Self::Expire(delay) => {
                    // Keep the current poll inside Checking until the startup deadline passes.
                    std::thread::sleep(*delay);
                }
            };
        }
    }

    for code in [0, 3, 4] {
        let peer = Peer::start("unused", false, Fault::Drop, true).await;
        let (_temp, mut owner, _) = running_owner(&peer).await;
        signal_exit(&owner.state_directory().join("stop"), code);
        assert_eq!(owner.wait_for_exit().await.unwrap().code, Some(code));
        for expire in [false, true] {
            let (progress, mut receiver) = mpsc::channel(4);
            let (cancel, signal) = watch::channel(false);
            let timeout = if expire {
                Duration::from_millis(100)
            } else {
                LONG
            };
            let interrupt = if expire {
                Interrupt::Expire(timeout)
            } else {
                Interrupt::Cancel(cancel)
            };
            let waker = Waker::from(std::sync::Arc::new(interrupt));
            assert!(receiver
                .poll_recv(&mut Context::from_waker(&waker))
                .is_pending());
            let options = OperationOptions::new(crate::NonZeroTimeout::new(timeout).unwrap())
                .report_progress_to(progress)
                .cancel_wait_on(signal);
            let report = owner.restart(None, options).await.unwrap();
            assert_eq!(receiver.try_recv().unwrap(), OperationPhase::Checking);
            assert!(!report.startup_attempted && report.transition.is_none());
            if expire {
                assert!(
                    matches!(report.startup_error, Some(Error::Timeout { .. })),
                    "{report:?}"
                );
            } else {
                assert!(matches!(
                    report.startup_error,
                    Some(Error::Cancelled { .. })
                ));
            }
            assert_eq!(report.completion(), OperationCompletion::PartiallyCompleted);
            let summary = report.operation_summary();
            assert_eq!(summary.next_step, OperationNextStep::ReadCurrentState);
            assert!(summary.observation_error.is_some());
            assert!(report.to_string().contains("stopped"));
            assert!(!report
                .to_string()
                .contains("without a confirmed normal shutdown"));
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn committed_persistent_drop_releases_lease_without_opening_core_log() {
    use crate::managed::{native, state::StateLease, ManagedLifetime};
    use std::fs;
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let (_temp, mut owner, _) = running_owner(&peer).await;
    stop_script(&mut owner).await;
    let state = owner.state_directory().to_owned();
    let log = state.join(".verysync-sidecar-core.log");
    fs::remove_file(&log).unwrap();
    let options = owner.options.clone().lifetime(ManagedLifetime::Persistent);
    let persistent = ManagedInstance::start(options).await.unwrap();
    let pid = persistent.process_id();
    let observation = native::observe_test_descendant(pid, pid).unwrap();
    let mut exit = persistent.exit.clone();
    assert!(persistent.log_health().is_none());
    drop(persistent);
    let released = tokio::time::timeout(LONG, exit.changed()).await;
    let lease = StateLease::acquire_for_restart(&state);
    fs::write(state.join("probe"), []).unwrap();
    let alive = tokio::time::timeout(LONG, async {
        while !state.join("observed").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    fs::write(state.join("stop"), []).unwrap();
    tokio::time::timeout(LONG, async {
        while !observation.stopped().unwrap() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(released.unwrap().is_err());
    assert!(lease.is_ok());
    assert!(alive.is_ok());
    assert!(!log.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn owned_core_exit_preserves_stderr_after_stdout_rotation() {
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let (_temp, mut owner, _) = running_owner(&peer).await;
    let state = owner.state_directory().to_owned();
    std::fs::write(state.join("crash-stdout"), vec![b'0'; 80_000]).unwrap();
    std::fs::write(state.join("crash"), []).unwrap();
    std::fs::write(state.join("stop"), []).unwrap();
    let exit = tokio::time::timeout(LONG, owner.wait_for_exit())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit.code, Some(23));
    let bytes = exit.diagnostic.body_bytes();
    assert_eq!(bytes.len(), 65536);
    assert!(bytes.ends_with(b"synthetic crash\n"));
    assert_eq!(
        std::fs::read(state.join(".verysync-sidecar-core.log")).unwrap(),
        bytes
    );
}

#[tokio::test]
async fn long_gui_credentials_reach_the_managed_patch_once() -> crate::Result<()> {
    for size in [1025, 4096] {
        let peer = Peer::start("unused", false, Fault::Drop, true).await;
        let temp = tempfile::tempdir().expect("create isolated state");
        let mut owner = fixture_owner(&peer, &temp);
        let credentials = GuiCredentials::new("synthetic-user", "a".repeat(size))?;
        let update = owner
            .set_local_gui_credentials(&credentials, crate::NonZeroTimeout::new(LONG)?)
            .await?;
        assert!(update.username_matches);
        assert_eq!(peer.count(PATCH), 1);
    }
    Ok(())
}

#[tokio::test]
async fn invalid_gui_submissions_stop_before_any_request() {
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    // Construct an internal over-budget body to exercise all three entry points.
    let credentials = GuiCredentials {
        username: "x".into(),
        password: "a".repeat(256 * 1024),
    };
    let patch = crate::GuiPreferencesPatch::default().theme("a".repeat(129));
    let timeout = crate::NonZeroTimeout::new(LONG).unwrap();
    let options = || OperationOptions::new(crate::NonZeroTimeout::new(LONG).unwrap());
    let client = &peer.client;
    let temp = tempfile::tempdir().unwrap();
    let mut owner = fixture_owner(&peer, &temp);
    for (error, entry, parameter, expected) in [
        (
            client
                .admin()
                .set_local_gui_credentials(&credentials, timeout)
                .await
                .unwrap_err(),
            "AdminClient::set_local_gui_credentials",
            "credentials",
            256 * 1024,
        ),
        (
            client
                .admin()
                .change_gui_credentials(&credentials, options())
                .await
                .unwrap_err(),
            "AdminClient::change_gui_credentials",
            "credentials",
            256 * 1024,
        ),
        (
            owner
                .set_local_gui_credentials(&credentials, timeout)
                .await
                .unwrap_err(),
            "ManagedInstance::set_local_gui_credentials",
            "credentials",
            256 * 1024,
        ),
        (
            client
                .admin()
                .change_preferences(crate::PreferenceChange::Gui(&patch), options())
                .await
                .unwrap_err(),
            "AdminClient::change_preferences",
            "change",
            128,
        ),
        (
            owner
                .change_preferences(crate::PreferenceChange::Gui(&patch), options())
                .await
                .unwrap_err(),
            "ManagedInstance::change_preferences",
            "change",
            128,
        ),
    ] {
        assert!(
            matches!(error, Error::LimitExceeded { resource: crate::LimitResource::InputBytes, limit, .. } if limit == expected),
            "{error:?}"
        );
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), Some(parameter));
    }
    assert_eq!(peer.requests.lock().unwrap().as_slice(), [VERSION, STATUS]);
}

#[tokio::test]
async fn bounded_native_inputs_do_not_reach_the_peer() {
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let client = &peer.client;
    let text = "a".repeat(8193);
    let browse = crate::TargetPathBrowseOptions::default().filesystem(&text);
    for (error, entry, parameter, expected) in [
        (
            client
                .admin()
                .native_wallpaper(Some(&text))
                .await
                .unwrap_err(),
            "AdminClient::native_wallpaper",
            "if_none_match",
            1024,
        ),
        (
            client
                .admin()
                .native_preferred_languages(&text)
                .await
                .unwrap_err(),
            "AdminClient::native_preferred_languages",
            "accept_language",
            8192,
        ),
        (
            client.admin().native_qr_code(&text).await.unwrap_err(),
            "AdminClient::native_qr_code",
            "text",
            4096,
        ),
        (
            client
                .admin()
                .browse_target_paths(&browse)
                .await
                .unwrap_err(),
            "AdminClient::browse_target_paths",
            "options",
            128,
        ),
        (
            client.admin().core_log(Some(&text)).await.unwrap_err(),
            "AdminClient::core_log",
            "since",
            128,
        ),
        (
            client.admin().core_log_text(Some(&text)).await.unwrap_err(),
            "AdminClient::core_log_text",
            "since",
            128,
        ),
        (
            client.admin().record_core_error(&text).await.unwrap_err(),
            "AdminClient::record_core_error",
            "message",
            8192,
        ),
        (
            client
                .devices()
                .normalize_device_id(&text)
                .await
                .unwrap_err(),
            "DevicesClient::normalize_device_id",
            "value",
            1024,
        ),
    ] {
        assert!(
            matches!(error, Error::LimitExceeded {resource: crate::LimitResource::InputBytes, limit, ..} if limit == expected),
            "{error:?}"
        );
        assert_eq!(error.location().entry(), entry);
        assert_eq!(error.location().parameter(), Some(parameter));
    }
    assert_eq!(peer.requests.lock().unwrap().as_slice(), [VERSION, STATUS]);
}

#[tokio::test]
async fn repeated_exit_waits_preserve_the_first_native_cleanup_failure() {
    let peer = Peer::start("unused", false, Fault::Drop, true).await;
    let temp = tempfile::tempdir().expect("owner fixture");
    let mut owner = fixture_owner(&peer, &temp);
    for code in [2, 5] {
        owner.shutdown_admission.record_cleanup_failure(io_error(
            "confirm owned process tree exit",
            std::io::Error::from_raw_os_error(code),
        ));
    }
    owner.exit = watch::channel(Some(ManagedExit {
        code: Some(0),
        signal: None,
        forced: false,
        tree_stopped: false,
        state_released: false,
        diagnostic: ProcessDiagnostic::new(Vec::new()),
        diagnostic_error: None,
    }))
    .1;
    for _ in 0..2 {
        let error = owner
            .wait_for_exit()
            .await
            .expect_err("unconfirmed cleanup");
        assert!(matches!(error, Error::LocalIo { .. }));
        let source = error.io_error().expect("native cause");
        assert_eq!(source.raw_os_error(), Some(2));
        assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
    }
}
