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
                        r#"{"enabled":true,"authMode":"static","user":"synthetic-user","password":"synthetic-hash","apiKey":"synthetic-key"}"#,
                    ),
                    PATCH => ("", "{}"),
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
        .query_kernel_upgrade(OperationOptions::new(if outer {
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
        .set_local_gui_credentials_and_verify(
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
            let state = temp.path().join("state");
            // No process, executable or state is needed for the generation-bracketed reads.
            let owner = ManagedInstance {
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
            };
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
