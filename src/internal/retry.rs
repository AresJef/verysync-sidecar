use crate::{
    operation_options::OperationContext, upgrade_receipt::UpgradeAttempt, Client, DeviceId, Error,
    ReadRetryDecision, Result,
};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::time::Instant;
#[derive(Default)]
pub(crate) struct ReadRetryBudget(Mutex<VecDeque<Instant>>);

impl ReadRetryBudget {
    const WINDOW: Duration = Duration::from_secs(1);

    pub(crate) fn for_device(id: &DeviceId) -> Arc<Self> {
        static BUDGETS: OnceLock<Mutex<HashMap<DeviceId, Arc<ReadRetryBudget>>>> = OnceLock::new();
        let budgets = BUDGETS.get_or_init(Mutex::default);
        let mut budgets = budgets.lock().unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        // Keep short-lived reservations across independently opened handles.
        // Retire inactive entries after the same rolling window.
        budgets.retain(|_, budget| {
            Arc::strong_count(budget) > 1
                || budget
                    .0
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .back()
                    .is_some_and(|used| now.duration_since(*used) < Self::WINDOW)
        });
        Arc::clone(budgets.entry(id.clone()).or_default())
    }

    #[cfg(test)]
    pub(crate) fn reservations(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    fn take(&self) -> bool {
        const LIMIT: usize = 4;
        let mut recent = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        while recent
            .front()
            .is_some_and(|oldest| now.duration_since(*oldest) >= Self::WINDOW)
        {
            recent.pop_front();
        }
        if recent.len() >= LIMIT {
            return false;
        }
        recent.push_back(now);
        true
    }
}

pub(crate) fn retry_delay(operation_id: [u8; 16]) -> Duration {
    Duration::from_millis(5 + u64::from(operation_id[0] & 0x0f))
}

fn retryable_read(error: &Error) -> bool {
    retryable_connection(error, false)
}

fn retryable_connection(error: &Error, reloading_socket: bool) -> bool {
    use std::{error::Error as _, io::ErrorKind};
    match error {
        Error::Timeout { .. } => true,
        Error::Transport { source, .. } if source.is_connect() => {
            let mut cause = source.source();
            while let Some(error) = cause {
                if let Some(io) = error.downcast_ref::<std::io::Error>() {
                    // VerySync unlinks its Unix socket while reloading the GUI.
                    return (reloading_socket && io.kind() == ErrorKind::NotFound)
                        || matches!(
                            io.kind(),
                            ErrorKind::ConnectionRefused
                                | ErrorKind::ConnectionReset
                                | ErrorKind::ConnectionAborted
                        );
                }
                cause = error.source();
            }
            false
        }
        _ => false,
    }
}

tokio::task_local! {
    static RESPONSE_STATUS: std::cell::Cell<Option<u16>>;
}

pub(super) fn observe_headers(status: u16) {
    // Ordinary requests have no active retry scope.
    let _ = RESPONSE_STATUS.try_with(|slot| slot.set(Some(status)));
}

pub(crate) struct FirstRead(Option<u16>);

impl FirstRead {
    // Scope the entire deadline wait, so dropping its inner future cannot
    // erase headers already received by any of the sequential subreads.
    pub(crate) async fn observe<T>(read: impl Future<Output = Result<T>>) -> (Self, Result<T>) {
        RESPONSE_STATUS
            .scope(std::cell::Cell::new(None), async {
                let result = read.await;
                (Self(RESPONSE_STATUS.with(std::cell::Cell::get)), result)
            })
            .await
    }
}

fn interrupted_read(error: &Error) -> bool {
    use std::{error::Error as _, io::ErrorKind};
    let Error::Transport { source, .. } = error else {
        return false;
    };
    if source.is_connect() {
        return false;
    }
    let mut cause = source.source();
    while let Some(error) = cause {
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            return matches!(
                io.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
            );
        }
        // reqwest does not expose hyper's typed incomplete-message predicate.
        // Accept only its exact terminal EOF diagnostic. Unknown causes fail closed.
        if error.source().is_none() {
            return error.to_string() == "connection closed before message completed";
        }
        cause = error.source();
    }
    false
}

/// Only these named reads can run a second attempt. No raw builder,
/// method, login, write callback or request factory crosses this boundary.
pub(crate) struct ReadRetryExecutor<'a>(&'a Client);
impl<'a> ReadRetryExecutor<'a> {
    pub(crate) const GUI_BACKOFF: Duration = Duration::from_millis(200);

    pub(crate) fn gui_first_deadline(client: &Client, context: &OperationContext) -> Instant {
        if context.read_retries_enabled(client.transient_read_retries) {
            context
                .deadline
                .min(Instant::now() + Duration::from_secs(2))
        } else {
            context.deadline
        }
    }

    pub(crate) fn reserve_gui_read(
        client: &'a Client,
        context: &OperationContext,
        first: FirstRead,
        error: &Error,
    ) -> std::result::Result<Self, ReadRetryDecision> {
        Self::admit(
            client,
            context.read_retries_enabled(true),
            context.deadline,
            Self::GUI_BACKOFF,
            first,
            || match error {
                Error::Timeout { .. } => client.transient_read_retries,
                _ => {
                    retryable_connection(error, client.endpoint().socket_path().is_some())
                        || interrupted_read(error)
                }
            },
        )
    }

    pub(crate) fn reserve(
        client: &'a Client,
        enabled: bool,
        deadline: Instant,
        delay: Duration,
        first: FirstRead,
        error: &Error,
    ) -> std::result::Result<Self, ReadRetryDecision> {
        Self::admit(client, enabled, deadline, delay, first, || {
            retryable_read(error)
        })
    }

    fn admit(
        client: &'a Client,
        enabled: bool,
        deadline: Instant,
        delay: Duration,
        first: FirstRead,
        eligible: impl FnOnce() -> bool,
    ) -> std::result::Result<Self, ReadRetryDecision> {
        if !enabled {
            Err(ReadRetryDecision::Disabled)
        } else if first.0.is_some_and(|status| status >= 400) || !eligible() {
            Err(ReadRetryDecision::CauseNotEligible)
        } else if deadline.saturating_duration_since(Instant::now()) <= delay {
            Err(ReadRetryDecision::InsufficientTime)
        } else if !client.read_retry_budget.take() {
            Err(ReadRetryDecision::SharedBudgetExhausted)
        } else {
            Ok(Self(client))
        }
    }
    pub(crate) async fn kernel_release(
        self,
        context: &OperationContext,
        deadline: Instant,
        attempt: &UpgradeAttempt,
    ) -> Result<crate::KernelUpgradeCheck> {
        self.0.read_kernel_release(context, deadline, attempt).await
    }
    pub(crate) async fn gui_preferences(
        self,
        generation: &str,
        replacement: &mut Option<Client>,
        style: crate::PathStyle,
        fields: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(crate::PreferenceReadback, usize)> {
        self.0
            .read_reloaded_gui(generation, replacement, style, fields)
            .await
    }
    pub(crate) async fn gui_configuration(
        self,
        generation: &str,
        credentials: &crate::GuiCredentials,
    ) -> Result<(Client, crate::GuiAuthenticationConfig)> {
        self.0
            .read_changed_gui_credentials(generation, credentials)
            .await
    }
    pub(crate) async fn owned_identity(
        self,
        owner: &crate::ManagedInstance,
    ) -> Result<crate::client::ControlIdentityObservation> {
        owner.observe_owned_control_identity().await
    }
}

#[cfg(test)]
#[tokio::test]
async fn cloned_device_budgets_share_four_slots_until_expiry() {
    let id =
        DeviceId::parse("CAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA").unwrap();
    let first = ReadRetryBudget::for_device(&id);
    let second = ReadRetryBudget::for_device(&id);
    for budget in [&first, &second, &first, &second] {
        assert!(budget.take());
    }
    assert!(!first.take());
    tokio::time::sleep(ReadRetryBudget::WINDOW).await;
    assert!(second.take());
    assert_eq!(first.reservations(), 1);
}

#[cfg(feature = "download")]
pub(crate) fn retryable_download(error: &Error) -> bool {
    retryable_read(error)
        || interrupted_read(error)
        || matches!(error,Error::Transport{source,..} if source.is_timeout() || source.is_body())
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn missing_gui_socket_is_transient_only_during_socket_reload() {
    let root = tempfile::tempdir().unwrap();
    let source = reqwest::Client::builder()
        .no_proxy()
        .unix_socket(root.path().join("gui.sock"))
        .build()
        .unwrap()
        .get("http://localhost/rest/system/version")
        .send()
        .await
        .unwrap_err();
    assert!(source.is_connect() && source.is_request());
    let error = Error::Transport {
        operation: "read version",
        source,
    };
    assert!(retryable_connection(&error, true));
    assert!(!retryable_read(&error));
    assert!(!interrupted_read(&error));
}

#[cfg(test)]
#[tokio::test]
async fn pooled_http_disconnect_before_headers_allows_an_idempotent_read_retry() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    async fn read_get(stream: &mut BufReader<TcpStream>) {
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "GET / HTTP/1.1\r\n");
        loop {
            line.clear();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                return;
            }
        }
    }

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
    let listener = crate::internal::test_net::bind_loopback_excluding_default_async()
        .await
        .unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = async {
        let mut pooled = BufReader::new(listener.accept().await.unwrap().0);
        read_get(&mut pooled).await;
        pooled.write_all(OK).await.unwrap();
        read_get(&mut pooled).await;
        drop(pooled);
        let mut retry = BufReader::new(listener.accept().await.unwrap().0);
        read_get(&mut retry).await;
        retry.write_all(OK).await.unwrap();
    };
    let reads = async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .retry(reqwest::retry::never())
            .build()
            .unwrap();
        let get = || client.get(&url).send();
        assert_eq!(get().await.unwrap().text().await.unwrap(), "ok");
        let error = super::http::transport_error("read pooled response", get().await.unwrap_err());
        assert!(interrupted_read(&error), "{error:?}");
        assert_eq!(get().await.unwrap().text().await.unwrap(), "ok");
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(server, reads)
    })
    .await
    .unwrap();
}
