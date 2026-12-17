use crate::{
    operation_options::OperationContext, upgrade_receipt::UpgradeAttempt, Client, DeviceId, Error,
    ReadRetryDecision, Result,
};
use std::{
    collections::{HashMap, VecDeque},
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
    use std::{error::Error as _, io::ErrorKind};
    match error {
        Error::Timeout { .. } => true,
        Error::Transport { source, .. } if source.is_connect() => {
            let mut cause = source.source();
            while let Some(error) = cause {
                if let Some(io) = error.downcast_ref::<std::io::Error>() {
                    return matches!(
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

/// Only these named reads can run a second attempt. No raw builder,
/// method, login, write callback or request factory crosses this boundary.
pub(crate) struct ReadRetryExecutor<'a>(&'a Client);
impl<'a> ReadRetryExecutor<'a> {
    pub(crate) fn reserve_gui_read(
        client: &'a Client,
        enabled: bool,
        deadline: Instant,
        delay: Duration,
        error: &Error,
    ) -> std::result::Result<Self, ReadRetryDecision> {
        // The core can close a read connection while reloading GUI settings.
        let interrupted = matches!(error, Error::Transport {source,..} if !source.is_connect() && (source.is_request() || source.is_body()));
        Self::admit(
            client,
            enabled,
            deadline,
            delay,
            interrupted || retryable_read(error),
        )
    }

    pub(crate) fn reserve(
        client: &'a Client,
        enabled: bool,
        deadline: Instant,
        delay: Duration,
        error: &Error,
    ) -> std::result::Result<Self, ReadRetryDecision> {
        Self::admit(client, enabled, deadline, delay, retryable_read(error))
    }

    fn admit(
        client: &'a Client,
        enabled: bool,
        deadline: Instant,
        delay: Duration,
        eligible: bool,
    ) -> std::result::Result<Self, ReadRetryDecision> {
        if !enabled {
            Err(ReadRetryDecision::Disabled)
        } else if !eligible {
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
