//! Deliver ordered summaries to a desktop view with bounded backpressure.
//!
//! Send private connection settings on standard input. The listener waits
//! for the view to process each summary. A gap triggers a status refresh.
//! Stopping the listener leaves the connected engine running.
#[path = "common/host_connection.rs"]
pub mod host_connection;

use host_connection::{diagnostic, run, status, stop_listener, HostResult, INPUT_FAILED};
use std::process::ExitCode;
use tokio::sync::{mpsc, oneshot};
use verysync_sidecar::sync::{EventStreamItem, EventStreamPolicy, EventSubscription};
use verysync_sidecar::{Client, ConnectOptions, Error};

const FAILED: &str = "Event subscription failed.";

enum Summary {
    Gap,
    Reconnected,
    Event,
}

struct Update {
    summary: Summary,
    processed: oneshot::Sender<HostResult>,
}

fn event_error(error: Error) -> &'static str {
    match error {
        Error::AccessDenied { .. } => "Event access denied.",
        other => diagnostic(other),
    }
}

#[derive(Default)]
struct View {
    stale: bool,
    applied: u64,
}

impl View {
    async fn apply(&mut self, client: &Client, summary: Summary) -> HostResult {
        match summary {
            Summary::Gap => {
                self.stale = true;
                status("Gap.")?;
                client.system_status().await.map_err(event_error)?;
                self.stale = false;
                status("Refreshed.")
            }
            Summary::Reconnected => status("Reconnected."),
            Summary::Event if self.stale => Err(FAILED),
            Summary::Event => {
                self.applied += 1;
                status(&format!("Events applied: {}.", self.applied))
            }
        }
    }
}

async fn forward(subscription: &mut EventSubscription, view: mpsc::Sender<Update>) -> HostResult {
    // The SDK cursor moves on receive. Keep the view's checkpoint separate.
    let mut processed_cursor = subscription.cursor().clone();
    status("Subscribed.")?;
    loop {
        let item = subscription.next().await.ok_or(FAILED)?.map_err(|error| {
            // Only terminal stream errors have consumed the SDK retry budget.
            match error {
                Error::Transport { .. }
                | Error::Timeout { .. }
                | Error::StateChanged {
                    kind: verysync_sidecar::operation::ChangeKind::Generation,
                    ..
                } => "Reconnect budget exhausted.",
                other => event_error(other),
            }
        })?;
        let summary = match item {
            EventStreamItem::Gap(gap) if gap.previous == processed_cursor => Summary::Gap,
            EventStreamItem::Reconnected { .. } => Summary::Reconnected,
            EventStreamItem::Event(event)
                if event.cursor.last_id() > processed_cursor.last_id() =>
            {
                Summary::Event
            }
            _ => return Err(FAILED),
        };
        let (processed, confirmation) = oneshot::channel();
        view.send(Update { summary, processed })
            .await
            .map_err(|_| FAILED)?;
        // Advance the processed cursor only after the view confirms this update.
        confirmation.await.map_err(|_| FAILED)??;
        processed_cursor = subscription.cursor().clone();
    }
}

async fn subscribe(
    connection: ConnectOptions,
    (source, policy): (
        verysync_sidecar::sync::ManagementEventSource,
        EventStreamPolicy,
    ),
) -> HostResult {
    let receiver = stop_listener()?;
    let stop = async {
        receiver
            .await
            .map_err(|_| INPUT_FAILED)?
            .map_err(|_| INPUT_FAILED)
    };
    tokio::pin!(stop);
    let connect = async {
        let client = Client::connect(connection).await.map_err(event_error)?;
        let subscription = client
            .sync()
            .subscribe_events(source, policy)
            .await
            .map_err(event_error)?;
        Ok::<_, &'static str>((client, subscription))
    };
    let (client, mut subscription) = tokio::select! {
        biased;
        request = &mut stop => return request.and_then(|()| status("Stopped.")),
        result = connect => result?,
    };
    let (view, mut updates) = mpsc::channel::<Update>(1);
    let consumer = tokio::spawn(async move {
        let mut state = View::default();
        while let Some(mut update) = updates.recv().await {
            // Dropping the forwarder also cancels a pending status refresh.
            let result = tokio::select! {
                biased;
                _ = update.processed.closed() => break,
                result = state.apply(&client, update.summary) => result,
            };
            if update.processed.send(result).is_err() {
                break;
            }
        }
    });
    let result = tokio::select! {
        biased;
        request = &mut stop => request,
        result = forward(&mut subscription, view) => result,
    };
    let closed = subscription.close().await.map_err(event_error);
    let joined = consumer.await.map_err(|_| FAILED);
    result.and(closed).and(joined)?;
    status("Stopped.")
}

#[tokio::main]
async fn main() -> ExitCode {
    let usage = "Usage: desktop_events\nSend endpoint, api_key, expected_device_id and optional resume_after as one private JSON line. Send stop or close stdin to finish.";
    run(usage, host_connection::events, subscribe).await
}
