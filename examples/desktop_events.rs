//! Deliver ordered summaries to a desktop view with bounded backpressure.
#[path = "common/host_connection.rs"]
mod host_connection;

use host_connection::{diagnostic, run, status, HostResult};
use std::process::ExitCode;
use tokio::sync::{mpsc, oneshot};
use verysync_sidecar::sync::{EventGapReason, EventOptions, EventStreamItem, EventSubscription};
use verysync_sidecar::{Client, Error};

const FAILED: &str = "Event subscription failed.";

enum Summary {
    Gap(EventGapReason),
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

async fn apply(client: &Client, summary: Summary) -> HostResult {
    match summary {
        Summary::Gap(reason) => {
            status("Gap.")?;
            if reason == EventGapReason::ConnectionInterrupted {
                return Ok(());
            }
        }
        Summary::Reconnected => status("Reconnected.")?,
        Summary::Event => return Ok(()),
    }
    client.system_status().await.map_err(event_error)?;
    Ok(())
}

async fn forward(subscription: &mut EventSubscription, view: mpsc::Sender<Update>) -> HostResult {
    // The SDK cursor moves on receive. Keep the view's checkpoint separate.
    let mut processed_cursor = subscription.cursor().clone();
    status("Subscribed.")?;
    loop {
        let item = subscription.next().await.ok_or(FAILED)?.map_err(|error| {
            // Only terminal stream errors have consumed the SDK retry budget.
            match error {
                Error::Transport { .. } | Error::Timeout { .. } | Error::EventGenerationChanged => {
                    "Reconnect budget exhausted."
                }
                other => event_error(other),
            }
        })?;
        let summary = match item {
            EventStreamItem::Gap(gap) if gap.previous == processed_cursor => {
                Summary::Gap(gap.reason)
            }
            EventStreamItem::Reconnected { .. } => Summary::Reconnected,
            EventStreamItem::Event(_) => Summary::Event,
            _ => return Err(FAILED),
        };
        let received = matches!(summary, Summary::Event);
        let (processed, confirmation) = oneshot::channel();
        view.send(Update { summary, processed })
            .await
            .map_err(|_| FAILED)?;
        confirmation.await.map_err(|_| FAILED)??;
        processed_cursor = subscription.cursor().clone();
        if received {
            return status("Event received.");
        }
    }
}

async fn subscribe(client: Client) -> HostResult {
    let options = EventOptions::default()
        .reconnect_attempts(1)
        .map_err(event_error)?;
    let mut subscription = client
        .subscribe_events(options)
        .await
        .map_err(event_error)?;
    let (view, mut updates) = mpsc::channel::<Update>(1);
    let consumer = tokio::spawn(async move {
        while let Some(update) = updates.recv().await {
            let result = apply(&client, update.summary).await;
            if update.processed.send(result).is_err() {
                break;
            }
        }
    });
    let result = forward(&mut subscription, view).await;
    let closed = subscription.close().await.map_err(event_error);
    let joined = consumer.await.map_err(|_| FAILED);
    result.and(closed).and(joined)
}

#[tokio::main]
async fn main() -> ExitCode {
    let usage = "Usage: desktop_events\nSend endpoint, api_key and expected_device_id as one private JSON line, then close stdin.";
    run(usage, false, |options, _| async move {
        let client = Client::connect(options).await.map_err(event_error)?;
        subscribe(client).await
    })
    .await
}
