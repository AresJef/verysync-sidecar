//! Failure-only snapshot. Never print native event payloads or request errors.
use serde_json::{json, Value};
use verysync_sidecar::{
    raw::{RawMethod, RawRequest, RequestEffect},
    Client, DeviceId,
};

pub async fn summary(receiver: &Client, sender: &Client) -> Value {
    let (received, sent) = tokio::join!(
        bounded_snapshot(receiver, &sender.instance().device_id),
        bounded_snapshot(sender, &receiver.instance().device_id)
    );
    json!({"receiver":received, "sender":sent})
}

async fn bounded_snapshot(client: &Client, peer: &DeviceId) -> Value {
    match tokio::time::timeout(std::time::Duration::from_secs(3), snapshot(client, peer)).await {
        Ok(Ok(summary)) => summary,
        Ok(Err(_)) => json!("unavailable"),
        Err(_) => json!("timeout"),
    }
}

async fn snapshot(client: &Client, peer: &DeviceId) -> crate::managed_fixture::TestResult<Value> {
    let response = client
        .raw_request(
            RawRequest::new(RawMethod::Get, ["rest", "events"], RequestEffect::ReadOnly)?
                // Even with since=0&timeout=0&limit=256, VerySync v2.33.2 collects
                // for up to two seconds below the limit. The three-second client
                // bound lets collection finish while still bounding the request.
                .query("since", "0")?
                .query("timeout", "0")?
                .query("limit", "256")?,
        )
        .await?;
    if response.status() != 200 {
        return Err("event snapshot unavailable".into());
    }
    let events: Vec<Value> = serde_json::from_slice(response.body_bytes())?;
    let mut counts = json!({"DeviceConnected":0,"DeviceDisconnected":0,"DeviceRejected":0,"ClusterConfigReceived":0});
    let mut timeline = Vec::new();
    let mut origin = None;
    for event in events.iter().rev().take(256) {
        let data = &event["data"];
        if !["id", "device", "deviceID"]
            .iter()
            .any(|key| data[*key] == peer.as_str())
        {
            continue;
        }
        let Some(kind) = event["type"].as_str() else {
            continue;
        };
        let Some(count) = counts.get_mut(kind) else {
            continue;
        };
        *count = json!(count.as_u64().unwrap() + 1);
        if timeline.len() < 12 {
            let relative_ms = event["time"]
                .as_str()
                .and_then(|time| time.parse::<jiff::Timestamp>().ok())
                .map(|time| {
                    let ms = time.as_millisecond();
                    ms - *origin.get_or_insert(ms)
                });
            timeline.push(json!({"kind":kind,"id":event["id"].as_u64(),"relative_ms":relative_ms}));
        }
    }
    let gap = events
        .first()
        .and_then(|event| event["id"].as_u64())
        .map(|first| first > 1 || events.len() > 256);
    Ok(json!({"counts":counts,"newest_first":timeline,"tail_gap":gap}))
}
