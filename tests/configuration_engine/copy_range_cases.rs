//! Observe actual reuse of a previously transferred regular file.
use super::{configuration_policy_listener, options, TestResult};
use std::{
    fs::{self, OpenOptions},
    io::{Seek, SeekFrom, Write},
    path::Path,
    time::Duration,
};
use verysync_sidecar::{
    devices::CreateDeviceOptions, devices::DeviceAdvancedPatch, devices::DevicePatch,
    folders::CopyRangeMethod, folders::FolderAdvancedPatch, folders::FolderScanPatch,
    folders::FolderState, folders::JoinFolderOptions, network::DeviceTransport, *,
};

const FILE_LEN: usize = 8 * 1024 * 1024;
const CHANGED_LEN: usize = 128 * 1024;
const PAYLOAD: &str = "copy-range-fixture.bin";

fn sample(mut value: u64) -> Vec<u8> {
    // Different deterministic blocks make both the full transfer and partial reuse observable.
    let mut data = Vec::with_capacity(FILE_LEN);
    for _ in 0..FILE_LEN / 8 {
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        data.extend_from_slice(&value.to_le_bytes());
    }
    data
}

async fn peer_counter(
    client: &Client,
    sender: &Client,
    measurement: Option<(&str, &str, &str)>,
) -> TestResult<Option<(String, u64)>> {
    let snapshot = client.network().connections().await?;
    let row = snapshot.connections.get(&sender.instance().device_id);
    let connected = row.is_some_and(|live| live.connected);
    let started_at = row.and_then(|live| live.started_at.as_deref());
    let bytes = row.and_then(|live| live.in_bytes_total);
    let validity = match started_at {
        None => "none",
        Some("") => "empty",
        Some(time) if time.starts_with("0001-") => "year_one",
        Some(_) => "valid",
    };
    let counter = started_at
        .zip(bytes)
        .filter(|_| connected && validity == "valid");
    if let Some((name, phase, expected)) = measurement {
        if counter.is_none_or(|(epoch, _)| epoch != expected) {
            eprintln!(
                "copy-range name={name} phase={phase} row_present={} connected={connected} started_at={validity} in_bytes_total_present={} events={}",
                row.is_some(), bytes.is_some(), crate::peer_events::summary(client, sender).await
            );
        }
    }
    Ok(counter.map(|(epoch, bytes)| (epoch.to_owned(), bytes)))
}

async fn receive_exact(
    client: &Client,
    folder: &FolderId,
    path: &Path,
    expected: &[u8],
) -> TestResult {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if path.is_file()
                && fs::read(path)? == expected
                && client.folders().status(folder).await?.state == Some(FolderState::Idle)
            {
                return TestResult::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
    })
    .await?
}

#[tokio::test]
async fn native_copy_range_methods_reuse_old_blocks_and_preserve_bytes() -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-native-copy-range-")
        .tempdir()?
        .keep()
        .canonicalize()?;
    let sentinel = root.join("caller-sentinel.bin");
    fs::write(&sentinel, b"owned caller bytes")?;
    let mut sender = ManagedInstance::start(options(&root.join("sender"))?).await?;
    let mut receiver = ManagedInstance::start(options(&root.join("receiver"))?).await?;
    let receiver_pid = receiver.process_id();
    let sender_id = sender.client().instance().device_id.clone();
    let receiver_id = receiver.client().instance().device_id.clone();
    assert_ne!(sender_id, receiver_id);
    let address = configuration_policy_listener(&receiver).await?;
    // Prepare both empty shares before the only peer with a concrete address can dial.
    // VerySync v2.33.2 defaults num_connections to 3. Pin one because ConnectionStats()
    // takes the minimum startedAt even while a secondary connection is unstarted.
    let created = receiver
        .client()
        .devices()
        .create(
            &CreateDeviceOptions::new(sender_id.clone()).settings(
                DevicePatch::default()
                    .advanced_configuration(DeviceAdvancedPatch::default().num_connections(1))
                    .addresses(vec!["dynamic".into()])
                    .allowed_transports(vec![DeviceTransport::Tcp]),
            ),
        )
        .await?;
    assert!(created.requested_fields_match && !created.configuration.paused);
    assert_eq!(
        created
            .configuration
            .advanced_configuration()?
            .num_connections,
        Some(1)
    );
    let mut pending = Vec::new();
    for (name, method, seed) in [
        ("standard", CopyRangeMethod::Standard, 5_814_137),
        (
            "copy-file-range",
            CopyRangeMethod::CopyFileRange,
            581_983_123,
        ),
    ] {
        let from = root.join(format!("sender-{name}"));
        let to = root.join(format!("receiver-{name}"));
        fs::create_dir(&from)?;
        fs::create_dir(&to)?;
        let destination = to.join(PAYLOAD);
        let keys = sender.client().folders().generate_share().await?;
        let left = sender
            .client()
            .folders()
            .validate_share_key(&keys.read_write_key)
            .await?;
        let right = receiver
            .client()
            .folders()
            .validate_share_key(&keys.read_write_key)
            .await?;
        let destination_folder = receiver
            .client()
            .folders()
            .join(
                &JoinFolderOptions::new(right, TargetPath::local(LocalAbsolutePath::parse(&to)?))
                    .paused(true),
            )
            .await?
            .configuration
            .id;
        let update = receiver
            .client()
            .folders()
            .update_advanced_configuration(
                &destination_folder,
                &FolderAdvancedPatch::default()
                    .copy_range_method(method.clone())
                    .block_indexing(true),
            )
            .await?;
        assert!(update.requested_fields_match);
        assert_eq!(update.configuration.copy_range_method, Some(method));
        receiver
            .client()
            .folders()
            .share_with(&destination_folder, &sender_id)
            .await?;
        assert!(
            receiver
                .client()
                .folders()
                .set_paused(&destination_folder, false)
                .await?
                .requested_fields_match
        );
        pending.push((name, seed, from, left, destination, destination_folder));
    }

    let created = sender
        .client()
        .devices()
        .create(
            &CreateDeviceOptions::new(receiver_id.clone()).settings(
                DevicePatch::default()
                    .advanced_configuration(DeviceAdvancedPatch::default().num_connections(1))
                    .addresses(vec![format!("tcp://{address}")])
                    .allowed_transports(vec![DeviceTransport::Tcp]),
            ),
        )
        .await?;
    assert!(created.requested_fields_match && !created.configuration.paused);
    assert_eq!(
        created
            .configuration
            .advanced_configuration()?
            .num_connections,
        Some(1)
    );
    let mut prepared = Vec::new();
    for (name, seed, from, left, destination, destination_folder) in pending {
        let source = from.join(PAYLOAD);
        let source_folder = sender
            .client()
            .folders()
            .join(
                &JoinFolderOptions::new(left, TargetPath::local(LocalAbsolutePath::parse(&from)?))
                    .paused(true),
            )
            .await?
            .configuration
            .id;
        assert!(
            sender
                .client()
                .sync()
                .update_scan_configuration(
                    &source_folder,
                    &FolderScanPatch::default()
                        .watcher(false)
                        .rescan_interval_seconds(0),
                )
                .await?
                .requested_fields_match
        );
        sender
            .client()
            .folders()
            .share_with(&source_folder, &receiver_id)
            .await?;
        assert!(
            sender
                .client()
                .folders()
                .set_paused(&source_folder, false)
                .await?
                .requested_fields_match
        );
        prepared.push((
            name,
            seed,
            source,
            destination,
            source_folder,
            destination_folder,
        ));
    }

    let mut receipts = Vec::new();
    for (name, seed, source, destination, source_folder, destination_folder) in prepared {
        let before = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let Some(counter) =
                    peer_counter(receiver.client(), sender.client(), None).await?
                {
                    return TestResult::Ok(counter);
                }
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
        })
        .await??;
        let mut data = sample(seed);
        fs::write(&source, &data)?;
        sender
            .client()
            .sync()
            .request_scan_subpaths(
                &source_folder,
                &[TargetPath::remote(PathStyle::Unix, PAYLOAD)?],
            )
            .await?;
        receive_exact(receiver.client(), &destination_folder, &destination, &data).await?;
        let first = peer_counter(
            receiver.client(),
            sender.client(),
            Some((name, "first", &before.0)),
        )
        .await?
        .ok_or("peer epoch missing after full transfer")?;

        let change = FILE_LEN - CHANGED_LEN;
        for byte in &mut data[change..] {
            *byte ^= 0xff;
        }
        {
            let mut file = OpenOptions::new().write(true).open(&source)?;
            file.seek(SeekFrom::Start(change as u64))?;
            file.write_all(&data[change..])?;
        }
        sender
            .client()
            .sync()
            .request_scan_subpaths(
                &source_folder,
                &[TargetPath::remote(PathStyle::Unix, PAYLOAD)?],
            )
            .await?;
        receive_exact(receiver.client(), &destination_folder, &destination, &data).await?;
        let second = peer_counter(
            receiver.client(),
            sender.client(),
            Some((name, "second", &first.0)),
        )
        .await?
        .ok_or("peer epoch missing after partial transfer")?;
        assert!(
            before.0 == first.0,
            "peer reconnected during initial transfer"
        );
        assert!(
            first.0 == second.0,
            "peer reconnected during changed-block transfer"
        );
        let fresh_bytes = first
            .1
            .checked_sub(before.1)
            .ok_or("peer counter regressed")?;
        let changed_bytes = second
            .1
            .checked_sub(first.1)
            .ok_or("peer counter regressed")?;
        assert_eq!(fs::read(&source)?, data);
        receipts.push((name, fresh_bytes, changed_bytes));
    }
    assert_eq!(fs::read(sentinel)?, b"owned caller bytes");
    assert_eq!(sender.client().system_status().await?.device_id, sender_id);
    assert_eq!(
        receiver.client().system_status().await?.device_id,
        receiver_id
    );
    for core in [&mut sender, &mut receiver] {
        let exit = crate::lifecycle::shutdown(core).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    }
    fs::remove_dir_all(&root)?;
    println!(
        "native copy range transfer effects: {}",
        serde_json::json!({
            "receiver_pid": receiver_pid,
            "fixture_root": root,
            "file_bytes": FILE_LEN,
            "changed_bytes": CHANGED_LEN,
            "fresh_and_changed_network_bytes": receipts,
            "all_versions_match_and_both_normal_owned_exits": true,
        })
    );
    for (method, fresh_bytes, changed_bytes) in receipts {
        assert!(
            fresh_bytes >= (FILE_LEN * 3 / 4) as u64 && changed_bytes < (FILE_LEN / 4) as u64,
            "no measurable reuse for {method}: fresh={fresh_bytes} changed={changed_bytes}"
        );
    }
    Ok(())
}
