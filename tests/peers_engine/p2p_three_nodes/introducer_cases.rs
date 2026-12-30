//! Observe native device and folder associations introduced by a trusted peer.
use super::{associate, connected, options, private_tcp, received, TestResult};
use std::{fs, path::PathBuf, time::Duration};
use verysync_sidecar::{
    devices::DeviceAdvancedPatch, devices::DevicePatch, folders::FolderIntroductionChange,
    folders::FolderIntroductionReadStage, folders::JoinFolderOptions, network::DeviceTransport,
    operation::ChangeKind, Client, DeviceId, Error, FolderId, ManagedInstance, OperationOptions,
    PathStyle, TargetPath,
};

fn scan_leaf(style: PathStyle, leaf: &std::path::Path) -> TestResult<TargetPath> {
    let name = leaf.to_str().ok_or("non-UTF-8 scan filename")?;
    let segment = verysync_sidecar::files::PathSegment::parse(name)?;
    if style == PathStyle::Windows && name.contains(['\\', ':']) {
        return Err("expected one Windows filename".into());
    }
    Ok(TargetPath::remote(style, segment.as_str())?)
}

#[test]
fn scan_leaf_preserves_target_style_and_rejects_rooted_or_parent_paths() -> TestResult {
    for style in [PathStyle::Unix, PathStyle::Windows] {
        let path = scan_leaf(style, "introduced-peer-direct.bin".as_ref())?;
        assert_eq!(path.style(), style);
        assert_eq!(path.to_protocol()?, "introduced-peer-direct.bin");
        assert!(path.local_path().is_none());
        for invalid in ["/absolute", "..", "../outside"] {
            assert!(scan_leaf(style, invalid.as_ref()).is_err());
        }
    }
    for invalid in [r"C:\absolute", r"\rooted", r"..\outside"] {
        assert!(scan_leaf(PathStyle::Windows, invalid.as_ref()).is_err());
    }
    Ok(())
}

async fn set_introducer(client: &Client, via: &DeviceId, trusted: bool, keep: bool) -> TestResult {
    let patch = DevicePatch::default().advanced_configuration(
        DeviceAdvancedPatch::default()
            .introducer(trusted)
            .skip_introduction_removals(keep),
    );
    let update = client.devices().update(via, &patch).await?;
    assert!(update.requested_fields_match);
    let actual = update.configuration.advanced_configuration()?;
    assert_eq!(actual.introducer, Some(trusted));
    assert_eq!(actual.skip_introduction_removals, Some(keep));
    Ok(())
}

async fn wait_for_disconnect(links: &[(&Client, &DeviceId)]) -> TestResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut any_connected = false;
            for (client, peer) in links {
                any_connected |= client
                    .network()
                    .connections()
                    .await?
                    .connections
                    .get(peer)
                    .is_some_and(|connection| connection.connected);
            }
            if !any_connected {
                return TestResult::Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await?
}

async fn reconnect(client: &Client, via: &DeviceId, other: &Client, own: &DeviceId) -> TestResult {
    assert!(
        client
            .devices()
            .set_paused(via, true)
            .await?
            .configuration
            .paused
    );
    eprintln!("native introducer reconnect: waiting for both peers to observe the disconnect");
    wait_for_disconnect(&[(client, via), (other, own)]).await?;
    assert!(
        !client
            .devices()
            .set_paused(via, false)
            .await?
            .configuration
            .paused
    );
    eprintln!("native introducer reconnect: waiting for both peers to observe a new connection");
    tokio::try_join!(connected(client, via), connected(other, own))?;
    println!("native introducer reconnect: both authenticated TCP peer observations agree");
    Ok(())
}

async fn restart_receiver(
    receiver: &mut ManagedInstance,
    original_id: &DeviceId,
    via: &DeviceId,
) -> TestResult {
    receiver
        .restart(
            None,
            verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20)).unwrap(),
            ),
        )
        .await?
        .transition
        .expect("restart must reach authenticated readiness");
    assert_eq!(&receiver.client().instance().device_id, original_id);
    connected(receiver.client(), via).await?;
    Ok(())
}

async fn introduction(
    client: &Client,
    folder: &FolderId,
    via: &DeviceId,
    introduced: &DeviceId,
) -> Result<[bool; 3], Error> {
    let report = client
        .folders()
        .observe_introduction(
            folder,
            via,
            introduced,
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(5)).unwrap(),
            ),
        )
        .await
        .map_err(|error| {
            eprintln!("native read-only introduction observation: {error} ({error:?})");
            error
        })?;
    assert_eq!(
        report.has_selected_introduction(),
        report.introducer_trusted == Some(true)
            && report.device_registered
            && report.device_origin_matches == Some(true)
            && report.folder_associated
    );
    assert_eq!(
        report.both_absent(),
        !report.device_registered && !report.folder_associated
    );
    Ok([
        report.device_registered,
        report.device_origin_matches == Some(true),
        report.folder_associated,
    ])
}

async fn wait_for_introduction(
    client: &Client,
    folder: &FolderId,
    via: &DeviceId,
    introduced: &DeviceId,
    expected: [bool; 3],
) -> TestResult<[bool; 3]> {
    let begin = std::time::Instant::now();
    let mut reads = 0;
    let mut transitions = 0;
    let mut last_stable = None;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            reads += 1;
            match introduction(client, folder, via, introduced).await {
                Ok(values) if values == expected => {
                    println!(
                        "native introduction converged from read-only observations: expected={expected:?} reads={reads} relationship_transitions={transitions} elapsed_ms={}",
                        begin.elapsed().as_millis()
                    );
                    return Ok(values);
                }
                Ok(values) => last_stable = Some(values),
                Err(Error::StateChanged{kind:ChangeKind::Introduction{
                    stage: FolderIntroductionReadStage::CompareSnapshots,
                    changes,
                },..}) if !changes.is_empty()
                    && changes.iter().all(|change| {
                        matches!(
                            change,
                            FolderIntroductionChange::PeerRegistration
                                | FolderIntroductionChange::PeerOrigin
                                | FolderIntroductionChange::FolderAssociation
                        )
                    }) =>
                {
                    transitions += 1;
                }
                Err(error) => return Err(error.into()),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| format!("the native introduction did not reach {expected:?} in the original observation window (reads={reads}, relationship_transitions={transitions}, last_stable={last_stable:?})"))?
}

#[tokio::test]
async fn native_trusted_introducer_adds_third_device_and_follows_withdrawal() -> TestResult {
    observe_introduction(false, false).await
}

#[tokio::test]
async fn native_trusted_introducer_retains_association_when_withdrawals_are_skipped() -> TestResult
{
    observe_introduction(true, false).await
}

#[tokio::test]
async fn native_introduced_peer_supplies_data_on_a_direct_connection() -> TestResult {
    observe_introduction(false, true).await
}

async fn observe_introduction(keep: bool, probe_direct_data: bool) -> TestResult {
    let root = tempfile::Builder::new()
        .prefix("vs-intro-")
        .tempdir()?
        .keep();
    let sentinel = root.join("caller-sentinel");
    fs::write(&sentinel, b"caller-owned data")?;
    eprintln!("native introducer setup: start three isolated instances");
    let mut receiver = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut introducer = ManagedInstance::start(options(&root.join("b"))?).await?;
    let mut third = ManagedInstance::start(options(&root.join("c"))?).await?;
    if probe_direct_data {
        // This controlled handoff requires a fresh connection within the
        // existing observation window. Keep the withdrawal fixtures on their
        // original scheduling.
        for node in [&receiver, &introducer, &third] {
            crate::private_redial::configure(node.client()).await?;
        }
    }
    let receiver_id = receiver.client().instance().device_id.clone();
    let introducer_id = introducer.client().instance().device_id.clone();
    let third_id = third.client().instance().device_id.clone();
    assert_ne!(receiver_id, introducer_id);
    assert_ne!(receiver_id, third_id);
    assert_ne!(introducer_id, third_id);
    eprintln!("native introducer setup: observe all three loopback listeners");
    let receiver_address = private_tcp(receiver.client()).await?;
    let introducer_address = private_tcp(introducer.client()).await?;
    let third_address = private_tcp(third.client()).await?;
    let follow_withdrawal = !keep && !probe_direct_data;
    let key = introducer.client().folders().generate_share().await?;
    let receiver_path = root.join("received");
    let source_path = root.join("source");
    let third_path = root.join("third");
    let mut folders = Vec::new();
    for (node, path) in [
        (&receiver, &receiver_path),
        (&introducer, &source_path),
        (&third, &third_path),
    ] {
        fs::create_dir(path)?;
        let code = node
            .client()
            .folders()
            .validate_share_key(&key.read_write_key)
            .await?;
        let joined = node
            .client()
            .folders()
            .join(
                &JoinFolderOptions::new(
                    code,
                    TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(path).unwrap()),
                )
                .paused(true),
            )
            .await?;
        folders.push((joined.configuration.id, joined.configuration.path.style()));
    }
    let [(receiver_folder, _), (source_folder, source_style), (third_folder, third_style)] =
        folders.as_slice()
    else {
        unreachable!("three owned folders are always registered");
    };
    for (node, directory, peer, endpoint) in [
        (
            &receiver,
            receiver_folder,
            &introducer_id,
            introducer_address.as_str(),
        ),
        (
            &introducer,
            source_folder,
            &receiver_id,
            receiver_address.as_str(),
        ),
        (
            &introducer,
            source_folder,
            &third_id,
            third_address.as_str(),
        ),
        (
            &third,
            third_folder,
            &introducer_id,
            introducer_address.as_str(),
        ),
    ] {
        associate(node.client(), directory, peer, endpoint, true).await?;
    }
    // Establish the withdrawal policy before the first direct peer session.
    set_introducer(receiver.client(), &introducer_id, false, keep).await?;
    let mut samples = vec![(
        PathBuf::from("baseline.bin"),
        b"introducer baseline bytes".repeat(2048),
    )];
    fs::write(source_path.join(&samples[0].0), &samples[0].1)?;
    for (node, directory) in [
        (&receiver, receiver_folder),
        (&introducer, source_folder),
        (&third, third_folder),
    ] {
        node.client().folders().set_paused(directory, false).await?;
    }
    for (node, peer) in [
        (&receiver, &introducer_id),
        (&introducer, &receiver_id),
        (&introducer, &third_id),
        (&third, &introducer_id),
    ] {
        assert!(
            !node
                .client()
                .devices()
                .set_paused(peer, false)
                .await?
                .configuration
                .paused
        );
    }
    eprintln!("native introducer setup: await receiver-to-introducer connection");
    connected(receiver.client(), &introducer_id).await?;
    eprintln!("native introducer setup: await third-to-introducer connection");
    connected(third.client(), &introducer_id).await?;
    eprintln!("native introducer setup: verify baseline files at both peers");
    received(
        "untrusted-introducer-baseline",
        receiver.client(),
        receiver_folder,
        &receiver_path,
        &samples,
    )
    .await?;
    received(
        "third-shares-from-introducer",
        third.client(),
        third_folder,
        &third_path,
        &samples,
    )
    .await?;
    let before = introduction(
        receiver.client(),
        receiver_folder,
        &introducer_id,
        &third_id,
    )
    .await?;

    set_introducer(receiver.client(), &introducer_id, true, keep).await?;
    reconnect(
        receiver.client(),
        &introducer_id,
        introducer.client(),
        &receiver_id,
    )
    .await?;
    samples.push((
        PathBuf::from("after-trust.bin"),
        b"introducer after trust bytes".repeat(2048),
    ));
    fs::write(source_path.join(&samples[1].0), &samples[1].1)?;
    received(
        "trusted-introducer-reconnect",
        receiver.client(),
        receiver_folder,
        &receiver_path,
        &samples,
    )
    .await?;
    let after = wait_for_introduction(
        receiver.client(),
        receiver_folder,
        &introducer_id,
        &third_id,
        [true; 3],
    )
    .await?;

    let mut withdrawal = None;
    let mut fresh_session_observed = false;
    let mut direct_data_observed = false;
    if after == [true; 3] && probe_direct_data {
        eprintln!("native introducer phase: prepare direct data path");
        received(
            "direct-case-third-baseline",
            third.client(),
            third_folder,
            &third_path,
            &samples,
        )
        .await?;
        if third
            .client()
            .devices()
            .list()
            .await?
            .iter()
            .any(|peer| peer.device_id == receiver_id)
        {
            assert!(
                third
                    .client()
                    .folders()
                    .share_with(third_folder, &receiver_id)
                    .await?
                    .association_present
            );
            assert!(
                !third
                    .client()
                    .devices()
                    .set_paused(&receiver_id, false)
                    .await?
                    .configuration
                    .paused
            );
        } else {
            associate(third.client(), third_folder, &receiver_id, "dynamic", false).await?;
        }
        let update = receiver
            .client()
            .devices()
            .update(
                &third_id,
                &DevicePatch::default()
                    .addresses(vec![third_address.clone()])
                    .allowed_transports(vec![DeviceTransport::Tcp])
                    .paused(false),
            )
            .await?;
        assert!(update.requested_fields_match);
        assert_eq!(
            introduction(
                receiver.client(),
                receiver_folder,
                &introducer_id,
                &third_id
            )
            .await?,
            [true; 3]
        );
        eprintln!("native introducer phase: observe receiver dialing the introduced peer");
        connected(receiver.client(), &third_id).await?;
        introducer
            .client()
            .folders()
            .set_paused(source_folder, true)
            .await?;
        assert!(
            introducer
                .client()
                .folders()
                .get(source_folder)
                .await?
                .paused
        );
        let direct = (
            PathBuf::from("introduced-peer-direct.bin"),
            b"direct data from owned introduced peer".repeat(2048),
        );
        fs::write(third_path.join(&direct.0), &direct.1)?;
        third
            .client()
            .sync()
            .request_scan_subpaths(third_folder, &[scan_leaf(*third_style, &direct.0)?])
            .await?;
        let mut expected = samples.clone();
        expected.push(direct.clone());
        eprintln!("native introducer phase: receive the third peer's new file");
        received(
            "introduced-direct-data",
            receiver.client(),
            receiver_folder,
            &receiver_path,
            &expected,
        )
        .await?;
        assert!(!source_path.join(&direct.0).exists());
        assert_eq!(fs::read(third_path.join(&direct.0))?, direct.1);
        direct_data_observed = true;
    } else if after == [true; 3] {
        let change = introducer
            .client()
            .folders()
            .unshare_from(source_folder, &third_id)
            .await?;
        assert!(!change.association_present);
        if keep {
            // Reopen the persisted receiver with the same identity and policy.
            eprintln!("native introducer phase: fresh receiver session after retained withdrawal");
            restart_receiver(&mut receiver, &receiver_id, &introducer_id).await?;
            let actual = receiver
                .client()
                .devices()
                .get(&introducer_id)
                .await?
                .advanced_configuration()?;
            assert_eq!(actual.introducer, Some(true));
            assert_eq!(actual.skip_introduction_removals, Some(true));
            let fresh = (
                PathBuf::from("withdrawal-confirmed.bin"),
                b"new native bytes after withdrawal".repeat(2048),
            );
            fs::write(source_path.join(&fresh.0), &fresh.1)?;
            introducer
                .client()
                .sync()
                .request_scan_subpaths(source_folder, &[scan_leaf(*source_style, &fresh.0)?])
                .await?;
            samples.push(fresh);
            received(
                "fresh-introducer-after-withdrawal",
                receiver.client(),
                receiver_folder,
                &receiver_path,
                &samples,
            )
            .await?;
            fresh_session_observed = true;
        } else {
            reconnect(
                receiver.client(),
                &introducer_id,
                introducer.client(),
                &receiver_id,
            )
            .await?;
        }
        withdrawal = Some(
            wait_for_introduction(
                receiver.client(),
                receiver_folder,
                &introducer_id,
                &third_id,
                [keep; 3],
            )
            .await?,
        );
    }
    for (name, bytes) in &samples {
        assert_eq!(fs::read(source_path.join(name))?, *bytes);
        assert_eq!(fs::read(receiver_path.join(name))?, *bytes);
    }
    assert_eq!(fs::read(third_path.join(&samples[0].0))?, samples[0].1);
    assert_eq!(fs::read(sentinel)?, b"caller-owned data");
    eprintln!(
        "native introducer state before stopping: untrusted={before:?} trusted={after:?} withdrawal={withdrawal:?} keep={keep} direct={direct_data_observed} preserved_data=true"
    );
    assert_eq!(before, [false; 3]);
    assert_eq!(
        after, [true; 3],
        "no complete automatic introduction observed"
    );
    if probe_direct_data {
        assert!(
            direct_data_observed,
            "the introduced peer did not supply the direct file"
        );
    } else {
        assert_eq!(
            withdrawal,
            Some([keep; 3]),
            "unexpected introduced association after withdrawal"
        );
        assert_eq!(fresh_session_observed, keep);
    }
    if follow_withdrawal || probe_direct_data {
        let mut peers = vec![
            (receiver.client(), &introducer_id),
            (introducer.client(), &receiver_id),
            (introducer.client(), &third_id),
            (third.client(), &introducer_id),
        ];
        if probe_direct_data {
            peers.extend([
                (receiver.client(), &third_id),
                (third.client(), &receiver_id),
            ]);
        }
        // The file and association checks are complete. Disconnect the fixture
        // links before requiring a normal exit from each independently owned node.
        eprintln!("native introducer shutdown: pause the verified fixture links");
        for &(client, peer) in &peers {
            assert!(
                client
                    .devices()
                    .set_paused(peer, true)
                    .await?
                    .configuration
                    .paused
            );
        }
        wait_for_disconnect(&peers).await?;
        eprintln!("native introducer shutdown: fixture links confirmed disconnected");
    }
    for (role, node) in [
        ("receiver", &mut receiver),
        ("introducer", &mut introducer),
        ("third", &mut third),
    ] {
        eprintln!("native introducer shutdown: requesting normal exit for {role}");
        let stop = node
            .shutdown(verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30)).unwrap(),
            ))
            .await
            .and_then(crate::lifecycle::confirmed_exit)?;
        assert!(
            stop.code == Some(0) && stop.tree_stopped && stop.state_released && !stop.forced,
            "{role} did not complete normal shutdown: {stop:?}"
        );
        eprintln!("native introducer shutdown: {role} exited normally");
    }
    fs::remove_dir_all(root)?;
    println!(
        "native introducer effects: {}",
        serde_json::json!({
            "configured_peer_reported_requested_trust": true,
            "used_detailed_read_only_observation": true,
            "skip_introduction_removals": keep,
            "direct_data_from_introduced_peer_without_introducer_folder": direct_data_observed,
            "fresh_persisted_session_and_new_file_after_withdrawal": fresh_session_observed,
            "untrusted_device_origin_folder_association": before,
            "trusted_device_origin_folder_association": after,
            "after_withdrawal_device_origin_folder_association": withdrawal,
            "real_converged_shared_data_and_three_normal_exits": true,
        })
    );
    Ok(())
}
