//! Verify the initial receive-encrypted settings and peer-side secret contract.
use super::{configuration_policy_listener, options, TestResult};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, time::Duration};
use verysync_sidecar::{
    devices::CreateDeviceOptions, devices::DeviceAdvancedPatch, devices::DevicePatch,
    folders::CreateFolderOptions, folders::FolderAdvancedPatch, folders::FolderPeerChange,
    folders::FolderState, folders::FolderType, network::DeviceTransport, *,
};

fn receive_payloads(path: &Path, sample: &[u8]) -> TestResult<(Vec<[u8; 32]>, bool)> {
    let mut pending = vec![path.to_path_buf()];
    let mut digests = Vec::new();
    let mut saw_plaintext = false;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir()
                && !matches!(entry.file_name().to_str(), Some(".verysync" | ".stfolder"))
            {
                pending.push(entry.path());
            } else if kind.is_file() {
                let body = fs::read(entry.path())?;
                if !body.is_empty() {
                    digests.push(Sha256::digest(&body).into());
                }
                saw_plaintext |= body.windows(sample.len()).any(|bytes| bytes == sample);
            }
        }
    }
    digests.sort_unstable();
    Ok((digests, saw_plaintext))
}

#[tokio::test]
async fn native_receive_encrypted_group_keeps_registration_and_peer_setting() -> TestResult {
    let root = tempfile::Builder::new().prefix("vs-enc-").tempdir()?.keep();
    let source = root.join("source");
    let stored = root.join("stored");
    fs::create_dir(&source)?;
    fs::create_dir(&stored)?;
    let sentinel = root.join("caller-sentinel");
    fs::write(&sentinel, b"unrelated caller data")?;
    let mut sender = ManagedInstance::start(options(&root.join("a"))?).await?;
    let mut receiver = ManagedInstance::start(options(&root.join("b"))?).await?;
    let sender_id = sender.client().instance().device_id.clone();
    let receiver_id = receiver.client().instance().device_id.clone();
    assert_ne!(sender_id, receiver_id);
    let folder_id = FolderId::parse("903369745331104675")?;
    let send = sender
        .client()
        .folders()
        .create(
            &CreateFolderOptions::new(
                folder_id.clone(),
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&source).unwrap()),
            )
            .paused(true),
        )
        .await?;
    let receive = receiver
        .client()
        .folders()
        .create(
            &CreateFolderOptions::new(
                folder_id,
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&stored).unwrap()),
            )
            .paused(true)
            .advanced_configuration(
                FolderAdvancedPatch::default().folder_type(FolderType::ReceiveEncrypted),
            )?,
        )
        .await?;
    let receive_type = receive.advanced_configuration()?.folder_type;
    let address = configuration_policy_listener(&receiver).await?;
    for (client, peer, endpoint, directory) in [
        (
            sender.client(),
            &receiver_id,
            format!("tcp://{address}"),
            &send.id,
        ),
        (receiver.client(), &sender_id, "dynamic".into(), &receive.id),
    ] {
        let peer_options = DevicePatch::default()
            .addresses(vec![endpoint])
            .allowed_transports(vec![DeviceTransport::Tcp])
            .paused(true);
        assert!(
            client
                .devices()
                .create(&CreateDeviceOptions::new(peer.clone()).settings(peer_options))
                .await?
                .requested_fields_match
        );
        assert!(
            client
                .folders()
                .share_with(directory, peer)
                .await?
                .association_present
        );
    }
    let synthetic_password = "private isolated receive-encrypted fixture password";
    let encryption = sender
        .client()
        .folders()
        .change_peer_and_verify(
            &send.id,
            &receiver_id,
            FolderPeerChange::EncryptionPassword(
                &verysync_sidecar::folders::FolderPeerEncryption::Set(
                    verysync_sidecar::folders::EncryptionPassword::parse(synthetic_password)?,
                ),
            ),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert!(encryption.write.dispatched && encryption.write.response_complete);
    let retained = encryption.completion() == OperationCompletion::Completed
        && encryption.password_is_set == Some(true);
    let sample = b"isolated source cleartext sample";
    let fixture = sample.repeat(4096);
    let name = "contains-plain-source.bin";
    let mut payload_observation = None;
    if receive_type == Some(FolderType::ReceiveEncrypted) && retained {
        let mark_untrusted = DevicePatch::default()
            .advanced_configuration(DeviceAdvancedPatch::default().untrusted(true));
        assert!(
            sender
                .client()
                .devices()
                .update(&receiver_id, &mark_untrusted)
                .await?
                .requested_fields_match
        );
        fs::write(source.join(name), &fixture)?;
        sender
            .client()
            .folders()
            .set_paused(&send.id, false)
            .await?;
        receiver
            .client()
            .folders()
            .set_paused(&receive.id, false)
            .await?;
        sender
            .client()
            .devices()
            .set_paused(&receiver_id, false)
            .await?;
        receiver
            .client()
            .devices()
            .set_paused(&sender_id, false)
            .await?;
        let result = tokio::time::timeout(Duration::from_secs(25), async {
            loop {
                let status = receiver.client().folders().status(&receive.id).await?;
                let (files, plaintext) = receive_payloads(&stored, sample)?;
                if status.local_files == Some(1)
                    && status.global_files == Some(1)
                    && status.need_bytes == Some(0)
                    && status.state == Some(FolderState::Idle)
                    && !files.is_empty()
                {
                    return TestResult::Ok((files.len(), plaintext, stored.join(name).exists()));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        if let Ok(observed) = result {
            payload_observation = Some(observed?);
        }
        assert_eq!(fs::read(source.join(name))?, fixture);
    }
    assert_eq!(fs::read(sentinel)?, b"unrelated caller data");
    let stop = sender
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(stop.code == Some(0) && stop.tree_stopped && stop.state_released && !stop.forced);
    let mut exact_recovery_after_source_exit = false;
    let mut third_normal_exit = false;
    let mut password_clear_matches = false;
    let mut wrong_password_rejected = false;
    let mut wrong_password_no_file = false;
    let mut ciphertext_preserved = false;
    let mut restarter_retained_identity = false;
    if payload_observation == Some((1, false, false)) {
        let original_replica = receive_payloads(&stored, sample)?;
        assert_eq!(original_replica.0.len(), 1);
        assert!(!original_replica.1);
        eprintln!("native encrypted phase: recover from only the remaining encrypted peer");
        let recovered = root.join("recovered");
        fs::create_dir(&recovered)?;
        let mut restore = ManagedInstance::start(options(&root.join("c"))?).await?;
        let restorer_id = restore.client().instance().device_id.clone();
        assert_ne!(restorer_id, sender_id);
        assert_ne!(restorer_id, receiver_id);
        let local = restore
            .client()
            .folders()
            .create(
                &CreateFolderOptions::new(
                    receive.id.clone(),
                    TargetPath::local(
                        verysync_sidecar::LocalAbsolutePath::parse(&recovered).unwrap(),
                    ),
                )
                .paused(true),
            )
            .await?;
        let remote = DevicePatch::default()
            .addresses(vec![format!("tcp://{address}")])
            .allowed_transports(vec![DeviceTransport::Tcp])
            .paused(true);
        assert!(
            restore
                .client()
                .devices()
                .create(&CreateDeviceOptions::new(receiver_id.clone()).settings(remote))
                .await?
                .requested_fields_match
        );
        assert!(
            restore
                .client()
                .folders()
                .share_with(&local.id, &receiver_id)
                .await?
                .association_present
        );
        let reciprocal = DevicePatch::default()
            .addresses(vec!["dynamic".into()])
            .allowed_transports(vec![DeviceTransport::Tcp])
            .paused(true);
        assert!(
            receiver
                .client()
                .devices()
                .create(&CreateDeviceOptions::new(restorer_id.clone()).settings(reciprocal))
                .await?
                .requested_fields_match
        );
        assert!(
            receiver
                .client()
                .folders()
                .share_with(&receive.id, &restorer_id)
                .await?
                .association_present
        );
        let wrong_password = "independent incorrect fixture password";
        let configured = restore
            .client()
            .folders()
            .set_peer_encryption_password(
                &local.id,
                &receiver_id,
                &verysync_sidecar::folders::FolderPeerEncryption::Set(
                    verysync_sidecar::folders::EncryptionPassword::parse(wrong_password)?,
                ),
            )
            .await?;
        assert!(configured.requested_password_matches);
        assert_eq!(configured.password_is_set, Some(true));
        let mark_untrusted = DevicePatch::default()
            .advanced_configuration(DeviceAdvancedPatch::default().untrusted(true));
        assert!(
            restore
                .client()
                .devices()
                .update(&receiver_id, &mark_untrusted)
                .await?
                .requested_fields_match
        );

        assert!(!recovered.join(name).exists());
        restore
            .client()
            .folders()
            .set_paused(&local.id, false)
            .await?;
        receiver
            .client()
            .devices()
            .set_paused(&restorer_id, false)
            .await?;
        restore
            .client()
            .devices()
            .set_paused(&receiver_id, false)
            .await?;
        eprintln!("native encrypted phase: wrong password on the fresh restorer");
        if let Ok(result) = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let log = restore.client().admin().core_log(None).await?;
                for entry in log.messages.into_iter().flatten() {
                    let lower = entry.message.to_ascii_lowercase();
                    if lower.contains("encrypt")
                        && lower.contains("password")
                        && [
                            "mismatch",
                            "does not match",
                            "doesn't match",
                            "different",
                            "incorrect",
                            "verification failed",
                        ]
                        .iter()
                        .any(|fragment| lower.contains(fragment))
                    {
                        let words = entry
                            .message
                            .replace(&*root.to_string_lossy(), "<fixture>")
                            .replace(synthetic_password, "<synthetic password>")
                            .replace(wrong_password, "<incorrect synthetic password>")
                            .replace(restorer_id.as_str(), "<restorer>")
                            .replace(receiver_id.as_str(), "<replica>");
                        eprintln!("native encrypted rejection: {words}");
                        return TestResult::Ok(true);
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        {
            wrong_password_rejected = result?;
        }
        if !wrong_password_rejected {
            let log = restore.client().admin().core_log(None).await?;
            for entry in log
                .messages
                .into_iter()
                .flatten()
                .filter(|entry| {
                    let lower = entry.message.to_ascii_lowercase();
                    lower.contains("encrypt") || lower.contains("password")
                })
                .take(4)
            {
                eprintln!(
                    "native encrypted owned-peer diagnostic: {}",
                    entry
                        .message
                        .replace(&*root.to_string_lossy(), "<fixture>")
                        .replace(synthetic_password, "<synthetic password>")
                        .replace(wrong_password, "<incorrect synthetic password>")
                        .replace(restorer_id.as_str(), "<restorer>")
                        .replace(receiver_id.as_str(), "<replica>")
                );
            }
        }
        wrong_password_no_file =
            !recovered.join(name).exists() && receive_payloads(&recovered, sample)?.0.is_empty();
        assert_eq!(receive_payloads(&stored, sample)?, original_replica);

        restore
            .client()
            .folders()
            .set_paused(&local.id, true)
            .await?;
        assert!(
            restore
                .client()
                .devices()
                .set_paused(&receiver_id, true)
                .await?
                .configuration
                .paused
        );
        assert!(
            receiver
                .client()
                .devices()
                .set_paused(&restorer_id, true)
                .await?
                .configuration
                .paused
        );
        let corrected = restore
            .client()
            .folders()
            .set_peer_encryption_password(
                &local.id,
                &receiver_id,
                &verysync_sidecar::folders::FolderPeerEncryption::Set(
                    verysync_sidecar::folders::EncryptionPassword::parse(synthetic_password)?,
                ),
            )
            .await?;
        assert!(corrected.requested_password_matches && corrected.password_is_set == Some(true));
        eprintln!("native encrypted phase: restart with the corrected password");
        restore
            .restart(
                None,
                verysync_sidecar::OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20)).unwrap(),
                ),
            )
            .await?
            .transition
            .expect("restart must reach authenticated readiness");
        restarter_retained_identity = restore.client().instance().device_id == restorer_id;
        assert!(restarter_retained_identity);
        restore
            .client()
            .folders()
            .set_paused(&local.id, false)
            .await?;
        receiver
            .client()
            .devices()
            .set_paused(&restorer_id, false)
            .await?;
        restore
            .client()
            .devices()
            .set_paused(&receiver_id, false)
            .await?;
        if let Ok(checked) = tokio::time::timeout(Duration::from_secs(25), async {
            loop {
                if recovered.join(name).is_file()
                    && fs::read(recovered.join(name))? == fixture
                    && restore
                        .client()
                        .folders()
                        .status(&local.id)
                        .await?
                        .need_bytes
                        == Some(0)
                {
                    return TestResult::Ok(());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        {
            checked?;
            exact_recovery_after_source_exit = true;
        }
        ciphertext_preserved = receive_payloads(&stored, sample)? == original_replica;
        restore
            .client()
            .folders()
            .set_paused(&local.id, true)
            .await?;
        assert!(
            restore
                .client()
                .devices()
                .set_paused(&receiver_id, true)
                .await?
                .configuration
                .paused
        );
        let clear_untrusted = DevicePatch::default()
            .advanced_configuration(DeviceAdvancedPatch::default().untrusted(false));
        assert!(
            restore
                .client()
                .devices()
                .update(&receiver_id, &clear_untrusted)
                .await?
                .requested_fields_match
        );
        let cleared = restore
            .client()
            .folders()
            .set_peer_encryption_password(
                &local.id,
                &receiver_id,
                &verysync_sidecar::folders::FolderPeerEncryption::Clear,
            )
            .await?;
        password_clear_matches =
            cleared.requested_password_matches && cleared.password_is_set == Some(false);
        assert_eq!(
            restore
                .client()
                .folders()
                .peer_encryption_password_is_set(&local.id, &receiver_id)
                .await?,
            cleared.password_is_set
        );
        assert_eq!(fs::read(recovered.join(name))?, fixture);
        let stop = restore
            .shutdown(verysync_sidecar::OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
            ))
            .await
            .and_then(crate::lifecycle::confirmed_exit)?;
        assert!(stop.code == Some(0) && stop.tree_stopped && stop.state_released && !stop.forced);
        third_normal_exit = true;
    }
    let stop = receiver
        .shutdown(verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ))
        .await
        .and_then(crate::lifecycle::confirmed_exit)?;
    assert!(stop.code == Some(0) && stop.tree_stopped && stop.state_released && !stop.forced);
    fs::remove_dir_all(root)?;
    println!(
        "native encrypted registration effects: {}",
        serde_json::json!({
                "created_receive_encrypted": receive_type == Some(FolderType::ReceiveEncrypted),
        "registered_identical_explicit_folder_ids": send.id == receive.id,
            "typed_password_clear_matches": password_clear_matches,
            "owned_peer_exact_password_retained": retained,
        "received_nonempty_files_plaintext_fragment_plaintext_path": payload_observation,
            "exact_recovery_after_source_exit": exact_recovery_after_source_exit,
            "wrong_password_native_rejection": wrong_password_rejected,
            "wrong_password_left_empty_restore_target": wrong_password_no_file,
            "ciphertext_preserved_across_failed_and_successful_restore": ciphertext_preserved,
            "restarter_retained_identity": restarter_retained_identity,
            "three_normal_owned_exits": third_normal_exit,
        })
    );
    assert_eq!(receive_type, Some(FolderType::ReceiveEncrypted));
    assert!(
        retained,
        "owned peer encryption field did not survive actual readback"
    );
    assert_eq!(
        payload_observation,
        Some((1, false, false)),
        "no exact encrypted native file effect"
    );
    assert!(
        exact_recovery_after_source_exit,
        "trusted receiver did not restore exact bytes from the encrypted replica"
    );
    assert!(
        password_clear_matches,
        "native password clear did not have exact readback"
    );
    assert!(
        wrong_password_rejected,
        "native rejection evidence for wrong password is absent"
    );
    assert!(wrong_password_no_file, "incorrect password produced a file");
    assert!(
        ciphertext_preserved,
        "replica bytes changed during recovery"
    );
    Ok(())
}

#[path = "../common/setting_dat.rs"]
mod setting_dat;

#[test]
fn peer_passwords_follow_device_identity_after_patch() -> TestResult {
    let root = tempfile::Builder::new().prefix("vp-").tempdir()?;
    let primary = options(&root.path().join("a"));
    let first = options(&root.path().join("b"));
    let replacement = options(&root.path().join("c"));
    run_pair(
        root,
        || Ok([primary?, first?, replacement?]),
        check_core,
        stop_instance,
    )
}

async fn check_core(
    [settings, first, replacement]: [verysync_sidecar::ManagedOptions; 3],
    root: &std::path::Path,
    primary: &mut Slot<ManagedInstance>,
    secondary: &mut Slot<ManagedInstance>,
) -> TestResult {
    let core = primary.start(ManagedInstance::start(settings)).await?;
    let folder = FolderId::parse("903369745331104675")?;
    let path = root.join("f");
    fs::create_dir(&path)?;
    core.client()
        .folders()
        .create(
            &CreateFolderOptions::new(
                folder.clone(),
                TargetPath::local(LocalAbsolutePath::parse(path)?),
            )
            .paused(true),
        )
        .await?;
    let mut peers = Vec::new();
    for settings in [first, replacement] {
        let peer = secondary.start(ManagedInstance::start(settings)).await?;
        let id = peer.client().instance().device_id.clone();
        let state = peer.state_directory().to_owned();
        secondary.release(stop_instance).await?;
        assert!(
            core.client()
                .devices()
                .create(
                    &CreateDeviceOptions::new(id.clone())
                        .settings(DevicePatch::default().paused(true))
                )
                .await?
                .requested_fields_match
        );
        assert!(
            core.client()
                .folders()
                .share_with(&folder, &id)
                .await?
                .association_present
        );
        let password = set_fresh_password(core.client(), &folder, &id).await?;
        // Each fresh peer has just its own binary device ID in setting.dat.
        let settings = setting_dat::read(&state)?;
        let devices = settings["3"].as_array().ok_or("missing device records")?;
        assert!(devices.len() == 1);
        let binary = devices[0]["1"]
            .as_slice()
            .ok_or("missing native identity")?;
        assert!(binary.len() == 32);
        peers.push((id, binary.to_vec(), password));
    }
    assert!(peers[0].1 != peers[1].1 && peers[0].2 != peers[1].2);
    let client = core.client();
    // The second typed write must retain the first peer's password as well.
    assert!(password_classes(core, &folder, &peers)? == ["own", "own"]);
    println!("ordered typed SDK writes retained both passwords by identity=true");
    let baseline = password_rows(client, &folder).await?;
    assert_eq!(baseline.len(), 3);
    let mut positions = Vec::new();
    for (id, _, password) in &peers {
        let index = baseline
            .iter()
            .position(|row| row["deviceID"] == id.as_str())
            .ok_or("missing baseline peer")?;
        assert!(baseline[index]["encryptionPassword"] == *password);
        positions.push(index);
    }
    let mut reordered = baseline.clone();
    reordered.swap(positions[0], positions[1]);
    let mut omitted = reordered.clone();
    for &index in &positions {
        let removed = omitted[index]
            .as_object_mut()
            .ok_or("invalid peer")?
            .remove("encryptionPassword");
        assert!(removed.is_some() && omitted[index].get("encryptionPassword").is_none());
    }
    let mut sparse = baseline.clone();
    sparse.remove(positions[1]);
    assert_eq!(sparse.len(), baseline.len() - 1);
    // v2.33.2 inherits omitted fields by array position, even across identities.
    assert_eq!(core.program_info().version, "v2.33.2");
    for (variant, rows, expected) in [
        ("sparse", sparse, ["own", "absent"]),
        ("explicit", reordered, ["own", "own"]),
        ("omitted", omitted, ["other", "other"]),
    ] {
        if variant != "sparse" {
            patch_password_rows(client, &folder, &baseline, &peers).await?;
        }
        assert!(password_rows(client, &folder).await? == baseline);
        assert!(password_classes(core, &folder, &peers)? == ["own", "own"]);
        patch_password_rows(client, &folder, &rows, &peers).await?;
        let after = password_rows(client, &folder).await?;
        let classes = password_classes(core, &folder, &peers)?;
        assert_eq!(after.len(), rows.len());
        for row in &rows {
            assert_eq!(
                after
                    .iter()
                    .filter(|item| item["deviceID"] == row["deviceID"])
                    .count(),
                1
            );
        }
        assert_eq!(classes, expected, "{variant}");
        println!(
            "variant={variant} members={} first={} second={}",
            after.len(),
            classes[0],
            classes[1]
        );
    }

    patch_password_rows(client, &folder, &baseline, &peers).await?;
    assert!(password_rows(client, &folder).await? == baseline);
    assert!(password_classes(core, &folder, &peers)? == ["own", "own"]);
    let replacement = set_fresh_password(client, &folder, &peers[0].0).await?;
    assert!(peers.iter().all(|peer| peer.2 != replacement));
    peers[0].2 = replacement;
    assert!(password_classes(core, &folder, &peers)? == ["own", "own"]);
    println!("typed SDK replacement after baseline restore preserved both peer identities=true");

    Ok(())
}

async fn set_fresh_password(
    client: &Client,
    folder: &FolderId,
    id: &DeviceId,
) -> TestResult<String> {
    use verysync_sidecar::folders::{EncryptionPassword, FolderPeerEncryption};

    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| "random generation failed")?;
    let password = format!("fixture-{:032x}", u128::from_be_bytes(random));
    let secret = EncryptionPassword::parse(&password)?;
    assert!(!format!("{secret:?}").contains(&password));
    let change = FolderPeerEncryption::Set(secret);
    let report = client
        .folders()
        .set_peer_encryption_password(folder, id, &change)
        .await?;
    assert!(report.requested_password_matches && report.password_is_set == Some(true));
    Ok(password)
}

type PasswordPeer = (DeviceId, Vec<u8>, String);

async fn password_rows(client: &Client, folder: &FolderId) -> TestResult<Vec<serde_json::Value>> {
    let config = client.admin().configuration().await?;
    let rows = config.native_document()["folders"]
        .as_array()
        .and_then(|folders| folders.iter().find(|row| row["id"] == folder.as_str()))
        .and_then(|row| row["devices"].as_array())
        .ok_or("missing folder peers")?;
    Ok(rows.clone())
}

async fn patch_password_rows(
    client: &Client,
    folder: &FolderId,
    rows: &[serde_json::Value],
    peers: &[PasswordPeer],
) -> TestResult {
    use verysync_sidecar::raw::{RawMethod, RawRequest, RequestEffect};
    let request = RawRequest::new(
        RawMethod::Patch,
        ["rest", "config", "folders", folder.as_str()],
        RequestEffect::MayModify,
    )?
    .json_body(&serde_json::json!({"devices":rows}))?;
    let debug = format!("{request:?}");
    assert!(peers
        .iter()
        .all(|(_, _, password)| !debug.contains(password)));
    let response = client.raw_request(request).await?;
    assert_eq!(response.status(), 200);
    assert!(response.body_bytes().is_empty());
    Ok(())
}

fn password_classes(
    core: &ManagedInstance,
    folder: &FolderId,
    peers: &[PasswordPeer],
) -> TestResult<Vec<&'static str>> {
    let config = setting_dat::read(core.state_directory())?;
    assert!(!setting_dat::credential(&config)?.is_empty());
    let rows = config["2"]
        .as_array()
        .and_then(|folders| {
            folders
                .iter()
                .find(|row| row["1"].as_str() == Some(folder.as_str()))
        })
        .and_then(|row| row["6"].as_array())
        .ok_or("missing persisted peers")?;
    let mut classes = Vec::new();
    for (_, binary, password) in peers {
        let mut matches = rows
            .iter()
            .filter(|row| row["1"].as_slice() == Some(binary.as_slice()));
        let class = match matches.next() {
            None => "absent",
            Some(row) => match row["3"].as_str() {
                None if row["3"].is_nil() => "missing",
                Some("") => "empty",
                Some(value) if value == password => "own",
                Some(value) if peers.iter().any(|p| value == p.2) => "other",
                _ => "unknown",
            },
        };
        assert!(matches.next().is_none());
        classes.push(class);
    }
    Ok(classes)
}

// A pending handoff or interrupted shutdown must never authorize deletion.
enum Slot<T> {
    Idle,
    Pending,
    Live(T),
}

impl<T> Slot<T> {
    async fn start<E>(
        &mut self,
        start: impl std::future::Future<Output = std::result::Result<T, E>>,
    ) -> std::result::Result<&T, E> {
        assert!(matches!(self, Self::Idle));
        *self = Self::Pending;
        *self = Self::Live(start.await?);
        let Self::Live(owner) = self else {
            unreachable!()
        };
        Ok(owner)
    }

    async fn release(&mut self, stop: impl AsyncFnOnce(T) -> TestResult) -> TestResult {
        match std::mem::replace(self, Self::Pending) {
            Self::Idle => (),
            Self::Pending => return Err("unconfirmed handoff".into()),
            Self::Live(owner) => stop(owner).await?,
        }
        *self = Self::Idle;
        Ok(())
    }
}

async fn stop_instance(mut owner: ManagedInstance) -> TestResult {
    let exit = crate::lifecycle::shutdown(&mut owner).await?;
    if !exit.tree_stopped || !exit.state_released || exit.forced || exit.code != Some(0) {
        return Err("normal tree exit and state release unconfirmed".into());
    }
    let lease = owner.state_directory().join(".verysync-sidecar-lease");
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lease)?
        .try_lock()?;
    Ok(())
}

fn run_pair<T, Settings>(
    mut root: tempfile::TempDir,
    prepare: impl FnOnce() -> TestResult<Settings>,
    work: impl AsyncFnOnce(Settings, &std::path::Path, &mut Slot<T>, &mut Slot<T>) -> TestResult,
    stop: impl AsyncFn(T) -> TestResult,
) -> TestResult {
    use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let settings = prepare()?;
    let mut primary = Slot::Idle;
    let mut secondary = Slot::Idle;
    root.disable_cleanup(true);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        runtime.block_on(work(settings, root.path(), &mut primary, &mut secondary))
    }));
    // Attempt both independently, even if the first shutdown fails or unwinds.
    let mut released = true;
    for slot in [&mut secondary, &mut primary] {
        let result = catch_unwind(AssertUnwindSafe(|| runtime.block_on(slot.release(&stop))));
        released &= matches!(result, Ok(Ok(())));
    }
    let cleanup = if !released {
        Err("handoff or release unconfirmed, retaining fixture")
    } else {
        root.close().map_err(|_| "fixture removal failed")
    };
    match (outcome, cleanup) {
        (Ok(result), Ok(())) => result,
        (Ok(Ok(())), Err(reason)) => Err(reason.into()),
        (Ok(Err(first)), Err(reason)) => Err(format!("{first}; cleanup error: {reason}").into()),
        (Err(payload), cleanup) => {
            if let Err(reason) = cleanup {
                eprintln!("cleanup error: {reason}");
            }
            resume_unwind(payload)
        }
    }
}

mod pair_cleanup {
    use super::*;

    #[test]
    fn preparation_error_removes_root() -> TestResult {
        let root = tempfile::tempdir()?;
        let path = root.path().to_owned();
        let result = run_pair(
            root,
            || Err("prepare".into()),
            async |(): (), _, _, _| unreachable!(),
            async |(): ()| unreachable!(),
        );
        assert!(result.is_err());
        assert!(!path.try_exists()?);
        Ok(())
    }

    #[test]
    fn failed_secondary_handoff_retains_root_and_stops_primary() -> TestResult {
        let root = tempfile::tempdir()?;
        let path = root.path().to_owned();
        let stopped = std::cell::Cell::new(false);
        let result = run_pair(
            root,
            || Ok(()),
            async |(), _, primary, secondary| {
                primary.start(async { TestResult::Ok(()) }).await?;
                secondary
                    .start(async { TestResult::Err("startup".into()) })
                    .await?;
                Ok(())
            },
            async |()| {
                stopped.set(true);
                Ok(())
            },
        );
        let message = result.unwrap_err().to_string();
        assert!(message.starts_with("startup") && message.contains("unconfirmed"));
        assert!(stopped.get() && path.is_dir());
        std::fs::remove_dir_all(path)?;
        Ok(())
    }

    #[test]
    fn both_owners_are_stopped_on_error_and_unwind() -> TestResult {
        use std::panic::{catch_unwind, AssertUnwindSafe};
        struct First;
        for failed in [None, Some(1), Some(2)] {
            let confirmed = failed.is_none();
            for action in ["error", "panic", "success"] {
                let root = tempfile::tempdir()?;
                let path = root.path().to_owned();
                let stopped = std::cell::RefCell::new(Vec::new());
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    run_pair(
                        root,
                        || Ok(()),
                        async |(), _, primary, secondary| {
                            primary.start(async { TestResult::Ok(1) }).await?;
                            secondary.start(async { TestResult::Ok(2) }).await?;
                            match action {
                                "error" => Err(std::io::Error::other("first").into()),
                                "panic" => std::panic::panic_any(First),
                                _ => Ok(()),
                            }
                        },
                        async |id| {
                            stopped.borrow_mut().push(id);
                            if Some(id) == failed {
                                return Err("private sentinel".into());
                            }
                            Ok(())
                        },
                    )
                }));
                assert_eq!(stopped.into_inner(), [2, 1]);
                assert_eq!(path.try_exists()?, !confirmed);
                if !confirmed {
                    std::fs::remove_dir_all(path)?;
                }
                match action {
                    "panic" => assert!(outcome.unwrap_err().is::<First>()),
                    "success" if confirmed => outcome.unwrap()?,
                    "error" if confirmed => {
                        assert!(outcome.unwrap().unwrap_err().is::<std::io::Error>())
                    }
                    _ => {
                        let message = outcome.unwrap().unwrap_err().to_string();
                        assert!(message.contains("unconfirmed"));
                        assert!(!message.contains("private sentinel"));
                        assert_eq!(message.starts_with("first"), action == "error");
                    }
                }
            }
        }
        Ok(())
    }
}
