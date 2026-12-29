//! Actual version retention and restoration through public Rust APIs.
#[path = "common/storage_service.rs"]
mod archive_storage_service;
#[path = "file_history_engine/ftp_archive_scope.rs"]
mod ftp_archive_scope;
#[path = "common/ftp_events.rs"]
mod ftp_events;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/preferences.rs"]
mod preferences;
#[path = "common/private_match.rs"]
mod private_match;
#[path = "common/private_peer_process.rs"]
pub mod private_peer_process;
#[path = "common/private_redial.rs"]
mod private_redial;
#[path = "common/sync_diagnostics.rs"]
mod sync_diagnostics;
#[path = "common/net.rs"]
pub mod test_net;
use managed_fixture::{options, TestResult};
use std::{path::Path, time::Duration};
use verysync_sidecar::{
    devices::CreateDeviceOptions, devices::DevicePatch, files::FileVersionRestore,
    files::FolderVersioningPolicy, files::RestoreFileExpectation, files::VerifiedRestoreSelection,
    folders::JoinFolderOptions, network::DeviceTransport, ManagedInstance, OperationCompletion,
    OperationOptions, TargetPath,
};

#[derive(Default)]
struct HistoryFixture {
    root: Option<tempfile::TempDir>,
    first: HistoryOwner,
    second: HistoryOwner,
    peer: Option<archive_storage_service::Service>,
}

#[derive(Default)]
struct HistoryOwner {
    state: Option<std::path::PathBuf>,
    instance: Option<ManagedInstance>,
}

impl HistoryOwner {
    async fn start(
        &mut self,
        settings: verysync_sidecar::ManagedOptions,
    ) -> TestResult<&mut ManagedInstance> {
        self.state = Some(settings.state_directory().to_owned());
        Ok(self
            .instance
            .insert(ManagedInstance::start(settings).await?))
    }

    async fn cleanup(&mut self, errors: &mut Vec<String>) {
        if let Some(instance) = self.instance.as_mut() {
            match instance
                .force_stop(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(20)).unwrap())
                .await
            {
                Ok(exit) if exit.tree_stopped && exit.state_released => {}
                Ok(_) => errors.push("owned tree or state release unconfirmed".into()),
                Err(error) => errors.push(format!("owned termination failed: {error}")),
            }
        }
        drop(self.instance.take());
        // A failed restart can leave the old exit snapshot while a new owner
        // still holds the same lease. Always check the attempted state.
        if let Some(state) = &self.state {
            if let Err(error) = wait_for_release(state).await {
                errors.push(format!("state lease release failed: {error}"));
            }
        }
    }
}

const RELEASE_TIMEOUT: Duration = Duration::from_secs(10);
const RELEASE_POLL: Duration = Duration::from_millis(20);

async fn wait_for_release(state: &Path) -> TestResult {
    let deadline = tokio::time::Instant::now() + RELEASE_TIMEOUT;
    while !release_observed(state)? {
        if tokio::time::Instant::now() >= deadline {
            return Err("private state is still in use".into());
        }
        tokio::time::sleep(RELEASE_POLL).await;
    }
    Ok(())
}

fn release_observed(state: &Path) -> std::io::Result<bool> {
    use std::fs::{OpenOptions, TryLockError};
    use std::io::ErrorKind;
    let lease = state.join(".verysync-sidecar-lease");
    match OpenOptions::new().read(true).write(true).open(&lease) {
        Ok(file) => match file.try_lock() {
            Ok(()) => file.unlock()?,
            Err(TryLockError::WouldBlock) => return Ok(false),
            Err(TryLockError::Error(error)) => return Err(error),
        },
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // Windows handles can deny deletion even after unlock. The lease and
    // directory can outlive a failed startup that never opened a capture.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::ERROR_SHARING_VIOLATION,
            Storage::FileSystem::{DELETE, FILE_FLAG_BACKUP_SEMANTICS},
        };
        let capture = state.join(".verysync-sidecar-core.log");
        for path in [lease.as_path(), capture.as_path(), state] {
            let mut options = OpenOptions::new();
            if path == state {
                // Request delete access without setting a deletion disposition.
                options
                    .access_mode(DELETE)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
            } else {
                options.read(true).share_mode(0);
            }
            match options.open(path) {
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) => {
                    return Ok(false)
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(true)
}

impl HistoryFixture {
    async fn finish(mut self, result: TestResult) -> TestResult {
        let Err(original) = result else {
            let root = self.root.take().ok_or("missing history fixture root")?;
            drop(self);
            return Ok(root.close()?);
        };
        let mut errors = Vec::new();
        self.second.cleanup(&mut errors).await;
        self.first.cleanup(&mut errors).await;
        if let Some(mut peer) = self.peer.take() {
            if let Err(error) = peer.stop() {
                errors.push(format!("peer stop failed: {error}"));
            }
        }
        // Keep the guard armed across every await, including cancellation.
        let Some(root) = self.root.take() else {
            return Err(format!("{original}; missing history fixture root").into());
        };
        if errors.is_empty() {
            if let Err(error) = root.close() {
                errors.push(format!("fixture removal failed: {error}"));
            }
        } else {
            // Never remove state that could still have a writer.
            drop(root.keep());
            errors.push("fixture preserved because cleanup was not confirmed".into());
        }
        if errors.is_empty() {
            return Err(original);
        }
        Err(format!("{original}; cleanup error: {}", errors.join("; ")).into())
    }
}

impl Drop for HistoryFixture {
    fn drop(&mut self) {
        let Some(root) = self.root.take() else {
            return;
        };
        // An assertion or cancelled future bypassed finish. Wake both owners
        // before waiting, without depending on a running Tokio executor.
        drop(self.second.instance.take());
        drop(self.first.instance.take());
        let mut cleanup_ok = true;
        if let Some(mut peer) = self.peer.take() {
            cleanup_ok = peer.stop().is_ok();
        }
        for state in [self.second.state.take(), self.first.state.take()]
            .into_iter()
            .flatten()
        {
            let started = std::time::Instant::now();
            loop {
                match release_observed(&state) {
                    Ok(true) => break,
                    Ok(false) if started.elapsed() < RELEASE_TIMEOUT => {
                        std::thread::sleep(RELEASE_POLL)
                    }
                    _ => {
                        cleanup_ok = false;
                        break;
                    }
                }
            }
        }
        if cleanup_ok {
            let _ = root.close();
        } else {
            drop(root.keep());
        }
    }
}

#[tokio::test]
async fn public_remote_sftp_archive_location_retains_and_restores_versions() -> TestResult {
    remote_archive_case(
        verysync_sidecar::sync::StorageProtocol::Sftp,
        ArchiveSetup::Folder,
    )
    .await
}
#[tokio::test]
async fn public_remote_sftp_key_file_archive_authenticates_without_password_fallback() -> TestResult
{
    remote_archive_case(
        verysync_sidecar::sync::StorageProtocol::Sftp,
        ArchiveSetup::Key,
    )
    .await
}
#[tokio::test]
async fn public_remote_ftp_archive_location_checks_first_generation_boundary() -> TestResult {
    remote_archive_case(
        verysync_sidecar::sync::StorageProtocol::Ftp,
        ArchiveSetup::Folder,
    )
    .await
}

#[tokio::test]
async fn ftp_defaults_survive_restart_and_apply_to_new_folders() -> TestResult {
    remote_archive_case(
        verysync_sidecar::sync::StorageProtocol::Ftp,
        ArchiveSetup::Defaults,
    )
    .await
}

#[tokio::test]
async fn sftp_defaults_survive_restart_and_apply_to_new_folders() -> TestResult {
    remote_archive_case(
        verysync_sidecar::sync::StorageProtocol::Sftp,
        ArchiveSetup::Defaults,
    )
    .await
}

#[derive(Clone, Copy, PartialEq)]
enum ArchiveSetup {
    Folder,
    Key,
    Defaults,
}

fn ftp_peer_events(peer: &archive_storage_service::Service) -> TestResult<(bool, Vec<String>)> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(&peer.observation_log)?
        .take(65537)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("owned FTP observation exceeds its byte bound".into());
    }
    let text = std::str::from_utf8(&bytes)?;
    for field in ["user", "password"] {
        let credential = peer
            .endpoint
            .endpoint()
            .extra()
            .get(field)
            .and_then(|value| value.as_str())
            .ok_or("explicit synthetic FTP credential missing")?;
        if text.contains(credential) {
            return Err("owned FTP observation disclosed a credential".into());
        }
    }
    Ok(ftp_events::parse(text)?)
}

fn sftp_peer_auth(
    peer: &archive_storage_service::Service,
) -> TestResult<(usize, usize, std::collections::BTreeSet<u64>)> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(&peer.observation_log)?
        .take(65537)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err("owned SFTP observation exceeds bound".into());
    }
    let text = std::str::from_utf8(&bytes)?;
    for field in ["user", "password"] {
        let credential = peer.endpoint.endpoint().extra()[field]
            .as_str()
            .ok_or("synthetic SFTP credential")?;
        assert!(
            !text.contains(credential),
            "peer observation must omit credentials"
        );
    }
    assert!(!text.contains("PRIVATE KEY"));
    let mut accepted = 0;
    let mut rejected = 0;
    let mut sessions = std::collections::BTreeSet::new();
    for line in text.lines() {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
            if value["owned_sftp_auth"] == "publickey" {
                if value["accepted"] == true {
                    accepted += 1;
                } else if value["accepted"] == false {
                    rejected += 1;
                }
            } else if value["owned_sftp_auth"] == "password" {
                assert_eq!(
                    value["accepted"], false,
                    "key-only peer cannot accept password fallback"
                );
            } else if value["owned_sftp_session"] == true {
                sessions.insert(
                    value["connection_id"]
                        .as_u64()
                        .ok_or("bounded peer connection identity")?,
                );
            }
        }
    }
    Ok((accepted, rejected, sessions))
}

async fn remote_archive_case(
    protocol: verysync_sidecar::sync::StorageProtocol,
    setup: ArchiveSetup,
) -> TestResult {
    let mut fixture = HistoryFixture::default();
    let root_dir = fixture
        .root
        .insert(tempfile::Builder::new().prefix("varc-").tempdir()?);
    let root = root_dir.path();
    let result = async {
        let peer = fixture.peer.insert(if setup == ArchiveSetup::Key {
            archive_storage_service::Service::start_key_only_sftp(&root.join("peer"))?
        } else if protocol == verysync_sidecar::sync::StorageProtocol::Ftp {
            archive_storage_service::Service::start_observed_ftp(&root.join("peer"))?
        } else {
            archive_storage_service::Service::start(protocol, &root.join("peer"), Duration::ZERO)?
        });
        let a = fixture.first.start(options(&root.join("a"))?).await?;
        let b = fixture.second.start(options(&root.join("b"))?).await?;
        remote_versions(a, b, peer, protocol, setup, root).await
    }
    .await;
    fixture.finish(result).await
}

async fn remote_versions(
    a: &mut ManagedInstance,
    b: &mut ManagedInstance,
    peer: &mut archive_storage_service::Service,
    protocol: verysync_sidecar::sync::StorageProtocol,
    setup: ArchiveSetup,
    root: &Path,
) -> TestResult {
    use verysync_sidecar::files::VersionArchiveLocation;

    let key_auth = setup == ArchiveSetup::Key;
    let archive = peer.share.join("archive");
    let key_file = root.join("peer").join("key 路径 %.pem");
    let mut key_bytes = None;
    if key_auth {
        std::fs::copy(
            root.join("peer").join("synthetic-client-key.pem"),
            &key_file,
        )?;
        key_bytes = Some(std::fs::read(&key_file)?);
    }
    std::fs::create_dir(&archive)?;
    assert_eq!(std::fs::read_dir(&archive)?.count(), 0);
    let mut uri = url::Url::parse(peer.endpoint.endpoint().uri())?;
    uri.set_username(
        peer.endpoint.endpoint().extra()["user"]
            .as_str()
            .ok_or("peer user")?,
    )
    .map_err(|_| "synthetic URI user")?;
    uri.set_password(if key_auth {
        None
    } else {
        peer.endpoint.endpoint().extra()["password"].as_str()
    })
    .map_err(|_| "synthetic URI password")?;
    uri.set_path("/archive");
    if key_auth {
        uri.query_pairs_mut().append_pair(
            "privateKey",
            key_file.to_str().ok_or("synthetic UTF-8 key path")?,
        );
        uri.query_pairs_mut()
            .append_pair("parallelConnections", "1")
            .append_pair("sftpChannels", "2")
            .append_pair("connectTimeout", "6");
    }

    let source = root.join("source");
    let receive = root.join("receive");
    std::fs::create_dir(&source)?;
    let name = if protocol == verysync_sidecar::sync::StorageProtocol::Ftp {
        "archive-ascii.txt"
    } else {
        "archive 二 %.txt"
    };
    let old = b"retained original archive bytes";
    let new = b"new remote content with a different length";
    std::fs::write(source.join(name), old)?;
    let policy = FolderVersioningPolicy::Simple {
        keep: 3,
        cleanout_days: 0,
        cleanup_interval_seconds: 3600,
    };
    let location = VersionArchiveLocation::remote_uri(uri.as_str())?;
    assert!(!format!("{location:?}").contains(uri.as_str()));
    let template = if setup == ArchiveSetup::Defaults {
        assert!(
            b.client()
                .folders()
                .set_default_versioning(policy.clone())
                .await?
                .requested_fields_match
        );
        let update = b
            .client()
            .folders()
            .set_default_archive_location(&location)
            .await?;
        assert!(update.requested_fields_match);
        let identity = b.client().instance().device_id.clone();
        let exit = crate::lifecycle::shutdown(b).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
        crate::lifecycle::restart(b).await?;
        assert!(b.client().instance().device_id == identity);
        let retained = b.client().folders().default_versioning().await?;
        assert!(retained == update.configuration && retained.filesystem_path == uri.as_str());
        assert!(retained.kind == "simple" && retained.params.get("keep").is_some_and(|v| v == "3"));
        println!("remote archive template retained after restart=true");
        Some(retained)
    } else {
        None
    };
    let (af, bf) = register(a, b, &source, &receive).await?;
    if template.is_none() {
        b.client()
            .files()
            .set_folder_versioning(&bf.id, policy)
            .await?;
    }
    let prior = b.client().files().folder_versioning(&bf.id).await?;
    if key_auth {
        let mut wrong = uri.clone();
        wrong.set_query(None);
        wrong.query_pairs_mut().append_pair(
            "privateKey",
            root.join("peer")
                .join("synthetic-host-key.pem")
                .to_str()
                .ok_or("synthetic UTF-8 wrong key path")?,
        );
        let update = b
            .client()
            .files()
            .set_version_archive_location(
                &bf.id,
                &VersionArchiveLocation::remote_uri(wrong.as_str())?,
            )
            .await?;
        assert!(update.requested_fields_match);
        let error = b
            .client()
            .files()
            .folder_versions(&bf.id, None)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                verysync_sidecar::Error::Http { .. }
                    | verysync_sidecar::Error::Api { .. }
                    | verysync_sidecar::Error::AccessDenied { .. }
            ),
            "wrong key requires an actual native response, not a timeout"
        );
        let (accepted, rejected, sessions) = sftp_peer_auth(peer)?;
        assert_eq!(accepted, 0);
        assert!(sessions.is_empty());
        assert!(
            rejected > 0,
            "peer must observe actual wrong public key rejection"
        );
        assert_eq!(std::fs::read_dir(&archive)?.count(), 0);
        assert!(
            std::fs::read(source.join(name))? == old,
            "file contents mismatch"
        );
        eprintln!("private remote archive stage: wrong key rejected by actual key-only peer");
    }
    if let Some(template) = template {
        assert!(
            prior == template,
            "new folder did not inherit archive defaults"
        );
        println!("new folder inherited remote archive without override=true");
    } else {
        let changed = b
            .client()
            .files()
            .set_version_archive_location(&bf.id, &location)
            .await?;
        assert!(changed.requested_fields_match);
    }
    let observed = b.client().files().folder_versioning(&bf.id).await?;
    if key_auth {
        let debug = format!("{location:?} {observed:?}");
        for secret in [
            peer.endpoint.endpoint().extra()["user"]
                .as_str()
                .ok_or("peer user")?,
            key_file.to_str().ok_or("synthetic UTF-8 key path")?,
        ] {
            assert!(!debug.contains(secret));
        }
    }
    assert_eq!(
        observed.filesystem_type,
        peer.endpoint.endpoint().filesystem_type()
    );
    private_match::require(
        observed.filesystem_path == uri.as_str(),
        "archive URI mismatch",
    )?;
    assert_eq!(observed.params, prior.params);
    assert_eq!(
        observed.cleanup_interval_seconds,
        prior.cleanup_interval_seconds
    );
    eprintln!("private remote archive stage: configured");
    if key_auth {
        assert!(b
            .client()
            .files()
            .folder_versions(&bf.id, None)
            .await?
            .0
            .is_empty());
        let (_, _, one_connection) = sftp_peer_auth(peer)?;
        assert_eq!(
            one_connection.len(),
            1,
            "explicit one-connection pool must be observed at peer"
        );
        uri.query_pairs_mut()
            .clear()
            .append_pair(
                "privateKey",
                key_file.to_str().ok_or("synthetic UTF-8 key path")?,
            )
            .append_pair("parallelConnections", "2")
            .append_pair("sftpChannels", "2")
            .append_pair("connectTimeout", "6");
        let update = b
            .client()
            .files()
            .set_version_archive_location(
                &bf.id,
                &VersionArchiveLocation::remote_uri(uri.as_str())?,
            )
            .await?;
        assert!(update.requested_fields_match);
        assert!(b
            .client()
            .files()
            .folder_versions(&bf.id, None)
            .await?
            .0
            .is_empty());
        let (_, _, two_connections) = sftp_peer_auth(peer)?;
        assert_eq!(
            two_connections.difference(&one_connection).count(),
            2,
            "explicit two-connection pool must create two real authenticated peer sessions"
        );
    }
    assert!(
        a.client()
            .folders()
            .set_paused(&af.id, false)
            .await?
            .requested_fields_match
    );
    assert!(
        b.client()
            .folders()
            .set_paused(&bf.id, false)
            .await?
            .requested_fields_match
    );
    a.client().folders().request_scan(&af.id).await?;
    // Require both the bytes and a completed scan within one data deadline.
    // Different lengths distinguish the overwrite even with coarse timestamps.
    with_peers("initial_sync", a, b, &af.id, &bf.id, async {
        tokio::time::timeout(Duration::from_secs(30), async {
            data(&receive.join(name), old).await?;
            loop {
                let status = b.client().folders().status(&bf.id).await?;
                if status.need_bytes == Some(0)
                    && status.state == Some(verysync_sidecar::folders::FolderState::Idle)
                    && status.local_files == Some(1)
                    && status.global_files == Some(1)
                {
                    return TestResult::Ok(());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await?
    })
    .await?;
    std::fs::write(source.join(name), new)?;
    a.client().folders().request_scan(&af.id).await?;
    // The refusal check requires both exact artifacts and their observed scope.
    let refusal_profile = if protocol == verysync_sidecar::sync::StorageProtocol::Ftp {
        match (
            ftp_archive_scope::observed_refusal_profile(a),
            ftp_archive_scope::observed_refusal_profile(b),
        ) {
            (Some(first), Some(second)) if first == second => Some(first),
            _ => None,
        }
    } else {
        None
    };
    if let Some(profile) = refusal_profile {
        let refusal = with_peers("ftp_refusal", a, b, &af.id, &bf.id, async {
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    let errors = b
                        .client()
                        .sync()
                        .folder_errors(&bf.id, verysync_sidecar::sync::ListPage::new(1, 10)?)
                        .await?;
                    if errors.errors.as_ref().is_some_and(|rows| {
                        rows.iter().any(|e| {
                            e.path == name
                                && e.error
                                    .contains("simple versioner: archive: file does not exist")
                        })
                    }) {
                        return Ok::<_, verysync_sidecar::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await??;
            Ok(())
        })
        .await;
        if let Err(error) = refusal {
            match ftp_peer_events(peer) {
                Ok((authenticated, commands)) => eprintln!(
                    "FTP authenticated={authenticated} command_count={}",
                    commands.len()
                ),
                Err(_) => eprintln!("FTP evidence unavailable or malformed"),
            }
            return Err(error);
        }
        assert!(b
            .client()
            .folders()
            .status(&bf.id)
            .await?
            .pull_errors
            .is_some_and(|n| n > 0));
        assert!(
            std::fs::read(receive.join(name))? == old,
            "file contents mismatch"
        );
        assert!(
            std::fs::read(source.join(name))? == new,
            "file contents mismatch"
        );
        let exit = crate::lifecycle::shutdown(a).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
        let exit = crate::lifecycle::shutdown(b).await?;
        assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
        peer.stop()?;
        assert_eq!(std::fs::read_dir(&archive)?.count(), 0);
        let (authenticated, commands) = ftp_peer_events(peer)?;
        assert!(
            authenticated,
            "owned FTP peer did not record accepted authentication"
        );
        assert!(!commands
            .iter()
            .any(|command| command == "STOR" || command == "APPE"));
        assert!(commands.iter().any(|command| command == "USER"));
        assert!(commands.iter().any(|command| command == "PASS"));
        println!(
            "public native FTP archive refusal evidence: {}",
            serde_json::json!({
            "actual_owned_ftp_authentication_accepted":true,
            "actual_user_and_pass_commands_observed":true,
            "actual_no_upload_command_in_observed_window":true,
            "actual_peer_observation_credentials_redacted":true,
            "native_target_os":std::env::consts::OS,"native_target_arch":std::env::consts::ARCH,
            "verified_standard_package":profile.hosted_runner.is_none().then_some(profile.package.as_str()),
            "verified_additional_package":profile.hosted_runner.is_some().then_some(profile.package.as_str()),
            "verified_hosted_runner":profile.hosted_runner,
            "actual_fixed_archive_and_binary_fingerprints_matched":true,
            "observed_command_names":commands,
            "actual_typed_location_readback":true,"actual_native_archive_not_found_error":true,
            "actual_nonzero_pull_error_counter":true,"actual_receiver_old_bytes_retained":true,
            "actual_source_new_bytes_retained":true,"actual_no_remote_archive_invented":true,
            "actual_both_normal_owned_tree_exits":true,"positive_ftp_archival":false,
            "scope":"fixed v2.33.2 first generation on dedicated standard FTP peer; documented reproduced targets only"})
        );
        return Ok(());
    }
    if let Err(error) = with_peers(
        "archive_update",
        a,
        b,
        &af.id,
        &bf.id,
        data(&receive.join(name), new),
    )
    .await
    {
        let errors = b
            .client()
            .sync()
            .folder_errors(&bf.id, verysync_sidecar::sync::ListPage::new(1, 10)?)
            .await;
        eprintln!(
            "private remote archive failure snapshot: {}",
            serde_json::json!({
            "protocol":peer.endpoint.endpoint().filesystem_type(),
            "actual_receiver_old":std::fs::read(receive.join(name)).is_ok_and(|v|v==old),
            "actual_source_new":std::fs::read(source.join(name)).is_ok_and(|v|v==new),
            "native_archive_not_found":errors.ok().and_then(|p|p.errors).is_some_and(|rows|
                rows.iter().any(|e|e.path==name && e.error.contains("simple versioner: archive: file does not exist"))),
            "remote_archive_entries":std::fs::read_dir(&archive).ok().map(|v|v.count()),
            "original_data_deadline_retained":true,
            "ftp_authentication_observed":if protocol == verysync_sidecar::sync::StorageProtocol::Ftp {
                ftp_peer_events(peer).ok().map(|value| value.0)
            } else { None }})
        );
        return Err(error);
    }

    let files = std::fs::read_dir(&archive)?
        .map(|x| x.map(|v| v.path()))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(files
        .iter()
        .any(|p| std::fs::read(p).ok().as_deref() == Some(old.as_slice())));
    let history = b.client().files().folder_versions(&bf.id, None).await?;
    let stamp = history
        .0
        .get(name)
        .and_then(|v| v.first())
        .ok_or("native SFTP archive not listed")?
        .version_time
        .clone();
    eprintln!("private remote archive stage: real bytes archived and listed");
    let exit = crate::lifecycle::shutdown(a).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    past_archive_generation(b, &stamp).await?;
    let report = b
        .client()
        .files()
        .restore_file_versions(
            &bf.id,
            &[FileVersionRestore::new(
                verysync_sidecar::RelativeSubpath::parse(name).unwrap(),
                stamp,
            )?],
        )
        .await?;
    assert_eq!(report.error_count(), 0);
    data(&receive.join(name), old).await?;
    assert!(
        std::fs::read(source.join(name))? == new,
        "file contents mismatch"
    );
    if key_auth {
        let (accepted, rejected, _) = sftp_peer_auth(peer)?;
        assert!(accepted > 0 && rejected > 0);
    }
    let exit = crate::lifecycle::shutdown(b).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    crate::lifecycle::restart(b).await?;
    private_match::require(
        b.client()
            .files()
            .folder_versioning(&bf.id)
            .await?
            .filesystem_path
            == uri.as_str(),
        "restarted archive URI mismatch",
    )?;
    assert!(!b
        .client()
        .files()
        .folder_versions(&bf.id, None)
        .await?
        .0
        .is_empty());
    data(&receive.join(name), old).await?;
    let retained = std::fs::read_dir(&archive)?
        .map(|x| x.and_then(|v| std::fs::read(v.path()).map(|bytes| (v.file_name(), bytes))))
        .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
    let changed = b
        .client()
        .files()
        .set_version_archive_location(&bf.id, &VersionArchiveLocation::FolderDefault)
        .await?;
    assert!(changed.requested_fields_match);
    let unchanged = std::fs::read_dir(&archive)?
        .map(|x| x.and_then(|v| std::fs::read(v.path()).map(|bytes| (v.file_name(), bytes))))
        .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
    assert!(retained == unchanged, "retained archive mismatch");
    let exit = crate::lifecycle::shutdown(b).await?;
    assert!(exit.tree_stopped && exit.state_released && !exit.forced && exit.code == Some(0));
    if let Some(bytes) = key_bytes {
        private_match::require(std::fs::read(&key_file)? == bytes, "SFTP key mismatch")?;
    }
    peer.stop()?;
    let filesystem_type = peer.endpoint.endpoint().filesystem_type();
    println!(
        "public remote version archive evidence: {}",
        serde_json::json!({
        "actual_typed_remote_archive_location":true,"actual_original_policy_preserved":true,
        "actual_old_bytes_archived_on_remote_peer":true,"actual_native_version_browse":true,
        "actual_restored_old_bytes":true,"actual_source_new_bytes_retained":true,
        "actual_selected_filename_restored":true,"protocol":filesystem_type,
        "filename_kind":if protocol == verysync_sidecar::sync::StorageProtocol::Sftp { "unicode-percent" } else { "ascii" },"actual_normal_restart_keeps_remote_location":true,
        "actual_reset_default_preserves_remote_archives":true,"actual_both_normal_owned_tree_exits":true,
        "actual_key_only_peer":key_auth,"actual_target_key_file_consumed":key_auth,
        "actual_wrong_key_native_response_and_peer_rejection":key_auth,"actual_no_password_fallback":key_auth,
        "actual_private_peer_auth_observation":key_auth,
        "actual_unicode_percent_target_key_path":key_auth,"actual_key_file_bytes_retained":key_auth,
        "actual_one_then_two_authenticated_connections":key_auth,"actual_private_uri_debug":key_auth,
        "explicit_sftp_request_concurrency_selection":if key_auth { Some(2) } else { None },
        "explicit_connect_timeout_seconds":if key_auth { Some(6) } else { None },
        "request_concurrency_or_timeout_bound_measured":false,"server_host_identity_verified":false})
    );
    Ok(())
}

fn history_result<T>(
    stage: &'static str,
    started: std::time::Instant,
    result: verysync_sidecar::Result<T>,
) -> verysync_sidecar::Result<T> {
    if let Err(error) = &result {
        let mut cause = error;
        for depth in 0..4 {
            eprintln!(
                "private history failure: stage={stage} elapsed_ms={} depth={depth} error={cause:?}",
                started.elapsed().as_millis()
            );
            match cause {
                verysync_sidecar::Error::MutationOutcomeUnknown { source, .. } => cause = source,
                verysync_sidecar::Error::Http { response, .. }
                | verysync_sidecar::Error::Api { response, .. }
                | verysync_sidecar::Error::AccessDenied { response, .. }
                | verysync_sidecar::Error::InvalidResponse {
                    response: Some(response),
                    ..
                } => {
                    eprintln!(
                        "private history response: status={} bytes={} body_omitted=true",
                        response.status(),
                        response.body_bytes().len()
                    );
                    break;
                }
                _ => break,
            }
        }
    }
    result
}

async fn past_archive_generation(core: &ManagedInstance, stamp: &str) -> TestResult {
    let selected = stamp
        .parse::<jiff::Timestamp>()?
        .as_nanosecond()
        .div_euclid(1_000_000_000);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let status = core.client().system_status().await?;
            let now = status
                .now_time
                .as_deref()
                .ok_or("native current clock absent")?
                .parse::<jiff::Timestamp>()?
                .as_nanosecond()
                .div_euclid(1_000_000_000);
            if now > selected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn public_same_second_restore_refusal_preserves_selected_old_archive_and_current_bytes(
) -> TestResult {
    let mut fixture = HistoryFixture::default();
    let root_dir = fixture
        .root
        .insert(tempfile::Builder::new().prefix("vguard-").tempdir()?);
    let root = root_dir.path();
    let result = async {
        let core = fixture.first.start(options(&root.join("c"))?).await?;
        same_second_restore(root, core).await
    }
    .await;
    fixture.finish(result).await
}

async fn same_second_restore(root: &Path, core: &mut ManagedInstance) -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{files::DirectoryVersionOrder, folders::FolderScope, Error};

    let data_dir = root.join("data");
    std::fs::create_dir(&data_dir)?;
    let old = b"selected old archive bytes";
    let side = b"separate earlier archive sentinel";
    let new = b"current synthetic contents of another size";
    for name in ["same.txt", "older.txt"] {
        std::fs::write(data_dir.join(name), new)?;
    }

    let share = core.client().folders().generate_share().await?;
    let key = core
        .client()
        .folders()
        .validate_share_key(&share.read_write_key)
        .await?;
    let folder = core
        .client()
        .folders()
        .join(&JoinFolderOptions::new(
            key,
            TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&data_dir).unwrap()),
        ))
        .await?
        .configuration;
    core.client()
        .files()
        .set_folder_versioning(
            &folder.id,
            FolderVersioningPolicy::Simple {
                keep: 3,
                cleanout_days: 0,
                cleanup_interval_seconds: 3600,
            },
        )
        .await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let state = core.client().folders().status(&folder.id).await?;
            if state.local_files == Some(2)
                && state.state == Some(verysync_sidecar::folders::FolderState::Idle)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok::<_, verysync_sidecar::Error>(())
    })
    .await??;
    async fn fresh_tag(core: &ManagedInstance) -> TestResult<(String, String)> {
        let first = core
            .client()
            .system_status()
            .await?
            .now_time
            .ok_or("native clock absent")?;
        let stamp = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let next = core
                    .client()
                    .system_status()
                    .await?
                    .now_time
                    .ok_or("native clock absent")?;
                if next.parse::<jiff::Timestamp>()?.as_second()
                    > first.parse::<jiff::Timestamp>()?.as_second()
                {
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(next);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await??;
        assert!(stamp.is_ascii() && stamp.len() >= 19);
        let tag = format!(
            "{}{}{}-{}{}{}",
            &stamp[0..4],
            &stamp[5..7],
            &stamp[8..10],
            &stamp[11..13],
            &stamp[14..16],
            &stamp[17..19]
        );
        Ok((stamp, tag))
    }
    let (stamp, tag) = fresh_tag(core).await?;
    let archive = data_dir.join(".verysync").join("Archive");
    std::fs::create_dir_all(&archive)?;
    let same_archive = archive.join(format!("same~{tag}.txt"));
    std::fs::write(&same_archive, old)?;
    let side_path = archive.join("older~20000101-000000.txt");
    std::fs::write(&side_path, side)?;
    let listed = core
        .client()
        .files()
        .folder_versions(&folder.id, None)
        .await?;
    let same_stamp = listed.0["same.txt"][0].version_time.clone();
    let same = FileVersionRestore::new(
        verysync_sidecar::RelativeSubpath::parse("same.txt").unwrap(),
        same_stamp,
    )?;
    assert!(matches!(
        core.client()
            .files()
            .restore_file_versions(&folder.id, &[same])
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    let now = core
        .client()
        .system_status()
        .await?
        .now_time
        .ok_or("native clock absent")?;
    assert_eq!(
        stamp.parse::<jiff::Timestamp>()?.as_second(),
        now.parse::<jiff::Timestamp>()?.as_second()
    );
    assert!(
        std::fs::read(&same_archive)? == old && std::fs::read(data_dir.join("same.txt"))? == new
    );
    let (stamp, tag) = fresh_tag(core).await?;
    let directory_archive = archive.join(format!("same~{tag}.txt"));
    std::fs::rename(&same_archive, &directory_archive)?;
    let same_archive = directory_archive;
    assert!(matches!(
        core.client()
            .files()
            .restore_directory_versions(
                &folder.id,
                &FolderScope::Root,
                DirectoryVersionOrder::Oldest
            )
            .await,
        Err(Error::PreconditionFailed { .. })
    ));
    let now = core
        .client()
        .system_status()
        .await?
        .now_time
        .ok_or("native clock absent")?;
    assert_eq!(
        stamp.parse::<jiff::Timestamp>()?.as_second(),
        now.parse::<jiff::Timestamp>()?.as_second(),
        "same-second fixture crossed a target clock boundary"
    );
    assert!(
        std::fs::read(&same_archive)? == old,
        "file contents mismatch"
    );
    assert!(
        std::fs::read(data_dir.join("same.txt"))? == new,
        "file contents mismatch"
    );
    assert_eq!(
        Sha256::digest(std::fs::read(&same_archive)?),
        Sha256::digest(old)
    );
    assert_eq!(
        Sha256::digest(std::fs::read(data_dir.join("same.txt"))?),
        Sha256::digest(new)
    );
    for (label, path, expected) in [
        ("current", data_dir.join("same.txt"), new.as_slice()),
        ("same-second archive", same_archive.clone(), old.as_slice()),
        ("strictly older archive", side_path.clone(), side.as_slice()),
    ] {
        let received = std::fs::read(&path)?;
        assert!(received.as_slice() == expected, "archive content mismatch");
        assert_eq!(Sha256::digest(&received), Sha256::digest(expected));
        println!(
            "after both refusals: {label} bytes={} SHA256={:x}",
            received.len(),
            Sha256::digest(&received)
        );
    }
    let older = FileVersionRestore::new(
        verysync_sidecar::RelativeSubpath::parse("older.txt").unwrap(),
        listed.0["older.txt"][0].version_time.clone(),
    )?;
    assert_eq!(
        core.client()
            .files()
            .restore_file_versions(&folder.id, &[older])
            .await?
            .error_count(),
        0
    );
    data(&data_dir.join("older.txt"), side).await?;
    let restored = std::fs::read(data_dir.join("older.txt"))?;
    assert_eq!(Sha256::digest(&restored), Sha256::digest(side));
    println!(
        "after explicit older restore: bytes={} SHA256={:x}",
        restored.len(),
        Sha256::digest(&restored)
    );
    assert!(
        std::fs::read(&same_archive)? == old,
        "file contents mismatch"
    );
    let exit = crate::lifecycle::shutdown(core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    eprintln!(
        "public archive collision guard evidence: {}",
        serde_json::json!({"actual_same_native_second":true,"actual_file_restore_refused":true,"actual_directory_restore_refused":true,"actual_old_archive_bytes_and_sha_preserved":true,"actual_current_bytes_and_sha_preserved":true,"actual_explicit_older_restore_works":true,"actual_unselected_archive_preserved":true,"actual_normal_owned_tree_exit":true})
    );
    Ok(())
}
async fn listener(core: &ManagedInstance) -> TestResult<String> {
    Ok(tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            for status in core
                .client()
                .network()
                .listener_status()
                .await?
                .into_values()
            {
                for address in status.lan_addresses {
                    if address
                        .strip_prefix("tcp://")
                        .and_then(|a| a.parse::<std::net::SocketAddr>().ok())
                        .is_some_and(|a| a.ip().is_loopback() && a.port() != 0 && a.port() != 18886)
                    {
                        return Ok::<_, verysync_sidecar::Error>(address);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await??)
}
async fn data(path: &Path, expected: &[u8]) -> TestResult {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match std::fs::read(path) {
                Ok(bytes) if bytes == expected => return TestResult::Ok(()),
                Ok(_) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await?
}

async fn with_peers<T>(
    stage: &'static str,
    a: &ManagedInstance,
    b: &ManagedInstance,
    af: &verysync_sidecar::FolderId,
    bf: &verysync_sidecar::FolderId,
    work: impl std::future::Future<Output = TestResult<T>>,
) -> TestResult<T> {
    let monitor = async |core: &ManagedInstance| -> TestResult<T> {
        let generation = core.control_generation();
        loop {
            let observed = core
                .observe_control_exit(
                    &generation,
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(30))?,
                )
                .await?;
            if matches!(
                observed.outcome,
                verysync_sidecar::managed::ManagedExitObservationOutcome::Exited(_)
            ) {
                return Err("owned peer exited before sync completed".into());
            }
        }
    };
    let result = tokio::select! {
        result = work => result,
        result = monitor(a) => result,
        result = monitor(b) => result,
    };
    if result.is_err() {
        sync_diagnostics::report(
            stage,
            &[
                (a, af, &b.client().instance().device_id),
                (b, bf, &a.client().instance().device_id),
            ],
        )
        .await;
    }
    result
}
async fn register(
    a: &ManagedInstance,
    b: &ManagedInstance,
    source: &Path,
    receive: &Path,
) -> TestResult<(
    verysync_sidecar::folders::FolderConfig,
    verysync_sidecar::folders::FolderConfig,
)> {
    private_redial::configure(a.client()).await?;
    private_redial::configure(b.client()).await?;
    let keys = a.client().folders().generate_share().await?;
    let rw = a
        .client()
        .folders()
        .validate_share_key(&keys.read_write_key)
        .await?;
    let ro = b
        .client()
        .folders()
        .validate_share_key(&keys.read_write_key)
        .await?;
    let af = a
        .client()
        .folders()
        .join(
            &JoinFolderOptions::new(
                rw,
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(source).unwrap()),
            )
            .paused(true),
        )
        .await?
        .configuration;
    let bf = b
        .client()
        .folders()
        .join(
            &JoinFolderOptions::new(
                ro,
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(receive).unwrap()),
            )
            .paused(true),
        )
        .await?
        .configuration;
    let aid = a.client().instance().device_id.clone();
    let bid = b.client().instance().device_id.clone();
    let aa = listener(a).await?;
    let ba = listener(b).await?;
    for (core, folder, peer, address) in [(a, &af.id, &bid, ba), (b, &bf.id, &aid, aa)] {
        core.client()
            .devices()
            .create(
                &CreateDeviceOptions::new(peer.clone()).settings(
                    DevicePatch::default()
                        .paused(true)
                        .addresses(vec![address])
                        .allowed_transports(vec![DeviceTransport::Tcp]),
                ),
            )
            .await?;
        core.client().folders().share_with(folder, peer).await?;
    }
    private_redial::resume_pair(a, b).await?;
    Ok((af, bf))
}
#[tokio::test]
async fn public_version_policy_archives_remote_changes_and_restores_old_bytes() -> TestResult {
    let mut fixture = HistoryFixture::default();
    let root_dir = fixture
        .root
        .insert(tempfile::Builder::new().prefix("vfh-").tempdir()?);
    let root = root_dir.path();
    let result = async {
        let a = fixture.first.start(options(&root.join("a"))?).await?;
        let b = fixture.second.start(options(&root.join("b"))?).await?;
        version_policy(root, a, b).await
    }
    .await;
    fixture.finish(result).await?;
    println!(
        "public version history evidence: {}",
        serde_json::json!({"actual_remote_disk_change_events":4,"actual_default_disabled":true,"whole_version_inventory_empty_and_actual_two_archives":true,"whole_inventory_retains_exact_browse_records":true,"paused_versioner_error_not_empty":true,"actual_simple_configuration":true,"actual_archive_location_preserved":true,"actual_remote_old_to_new_update":true,"actual_keep_two_after_three_remote_updates":true,"actual_file_prefix_observes_empty_descendants":true,"actual_nonempty_versions_and_original_size":true,"actual_source_stopped_before_restore":true,"actual_exact_old_bytes_restored":true,"typed_restore_verified_bytes":true,"already_matching_zero_write":true,"actual_restored_sha256":true,"actual_stopped_source_new_bytes_preserved":true,"actual_disable_preserves_archives":true,"actual_normal_both_owned_tree_exits":true})
    );
    Ok(())
}

async fn version_policy(
    root: &Path,
    a: &mut ManagedInstance,
    b: &mut ManagedInstance,
) -> TestResult {
    let source = root.join("source");
    let receive = root.join("receive");
    std::fs::create_dir(&source)?;
    let initial_bytes = b"first synthetic version payload";
    let old = b"second retained archived payload with unique size";
    let middle = b"third retained archived version bytes";
    let new = b"second distinct synthetic replacement version bytes";
    std::fs::write(source.join("version-sample.bin"), initial_bytes)?;
    let (af, bf) = register(a, b, &source, &receive).await?;
    assert!(matches!(
        b.client().files().folder_version_inventory(&bf.id).await,
        Err(verysync_sidecar::Error::Http { response, .. }) if response.status()==500
    ));
    let initial = b.client().files().folder_versioning(&bf.id).await?;
    assert_eq!(initial.kind, "");
    let policy = FolderVersioningPolicy::Simple {
        keep: 2,
        cleanout_days: 0,
        cleanup_interval_seconds: 3600,
    };
    let configured = b
        .client()
        .files()
        .change_versioning_and_verify(
            verysync_sidecar::files::VersioningTarget::Folder(&bf.id),
            Some(&policy),
            None,
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert_eq!(
        configured.completion(),
        OperationCompletion::Completed,
        "{configured:?}"
    );
    assert!(configured.write.dispatched && configured.write.response_complete);
    let actual = configured
        .current
        .ok_or("versioning configuration not observed")?;
    assert!(
        actual.filesystem_path == initial.filesystem_path,
        "archive location mismatch"
    );
    assert_eq!(actual.filesystem_type, initial.filesystem_type);
    // Establish the separate lazy native disk buffer before real peer changes.
    match b
        .client()
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Disk,
                None,
            )?,
            verysync_sidecar::sync::EventStreamPolicy::default(),
        )
        .await
    {
        Ok(stream) => stream.close().await?,
        Err(verysync_sidecar::Error::Transport { .. }) => (),
        Err(error) => return Err(error.into()),
    }
    assert!(
        a.client()
            .folders()
            .set_paused(&af.id, false)
            .await?
            .requested_fields_match
    );
    assert!(
        b.client()
            .folders()
            .set_paused(&bf.id, false)
            .await?
            .requested_fields_match
    );
    a.client().folders().request_scan(&af.id).await?;
    eprintln!("private version stage: initial-transfer");
    data(&receive.join("version-sample.bin"), initial_bytes).await?;
    assert!(b
        .client()
        .files()
        .folder_versions(&bf.id, None)
        .await?
        .0
        .is_empty());
    assert!(b
        .client()
        .files()
        .folder_version_inventory(&bf.id)
        .await?
        .0
        .is_empty());
    for bytes in [old.as_slice(), middle.as_slice(), new.as_slice()] {
        // Archive names use one-second timestamps; create distinct revisions.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        std::fs::write(source.join("version-sample.bin"), bytes)?;
        a.client().folders().request_scan(&af.id).await?;
        eprintln!("private version stage: remote-update");
        data(&receive.join("version-sample.bin"), bytes).await?;
    }
    let remote_cursor = verysync_sidecar::sync::EventCursor::new(
        verysync_sidecar::sync::EventSource::Disk,
        b.client().instance().device_id.clone(),
        b.client().system_status().await?.start_time,
        0,
    )
    .unwrap();
    let mut disk = b
        .client()
        .sync()
        .subscribe_events(
            verysync_sidecar::sync::ManagementEventSource::new(
                verysync_sidecar::sync::EventSource::Disk,
                Some(remote_cursor),
            )?,
            verysync_sidecar::sync::EventStreamPolicy::default(),
        )
        .await?;
    let remote_changes = tokio::time::timeout(Duration::from_secs(15), async {
        let mut count = 0;
        while count < 4 {
            let item = disk.next().await.ok_or("remote disk stream ended")??;
            if let verysync_sidecar::sync::EventStreamItem::Event(event) = item {
                assert_eq!(
                    event.cursor.source(),
                    &verysync_sidecar::sync::EventSource::Disk
                );
                assert!(!format!("{event:?}").contains("version-sample.bin"));
                if event.kind == verysync_sidecar::sync::EventKind::RemoteChangeDetected
                    && event.data()["folderID"] == bf.id.as_str()
                    && event.data()["path"] == "version-sample.bin"
                {
                    assert_eq!(event.data()["action"], "modified");
                    assert_eq!(event.data()["type"], "file");
                    count += 1;
                }
            }
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(count)
    })
    .await??;
    assert_eq!(remote_changes, 4);
    disk.close().await?;
    let history = b.client().files().folder_versions(&bf.id, None).await?;
    let observed = b
        .client()
        .files()
        .change_versioning_and_verify(
            verysync_sidecar::files::VersioningTarget::Folder(&bf.id),
            Some(&policy),
            None,
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert!(!observed.write.dispatched && observed.original?.is_none());
    let inventory = observed
        .archive
        .ok_or("versioning workflow did not read the archive")??;
    assert_eq!(inventory.0.len(), history.0.len());
    println!("native_versioner_folder original_and_exact_readback=true repeat_zero=true verified_inventory=true");
    for (name, versions) in &history.0 {
        let all = inventory
            .0
            .get(name)
            .ok_or("whole inventory omitted a known native archive")?;
        let records = |items: &[verysync_sidecar::files::ArchivedFileVersion]| {
            items
                .iter()
                .map(|v| (v.version_time.clone(), v.mod_time.clone(), v.size))
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(records(all), records(versions));
    }
    assert!(!format!("{inventory:?}").contains("version-sample.bin"));
    assert!(
        std::fs::read(receive.join("version-sample.bin"))? == new,
        "file contents mismatch"
    );

    let versions = history
        .0
        .get("version-sample.bin")
        .ok_or("actual old version missing")?;
    assert_eq!(versions.len(), 2);
    let sizes: std::collections::BTreeSet<_> = versions.iter().map(|v| v.size).collect();
    assert_eq!(
        sizes,
        std::collections::BTreeSet::from([old.len() as u64, middle.len() as u64])
    );
    let stamp = versions
        .iter()
        .find(|v| v.size == old.len() as u64)
        .ok_or("retained archive missing")?
        .version_time
        .clone();
    let prefixed = b
        .client()
        .files()
        .folder_versions(
            &bf.id,
            Some(&verysync_sidecar::RelativeSubpath::parse("version-sample.bin").unwrap()),
        )
        .await?;
    assert!(prefixed.0.is_empty());
    assert!(
        std::fs::read(source.join("version-sample.bin"))? == new,
        "file contents mismatch"
    );
    let exit = crate::lifecycle::shutdown(a).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let restore = [FileVersionRestore::new(
        verysync_sidecar::RelativeSubpath::parse("version-sample.bin").unwrap(),
        stamp,
    )?];
    let expected = [RestoreFileExpectation::new(
        verysync_sidecar::RelativeSubpath::parse("version-sample.bin").unwrap(),
        old.len() as u64,
        Sha256::digest(old).into(),
    )];
    let request = || VerifiedRestoreSelection::Files {
        versions: &restore,
        expected: &expected,
    };
    let report = b
        .client()
        .files()
        .restore_versions_and_verify(
            &bf.id,
            request(),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert!(
        report.write.dispatched && report.write.response_complete,
        "{report:?}"
    );
    assert!(!report.files[0].already_matched);
    assert_eq!(
        report.completion(),
        OperationCompletion::Completed,
        "{report:?}"
    );
    {
        let summary = report.operation_summary();
        assert_eq!(
            summary.observation,
            verysync_sidecar::operation::OperationObservation::CurrentState
        );
        assert_eq!(summary.effect.len(), 1);
        assert_eq!(summary.effect[0].current_matches, Some(true));
        println!("workflow selected file bytes: {}", summary.next_step);
    }
    assert_eq!(
        report
            .original?
            .expect("native restore reply")
            .error_count(),
        0
    );
    let already = b
        .client()
        .files()
        .restore_versions_and_verify(
            &bf.id,
            request(),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert_eq!(
        already.completion(),
        OperationCompletion::Completed,
        "{already:?}"
    );
    assert!(!already.write.dispatched && already.files[0].already_matched);
    eprintln!("private version stage: restore");
    data(&receive.join("version-sample.bin"), old).await?;
    assert!(
        std::fs::read(source.join("version-sample.bin"))? == new,
        "file contents mismatch"
    );
    use sha2::{Digest, Sha256};
    assert_eq!(
        Sha256::digest(std::fs::read(receive.join("version-sample.bin"))?),
        Sha256::digest(old)
    );
    let disabled = b
        .client()
        .files()
        .set_folder_versioning(&bf.id, FolderVersioningPolicy::Disabled)
        .await?;
    assert!(disabled.requested_fields_match && disabled.configuration.kind.is_empty());
    let reenabled = b
        .client()
        .files()
        .set_folder_versioning(
            &bf.id,
            FolderVersioningPolicy::Simple {
                keep: 2,
                cleanout_days: 0,
                cleanup_interval_seconds: 3600,
            },
        )
        .await?;
    assert!(reenabled.requested_fields_match);
    assert!(!b
        .client()
        .files()
        .folder_versions(&bf.id, None)
        .await?
        .0
        .is_empty());
    let exit = crate::lifecycle::shutdown(b).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    Ok(())
}

#[tokio::test]
async fn public_trashcan_restores_the_last_remotely_deleted_file() -> TestResult {
    let mut fixture = HistoryFixture::default();
    let root_dir = fixture
        .root
        .insert(tempfile::Builder::new().prefix("vfht-").tempdir()?);
    let root = root_dir.path();
    let result = async {
        let a = fixture.first.start(options(&root.join("a"))?).await?;
        let b = fixture.second.start(options(&root.join("b"))?).await?;
        trashcan_restore(root, a, b).await
    }
    .await;
    fixture.finish(result).await?;
    println!(
        "public trashcan version evidence: {}",
        serde_json::json!({
        "actual_trashcan_policy":true,"actual_remote_overwrite_archive":true,"actual_remote_file_delete":true,
        "actual_latest_deleted_bytes_retained":true,"actual_single_recycle_version":true,
        "actual_deleted_file_restored":true,"actual_restored_sha256":true,"actual_stopped_source_stays_deleted":true,
        "actual_unicode_literal_percent_path":true,"actual_both_normal_owned_tree_exits":true})
    );
    Ok(())
}

async fn trashcan_restore(
    root: &Path,
    a: &mut ManagedInstance,
    b: &mut ManagedInstance,
) -> TestResult {
    let source = root.join("source");
    let receive = root.join("receive");
    std::fs::create_dir(&source)?;
    let relative = Path::new("recycle 二 %.txt");
    let old = b"old before actual remote replacement";
    let new = b"last synthetic bytes before deletion";
    std::fs::write(source.join(relative), old)?;
    let (af, bf) = register(a, b, &source, &receive).await?;
    let update = b
        .client()
        .files()
        .set_folder_versioning(
            &bf.id,
            FolderVersioningPolicy::Trashcan {
                cleanout_days: 0,
                cleanup_interval_seconds: 3600,
            },
        )
        .await?;
    assert!(update.requested_fields_match && update.configuration.kind == "trashcan");
    assert!(
        a.client()
            .folders()
            .set_paused(&af.id, false)
            .await?
            .requested_fields_match
    );
    assert!(
        b.client()
            .folders()
            .set_paused(&bf.id, false)
            .await?
            .requested_fields_match
    );
    a.client().folders().request_scan(&af.id).await?;
    data(&receive.join(relative), old).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    std::fs::write(source.join(relative), new)?;
    a.client().folders().request_scan(&af.id).await?;
    data(&receive.join(relative), new).await?;
    let history = b.client().files().folder_versions(&bf.id, None).await?;
    let key = relative.to_str().ok_or("synthetic name encoding")?;
    assert_eq!(history.0[key].len(), 1);
    assert_eq!(history.0[key][0].size, old.len() as u64);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    std::fs::remove_file(source.join(relative))?;
    a.client().folders().request_scan(&af.id).await?;
    tokio::time::timeout(Duration::from_secs(30), async {
        while receive.join(relative).exists() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await?;
    let history = b.client().files().folder_versions(&bf.id, None).await?;
    assert_eq!(history.0[key].len(), 1);
    assert_eq!(history.0[key][0].size, new.len() as u64);
    let exit = crate::lifecycle::shutdown(a).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    past_archive_generation(b, &history.0[key][0].version_time).await?;
    let report = b
        .client()
        .files()
        .restore_file_versions(
            &bf.id,
            &[FileVersionRestore::new(
                verysync_sidecar::RelativeSubpath::parse(
                    &relative
                        .to_str()
                        .unwrap()
                        .replace(std::path::MAIN_SEPARATOR, "/"),
                )
                .unwrap(),
                history.0[key][0].version_time.clone(),
            )?],
        )
        .await?;
    assert_eq!(report.error_count(), 0);
    data(&receive.join(relative), new).await?;
    use sha2::{Digest, Sha256};
    assert_eq!(
        Sha256::digest(std::fs::read(receive.join(relative))?),
        Sha256::digest(new)
    );
    assert!(!source.join(relative).exists());
    let exit = crate::lifecycle::shutdown(b).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    Ok(())
}

#[tokio::test]
async fn public_free_audit_settings_report_unretained_enable_and_empty_pages() -> TestResult {
    let mut fixture = HistoryFixture::default();
    let root_dir = fixture
        .root
        .insert(tempfile::Builder::new().prefix("vfha-").tempdir()?);
    let root = root_dir.path();
    let result = async {
        let core = fixture.first.start(options(&root.join("c"))?).await?;
        free_audit(core).await
    }
    .await;
    fixture.finish(result).await?;
    println!(
        "public free audit history evidence: {}",
        serde_json::json!({"actual_default_recording_disabled":true,"actual_enable_not_retained_in_readback":true,"actual_two_explicit_empty_pages":true,"actual_empty_reset_acknowledgement":true,"actual_empty_total_after_reset":true,"actual_normal_owned_tree_exit":true,"scope":"free-instance settings/readback/empty response only; no licensed recording or nonempty history removal claim"})
    );
    Ok(())
}

async fn free_audit(core: &mut ManagedInstance) -> TestResult {
    let initial = core.client().files().audit_history_settings().await?;
    assert!(!initial.enabled);
    let update = core
        .client()
        .files()
        .set_audit_history_settings(verysync_sidecar::files::AuditHistoryPolicy::new(
            true,
            initial.maximum_records,
        )?)
        .await?;
    assert!(!update.requested_fields_match && !update.configuration.enabled);
    for page in [1, 2] {
        let result = core
            .client()
            .files()
            .audit_history(verysync_sidecar::ListPage::new(page, 10)?)
            .await?;
        assert_eq!(result.total, 0);
        assert!(result.records.is_none() && result.error.is_none());
    }
    let started = std::time::Instant::now();
    history_result(
        "empty-audit-reset",
        started,
        core.client().files().reset_audit_history().await,
    )?;
    assert_eq!(
        core.client()
            .files()
            .audit_history(verysync_sidecar::ListPage::new(1, 10)?)
            .await?
            .total,
        0
    );
    let exit = crate::lifecycle::shutdown(core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    Ok(())
}

#[tokio::test]
async fn public_directory_restore_selects_nested_and_explicit_root_versions() -> TestResult {
    let mut fixture = HistoryFixture::default();
    let root_dir = fixture
        .root
        .insert(tempfile::Builder::new().prefix("vfhd-").tempdir()?);
    let root = root_dir.path();
    let result = async {
        let a = fixture.first.start(options(&root.join("a"))?).await?;
        let b = fixture.second.start(options(&root.join("b"))?).await?;
        directory_restore(root, a, b).await
    }
    .await;
    fixture.finish(result).await?;
    println!(
        "public directory version restore evidence: {}",
        serde_json::json!({"actual_three_remote_archived_paths":true,"actual_nested_oldest_restore":true,"typed_restore_verified_whole_inventory":true,"incomplete_inventory_zero_write":true,"actual_deeper_descendant_restored":true,"actual_unselected_root_file_unchanged":true,"actual_nested_newest_restore":true,"actual_explicit_dot_root_oldest_restore":true,"actual_all_restored_sha256":true,"actual_stopped_source_new_bytes_unchanged":true,"actual_unicode_percent_nested_path":true,"actual_both_owned_normal_tree_exits":true})
    );
    Ok(())
}

async fn directory_restore(
    root: &Path,
    a: &mut ManagedInstance,
    b: &mut ManagedInstance,
) -> TestResult {
    use verysync_sidecar::{files::DirectoryVersionOrder, folders::FolderScope};

    let source = root.join("source");
    let receive = root.join("receive");
    let relative = [
        std::path::PathBuf::from("a.txt"),
        Path::new("nested").join("b 二 %.txt"),
        Path::new("nested").join("deeper").join("c.txt"),
    ];
    let old = b"original archived directory bytes";
    let new = b"distinct newer directory content with another size";
    for p in &relative {
        std::fs::create_dir_all(source.join(p).parent().ok_or("synthetic file parent")?)?;
        std::fs::write(source.join(p), old)?;
    }
    let (af, bf) = register(a, b, &source, &receive).await?;
    assert!(
        b.client()
            .files()
            .set_folder_versioning(
                &bf.id,
                FolderVersioningPolicy::Simple {
                    keep: 3,
                    cleanout_days: 0,
                    cleanup_interval_seconds: 3600
                }
            )
            .await?
            .requested_fields_match
    );
    assert!(
        a.client()
            .folders()
            .set_paused(&af.id, false)
            .await?
            .requested_fields_match
    );
    assert!(
        b.client()
            .folders()
            .set_paused(&bf.id, false)
            .await?
            .requested_fields_match
    );
    a.client().folders().request_scan(&af.id).await?;
    for p in &relative {
        data(&receive.join(p), old).await?;
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    for p in &relative {
        std::fs::write(source.join(p), new)?;
    }
    a.client().folders().request_scan(&af.id).await?;
    for p in &relative {
        data(&receive.join(p), new).await?;
    }
    let root_catalog = b.client().files().folder_versions(&bf.id, None).await?;
    let nested_catalog = b
        .client()
        .files()
        .folder_versions(
            &bf.id,
            Some(&verysync_sidecar::RelativeSubpath::parse("nested").unwrap()),
        )
        .await?;
    assert!(root_catalog.0.values().any(|versions| !versions.is_empty()));
    assert!(nested_catalog
        .0
        .values()
        .any(|versions| !versions.is_empty()));
    let exit = crate::lifecycle::shutdown(a).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    // Native archive names have one-second precision. Restoring a selected
    // archive while archiving the current file in that same second can replace
    // the selected archive before it is restored. Establish distinct archive
    // generations explicitly; keep every 30-second content deadline unchanged.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let scope = FolderScope::Subpath(verysync_sidecar::RelativeSubpath::parse("nested").unwrap());
    let expected: Vec<_> = relative[1..]
        .iter()
        .map(|path| {
            RestoreFileExpectation::new(
                verysync_sidecar::RelativeSubpath::parse(
                    &path
                        .to_str()
                        .unwrap()
                        .replace(std::path::MAIN_SEPARATOR, "/"),
                )
                .unwrap(),
                old.len() as u64,
                Sha256::digest(old).into(),
            )
        })
        .collect();
    let restore = |expected| VerifiedRestoreSelection::Directory {
        scope: &scope,
        order: DirectoryVersionOrder::Oldest,
        expected,
    };
    let incomplete = b
        .client()
        .files()
        .restore_versions_and_verify(
            &bf.id,
            restore(&expected[..1]),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert!(matches!(
        incomplete.original,
        Err(verysync_sidecar::Error::PreconditionFailed { .. })
    ));
    assert!(!incomplete.write.dispatched);
    for path in &relative {
        assert!(
            std::fs::read(receive.join(path))? == new,
            "file contents mismatch"
        );
    }
    let result = b
        .client()
        .files()
        .restore_versions_and_verify(
            &bf.id,
            restore(&expected),
            OperationOptions::new(
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
            ),
        )
        .await?;
    assert_eq!(result.files.len(), expected.len());
    assert!(result
        .files
        .iter()
        .all(|file| !file.already_matched && file.current_matches == Some(true)));
    assert_eq!(
        result.completion(),
        OperationCompletion::Completed,
        "{result:?}"
    );
    assert_eq!(
        result
            .original?
            .expect("native directory restore reply")
            .error_count(),
        0
    );
    for (index, p) in relative[1..].iter().enumerate() {
        let effect = data(&receive.join(p), old).await;
        if effect.is_err() {
            eprintln!(
                "private directory oldest scope diagnostic: {}",
                serde_json::json!({"failed_relative_index":index+1,"old_bytes":relative.iter().map(|p|std::fs::read(receive.join(p)).is_ok_and(|v|v==old)).collect::<Vec<_>>(),"new_bytes":relative.iter().map(|p|std::fs::read(receive.join(p)).is_ok_and(|v|v==new)).collect::<Vec<_>>()})
            );
        }
        effect?;
    }
    assert!(
        std::fs::read(receive.join(&relative[0]))? == new,
        "file contents mismatch"
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let result = b
        .client()
        .files()
        .restore_directory_versions(&bf.id, &scope, DirectoryVersionOrder::Newest)
        .await?;
    assert_eq!(result.error_count(), 0);
    for p in &relative {
        data(&receive.join(p), new).await?;
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let result = b
        .client()
        .files()
        .restore_directory_versions(&bf.id, &FolderScope::Root, DirectoryVersionOrder::Oldest)
        .await?;
    assert_eq!(result.error_count(), 0);
    use sha2::{Digest, Sha256};
    for p in &relative {
        data(&receive.join(p), old).await?;
        assert_eq!(
            Sha256::digest(std::fs::read(receive.join(p))?),
            Sha256::digest(old)
        );
        assert!(
            std::fs::read(source.join(p))? == new,
            "file contents mismatch"
        );
    }
    let exit = crate::lifecycle::shutdown(b).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    Ok(())
}

#[tokio::test]
async fn public_staggered_external_and_archive_locations_preserve_actual_versions() -> TestResult {
    let mut fixture = HistoryFixture::default();
    let root_dir = fixture
        .root
        .insert(tempfile::Builder::new().prefix("vhu-").tempdir()?);
    let root = root_dir.path();
    let result = async {
        let a = fixture.first.start(options(&root.join("a"))?).await?;
        let b = fixture.second.start(options(&root.join("b"))?).await?;
        staggered_external(root, a, b).await
    }
    .await;
    fixture.finish(result).await
}

async fn staggered_external(
    root: &Path,
    a: &mut ManagedInstance,
    b: &mut ManagedInstance,
) -> TestResult {
    use verysync_sidecar::{files::ExternalVersioningCommand, files::VersionArchiveLocation};

    let source = root.join("source");
    let receive = root.join("receive");
    let archive = root.join("explicit archive");
    std::fs::create_dir(&source)?;
    std::fs::create_dir(&archive)?;
    let name = "sample 二 %.txt";
    let old = b"old staggered sample";
    let new = b"new version with distinct length";
    let last = b"final external version data";
    std::fs::write(source.join(name), old)?;
    let (af, bf) = register(a, b, &source, &receive).await?;
    let location = VersionArchiveLocation::BasicDirectory(TargetPath::local(
        verysync_sidecar::LocalAbsolutePath::parse(&archive).unwrap(),
    ));
    let changed = b
        .client()
        .files()
        .set_version_archive_location(&bf.id, &location)
        .await?;
    assert!(changed.requested_fields_match && changed.configuration.filesystem_type == "basic");
    assert!(
        changed.configuration.filesystem_path == archive.to_str().ok_or("test path UTF8")?,
        "archive location mismatch"
    );
    let changed = b
        .client()
        .files()
        .set_folder_versioning(
            &bf.id,
            FolderVersioningPolicy::Staggered {
                max_age_seconds: 0,
                cleanup_interval_seconds: 1,
            },
        )
        .await?;
    assert!(changed.requested_fields_match && changed.configuration.kind == "staggered");
    assert_eq!(
        changed
            .configuration
            .params
            .get("maxAge")
            .map(String::as_str),
        Some("0")
    );
    assert!(!format!("{location:?}").contains(archive.to_str().ok_or("test path UTF8")?));
    assert!(
        a.client()
            .folders()
            .set_paused(&af.id, false)
            .await?
            .requested_fields_match
    );
    assert!(
        b.client()
            .folders()
            .set_paused(&bf.id, false)
            .await?
            .requested_fields_match
    );
    a.client().folders().request_scan(&af.id).await?;
    data(&receive.join(name), old).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    std::fs::write(source.join(name), new)?;
    a.client().folders().request_scan(&af.id).await?;
    data(&receive.join(name), new).await?;
    let history = b.client().files().folder_versions(&bf.id, None).await?;
    assert!(history.0.get(name).is_some_and(|v| v.len() == 1));
    let files = std::fs::read_dir(&archive)?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(files
        .iter()
        .any(|p| std::fs::read(p).ok().as_deref() == Some(old.as_slice())));
    let default_archive = receive.join(".verysync").join("Archive");
    assert!(!default_archive.exists() || std::fs::read_dir(default_archive)?.next().is_none());
    let helper = root.join("external-helper.py");
    let external = root.join("external archive");
    std::fs::create_dir(&external)?;
    std::fs::write(
        &helper,
        r#"import sys,json,shutil
from pathlib import Path
folder=Path(sys.argv[1]).resolve();rel=Path(sys.argv[2]);destination=Path(sys.argv[3]).resolve()
assert not rel.is_absolute() and '..' not in rel.parts
source=(folder/rel).resolve();assert source.is_relative_to(folder)
mode='fail' if len(sys.argv)>4 and sys.argv[4]=='fail' else 'archive'
(destination/('failed-invocation.json' if mode=='fail' else 'invocation.json')).write_text(json.dumps({'folder':str(folder),'file':str(rel)}))
if mode=='fail':sys.exit(7)
shutil.move(str(source),str(destination/'kept.bin'))
"#,
    )?;
    let python = std::env::var("VERYSYNC_TEST_PYTHON")?;
    let command = format!(
        "\"{}\" \"{}\" \"%FOLDER_PATH%\" \"%FILE_PATH%\" \"{}\"",
        python,
        helper.display(),
        external.display()
    );
    let command = ExternalVersioningCommand::new(command)?;
    assert!(!format!("{command:?}").contains(helper.to_str().ok_or("test helper UTF8")?));
    let changed = b
        .client()
        .files()
        .set_folder_versioning(&bf.id, FolderVersioningPolicy::External { command })
        .await?;
    assert!(changed.requested_fields_match && changed.configuration.kind == "external");
    assert!(
        changed.configuration.filesystem_path == archive.to_str().ok_or("test path UTF8")?,
        "archive location mismatch"
    );
    std::fs::write(source.join(name), last)?;
    a.client().folders().request_scan(&af.id).await?;
    data(&receive.join(name), last).await?;
    assert!(
        std::fs::read(external.join("kept.bin"))? == new,
        "file contents mismatch"
    );
    let called: serde_json::Value =
        serde_json::from_slice(&std::fs::read(external.join("invocation.json"))?)?;
    assert_eq!(called["file"], name);
    assert_eq!(
        std::fs::canonicalize(Path::new(
            called["folder"].as_str().ok_or("native folder arg")?
        ))?,
        std::fs::canonicalize(&receive)?
    );
    let reset_location = b
        .client()
        .files()
        .set_version_archive_location(&bf.id, &VersionArchiveLocation::FolderDefault)
        .await?;
    assert!(
        reset_location.requested_fields_match
            && reset_location.configuration.filesystem_path.is_empty()
    );
    let changed = b
        .client()
        .files()
        .set_folder_versioning(
            &bf.id,
            FolderVersioningPolicy::Staggered {
                max_age_seconds: 0,
                cleanup_interval_seconds: 1,
            },
        )
        .await?;
    assert!(changed.requested_fields_match);
    let final_bytes = b"final default archive generation with unique bytes";
    std::fs::write(source.join(name), final_bytes)?;
    a.client().folders().request_scan(&af.id).await?;
    data(&receive.join(name), final_bytes).await?;
    let default_archive = receive.join(".verysync").join("Archive");
    let default_files = std::fs::read_dir(&default_archive)?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(default_files
        .iter()
        .any(|p| std::fs::read(p).ok().as_deref() == Some(last.as_slice())));
    let expiring = b
        .client()
        .files()
        .set_folder_versioning(
            &bf.id,
            FolderVersioningPolicy::Staggered {
                max_age_seconds: 1,
                cleanup_interval_seconds: 1,
            },
        )
        .await?;
    assert!(expiring.requested_fields_match);
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if std::fs::read_dir(&default_archive)?.next().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, std::io::Error>(())
    })
    .await??;
    assert!(files
        .iter()
        .any(|p| std::fs::read(p).ok().as_deref() == Some(old.as_slice())));
    assert!(
        std::fs::read(external.join("kept.bin"))? == new,
        "file contents mismatch"
    );
    assert!(
        std::fs::read(receive.join(name))? == final_bytes,
        "file contents mismatch"
    );
    let failure = ExternalVersioningCommand::new(format!(
        "\"{}\" \"{}\" \"%FOLDER_PATH%\" \"%FILE_PATH%\" \"{}\" fail",
        python,
        helper.display(),
        external.display()
    ))?;
    assert!(
        b.client()
            .files()
            .set_folder_versioning(
                &bf.id,
                FolderVersioningPolicy::External { command: failure }
            )
            .await?
            .requested_fields_match
    );
    let refused = b"new source bytes deliberately refused by the external archiver";
    std::fs::write(source.join(name), refused)?;
    a.client().folders().request_scan(&af.id).await?;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let started = std::time::Instant::now();
            let status = b.client().folders().status(&bf.id).await;
            if status.is_err() {
                eprintln!(
                    "private failed-archiver state: {}",
                    serde_json::json!({
                        "callback_marker_present":external.join("failed-invocation.json").is_file(),
                        "receiver_previous_bytes_retained":std::fs::read(receive.join(name)).is_ok_and(|bytes|bytes==final_bytes),
                        "source_refused_bytes_retained":std::fs::read(source.join(name)).is_ok_and(|bytes|bytes==refused),
                        "external_archive_bytes_retained":std::fs::read(external.join("kept.bin")).is_ok_and(|bytes|bytes==new),
                        "no_extra_native_request":true
                    })
                );
            }
            let status = history_result("failed-archiver-folder-status", started, status)?;
            if status.pull_errors.is_some_and(|n| n > 0)
                && external.join("failed-invocation.json").is_file()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, verysync_sidecar::Error>(())
    })
    .await??;
    assert!(
        std::fs::read(receive.join(name))? == final_bytes,
        "file contents mismatch"
    );
    assert!(
        std::fs::read(source.join(name))? == refused,
        "file contents mismatch"
    );
    assert!(
        std::fs::read(external.join("kept.bin"))? == new,
        "file contents mismatch"
    );
    assert!(files
        .iter()
        .any(|p| std::fs::read(p).ok().as_deref() == Some(old.as_slice())));
    for core in [b, a] {
        let exit = crate::lifecycle::shutdown(core).await?;
        assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    }
    assert!(
        std::fs::read(source.join(name))? == refused,
        "file contents mismatch"
    );
    eprintln!(
        "public extended versioner evidence: {}",
        serde_json::json!({"actual_staggered_native_policy_and_zero_age":true,"actual_explicit_basic_archive_location":true,"actual_old_bytes_in_selected_archive":true,"actual_default_archive_initially_empty":true,"actual_native_browse_from_selected_location":true,"actual_external_command_native_readback":true,"actual_external_callback_folder_and_file_arguments":true,"actual_external_callback_archives_old_bytes":true,"actual_explicit_default_location_restored":true,"actual_default_location_archives_next_remote_change":true,"actual_positive_native_age_cleanup_removes_observed_archive":true,"actual_previous_location_archive_not_migrated_or_cleaned":true,"actual_external_archived_bytes_retained":true,"actual_current_source_and_receiver_bytes_retained":true,"actual_private_command_and_location_debug":true,"actual_both_normal_owned_tree_exits":true,"actual_failed_external_callback_invoked":true,"actual_native_pull_error_after_callback_exit_seven":true,"actual_failed_callback_preserves_existing_receiver_bytes":true,"actual_failed_callback_preserves_new_source_bytes":true,"actual_failed_callback_preserves_both_previous_archives":true})
    );
    Ok(())
}

#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
