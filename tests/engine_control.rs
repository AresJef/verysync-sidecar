//! Public management API tests and explicitly separated fixture contracts.

#[path = "common/concurrent_http.rs"]
pub mod concurrent_http;
#[path = "common/http_proxy.rs"]
pub mod http_proxy;
#[path = "common/http_wire.rs"]
pub mod http_wire;
#[path = "common/setting_dat.rs"]
pub mod setting_dat;
pub use http_wire::net as test_net;
#[path = "engine_control/engine_fixture.rs"]
mod engine_fixture;
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/preferences.rs"]
pub mod preferences;
#[path = "common/private_redial.rs"]
pub mod private_redial;

#[path = "engine_control/auxiliary_maintenance_effects.rs"]
mod auxiliary_maintenance_effects;
#[path = "engine_control/direct_restart_effects.rs"]
mod direct_restart_effects;
#[path = "engine_control/gui_resource_effects.rs"]
mod gui_resource_effects;
#[path = "engine_control/hardware_effects.rs"]
mod hardware_effects;
#[path = "engine_control/native_helper_effects.rs"]
mod native_helper_effects;
#[path = "engine_control/response_proxy.rs"]
mod response_proxy;
#[path = "engine_control/target_directory_effects.rs"]
mod target_directory_effects;

use engine_fixture::{EngineFixture, TestBinary, TestResult};
use reqwest::{Method, StatusCode};
use verysync_sidecar::{ApiKey, Client, ConnectOptions, DeviceId, Error, ManagementEndpoint};

fn expected_core_architecture() -> TestResult<&'static str> {
    match std::env::consts::ARCH {
        "aarch64" => Ok("arm64"),
        "x86_64" => Ok("amd64"),
        "x86" => Ok("386"),
        "arm" => Ok("arm"),
        "loongarch64" => Ok("loong64"),
        "powerpc64" if cfg!(target_endian = "little") => Ok("ppc64le"),
        "riscv64" => Ok("riscv64"),
        "s390x" => Ok("s390x"),
        "mips" if cfg!(target_endian = "little") => Ok("mipsle"),
        "mips" => Ok("mips"),
        "mips64" if cfg!(target_endian = "little") => Ok("mips64le"),
        "mips64" => Ok("mips64"),
        other => Err(format!("fixture architecture mapping not yet verified: {other}").into()),
    }
}

#[tokio::test]
async fn folder_registration_workflow_verifies_created_and_joined_items_on_native_engine(
) -> TestResult {
    use std::time::Duration;
    use verysync_sidecar::{
        folders::CreateFolderOptions, folders::FolderConfigurationOutcome,
        folders::JoinFolderOptions, FolderId, OperationOptions, TargetPath,
    };
    let mut fixture = EngineFixture::start().await?;
    let tested: TestResult = async {
        let client = Client::connect(
            ConnectOptions::new(endpoint(&fixture)?, ApiKey::new(fixture.api_key())?)
                .expected_device_id(DeviceId::parse(fixture.device_id())?),
        ).await?;
        let limit = || OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap());
        let create = CreateFolderOptions::new(
            FolderId::parse("new-synthetic-id")?, TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(fixture.state_dir().join("new-data")).unwrap()),
        ).label("new configured folder").paused(true);
        let registered = client.folders().create_and_verify(&create, limit()).await?;
        assert_eq!(registered.outcome, FolderConfigurationOutcome::CurrentMatches, "{registered:?}");
        assert_eq!(registered.observed.as_ref().map(|folder| &folder.id), Some(create.id()));
        let existing = client.folders().create_and_verify(&create, limit()).await?;
        assert_eq!(existing.outcome, FolderConfigurationOutcome::NotSubmitted);
        assert!(!existing.write.dispatched);
        let share = client.folders().generate_share().await?;
        let validated = client.folders().validate_share_key(&share.read_only_key).await?;
        let joined_id = validated.registration_id().clone();
        let joined = client.folders().join_and_verify(
            &JoinFolderOptions::new(validated, TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(fixture.state_dir().join("shared-data")).unwrap()))
                .paused(true),
            limit(),
        ).await?;
        assert_eq!(joined.outcome, FolderConfigurationOutcome::CurrentMatches, "{joined:?}");
        assert_eq!(joined.observed.as_ref().map(|folder| &folder.id), Some(&joined_id));
        assert!(joined.write.dispatched && joined.write.response_complete);
        assert_eq!(client.folders().list().await?.len(), 2);
        println!("Native folder admission: exact created registration, already existing ID zero writes, exact share join with verified keys, two independent registration IDs");
        Ok(())
    }.await;
    assert!(fixture.shutdown().await?.success());
    tested
}

fn endpoint(instance: &EngineFixture) -> verysync_sidecar::Result<ManagementEndpoint> {
    #[cfg(unix)]
    {
        ManagementEndpoint::unix_socket(
            verysync_sidecar::LocalAbsolutePath::parse(instance.state_dir().join("gui.sock"))
                .unwrap(),
        )
    }
    #[cfg(windows)]
    {
        ManagementEndpoint::http(&format!("http://{}", instance.management_address()))
    }
}

#[tokio::test]
async fn connect_auth_version_and_identity_through_the_public_api() -> TestResult {
    let mut instance = EngineFixture::start().await?;
    let identity = DeviceId::parse(instance.device_id())?;
    let options = ConnectOptions::new(endpoint(&instance)?, ApiKey::new(instance.api_key())?)
        .expected_device_id(identity.clone());
    let client = Client::connect(options).await?;
    let info = client.instance();
    assert_eq!(info.device_id, identity);
    assert_eq!(
        info.compatibility,
        verysync_sidecar::VersionCompatibility::ValidatedBaseline
    );
    assert_eq!(
        info.version.os,
        if cfg!(target_os = "macos") {
            "darwin"
        } else {
            std::env::consts::OS
        }
    );
    assert_eq!(info.version.arch, expected_core_architecture()?);
    assert_eq!(
        info.version.version,
        verysync_sidecar::BASELINE_ENGINE_VERSION
    );
    assert!(!format!("{client:?}").contains(instance.api_key()));
    drop(client);
    // A management connection does not own the serving process.
    assert_eq!(
        instance.read_json("/rest/system/status").await?["myID"],
        instance.device_id()
    );

    let wrong_key =
        ConnectOptions::new(endpoint(&instance)?, ApiKey::new("synthetic-invalid-key")?);
    assert!(matches!(
        Client::connect(wrong_key).await,
        Err(Error::AccessDenied { response, .. }) if response.status() == 403
    ));

    let wrong_id =
        DeviceId::parse("AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA")?;
    assert_ne!(wrong_id.as_str(), instance.device_id());
    let wrong_identity =
        ConnectOptions::new(endpoint(&instance)?, ApiKey::new(instance.api_key())?)
            .expected_device_id(wrong_id);
    assert!(matches!(
        Client::connect(wrong_identity).await,
        Err(Error::IdentityMismatch { .. })
    ));
    assert_eq!(
        instance.read_json("/rest/system/status").await?["myID"],
        instance.device_id()
    );
    assert!(instance.shutdown().await?.success());
    assert!(instance.has_reaped_process());
    Ok(())
}

#[test]
fn missing_test_program_or_checksum_is_an_error() -> TestResult {
    let path = std::env::current_exe()?;
    for (path, checksum) in [
        (None, None),
        (Some(path), None),
        (None, Some("0".repeat(64))),
    ] {
        assert!(TestBinary::new(path, checksum).is_err());
    }
    Ok(())
}

#[tokio::test]
async fn checksum_mismatch_is_rejected_before_starting_an_engine() -> TestResult {
    let source = TestBinary::from_env()?;
    let invalid = TestBinary::new(Some(source.path().to_owned()), Some("0".repeat(64)))?;
    let result = EngineFixture::start_from(invalid).await;
    assert!(matches!(result, Err(error) if error.to_string().contains("checksum")));
    Ok(())
}

#[tokio::test]
async fn two_private_instances_have_separate_identity_authentication_and_cleanup() -> TestResult {
    let mut first = EngineFixture::start().await?;
    let mut second = EngineFixture::start().await?;

    assert_ne!(first.state_dir(), second.state_dir());
    assert_ne!(first.device_id(), second.device_id());
    assert_ne!(first.management_address(), second.management_address());
    assert!(
        first.api_key() != second.api_key(),
        "fixtures must not share API keys"
    );

    let helper = crate::test_scripts::directory().join("verify-owned-processes.py");
    let python = crate::test_scripts::python();
    let cleanup_probe = std::process::Command::new(python)
        .arg(helper)
        .arg("check-cleanup")
        .output()?;
    assert!(!cleanup_probe.status.success());
    assert!(String::from_utf8(cleanup_probe.stderr)?
        .contains("task-owned test engine processes remain"));

    let wrong_key = first
        .request_with_key(Method::GET, "/rest/system/version", "invalid-test-key")?
        .send()
        .await?;
    assert_eq!(wrong_key.status(), StatusCode::FORBIDDEN);

    for instance in [&first, &second] {
        let version = instance.read_json("/rest/system/version").await?;
        let expected_os = if cfg!(target_os = "macos") {
            "darwin"
        } else {
            std::env::consts::OS
        };
        let expected_arch = expected_core_architecture()?;
        assert_eq!(version["os"], expected_os);
        assert_eq!(version["arch"], expected_arch);
        let config = instance.read_json("/rest/config").await?;
        assert!(config["folders"].as_array().is_some_and(Vec::is_empty));
        for key in [
            "globalAnnounceEnabled",
            "localAnnounceEnabled",
            "relaysEnabled",
            "natEnabled",
            "udpEnabled",
            "startBrowser",
            "systrayEnabled",
            "trackerEnabled",
        ] {
            assert_eq!(
                config["options"][key], false,
                "unsafe fixture option: {key}"
            );
        }
        assert_eq!(config["relayServer"]["enabled"], false);
        assert_eq!(config["options"]["autoUpgradeIntervalH"], 0);
        assert!(config["options"]["globalAnnounceServers"]
            .as_array()
            .is_some_and(Vec::is_empty));
        assert!(instance.private_resources_are_protected()?);
    }

    let first_pid = first.pid();
    assert!(first.shutdown().await?.success());
    assert!(first.has_reaped_process());
    let version = second.read_json("/rest/system/version").await?;
    assert_eq!(
        version["version"],
        verysync_sidecar::BASELINE_ENGINE_VERSION
    );
    assert!(second.shutdown().await?.success());
    assert!(second.has_reaped_process());
    println!(
        "fixture cleanup confirmed for owned PIDs {first_pid} and {}",
        second.pid()
    );
    Ok(())
}

#[tokio::test]
async fn status_queries_report_real_synthetic_folder_counts_through_public_api() -> TestResult {
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::time::{Duration, Instant};
    use verysync_sidecar::{folders::FolderState, FolderId, TargetPath};
    let mut instance = EngineFixture::start().await?;
    let client = Client::connect(
        ConnectOptions::new(endpoint(&instance)?, ApiKey::new(instance.api_key())?)
            .expected_device_id(DeviceId::parse(instance.device_id())?),
    )
    .await?;
    let version = client.version().await?;
    assert_eq!(version.version, verysync_sidecar::BASELINE_ENGINE_VERSION);
    let system = client.system_status().await?;
    assert_eq!(system.device_id.as_str(), instance.device_id());
    assert!(system.uptime_seconds.is_some());
    assert!(system.goroutines.is_some_and(|value| value > 0));
    assert!(system.memory_allocated_bytes.is_some_and(|value| value > 0));

    // This raw fixture operation only arranges an existing configured folder
    // for a read test. It is not acceptance of a public create-folder API.
    let folder_path = instance.state_dir().join("status folder 中文");
    fs::create_dir(&folder_path)?;
    let file = folder_path.join("synthetic.txt");
    let payload = b"synthetic status payload\n";
    fs::write(&file, payload)?;
    let before = Sha256::digest(fs::read(&file)?);
    let id = FolderId::parse("sidecar-status-fixture")?;
    let mut configuration = instance.read_json("/rest/config/defaults/folder").await?;
    let marker = configuration["markerName"]
        .as_str()
        .ok_or("baseline folder marker missing")?;
    if std::path::Path::new(marker)
        .components()
        .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err("fixture marker must be a single native relative component".into());
    }
    fs::create_dir(folder_path.join(marker))?;
    configuration["id"] = serde_json::json!(id.as_str());
    configuration["label"] = serde_json::json!("Synthetic status fixture");
    configuration["path"] = serde_json::json!(TargetPath::local(
        verysync_sidecar::LocalAbsolutePath::parse(folder_path.clone()).unwrap()
    )
    .to_protocol()?);
    configuration["paused"] = serde_json::json!(false);
    let created = instance
        .request(Method::POST, "/rest/config/folders")?
        .json(&configuration)
        .send()
        .await?;
    assert!(
        created.status().is_success(),
        "isolated fixture folder setup must succeed"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let folder = loop {
        match client.folders().status(&id).await {
            Ok(status)
                if status.state == Some(FolderState::Idle)
                    && status.local_files == Some(1)
                    && status.local_bytes == Some(payload.len() as u64) =>
            {
                break status
            }
            Ok(status) if Instant::now() >= deadline => {
                return Err(format!(
                    "synthetic folder never reached the expected indexed snapshot: {status:?}"
                )
                .into())
            }
            Err(error) if Instant::now() >= deadline => return Err(error.into()),
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    assert_eq!(folder.global_files, Some(1));
    assert_eq!(folder.global_bytes, Some(payload.len() as u64));
    assert_eq!(folder.need_files, Some(0));
    assert_eq!(folder.need_bytes, Some(0));
    assert_eq!(Sha256::digest(fs::read(&file)?), before);
    let missing = client
        .folders()
        .status(&FolderId::parse("sidecar-no-such-folder")?)
        .await;
    assert!(
        matches!(missing, Err(Error::Http { .. })),
        "missing upstream folder is not fabricated as idle/zero"
    );
    println!("public status evidence: version={}, uptime_known={}, goroutines_known={}, local_files={:?}, local_bytes={:?}, need_files={:?}, state={:?}, synthetic_hash_unchanged=true",version.version,system.uptime_seconds.is_some(),system.goroutines.is_some(),folder.local_files,folder.local_bytes,folder.need_files,folder.state);
    assert!(instance.shutdown().await?.success());
    Ok(())
}

#[tokio::test]
async fn fixture_research_folder_post_conflicts_and_conditions() -> TestResult {
    use sha2::{Digest, Sha256};
    use std::fs;
    use verysync_sidecar::TargetPath;
    let mut instance = EngineFixture::start().await?;
    let observation:TestResult<serde_json::Value>=async {
        let first=instance.state_dir().join("research original folder");
        let second=instance.state_dir().join("research replacement folder");
        let conditional=instance.state_dir().join("research conditional folder");
        fs::create_dir(&first)?;fs::create_dir(&second)?;
        let file=first.join("retained.txt");fs::write(&file,b"synthetic conflict data")?;
        let before=Sha256::digest(fs::read(&file)?);
        let response=instance.request(Method::GET,"/rest/config")?.send().await?;
        let etag_present=response.headers().contains_key("etag");
        let mut defaults=instance.read_json("/rest/config/defaults/folder").await?;
        defaults["id"]=serde_json::json!("sidecar-contract-research");
        defaults["label"]=serde_json::json!("original");
        defaults["path"]=serde_json::json!(TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(first.clone()).unwrap()).to_protocol()?);
        defaults["paused"]=serde_json::json!(true);
        let first_http=instance.request(Method::POST,"/rest/config/folders")?.json(&defaults).send().await?.status().as_u16();
        let original=instance.read_json("/rest/config/folders/sidecar-contract-research").await?;
        defaults["label"]=serde_json::json!("replacement");
        defaults["path"]=serde_json::json!(TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(second.clone()).unwrap()).to_protocol()?);
        let duplicate_http=instance.request(Method::POST,"/rest/config/folders")?.json(&defaults).send().await?.status().as_u16();
        let replacement=instance.read_json("/rest/config/folders/sidecar-contract-research").await?;
        defaults["id"]=serde_json::json!("sidecar-contract-condition");
        defaults["path"]=serde_json::json!(TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(conditional).unwrap()).to_protocol()?);
        let conditional_http=instance.request(Method::POST,"/rest/config/folders")?.header("If-Match","\"synthetic-stale-etag\"").json(&defaults).send().await?.status().as_u16();
        let conditional_lookup=instance.request(Method::GET,"/rest/config/folders/sidecar-contract-condition")?.send().await?.status().as_u16();
        defaults["id"] = serde_json::json!("sidecar-contract-research");
        defaults["label"] = serde_json::json!("if-none-match-replacement");
        let if_none_http = instance.request(Method::POST,"/rest/config/folders")?
            .header("If-None-Match","*").json(&defaults).send().await?.status().as_u16();
        let after_if_none = instance.read_json("/rest/config/folders/sidecar-contract-research").await?;
        Ok(serde_json::json!({"scope":"raw fixture contract research, not public create-folder acceptance","first_http":first_http,"duplicate_http":duplicate_http,"original_label_correct":original["label"]=="original","duplicate_replaced_label":replacement["label"]=="replacement","duplicate_replaced_path":replacement["path"]==TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(second).unwrap()).to_protocol()?,"config_etag_present":etag_present,"stale_if_match_http":conditional_http,"conditional_resource_lookup_http":conditional_lookup,"if_none_match_star_http":if_none_http,"if_none_match_replaced_label":after_if_none["label"]=="if-none-match-replacement","original_file_sha_unchanged":Sha256::digest(fs::read(file)?)==before}))
    }.await;
    let stopped = instance.shutdown().await;
    let observation = observation?;
    assert!(stopped?.success());
    if let Some(path) = std::env::var_os("VERYSYNC_FOLDER_CONTRACT_EVIDENCE") {
        let path = std::path::PathBuf::from(path);
        if !path.is_absolute() {
            return Err("absolute research evidence path required".into());
        }
        use std::io::Write;
        writeln!(
            fs::File::options()
                .write(true)
                .create_new(true)
                .open(path)?,
            "{}",
            serde_json::to_string_pretty(&observation)?
        )?;
    }
    println!("folder POST fixture research: {observation}");
    // Fixed-version protocol characterization, separate from public API proof.
    for field in [
        "first_http",
        "duplicate_http",
        "stale_if_match_http",
        "conditional_resource_lookup_http",
        "if_none_match_star_http",
    ] {
        assert_eq!(observation[field], 200, "{field}");
    }
    for field in [
        "original_label_correct",
        "duplicate_replaced_label",
        "duplicate_replaced_path",
        "if_none_match_replaced_label",
        "original_file_sha_unchanged",
    ] {
        assert_eq!(observation[field], true, "{field}");
    }
    assert_eq!(observation["config_etag_present"], false);

    Ok(())
}

#[tokio::test]
async fn folder_create_read_conflicts_and_existing_data_through_public_api() -> TestResult {
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::time::{Duration, Instant};
    use verysync_sidecar::{folders::CreateFolderOptions, FolderId, TargetPath};
    let mut instance = EngineFixture::start().await?;
    let client = Client::connect(
        ConnectOptions::new(endpoint(&instance)?, ApiKey::new(instance.api_key())?)
            .expected_device_id(DeviceId::parse(instance.device_id())?),
    )
    .await?;
    let verified:TestResult<serde_json::Value>=async {
        let fresh=instance.state_dir().join("created by API 中文");
        let absent_before=!fresh.exists();
        let id=FolderId::parse("sidecar-created-folder")?;
        let options=CreateFolderOptions::new(id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(fresh.clone()).unwrap())).label("Created folder 中文").paused(false);
        let created=client.folders().create(&options).await?;
        let deadline=Instant::now()+Duration::from_secs(15);
        while !fresh.is_dir() {
            if Instant::now()>=deadline {return Err("official engine did not create the requested directory".into());}
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let configured=client.folders().get(&id).await?;
        let duplicate=client.folders().create(&CreateFolderOptions::new(id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(fresh.clone()).unwrap())).label("must not overwrite")).await;
        let path_conflict=client.folders().create(&CreateFolderOptions::new(FolderId::parse("sidecar-other-id")?,TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(fresh.clone()).unwrap()))).await;
        let after=client.folders().get(&id).await?;
        let existing=instance.state_dir().join("existing synthetic directory");fs::create_dir(&existing)?;
        let file=existing.join("retained.txt");fs::write(&file,b"retain pre-existing synthetic bytes")?;
        let hash=Sha256::digest(fs::read(&file)?);
        let existing_id=FolderId::parse("sidecar-existing-directory")?;
        let added=client.folders().create(&CreateFolderOptions::new(existing_id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(existing.clone()).unwrap())).paused(true)).await?;
        let alias_id = FolderId::parse("sidecar-explicit-shared-path")?;
        let alias = client.folders().create(&CreateFolderOptions::new(alias_id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(existing.clone()).unwrap())).paused(true).allow_shared_path(true)).await?;
        let race_id=FolderId::parse("sidecar-concurrent-create")?;
        let first=CreateFolderOptions::new(race_id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(instance.state_dir().join("race-first")).unwrap())).paused(true);
        let second=CreateFolderOptions::new(race_id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(instance.state_dir().join("race-second")).unwrap())).paused(true);
        let cloned=client.clone();let (one,two)=tokio::join!(client.folders().create(&first),cloned.folders().create(&second));
        let successes=usize::from(one.is_ok())+usize::from(two.is_ok());
        let conflicts=usize::from(matches!(one,Err(Error::FolderAlreadyExists { .. })))+usize::from(matches!(two,Err(Error::FolderAlreadyExists { .. })));
        let list=client.folders().list().await?;
        Ok(serde_json::json!({"new_directory_absent_before":absent_before,"official_engine_created_directory":fresh.is_dir(),"id_correct":created.id==id,"path_correct":configured.path.to_protocol()?==TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(fresh).unwrap()).to_protocol()?,"label_correct":after.label=="Created folder 中文","duplicate_rejected":matches!(duplicate,Err(Error::FolderAlreadyExists { .. })),"identical_path_rejected":matches!(path_conflict,Err(Error::FolderPathAlreadyConfigured { .. })),"existing_directory_registered":added.id==existing_id && added.paused,"explicit_shared_path_registered":alias.id==alias_id && alias.paused,"original_file_sha_unchanged":Sha256::digest(fs::read(file)?)==hash,"concurrent_successes":successes,"concurrent_conflicts":conflicts,"single_concurrent_id":list.iter().filter(|folder|folder.id==race_id).count()==1,"upstream_defaults_retained":created.extra.contains_key("markerName") && created.extra.contains_key("devices")}))
    }.await;
    let stopped = instance.shutdown().await;
    let report = verified?;
    assert!(stopped?.success());
    for name in [
        "new_directory_absent_before",
        "official_engine_created_directory",
        "id_correct",
        "path_correct",
        "label_correct",
        "duplicate_rejected",
        "identical_path_rejected",
        "existing_directory_registered",
        "explicit_shared_path_registered",
        "original_file_sha_unchanged",
        "single_concurrent_id",
        "upstream_defaults_retained",
    ] {
        assert_eq!(report[name], true, "{name}");
    }
    assert_eq!(report["concurrent_successes"], 1);
    assert_eq!(report["concurrent_conflicts"], 1);
    println!("public folder create evidence: {report}");
    Ok(())
}

#[tokio::test]
async fn folder_update_pause_preserves_fields_and_resumes_actual_indexing() -> TestResult {
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        time::{Duration, Instant},
    };
    use verysync_sidecar::{
        folders::CreateFolderOptions, folders::FolderPatch, folders::FolderState, FolderId,
        TargetPath,
    };
    let mut instance = EngineFixture::start().await?;
    let client = Client::connect(
        ConnectOptions::new(endpoint(&instance)?, ApiKey::new(instance.api_key())?)
            .expected_device_id(DeviceId::parse(instance.device_id())?),
    )
    .await?;
    let verified: TestResult<serde_json::Value> = async {
        let path = instance.state_dir().join("update pause 中文");
        fs::create_dir(&path)?;
        let file = path.join("original.txt");
        fs::write(&file, b"synthetic before pause\n")?;
        let before_hash = Sha256::digest(fs::read(&file)?);
        let id = FolderId::parse("sidecar-update 中文?#%")?;
        let original = client.folders().create(&CreateFolderOptions::new(id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(path.clone()).unwrap()))
            .label("Before").paused(false)).await?;
        let other_id = FolderId::parse("sidecar-unaffected-folder")?;
        let other = client.folders().create(&CreateFolderOptions::new(other_id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(instance.state_dir().join("other folder")).unwrap()))
            .label("Untouched").paused(true)).await?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if client.folders().status(&id).await.is_ok_and(|s|s.local_files == Some(1) && s.state == Some(FolderState::Idle)) {break;}
            if Instant::now() >= deadline { return Err("initial synthetic index did not become ready".into()); }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let config_before = instance.read_json("/rest/config").await?;
        let updated = client.folders().update(&id,&FolderPatch::default().label("After 中文")).await?;
        let label_only = updated.requested_fields_match && updated.configuration.label == "After 中文"
            && updated.configuration.extra == original.extra && updated.configuration.paused == original.paused
            && updated.configuration.path.to_protocol()? == original.path.to_protocol()?;
        let paused = client.folders().set_paused(&id, true).await?;
        // An explicit fixture request probes runtime behavior; this does not
        // constitute acceptance of a public scan/task API.
        let deadline = Instant::now() + Duration::from_secs(15);
        let scan_rejected_paused = loop {
            let (fixture_http, request) = instance.request(Method::POST,"/rest/db/scan")?.build_split();
            let mut request = request?;
            request.url_mut().query_pairs_mut().append_pair("folder", id.as_str());
            let response = fixture_http.execute(request).await?;
            let scan_status = response.status().as_u16();
            let scan_body = response.text().await?;
            if !(200..300).contains(&scan_status) && scan_body.to_ascii_lowercase().contains("paused") { break true; }
            if Instant::now() >= deadline { return Err("runtime never rejected scanning as paused".into()); }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let status_while_paused = client.folders().status(&id).await?;
        let added = path.join("added while paused.txt");
        fs::write(&added,b"synthetic while paused\n")?;
        let resumed = client.folders().set_paused(&id, false).await?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let indexed = loop {
            match client.folders().status(&id).await {
                Ok(status) if status.state == Some(FolderState::Idle) && status.local_files == Some(2) => break status,
                _ if Instant::now() >= deadline => return Err("resumed folder did not index the added sample".into()),
                _ => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        };
        let final_folder = client.folders().get(&id).await?;
        let other_after = client.folders().get(&other_id).await?;
        let config_after = instance.read_json("/rest/config").await?;
        let missing = client.folders().set_paused(&FolderId::parse("sidecar-missing-update")?, true).await;
        Ok(serde_json::json!({
            "label_only_fields_preserved":label_only,
            "pause_config_observed":paused.requested_fields_match && paused.configuration.paused,
            "runtime_paused_observed":scan_rejected_paused,
            "paused_status_remains_unknown":status_while_paused.state == Some(FolderState::Unknown(String::new())),
            "scan_rejected_while_paused":scan_rejected_paused,
            "resume_config_observed":resumed.requested_fields_match && !resumed.configuration.paused,
            "resumed_actual_file_count":indexed.local_files,
            "original_file_sha_unchanged":Sha256::digest(fs::read(file)?)==before_hash,
            "added_file_bytes_preserved":fs::read(added)?==b"synthetic while paused\n",
            "unknown_fields_preserved":final_folder.extra==original.extra,
            "unrelated_folder_preserved":other_after.id==other.id && other_after.label==other.label && other_after.paused==other.paused && other_after.extra==other.extra,
            "device_pause_and_options_unchanged":config_before["devices"]==config_after["devices"] && config_before["options"]==config_after["options"],
            "missing_target_rejected":matches!(missing,Err(Error::FolderNotFound { .. }))
        }))
    }.await;
    let stopped = instance.shutdown().await;
    let report = verified?;
    println!("public folder update evidence: {report}");
    assert!(stopped?.success());
    for name in [
        "label_only_fields_preserved",
        "pause_config_observed",
        "runtime_paused_observed",
        "paused_status_remains_unknown",
        "scan_rejected_while_paused",
        "resume_config_observed",
        "original_file_sha_unchanged",
        "added_file_bytes_preserved",
        "unknown_fields_preserved",
        "unrelated_folder_preserved",
        "device_pause_and_options_unchanged",
        "missing_target_rejected",
    ] {
        assert_eq!(report[name], true, "{name}");
    }
    assert_eq!(report["resumed_actual_file_count"], 2);
    Ok(())
}

#[tokio::test]
async fn folder_workflow_separates_paused_configuration_from_live_state() -> TestResult {
    use std::{fs, time::Duration};
    use verysync_sidecar::{
        folders::CreateFolderOptions, folders::FolderConfigurationOutcome, folders::FolderPatch,
        folders::FolderState, FolderId, OperationCompletion, OperationOptions, TargetPath,
    };
    let mut instance = EngineFixture::start().await?;
    let client = Client::connect(
        ConnectOptions::new(endpoint(&instance)?, ApiKey::new(instance.api_key())?)
            .expected_device_id(DeviceId::parse(instance.device_id())?),
    )
    .await?;
    let result: TestResult = async {
        let sample_root = instance.state_dir().join("workflow-files");
        fs::create_dir(&sample_root)?;
        let original_file = sample_root.join("original.bin");
        fs::write(&original_file, b"owned workflow content")?;
        let folder = FolderId::parse("sdk-workflow-pause")?;
        let created = client
            .folders()
            .create(
                &CreateFolderOptions::new(
                    folder.clone(),
                    TargetPath::local(
                        verysync_sidecar::LocalAbsolutePath::parse(&sample_root).unwrap(),
                    ),
                )
                .label("Original folder")
                .paused(false),
            )
            .await?;
        let changed = client
            .folders()
            .update_and_verify(
                &folder,
                &FolderPatch::default().label("Verified folder"),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(changed.completion(), OperationCompletion::Completed);
        let actual = changed.observed.ok_or("expected native named readback")?;
        assert_eq!(actual.label, "Verified folder");
        assert_eq!(actual.extra, created.extra);
        assert_eq!(actual.path, created.path);
        let pause = client
            .folders()
            .set_paused_and_verify(
                &folder,
                true,
                Some(FolderState::Paused),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(3)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(pause.outcome, FolderConfigurationOutcome::CurrentMatches);
        assert_eq!(pause.completion(), OperationCompletion::PartiallyCompleted);
        assert!(pause.observed.as_ref().is_some_and(|folder| folder.paused));
        let runtime = pause
            .runtime
            .ok_or("expected separate activity observation")?;
        assert!(!runtime.expected_state_observed);
        assert!(matches!(runtime.source, Some(Error::Timeout { .. })));
        assert_eq!(
            runtime.last_snapshot.and_then(|last| last.state),
            Some(FolderState::Unknown(String::new()))
        );
        let same = client
            .folders()
            .set_paused_and_verify(
                &folder,
                true,
                None,
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(15)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(same.outcome, FolderConfigurationOutcome::AlreadyMatched);
        assert!(!same.write.dispatched);
        let added = sample_root.join("while-paused.bin");
        fs::write(&added, b"new owned workflow bytes")?;
        let resume = client
            .folders()
            .set_paused_and_verify(
                &folder,
                false,
                Some(FolderState::Idle),
                OperationOptions::new(
                    verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap(),
                ),
            )
            .await?;
        assert_eq!(resume.completion(), OperationCompletion::Completed);
        assert!(resume
            .observed
            .as_ref()
            .is_some_and(|folder| !folder.paused));
        assert!(resume
            .runtime
            .is_some_and(|status| status.expected_state_observed));
        tokio::time::timeout(Duration::from_secs(15), async {
            while client.folders().status(&folder).await?.local_files != Some(2) {
                tokio::time::sleep(Duration::from_millis(75)).await;
            }
            Ok::<(), Error>(())
        })
        .await??;
        assert_eq!(fs::read(original_file)?, b"owned workflow content");
        assert_eq!(fs::read(added)?, b"new owned workflow bytes");
        println!(
            "folder workflow native {}",
            serde_json::json!({
                "updated_label_and_preserved_unselected_fields":true,
                "pause_configuration_matched":true,"native_paused_activity_empty":true,
                "paused_configuration_already_matched_zero_writes":true,
                "resume_observed_idle_and_two_files_independently":true,"synthetic_bytes_match":true
            })
        );
        Ok(())
    }
    .await;
    let stopped = instance.shutdown().await?;
    assert!(stopped.success());
    result
}

#[tokio::test]
async fn folder_unregistration_workflow_preserves_native_files_and_unrelated_registration(
) -> TestResult {
    use sha2::{Digest, Sha256};
    use std::{fs, time::Duration};
    use verysync_sidecar::{
        folders::CreateFolderOptions, folders::FolderUnregistrationOutcome, FolderId,
        OperationOptions, TargetPath,
    };
    let mut fixture = EngineFixture::start().await?;
    let result: TestResult = async {
        let client = Client::connect(
            ConnectOptions::new(endpoint(&fixture)?, ApiKey::new(fixture.api_key())?)
                .expected_device_id(DeviceId::parse(fixture.device_id())?),
        ).await?;
        let mut samples = Vec::new();
        for label in ["this-folder", "beside-it"] {
            let path = fixture.state_dir().join(label);
            fs::create_dir_all(&path)?;
            let sample = path.join("leave-in-place.txt");
            fs::write(&sample, format!("Synthetic content for {label}"))?;
            let original_hash = Sha256::digest(fs::read(&sample)?);
            let id = FolderId::parse(label)?;
            client.folders().create(&CreateFolderOptions::new(id.clone(), TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(path).unwrap())).paused(true)).await?;
            samples.push((id, sample, original_hash));
        }
        let opts = || OperationOptions::new(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap());
        let result = client.folders().unregister_and_verify(&samples[0].0, opts()).await?;
        assert_eq!(result.outcome, FolderUnregistrationOutcome::Absent);
        assert!(result.write.dispatched && result.write.response_complete);
        assert_eq!(result.previous.as_ref().map(|c| &c.id), Some(&samples[0].0));
        assert!(result.current.is_none());
        let second = client.folders().unregister_and_verify(&samples[0].0, opts()).await?;
        assert_eq!(second.outcome, FolderUnregistrationOutcome::AlreadyAbsent);
        assert!(!second.write.dispatched);
        let retained = client.folders().list().await?;
        assert!(!retained.iter().any(|c| c.id == samples[0].0));
        assert!(retained.iter().any(|c| c.id == samples[1].0));
        for (_, sample, hash) in samples {
            assert_eq!(Sha256::digest(fs::read(sample)?), hash);
        }
        println!("Native folder unregistration: configured ID absent; one DELETE; repeated goal zero writes; two independently checked file digests unchanged; unrelated registration retained");
        Ok(())
    }.await;
    assert!(fixture.shutdown().await?.success());
    result
}

#[tokio::test]
async fn folder_remove_keep_files_preserves_samples_and_unrelated_configuration() -> TestResult {
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        time::{Duration, Instant},
    };
    use verysync_sidecar::{
        folders::CreateFolderOptions, folders::FolderState, FolderId, TargetPath,
    };
    let mut instance = EngineFixture::start().await?;
    let client = Client::connect(
        ConnectOptions::new(endpoint(&instance)?, ApiKey::new(instance.api_key())?)
            .expected_device_id(DeviceId::parse(instance.device_id())?),
    )
    .await?;
    let verified:TestResult<serde_json::Value>=async {
        let path=instance.state_dir().join("unregister retained 中文");
        let nested=path.join("nested");fs::create_dir_all(&nested)?;
        let file=nested.join("retained.txt");fs::write(&file,b"retain this synthetic file after unregister\n")?;
        let hash=Sha256::digest(fs::read(&file)?);
        let other_path=instance.state_dir().join("unrelated retained folder");fs::create_dir(&other_path)?;
        let other_file=other_path.join("untouched.txt");fs::write(&other_file,b"unrelated synthetic file\n")?;
        let other_hash=Sha256::digest(fs::read(&other_file)?);
        let id=FolderId::parse("sidecar-remove 中文?#%")?;
        client.folders().create(&CreateFolderOptions::new(id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(path.clone()).unwrap())).label("Unregister target").paused(false)).await?;
        let other_id=FolderId::parse("sidecar-keep-configured")?;
        let other=client.folders().create(&CreateFolderOptions::new(other_id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(other_path.clone()).unwrap())).label("Keep configured").paused(true)).await?;
        let deadline=Instant::now()+Duration::from_secs(30);
        loop {
            if client.folders().status(&id).await.is_ok_and(|s|s.local_files==Some(1) && s.state==Some(FolderState::Idle)){break;}
            if Instant::now()>=deadline{return Err("active removal target did not index its sample".into());}
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let before=instance.read_json("/rest/config").await?;
        let missing_before=client.folders().remove_keep_files(&FolderId::parse("sidecar-no-such-removal")?).await;
        let target_survived_wrong_id=client.folders().get(&id).await?.id==id;
        let removed=client.folders().remove_keep_files(&id).await?;
        let absent=matches!(client.folders().get(&id).await,Err(Error::FolderNotFound { .. }));
        let missing_after=client.folders().remove_keep_files(&id).await;
        let other_after=client.folders().get(&other_id).await?;
        let after=instance.read_json("/rest/config").await?;
        Ok(serde_json::json!({
            "absence_readback":removed.configuration_absent && absent,
            "previous_target_correct":removed.previous_configuration.id==id && removed.previous_configuration.path.to_protocol()?==TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(path.clone()).unwrap()).to_protocol()?,
            "target_directory_retained":path.is_dir() && nested.is_dir(),
            "sample_sha_unchanged":Sha256::digest(fs::read(file)?)==hash,
            "unrelated_sample_sha_unchanged":Sha256::digest(fs::read(other_file)?)==other_hash,
            "unrelated_configuration_retained":other_after.id==other.id && other_after.label==other.label && other_after.path.to_protocol()?==other.path.to_protocol()? && other_after.paused==other.paused && other_after.extra==other.extra,
            "wrong_id_rejected_before_mutation":matches!(missing_before,Err(Error::FolderNotFound { .. })) && target_survived_wrong_id,
            "already_removed_rejected":matches!(missing_after,Err(Error::FolderNotFound { .. })),
            "devices_and_options_unchanged":before["devices"]==after["devices"] && before["options"]==after["options"]
        }))
    }.await;
    let stopped = instance.shutdown().await;
    let report = verified?;
    println!("public folder remove evidence: {report}");
    assert!(stopped?.success());
    for (name, value) in report
        .as_object()
        .ok_or("missing removal evidence object")?
    {
        assert_eq!(value, &serde_json::json!(true), "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn error_timeout_native_denial_http_diagnostics_and_connection_reuse() -> TestResult {
    use verysync_sidecar::FolderId;
    let mut instance = EngineFixture::start().await?;
    let verified: TestResult<serde_json::Value> = async {
        let denied = Client::connect(ConnectOptions::new(endpoint(&instance)?,ApiKey::new("dedicated-incorrect-test-key")?)).await;
        let denial_safe = denied.as_ref().is_err_and(|error|!format!("{error:?} {error}").contains(instance.api_key()));
        let access_denied = matches!(denied,Err(Error::AccessDenied { response, .. }) if response.status()==403);
        let client = Client::connect(ConnectOptions::new(endpoint(&instance)?,ApiKey::new(instance.api_key())?)
            .expected_device_id(DeviceId::parse(instance.device_id())?)).await?;
        let missing = client.folders().status(&FolderId::parse("sidecar-error-missing-folder")?).await;
        let (http_error, bounded_diagnostic) = match missing {
            Err(Error::Http { response, .. }) => (response.status()>=400,!response.body_bytes().is_empty() && response.body_bytes().len()<=1024*1024),
            _ => (false,false),
        };
        let after = client.system_status().await?;
        Ok(serde_json::json!({"native_wrong_key_access_denied":access_denied,"denial_debug_safe":denial_safe,"native_missing_folder_http_error":http_error,"bounded_http_diagnostic":bounded_diagnostic,"same_client_read_after_http_failure":after.device_id.as_str()==instance.device_id()}))
    }.await;
    let stopped = instance.shutdown().await;
    let report = verified?;
    println!("public native error evidence: {report}");
    assert!(stopped?.success());
    for (name, value) in report.as_object().ok_or("missing error evidence")? {
        assert_eq!(value, &serde_json::json!(true), "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn error_timeout_and_cancellation_preserve_actual_applied_mutation() -> TestResult {
    use response_proxy::{ResponseFault, ResponseProxy};
    use std::time::Duration;
    use verysync_sidecar::{folders::CreateFolderOptions, FolderId, TargetPath};
    let mut instance = EngineFixture::start().await?;
    let verified:TestResult<serde_json::Value>=async {
        let mut reports=Vec::new();
        for (name,fault) in [("lost-response",ResponseFault::DropAfterApply),("deadline",ResponseFault::HoldAfterApply),("cancelled",ResponseFault::HoldAfterApply)] {
            let proxy=ResponseProxy::start(&instance,fault).await?;
            let timeout=if name=="deadline" {Duration::from_secs(1)} else {Duration::from_secs(10)};
            let client=Client::connect(ConnectOptions::new(proxy.endpoint(),ApiKey::new(instance.api_key())?)
                .expected_device_id(DeviceId::parse(instance.device_id())?).request_timeout(verysync_sidecar::NonZeroTimeout::new(timeout).unwrap())).await?;
            let id=FolderId::parse(&format!("sidecar-error-{name}"))?;
            let options=CreateFolderOptions::new(id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(instance.state_dir().join(name)).unwrap())).paused(true);
            let mut pending=Box::pin(client.folders().create(&options));
            let failure_correct=if name=="cancelled" {
                tokio::select! {
                    applied=tokio::time::timeout(Duration::from_secs(5),proxy.mutation_applied())=>{applied?;},
                    _=&mut pending=>return Err("modifying future completed before cancellation fault was injected".into()),
                }
                drop(pending);
                true
            } else {
                let error=tokio::time::timeout(Duration::from_secs(5),pending).await?.err().ok_or("faulted mutation unexpectedly returned success")?;
                tokio::time::timeout(Duration::from_secs(5),proxy.mutation_applied()).await?;
                let safe=!format!("{error:?} {error}").contains(instance.api_key());
                safe && if name=="deadline" {
                    matches!(error,Error::MutationOutcomeUnknown { source,.. } if matches!(*source,Error::Timeout { .. }))
                } else {matches!(error,Error::MutationOutcomeUnknown { .. })}
            };
            proxy.release_response();
            let observed=client.folders().get(&id).await?;
            let repeated=client.folders().create(&options).await;
            let identity=client.system_status().await?.device_id.as_str()==instance.device_id();
            let posts=proxy.post_count();
            proxy.finish().await?;
            reports.push(serde_json::json!({"case":name,"failure_or_cancellation_correct":failure_correct,"actual_mutation_read_back":observed.id==id && observed.paused,"no_automatic_write_retry":posts==1,"repeated_create_rejected_without_write":matches!(repeated,Err(Error::FolderAlreadyExists { .. })) && posts==1,"same_client_remains_usable":identity,"proxy_joined":true}));
        }
        Ok(serde_json::Value::Array(reports))
    }.await;
    let stopped = instance.shutdown().await;
    let report = verified?;
    println!("public mutation uncertainty evidence: {report}");
    assert!(stopped?.success());
    for case in report.as_array().ok_or("missing uncertainty cases")? {
        for (name, value) in case.as_object().ok_or("missing uncertainty result")? {
            if name != "case" {
                assert_eq!(value, &serde_json::json!(true), "{} {name}", case["case"]);
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn raw_request_uses_owned_management_connection_and_preserves_actual_results() -> TestResult {
    use verysync_sidecar::{
        folders::CreateFolderOptions, raw::RawMethod, raw::RawRequest, raw::RequestEffect,
        FolderId, TargetPath,
    };
    let mut instance = EngineFixture::start().await?;
    let client = Client::connect(
        ConnectOptions::new(endpoint(&instance)?, ApiKey::new(instance.api_key())?)
            .expected_device_id(DeviceId::parse(instance.device_id())?),
    )
    .await?;
    let verified:TestResult<serde_json::Value>=async {
        let version=client.raw_request(RawRequest::new(RawMethod::Get,["rest","system","version"],RequestEffect::ReadOnly)?).await?;
        let decoded:serde_json::Value=serde_json::from_slice(version.body_bytes())?;
        let id=FolderId::parse("sidecar-raw 中文?#%")?;
        client.folders().create(&CreateFolderOptions::new(id.clone(),TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(instance.state_dir().join("raw request synthetic folder")).unwrap())).label("Before raw").paused(true)).await?;
        let updated=client.raw_request(RawRequest::new(RawMethod::Patch,["rest","config","folders",id.as_str()],RequestEffect::MayModify)?
            .json_body(&serde_json::json!({"label":"Updated through raw"}))?).await?;
        let after=client.folders().get(&id).await?;
        let missing=client.raw_request(RawRequest::new(RawMethod::Get,["rest","sidecar-no-such-route"],RequestEffect::ReadOnly)?).await?;
        let status=client.system_status().await?;
        Ok(serde_json::json!({"raw_version_status":version.status()==200,"raw_version_body":decoded["version"]==verysync_sidecar::BASELINE_ENGINE_VERSION,"raw_headers_retained":version.headers().any(|(name,_)|name=="content-type"),"explicit_raw_mutation_ack":(200..300).contains(&updated.status()),"actual_label_read_back":after.label=="Updated through raw" && after.paused,"unknown_route_status_retained":missing.status()==404,"unknown_route_body_retained":!missing.body_bytes().is_empty(),"same_selected_identity":status.device_id.as_str()==instance.device_id(),"debug_omits_key":!format!("{version:?} {updated:?} {missing:?}").contains(instance.api_key())}))
    }.await;
    let stopped = instance.shutdown().await;
    let report = verified?;
    println!("public raw request evidence: {report}");
    assert!(stopped?.success());
    for (name, value) in report.as_object().ok_or("missing raw evidence")? {
        assert_eq!(value, &serde_json::json!(true), "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn capabilities_report_matches_native_coordinates_without_inventing_authorization(
) -> TestResult {
    use verysync_sidecar::{
        capabilities::Capability, capabilities::ImplementationStatus,
        capabilities::InstanceObservation, capabilities::TargetValidation,
        capabilities::VerificationStatus,
    };
    let mut instance = EngineFixture::start().await?;
    let verified:TestResult<serde_json::Value>=async {
        let client=Client::connect(ConnectOptions::new(endpoint(&instance)?,ApiKey::new(instance.api_key())?)
            .expected_device_id(DeviceId::parse(instance.device_id())?)).await?;
        let report=client.capabilities();
        assert_eq!(report.target.engine_arch, expected_core_architecture()?);
        let expected_validation = if cfg!(feature="tls") && matches!(
            (std::env::consts::OS, std::env::consts::ARCH),
            ("macos" | "linux" | "windows", "x86_64" | "aarch64")
        ) {
            TargetValidation::MatchesRecordedCoordinates
        } else {
            TargetValidation::OutsideNativeEvidence
        };
        let runtime=report.library.iter().find(|entry|entry.capability==Capability::ManagedRuntime).ok_or("runtime scope missing")?;
        let raw=report.library.iter().find(|entry|entry.capability==Capability::RawManagement).ok_or("raw scope missing")?;
        Ok(serde_json::json!({"baseline_snapshot_correct":report.target.engine_version==verysync_sidecar::BASELINE_ENGINE_VERSION,"target_evidence_classification_correct":report.target_validation==expected_validation,"authenticated_at_handshake_only":report.instance.authentication==InstanceObservation::ObservedAtHandshake,"unprobed_license_unknown":report.instance.commercial_license==InstanceObservation::Unknown,"unprobed_permissions_unknown":report.instance.operation_authorization==InstanceObservation::Unknown,"runtime_start_typed_evidence_pending":runtime.implementation==ImplementationStatus::Typed && runtime.verification==VerificationStatus::Pending,"raw_is_transport_only":raw.implementation==ImplementationStatus::RawTransport,"raw_evidence_explicit":matches!(raw.verification,VerificationStatus::NativeEvidence {engine_version,..} if engine_version==verysync_sidecar::BASELINE_ENGINE_VERSION),"debug_key_safe":!format!("{report:?}").contains(instance.api_key())}))
    }.await;
    let stopped = instance.shutdown().await;
    let report = verified?;
    println!("public capability evidence: {report}");
    assert!(stopped?.success());
    for (name, value) in report.as_object().ok_or("missing capability evidence")? {
        assert_eq!(value, &serde_json::json!(true), "{name}");
    }
    Ok(())
}

#[path = "common/isolated_case_child.rs"]
mod isolated_case_child;
#[allow(clippy::duplicate_mod)] // engine_fixture keeps its readback module private to its own tests.
#[path = "common/private_fixture_directory.rs"]
mod private_fixture_directory;

mod isolated_fixture_contracts {
    use super::{isolated_case_child, private_fixture_directory as privacy};
    use std::{fs, net::TcpListener, process::Command, time::Duration};

    const MODE: &str = "VS_TREE_CASE";
    const MARKER: &str = "VS_TREE_LISTENER";
    const READINESS: Duration = Duration::from_secs(15);
    const SLOW_LEAF: &str = "VS_TREE_SLOW_LEAF";

    fn command() -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            "isolated_fixture_contracts::abrupt_closed_streams",
            "--nocapture",
        ]);
        command
    }

    fn wait_ready(marker: &std::path::Path) {
        let start = std::time::Instant::now();
        while !marker.is_file() {
            assert!(start.elapsed() < READINESS, "listener did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn abrupt_closed_streams() {
        let Some(mode) = std::env::var_os(MODE) else {
            exercise("closed");
            return;
        };
        if mode == "alone" {
            return;
        }
        let marker = std::path::PathBuf::from(std::env::var_os(MARKER).unwrap());
        if mode == "leaf" {
            if std::env::var_os(SLOW_LEAF).is_some() {
                std::thread::sleep(Duration::from_millis(6800));
            }
            let listener = crate::test_net::bind_loopback_excluding_default().unwrap();
            let ready = marker.with_extension("tmp");
            fs::write(
                &ready,
                format!("{} {}", std::process::id(), listener.local_addr().unwrap()),
            )
            .unwrap();
            fs::rename(ready, marker).unwrap();
            std::thread::sleep(Duration::from_secs(12));
            return;
        }
        let mut leaf = command();
        leaf.env(MODE, "leaf");
        if mode == "closed" || mode == "normal" {
            #[cfg(windows)]
            {
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};

                // Redirecting the leaf to NUL still lets it inherit unrelated
                // pipe handles. Only the closed-stream leader clears these flags.
                for stream in [
                    std::io::stdout().as_raw_handle(),
                    std::io::stderr().as_raw_handle(),
                ] {
                    // SAFETY: The synthetic leader owns both live standard
                    // handles. Only their inheritance bit changes before spawn.
                    #[allow(unsafe_code)]
                    let changed = unsafe { SetHandleInformation(stream, HANDLE_FLAG_INHERIT, 0) };
                    assert_ne!(changed, 0, "{}", std::io::Error::last_os_error());
                }
            }
            leaf.stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
        }
        // The adverse cases intentionally exit before wait. The outer owner
        // must reclaim this exact listener without the leader's assistance.
        #[allow(clippy::zombie_processes)]
        let mut child = leaf.spawn().unwrap();
        wait_ready(&marker);
        if mode == "watchdog" || mode == "unwind" {
            child.wait().unwrap();
        } else if mode == "closed" || mode == "inherited" {
            std::process::exit(7);
        }
    }

    #[cfg(unix)]
    fn assert_absent(pid: u32) {
        let output = Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "stat="])
            .output()
            .unwrap();
        assert!(
            output.status.code() == Some(1) && output.stdout.is_empty(),
            "descendant {pid} still present"
        );
    }

    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn assert_absent(pid: u32) {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0},
            System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
        };
        // SAFETY: query only the recorded synthetic PID with wait-only access.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(ERROR_INVALID_PARAMETER as i32)
            );
        } else {
            // SAFETY: the live handle is used once and then closed exactly once.
            let result = unsafe {
                let state = WaitForSingleObject(handle, 0);
                CloseHandle(handle);
                state
            };
            assert_eq!(result, WAIT_OBJECT_0);
        }
    }

    fn exercise(mode: &str) {
        let owned = tempfile::tempdir().unwrap();
        let marker = owned.path().join("listener");
        let mut leader = command();
        leader.env(MARKER, &marker).env(MODE, mode);
        let timeout = if mode == "watchdog" {
            Duration::from_secs(3)
        } else {
            Duration::from_secs(8)
        };
        if mode == "leak" {
            leader.env(SLOW_LEAF, "1");
        }
        let result =
            isolated_case_child::run_after_ready(&mut leader, Some((&marker, READINESS)), timeout);
        let record = fs::read_to_string(&marker).unwrap();
        let (pid, address) = record.split_once(' ').unwrap();
        assert_absent(pid.parse().unwrap());
        let _rebound = TcpListener::bind(address).unwrap();
        if mode == "normal" {
            result.unwrap();
            return;
        }
        let error = result.unwrap_err().to_string();
        if mode == "watchdog" {
            assert_eq!(error, "case child watchdog timed out");
        } else {
            assert!(!error.contains("watchdog"), "{error}");
            if mode == "leak" {
                assert!(error.contains("pipe"), "{error}");
            } else {
                assert!(error.contains("exited") && error.contains('7'), "{error}");
            }
        }
    }

    #[test]
    fn normal_exit_without_descendants() {
        isolated_case_child::run(command().env(MODE, "alone"), Duration::from_secs(5)).unwrap();
        let owned = tempfile::tempdir().unwrap();
        let missing = isolated_case_child::run_after_ready(
            command().env(MODE, "alone"),
            Some((&owned.path().join("missing"), READINESS)),
            Duration::from_secs(3),
        )
        .unwrap_err();
        assert!(missing.to_string().contains("readiness missing"));
    }

    #[test]
    fn abrupt_inherited_pipe() {
        exercise("inherited");
    }
    #[test]
    fn normal_exit_reclaims_listener() {
        exercise("normal");
    }
    #[test]
    fn success_with_inherited_pipe_is_failure() {
        exercise("leak");
    }
    #[test]
    fn watchdog_reaps_descendants() {
        exercise("watchdog");
    }

    #[test]
    fn unwind_stops_live_listener() {
        let owned = tempfile::tempdir().unwrap();
        let marker = owned.path().join("listener");
        let result = std::panic::catch_unwind(|| {
            let _owner = isolated_case_child::Owner::spawn(
                command().env(MODE, "unwind").env(MARKER, &marker),
            )
            .unwrap();
            wait_ready(&marker);
            panic!("synthetic owner unwind");
        });
        assert_eq!(
            result.unwrap_err().downcast_ref::<&str>(),
            Some(&"synthetic owner unwind")
        );
        let record = fs::read_to_string(&marker).unwrap();
        let (pid, address) = record.split_once(' ').unwrap();
        assert_absent(pid.parse().unwrap());
        let _rebound = TcpListener::bind(address).unwrap();
    }

    #[test]
    fn cleanup_failure_is_visible() {
        for reason in [None, Some("watchdog timed out")] {
            let error = isolated_case_child::checked_cleanup(
                Err(std::io::Error::other("synthetic termination failure")),
                reason,
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains(reason.unwrap_or("case exit")));
            assert!(error.contains("tree cleanup failed: synthetic termination failure"));
        }
    }

    #[test]
    fn refuse_swaps_links_and_unowned_directories() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("owned-case");
        fs::create_dir(&root).unwrap();
        privacy::protect_directory(&root).unwrap();
        fs::write(root.join("keep"), b"sentinel").unwrap();
        assert!(privacy::protect_directory(&root).is_err());
        let link = parent.path().join("owned-link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&root, &link).unwrap();
        #[cfg(windows)]
        assert!(Command::new(privacy::windows_tool("cmd.exe").unwrap())
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(&root)
            .status()
            .unwrap()
            .success());
        assert!(privacy::protect_directory(&link).is_err());
        assert!(privacy::verify_private_directory(&link).is_err());
        assert!(privacy::remove_owned_private_directory(&link, parent.path(), "owned-").is_err());
        assert!(privacy::remove_owned_private_directory(&root, parent.path(), "other-").is_err());
        assert!(privacy::remove_owned_private_directory(&root, &root, "owned-").is_err());
        assert_eq!(fs::read(root.join("keep")).unwrap(), b"sentinel");
    }
    #[test]
    fn reject_extra_readers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        privacy::protect_directory(root).unwrap();
        let key = root.join("key");
        fs::write(&key, b"test").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(windows)]
        for path in [root, key.as_path()] {
            assert!(Command::new(privacy::windows_tool("icacls.exe").unwrap())
                .arg(path)
                .args(["/grant", "*S-1-1-0:R"])
                .status()
                .unwrap()
                .success());
        }
        assert!(privacy::verify_private_directory(root).is_err());
        assert!(privacy::verify_private_file(&key).is_err());
    }
}

#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
