//! Actual core-side logs and diagnostic metadata through public Rust APIs.
#[path = "common/managed_fixture.rs"]
mod managed_fixture;
#[path = "common/net.rs"]
pub mod test_net;
use managed_fixture::{options, TestResult};
use std::{collections::BTreeMap, time::Duration};
use verysync_sidecar::{admin::CoreLogLevel, ManagedInstance};

fn native_cli_output_shape(bytes: &[u8]) -> serde_json::Value {
    let text = String::from_utf8_lossy(bytes);
    let labels = [
        "Configuration file:",
        "Device private key & certificate files:",
        "GUI / API HTTPS private key & certificate files:",
        "Database location:",
        "Log file:",
        "GUI override directory:",
        "Default sync folder directory:",
    ];
    let known_words = [
        "configuration",
        "file",
        "device",
        "private",
        "key",
        "certificate",
        "files",
        "gui",
        "api",
        "https",
        "database",
        "location",
        "log",
        "override",
        "directory",
        "default",
        "sync",
        "folder",
        "error",
        "failed",
        "cannot",
        "not",
        "supported",
        "support",
        "windows",
        "platform",
        "shell",
        "completions",
        "completion",
        "install",
        "uninstall",
        "unknown",
        "command",
        "powershell",
        "bash",
        "zsh",
        "fish",
        "on",
    ];
    let lines = text.lines().take(64).map(|line| {
        let trimmed = line.trim();
        serde_json::json!({
            "bytes":line.len(),
            "leading_ascii_whitespace":line.bytes().take_while(u8::is_ascii_whitespace).take(4).collect::<Vec<_>>(),
            "heading":labels.iter().position(|label| *label == trimmed),
            "absolute_path_shape":std::path::Path::new(trimmed).is_absolute(),
            "known_words":line.split_whitespace().take(32).filter_map(|word| {
                let word=word.trim_matches(|c:char| !c.is_ascii_alphabetic());
                known_words.iter().find(|known| known.eq_ignore_ascii_case(word)).copied()
            }).collect::<Vec<_>>(),
            "carriage_returns":line.bytes().filter(|b| *b == b'\r').count(),
        })
    }).collect::<Vec<_>>();
    serde_json::json!({"bytes":bytes.len(),"utf8":std::str::from_utf8(bytes).is_ok(),"nul":bytes.contains(&0),"utf8_bom":bytes.starts_with(&[239,187,191]),"line_limit":64,"lines":lines,"raw_values_logged":false})
}

#[tokio::test]
async fn public_stopped_database_commands_capture_counts_metadata_and_reset_effects() -> TestResult
{
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        folders::JoinFolderOptions, managed::DatabaseCommand, managed::DatabaseCommandOutcome,
        FolderId, TargetPath,
    };
    let root = tempfile::Builder::new().prefix("vdb-").tempdir()?.keep();
    let path = root.join("data");
    std::fs::create_dir(&path)?;
    let bytes = b"native database diagnostic sample";
    let flag_bytes = b"literal filename resembling a flag";
    std::fs::write(path.join("sample.txt"), bytes)?;
    std::fs::write(path.join("--home"), flag_bytes)?;
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let id = core.client().instance().device_id.clone();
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
            TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&path).unwrap()),
        ))
        .await?
        .configuration;
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let status = core.client().folders().status(&folder.id).await?;
            if status.local_files == Some(2)
                && status.state == Some(verysync_sidecar::folders::FolderState::Idle)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        Ok::<_, verysync_sidecar::Error>(())
    })
    .await??;
    assert!(matches!(
        core.run_database_command(
            DatabaseCommand::Statistics,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap()
        )
        .await,
        Err(verysync_sidecar::Error::ManagedFailure { .. })
    ));
    assert_eq!(core.client().system_status().await?.device_id, id);
    core.client().folders().set_paused(&folder.id, true).await?;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert!(matches!(
        verysync_sidecar::NonZeroTimeout::new(Duration::ZERO),
        Err(verysync_sidecar::Error::InvalidInput { .. })
    ));
    assert!(core
        .run_database_command(
            DatabaseCommand::Statistics,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_nanos(1)).unwrap()
        )
        .await
        .is_err());
    #[cfg(unix)]
    {
        let sentinel = root.join("outside-state.txt");
        std::fs::write(&sentinel, b"outside state must remain untouched")?;
        let alias = core.state_directory().join("unexpected-alias");
        std::os::unix::fs::symlink(&sentinel, &alias)?;
        assert!(matches!(
            core.run_database_command(
                DatabaseCommand::ResetAll,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap()
            )
            .await,
            Err(verysync_sidecar::Error::UnmanagedState { .. })
        ));
        assert_eq!(
            std::fs::read(&sentinel)?,
            b"outside state must remain untouched"
        );
        std::fs::remove_file(alias)?;
        eprintln!("public Unix database state boundary evidence: {{\"actual_state_alias_refused_without_touching_outside_file\":true}}");
    }
    let stats = core
        .run_database_command(
            DatabaseCommand::Statistics,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    assert_eq!(stats.outcome, DatabaseCommandOutcome::Success);
    assert!(stats.tree_stopped && !stats.diagnostic.body_bytes().is_empty());
    let counts = core
        .run_database_command(
            DatabaseCommand::Counts(folder.id.clone()),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    if counts.outcome != DatabaseCommandOutcome::Success {
        eprintln!(
            "native counts envelope diagnostic: {}",
            cli_shape(counts.diagnostic.body_bytes())
        );
    }
    if let Some(prefix) = &counts.native_preamble {
        eprintln!(
            "retained native counts preamble diagnostic: {}",
            cli_shape(prefix.body_bytes())
        );
    }
    assert_eq!(counts.outcome, DatabaseCommandOutcome::Success);
    let rows = counts.counts.as_ref().ok_or("typed native counts absent")?;
    assert!(rows
        .iter()
        .any(|row| row.count == 2 && row.size == (bytes.len() + flag_bytes.len()) as u64));
    let file = core
        .run_database_command(
            DatabaseCommand::File {
                folder: folder.id.clone(),
                path: TargetPath::remote(verysync_sidecar::PathStyle::Unix, "--home")?,
            },
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    assert_eq!(file.outcome, DatabaseCommandOutcome::Success);
    assert!(std::str::from_utf8(file.diagnostic.body_bytes())?.contains("--home"));
    let injected = core
        .run_database_command(
            DatabaseCommand::Counts(FolderId::parse("--home")?),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    assert!(injected.outcome != DatabaseCommandOutcome::Success && injected.code != Some(0));
    assert!(!format!("{file:?}").contains(path.to_str().ok_or("test path UTF-8")?));
    let reset = core
        .run_database_command(
            DatabaseCommand::ResetAll,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    assert_eq!(reset.outcome, DatabaseCommandOutcome::Success);
    assert!(reset.tree_stopped && reset.code == Some(0));
    let empty = core
        .run_database_command(
            DatabaseCommand::Counts(folder.id.clone()),
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    if empty.outcome != DatabaseCommandOutcome::FolderNotIndexed {
        eprintln!(
            "native missing-index envelope diagnostic: {}",
            cli_shape(empty.diagnostic.body_bytes())
        );
    }
    assert_eq!(empty.outcome, DatabaseCommandOutcome::FolderNotIndexed);
    assert!(empty.counts.is_none());
    assert_eq!(std::fs::read(path.join("sample.txt"))?, bytes);
    assert_eq!(std::fs::read(path.join("--home"))?, flag_bytes);
    assert_eq!(
        Sha256::digest(std::fs::read(path.join("sample.txt"))?),
        Sha256::digest(bytes)
    );
    crate::lifecycle::restart(&mut core).await?;
    assert_eq!(core.client().instance().device_id, id);
    assert!(core.client().folders().get(&folder.id).await?.paused);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    eprintln!(
        "public stopped database command evidence: {}",
        serde_json::json!({"actual_active_owner_refused_without_stopping":true,"actual_pinned_statistics_command":true,"actual_typed_nonempty_native_counts":true,"actual_indexed_flag_like_filename_metadata":true,"actual_folder_flag_not_interpreted_as_option":true,"actual_bounded_private_output":true,"actual_explicit_offline_database_reset":true,"actual_index_absence_not_invented_zero":true,"actual_both_synthetic_files_preserved":true,"actual_original_sha_preserved":true,"actual_configuration_and_identity_retained":true,"actual_all_contained_cli_trees_stopped":true,"actual_normal_owned_final_exit":true,"actual_zero_and_expired_deadlines_refused":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

// Independent stopped-database verification, not an SDK CLI capability claim.
struct CountsOracle {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}
struct OracleChild(std::process::Child);
impl Drop for OracleChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
async fn counts_oracle(
    core: &ManagedInstance,
    folder: &verysync_sidecar::FolderId,
) -> TestResult<CountsOracle> {
    use std::io::Read;
    // This oracle accepts only IDs generated by the isolated native core.
    assert!(folder.as_str().bytes().all(|b| b.is_ascii_digit()));
    let mut child = OracleChild(
        std::process::Command::new(
            std::env::var_os("VERYSYNC_TEST_BINARY").ok_or("explicit fixed binary required")?,
        )
        .args(["debug", "database-counts", folder.as_str(), "--home"])
        .arg(core.state_directory())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?,
    );
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        if start.elapsed() > Duration::from_secs(5) {
            return Err("owned counts oracle exceeded its bound".into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    child
        .0
        .stdout
        .take()
        .ok_or("oracle stdout absent")?
        .take(65537)
        .read_to_end(&mut stdout)?;
    child
        .0
        .stderr
        .take()
        .ok_or("oracle stderr absent")?
        .take(65537)
        .read_to_end(&mut stderr)?;
    assert!(stdout.len() <= 65536 && stderr.len() <= 65536);
    Ok(CountsOracle {
        code: status.code(),
        stdout,
        stderr,
    })
}
fn assert_indexed(oracle: &CountsOracle, size: usize) -> TestResult {
    assert_eq!(oracle.code, Some(0));
    assert!(oracle.stderr.is_empty());
    let text = std::str::from_utf8(&oracle.stdout)?;
    assert!(text
        .lines()
        .any(|line| line.split_whitespace().collect::<Vec<_>>()
            == ["DEVICE", "TYPE", "FLAGS", "DELETED", "COUNT", "SIZE"]));
    assert!(text
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>())
        .any(|cells| cells.len() == 6
            && cells[4] == "1"
            && cells[5].parse::<usize>().ok() == Some(size)));
    Ok(())
}
fn assert_index_absent(oracle: &CountsOracle) -> TestResult {
    assert_eq!(oracle.code, Some(1));
    // Windows emits native stdout before the command response. Absence is the
    // exact exit-one stderr error, never an invented empty/zero count table.
    let stdout = std::str::from_utf8(&oracle.stdout)?;
    if !stdout.is_empty() {
        eprintln!(
            "native missing-index stdout diagnostic: {}",
            cli_shape(&oracle.stdout)
        );
    }
    assert!(!stdout
        .lines()
        .any(|line| line.split_whitespace().collect::<Vec<_>>()
            == ["DEVICE", "TYPE", "FLAGS", "DELETED", "COUNT", "SIZE"]));
    assert_eq!(
        std::str::from_utf8(&oracle.stderr)?.trim(),
        if cfg!(windows) {
            "verysync.exe: error: no such folder"
        } else {
            "verysync: error: no such folder"
        }
    );
    Ok(())
}
fn cli_shape(bytes: &[u8]) -> serde_json::Value {
    use sha2::{Digest, Sha256};
    let text = std::str::from_utf8(bytes);
    let lines = text.ok().map(|text| text.lines().take(16).map(|line| {
        let columns = line.split_whitespace().collect::<Vec<_>>();
        serde_json::json!({"bytes":line.len(),"columns":columns.len(),
            "header":columns==["DEVICE","TYPE","FLAGS","DELETED","COUNT","SIZE"],
            "numeric_count_row":columns.len()==6 && columns[4].parse::<u64>().is_ok() && columns[5].parse::<u64>().is_ok(),
            "known_missing_folder":matches!(line.trim(),"verysync: error: no such folder"|"verysync.exe: error: no such folder")})
    }).collect::<Vec<_>>());
    serde_json::json!({"bytes":bytes.len(),"utf8":text.is_ok(),"sha256":format!("{:x}",Sha256::digest(bytes)),"line_shapes":lines})
}
fn oracle_table(oracle: &CountsOracle) -> TestResult<&str> {
    let text = std::str::from_utf8(&oracle.stdout)?;
    let mut offset = 0;
    let mut starts = Vec::new();
    for line in text.split_inclusive('\n') {
        if line.split_whitespace().collect::<Vec<_>>()
            == ["DEVICE", "TYPE", "FLAGS", "DELETED", "COUNT", "SIZE"]
        {
            starts.push(offset);
        }
        offset += line.len();
    }
    if starts.len() != 1 {
        return Err("independent counts oracle did not have one exact table".into());
    }
    Ok(&text[starts[0]..])
}

#[tokio::test]
async fn public_scoped_and_all_index_resets_preserve_data_identity_and_configuration() -> TestResult
{
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        admin::IndexResetScope, folders::JoinFolderOptions, raw::RawMethod, raw::RawRequest,
        raw::RequestEffect, TargetPath,
    };
    let root = tempfile::Builder::new().prefix("vir-").tempdir()?.keep();
    let mut core = ManagedInstance::start(options(&root.join("c"))?).await?;
    let identity = core.client().instance().device_id.clone();
    let key_hash = Sha256::digest(std::fs::read(core.state_directory().join("key.pem"))?);
    let cert_hash = Sha256::digest(std::fs::read(core.state_directory().join("cert.pem"))?);
    let mut folders = Vec::new();
    let mut samples = Vec::new();
    for name in ["a", "b"] {
        let path = root.join(name);
        std::fs::create_dir(&path)?;
        let bytes = format!("independent synthetic index sample {name}").into_bytes();
        std::fs::write(path.join("sample.txt"), &bytes)?;
        samples.push(bytes);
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
                TargetPath::local(verysync_sidecar::LocalAbsolutePath::parse(&path).unwrap()),
            ))
            .await?
            .configuration;
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let status = core.client().folders().status(&folder.id).await?;
                if status.local_files == Some(1)
                    && status.state == Some(verysync_sidecar::folders::FolderState::Idle)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            Ok::<_, verysync_sidecar::Error>(())
        })
        .await??;
        folders.push(folder);
    }
    for folder in &folders {
        core.client().folders().set_paused(&folder.id, true).await?;
    }
    let config_request =
        RawRequest::new(RawMethod::Get, ["rest", "config"], RequestEffect::ReadOnly)?;
    let before: serde_json::Value = serde_json::from_slice(
        core.client()
            .raw_request(config_request.clone())
            .await?
            .body_bytes(),
    )?;
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let original_a = counts_oracle(&core, &folders[0].id).await?;
    let original_b = counts_oracle(&core, &folders[1].id).await?;
    assert_indexed(&original_a, samples[0].len())?;
    assert_indexed(&original_b, samples[1].len())?;
    crate::lifecycle::restart(&mut core).await?;
    let scope = IndexResetScope::Folder(folders[0].id.clone());
    let ack = core.client().admin().request_index_reset(&scope).await?;
    assert_eq!(ack.scope, scope);
    assert!(ack.restart_expected);
    assert_eq!(
        ack.native_message(),
        format!("resetting folder {}", folders[0].id.as_str())
    );
    assert!(!format!("{ack:?}").contains(folders[0].id.as_str()));
    let exit = tokio::time::timeout(Duration::from_secs(10), core.wait_for_exit()).await??;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(3));
    assert_index_absent(&counts_oracle(&core, &folders[0].id).await?)?;
    let retained = counts_oracle(&core, &folders[1].id).await?;
    assert_indexed(&retained, samples[1].len())?;
    assert_eq!(oracle_table(&retained)?, oracle_table(&original_b)?);
    crate::lifecycle::restart(&mut core).await?;
    let after: serde_json::Value = serde_json::from_slice(
        core.client()
            .raw_request(config_request.clone())
            .await?
            .body_bytes(),
    )?;
    assert!(
        before == after,
        "native configuration changed after the selected index reset"
    );
    let ack = core
        .client()
        .admin()
        .request_index_reset(&IndexResetScope::AllFolders)
        .await?;
    assert!(ack.restart_expected && ack.scope == IndexResetScope::AllFolders);
    assert_eq!(ack.native_message(), "resetting database");
    let exit = tokio::time::timeout(Duration::from_secs(10), core.wait_for_exit()).await??;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(3));
    for folder in &folders {
        assert_index_absent(&counts_oracle(&core, &folder.id).await?)?;
    }
    crate::lifecycle::restart(&mut core).await?;
    let after: serde_json::Value = serde_json::from_slice(
        core.client()
            .raw_request(config_request.clone())
            .await?
            .body_bytes(),
    )?;
    assert!(
        before == after,
        "native configuration changed after the all-folders index reset"
    );
    assert_eq!(core.client().instance().device_id, identity);
    assert_eq!(
        Sha256::digest(std::fs::read(core.state_directory().join("key.pem"))?),
        key_hash
    );
    assert_eq!(
        Sha256::digest(std::fs::read(core.state_directory().join("cert.pem"))?),
        cert_hash
    );
    for (name, bytes) in ["a", "b"].iter().zip(samples.iter()) {
        let actual = std::fs::read(root.join(name).join("sample.txt"))?;
        assert_eq!(&actual, bytes);
        assert_eq!(Sha256::digest(actual), Sha256::digest(bytes));
    }
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    eprintln!(
        "public index reset evidence: {}",
        serde_json::json!({"actual_two_initial_indexes":true,"actual_explicit_folder_ack":true,"actual_folder_reset_exit_three":true,"actual_selected_index_absent_offline":true,"actual_unselected_index_exactly_retained":true,"actual_configuration_unchanged_after_folder_reset":true,"actual_explicit_all_folders_ack":true,"actual_all_reset_exit_three":true,"actual_both_indexes_absent_offline":true,"actual_configuration_unchanged_after_all_reset":true,"actual_identity_certificate_and_key_retained":true,"actual_both_file_bytes_and_sha_retained":true,"actual_explicit_restarts_authenticate":true,"actual_normal_final_owned_tree_exit":true})
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

fn decode_profile(profile: &verysync_sidecar::admin::CoreProfile) -> TestResult<Vec<u8>> {
    use std::io::Read;
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(profile.body_bytes())
        .take(32 * 1024 * 1024 + 1)
        .read_to_end(&mut decoded)?;
    assert!(!decoded.is_empty() && decoded.len() <= 32 * 1024 * 1024);
    Ok(decoded)
}

// Inspect only the native top-level collection interval. See the official
// https://github.com/google/pprof/blob/main/proto/profile.proto (fields 9/10).
// This independent test decoder does not interpret or print private symbols.
fn profile_interval_ns(mut bytes: &[u8]) -> TestResult<(u64, u64)> {
    fn varint(bytes: &mut &[u8]) -> TestResult<u64> {
        let mut value = 0u64;
        for shift in (0..=63).step_by(7) {
            let (&byte, rest) = bytes.split_first().ok_or("truncated profile varint")?;
            *bytes = rest;
            if shift == 63 && byte > 1 {
                return Err("overflowing profile varint".into());
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err("unterminated profile varint".into())
    }
    let (mut start, mut duration, mut period) = (None, None, None);
    let mut sample_types = 0;
    while !bytes.is_empty() {
        let key = varint(&mut bytes)?;
        if key >> 3 == 0 {
            return Err("zero profile field".into());
        }
        let size = match key & 7 {
            0 => {
                let value = varint(&mut bytes)?;
                let slot = match key >> 3 {
                    9 => Some(&mut start),
                    10 => Some(&mut duration),
                    12 => Some(&mut period),
                    _ => None,
                };
                if let Some(slot) = slot {
                    if value == 0 || value > i64::MAX as u64 || slot.replace(value).is_some() {
                        return Err("invalid or repeated profile interval".into());
                    }
                }
                0
            }
            1 => 8,
            2 => usize::try_from(varint(&mut bytes)?)?,
            5 => 4,
            _ => return Err("unsupported profile wire type".into()),
        };
        if key == 10 {
            let mut value_type = bytes.get(..size).ok_or("truncated sample type")?;
            if varint(&mut value_type)? != 8
                || varint(&mut value_type)? == 0
                || varint(&mut value_type)? != 16
                || varint(&mut value_type)? == 0
                || !value_type.is_empty()
            {
                return Err("invalid CPU sample metadata".into());
            }
            sample_types += 1;
        }
        bytes = bytes.get(size..).ok_or("truncated profile field")?;
    }
    assert!(
        sample_types >= 2 && period.is_some(),
        "missing CPU sample metadata"
    );
    Ok((
        start.ok_or("native profile start absent")?,
        duration.ok_or("native profile duration absent")?,
    ))
}

#[tokio::test]
async fn public_profiles_metrics_and_clone_serialization_preserve_the_owned_core() -> TestResult {
    use verysync_sidecar::{
        admin::CoreProfileRequest, raw::RawMethod, raw::RawRequest, raw::RequestEffect,
    };
    let root = tempfile::Builder::new().prefix("vpr-").tempdir()?.keep();
    let options = options(&root.join("c"))?;
    let endpoint = options.management_endpoint().clone();
    let mut core = ManagedInstance::start(options).await?;
    let identity = core.client().instance().device_id.clone();
    let before = core.client().admin().core_metrics().await?;
    assert!(before.native_text().contains("# TYPE go_goroutines gauge"));
    let gc_count = |text: &str| -> TestResult<f64> {
        Ok(text
            .lines()
            .find_map(|line| line.strip_prefix("go_gc_duration_seconds_count "))
            .ok_or("native GC count absent")?
            .parse::<f64>()?)
    };
    let gc_before = gc_count(before.native_text())?;
    let heap = core
        .client()
        .admin()
        .collect_core_profile(CoreProfileRequest::Heap)
        .await?;
    assert_eq!(heap.request, CoreProfileRequest::Heap);
    let heap_decoded = decode_profile(&heap)?;
    let after = core.client().admin().core_metrics().await?;
    assert!(gc_count(after.native_text())? > gc_before);
    let start = std::time::Instant::now();
    let a = core.client().clone();
    let b = core.client().clone();
    let cpu = CoreProfileRequest::Cpu {
        duration_seconds: 1,
    };
    let (one, two) = tokio::join!(
        a.admin().collect_core_profile(cpu),
        b.admin().collect_core_profile(cpu)
    );
    let one = one?;
    let two = two?;
    assert_eq!(one.request, cpu);
    assert_eq!(two.request, cpu);
    let cpu_decoded = decode_profile(&one)?;
    let cpu_two_decoded = decode_profile(&two)?;
    let first = profile_interval_ns(&cpu_decoded)?;
    let second = profile_interval_ns(&cpu_two_decoded)?;
    eprintln!(
        "native CPU profile interval evidence: {}",
        serde_json::json!({"first_duration_ns":first.1,"second_duration_ns":second.1,
            "first_end_ns":first.0.checked_add(first.1),"second_start_ns":second.0,
            "controller_elapsed_ns":start.elapsed().as_nanos()})
    );
    // Verify complete requested one-second native intervals. Native pprof uses
    // a wall-clock Unix start and a monotonic elapsed duration; adding them is
    // not a reliable cross-request non-overlap assertion (Windows CI observed
    // an 11.2us overlap). The separate transport body-gate contract verifies
    // clone request ordering through full response completion without changing
    // native profile bytes or adding an arbitrary timestamp tolerance.
    // https://github.com/golang/go/blob/go1.24.2/src/runtime/pprof/proto.go
    // Go starts its profileWriter asynchronously. Its timestamp can lag
    // StartCPUProfile, especially with coarse Windows timers.
    assert!(first.1 >= 750_000_000 && second.1 >= 750_000_000);
    assert!(format!("{heap:?} {one:?} {before:?}").len() < 512);
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let gui = core
        .client()
        .raw_request(RawRequest::new(
            RawMethod::Get,
            ["rest", "config", "gui"],
            RequestEffect::ReadOnly,
        )?)
        .await?;
    let gui: serde_json::Value = serde_json::from_slice(gui.body_bytes())?;
    assert_eq!(gui["metricsWithoutAuth"], false);
    let builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3));
    #[cfg(unix)]
    let builder = if let Some(socket) = endpoint.socket_path() {
        builder.unix_socket(socket)
    } else {
        builder
    };
    let url = if let Some(base) = endpoint.http_url() {
        base.join("metrics")?
    } else {
        "http://localhost/metrics".parse()?
    };
    let unauthenticated = builder.build()?.get(url).send().await?;
    assert!(matches!(unauthenticated.status().as_u16(), 401 | 403));
    assert_eq!(core.client().system_status().await?.device_id, identity);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    eprintln!(
        "public core profile and metrics evidence: {}",
        serde_json::json!({
            "actual_nonempty_native_metrics":true,"actual_native_goroutine_descriptor":true,
            "actual_native_gc_count_increased":true,"actual_heap_profile_gzip_crc":true,
            "actual_two_cpu_profiles_gzip_crc":true,"actual_clone_profile_serialization":true,
            "actual_selected_request_kinds_preserved":true,"actual_authenticated_metrics":true,
            "actual_unauthenticated_metrics_denied":true,"actual_metrics_without_auth_remains_disabled":true,
            "actual_owned_identity_retained":true,"actual_normal_owned_tree_exit":true,
            "heap_decoded_bytes":heap_decoded.len(),"cpu_decoded_bytes":cpu_decoded.len()
        })
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn public_core_errors_logs_levels_and_owned_diagnostics() -> TestResult {
    let root = tempfile::Builder::new().prefix("vmt-").tempdir()?.keep();
    let state = root.join("c");
    let mut core = ManagedInstance::start(options(&state)?).await?;
    assert!(core.client().admin().core_errors().await?.is_empty());
    let before = core.client().admin().core_log(None).await?;
    let old_entries = before.messages.as_ref().ok_or("startup log absent")?;
    assert!(!old_entries.is_empty());
    let stamp = old_entries
        .last()
        .ok_or("last log entry absent")?
        .when
        .clone();
    let message = "verysync-sidecar synthetic error: 二 %";
    let native_message = format!("External error report (error=\"{message}\" log.pkg=api)");
    let recorded = core.client().admin().record_core_error(message).await?;
    let errors = recorded.errors.as_ref().ok_or("registered error absent")?;
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].message, native_message);
    assert_eq!(errors[0].level, "ERR");
    assert!(!errors[0].when.is_empty());
    assert!(!format!("{recorded:?} {:?}", errors[0]).contains(message));
    let log = core.client().admin().core_log(Some(&stamp)).await?;
    let messages = log.messages.as_ref().ok_or("log snapshot absent")?;
    assert!(messages.iter().any(|entry| entry.message.contains(message)));
    assert!(messages.iter().all(|entry| entry.when >= stamp));
    assert!(old_entries.iter().any(|entry| entry.when < stamp));
    assert!(!format!("{log:?}").contains(message));
    let second = "second synthetic registered error";
    let recorded = core.client().admin().record_core_error(second).await?;
    assert_eq!(recorded.errors.as_ref().map(Vec::len), Some(2));
    assert!(recorded.errors.as_ref().is_some_and(|entries| entries
        .iter()
        .any(|e| e.message == native_message)
        && entries.iter().any(|e| e.message.contains(second))));
    use verysync_sidecar::{
        admin::CoreLogChange, admin::CoreLogObservation, OperationCompletion, OperationOptions,
    };
    let bounded = || {
        OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(12)).unwrap(),
        )
    };
    let record = || CoreLogChange::Record {
        message: "synthetic correlated report",
        correlation: "native-acceptance-record-1",
    };
    let observed = core
        .client()
        .admin()
        .change_core_logging_and_verify(record(), bounded())
        .await?;
    assert!(observed.write.dispatched && observed.write.response_complete);
    assert_eq!(
        observed.completion(),
        OperationCompletion::Completed,
        "{observed:?}"
    );
    assert!(matches!(
        observed.current,
        Some(CoreLogObservation::Recorded { matches: 1, .. })
    ));
    let repeat = core
        .client()
        .admin()
        .change_core_logging_and_verify(record(), bounded())
        .await?;
    assert!(!repeat.write.dispatched && repeat.original.is_err());
    let clear = core
        .client()
        .admin()
        .change_core_logging_and_verify(CoreLogChange::ClearErrors, bounded())
        .await?;
    assert!(clear.write.dispatched && clear.write.response_complete);
    assert!(matches!(
        clear.current,
        Some(CoreLogObservation::Cleared {
            previous: 3,
            remaining: 0,
            new_entries: 0,
            ..
        })
    ));
    let empty = core
        .client()
        .admin()
        .change_core_logging_and_verify(CoreLogChange::ClearErrors, bounded())
        .await?;
    assert!(!empty.write.dispatched && empty.original?.is_none());
    assert_eq!(
        core.client()
            .admin()
            .core_errors()
            .await?
            .errors
            .as_deref()
            .unwrap_or_default()
            .len(),
        0
    );
    println!("verified_core_error_log exact_label=true duplicate_zero_write=true cleared_three=true repeated_empty_zero_write=true");

    let initial = core.client().admin().core_log_levels().await?;
    assert_eq!(initial.levels.get("main"), Some(&CoreLogLevel::Info));
    assert!(initial.packages.contains_key("main"));
    for level in [
        CoreLogLevel::Debug,
        CoreLogLevel::Warn,
        CoreLogLevel::Error,
        CoreLogLevel::Info,
    ] {
        let requested = BTreeMap::from([("main".to_owned(), level.clone())]);
        let changed = core
            .client()
            .admin()
            .change_core_logging_and_verify(CoreLogChange::Levels(&requested), bounded())
            .await?;
        assert_eq!(
            changed.completion(),
            OperationCompletion::Completed,
            "{changed:?}"
        );
        assert!(changed.write.dispatched && changed.write.response_complete);
        let Some(CoreLogObservation::Levels {
            selected: 1,
            matching: 1,
            current,
        }) = changed.current
        else {
            return Err("the selected live log level was not observed".into());
        };
        assert_eq!(current.levels.get("main"), Some(&level));
        assert_eq!(current.packages, initial.packages);
        assert_eq!(current.levels.len(), initial.levels.len());
        assert!(initial
            .levels
            .iter()
            .filter(|(k, _)| k.as_str() != "main")
            .all(|(name, old)| current.levels.get(name) == Some(old)));
    }
    let restored = core.client().admin().core_log_levels().await?;
    assert_eq!(restored.levels, initial.levels);
    let diagnostics = core.client().admin().core_diagnostics().await?;
    let actual_state = std::fs::canonicalize(&state)?;
    for name in ["confdir", "datadir"] {
        let path = diagnostics
            .locations
            .get(name)
            .ok_or("owned location missing")?;
        assert!(path.local_path().is_none());
        assert_eq!(
            path.style(),
            verysync_sidecar::TargetPath::local(
                verysync_sidecar::LocalAbsolutePath::parse(&state).unwrap()
            )
            .style()
        );
        assert_eq!(std::fs::canonicalize(path.to_protocol()?)?, actual_state);
    }
    assert!(diagnostics.database_size > 0);
    assert!(!format!("{diagnostics:?}").contains(root.to_str().ok_or("UTF-8 test root")?));
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    eprintln!(
        "public core maintenance evidence: {}",
        serde_json::json!({
            "actual_initial_empty_error_log":true,"actual_exact_unicode_error_registered":true,
            "actual_error_severity_and_timestamp":true,"actual_second_error_preserves_first":true,
            "actual_errors_cleared_and_observed_empty":true,"actual_log_contains_explicit_message":true,
            "actual_since_filter_excludes_older_entries":true,"actual_four_package_levels":true,
            "actual_unselected_package_levels_preserved":true,"actual_package_descriptions_preserved":true,
            "actual_original_levels_restored":true,"actual_owned_config_and_data_locations":true,
            "actual_target_path_syntax_without_host_open_in_sdk":true,"actual_positive_native_database_size_metadata":true,
            "actual_private_debug_redaction":true,"actual_normal_owned_tree_exit":true
        })
    );
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[tokio::test]
async fn actual_stopped_native_storage_paths_preserve_owned_state_and_identity() -> TestResult {
    use verysync_sidecar::{managed::NativeStoragePathsOutcome, Error};
    let root = tempfile::Builder::new().prefix("vpaths-").tempdir()?.keep();
    let sentinel = root.join("synthetic sample \u{4e8c}.txt");
    let sample = b"native paths must never modify synchronization data";
    std::fs::write(&sentinel, sample)?;
    let state_input = root.join("owned state \u{4e8c}");
    let mut core = ManagedInstance::start(options(&state_input)?).await?;
    let id = core.client().instance().device_id.clone();
    let native_home = core
        .client()
        .admin()
        .native_system_paths()
        .await?
        .user_home_directory;
    let expected_default = std::path::PathBuf::from(native_home.to_protocol()?).join("Sync");
    assert!(matches!(
        core.inspect_native_storage_paths(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap()
        )
        .await,
        Err(Error::ManagedFailure { .. })
    ));
    assert_eq!(core.client().system_status().await?.device_id, id);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let state = core.state_directory().to_owned();
    let protected = [
        "setting.dat",
        "key.pem",
        "cert.pem",
        "https-key.pem",
        "https-cert.pem",
    ];
    let before = protected
        .iter()
        .map(|name| std::fs::read(state.join(name)))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(matches!(
        verysync_sidecar::NonZeroTimeout::new(Duration::ZERO),
        Err(Error::InvalidInput { .. })
    ));
    assert!(core
        .inspect_native_storage_paths(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_nanos(1)).unwrap()
        )
        .await
        .is_err());
    let exit = core
        .inspect_native_storage_paths(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        )
        .await?;
    if exit.outcome != NativeStoragePathsOutcome::Success {
        eprintln!(
            "native paths output diagnostic: code={:?} outcome={:?} shape={}",
            exit.code,
            exit.outcome,
            native_cli_output_shape(exit.diagnostic.body_bytes())
        );
    }
    assert_eq!(exit.outcome, NativeStoragePathsOutcome::Success);
    assert!(exit.tree_stopped && exit.code == Some(0));
    let paths = exit.paths.as_ref().ok_or("missing native typed paths")?;
    assert_eq!(paths.configuration_file, state.join("setting.dat"));
    assert_eq!(paths.device_private_key, state.join("key.pem"));
    assert_eq!(paths.device_certificate, state.join("cert.pem"));
    assert_eq!(paths.https_private_key, state.join("https-key.pem"));
    assert_eq!(paths.https_certificate, state.join("https-cert.pem"));
    assert_eq!(paths.database_directory, state.join("index-v2"));
    assert_eq!(paths.log_file, state.join("verysync.log"));
    assert_eq!(paths.gui_override_directory, state.join("gui"));
    assert_eq!(paths.default_sync_directory, expected_default);
    // Windows can report its native account home rather than the environment
    // profile. Never open or change that caller-owned default location.
    if expected_default.starts_with(&state) {
        assert!(!paths.default_sync_directory.exists());
    }
    if let Some(prefix) = &exit.native_preamble {
        assert!(!prefix.body_bytes().is_empty());
        assert!(exit
            .diagnostic
            .body_bytes()
            .starts_with(prefix.body_bytes()));
    }
    assert!(!format!("{exit:?}").contains("owned state"));
    assert!(std::str::from_utf8(exit.diagnostic.body_bytes())?.contains("Configuration file:"));
    for (name, bytes) in protected.iter().zip(&before) {
        assert_eq!(&std::fs::read(state.join(name))?, bytes);
    }
    assert_eq!(std::fs::read(&sentinel)?, sample);
    core.restart(
        None,
        verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ),
    )
    .await?
    .transition
    .expect("restart must reach authenticated readiness");
    assert_eq!(core.client().instance().device_id, id);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert_eq!(std::fs::read(&sentinel)?, sample);
    std::fs::remove_dir_all(&root)?;
    eprintln!("native storage paths evidence: {{\"actual_complete_nine_native_paths\":true,\"explicit_owned_home_and_profile\":true,\"default_matches_native_home\":true,\"outside_default_path_never_opened\":true,\"absent_owned_default_directory_stays_absent\":true,\"native_preamble_retained\":true,\"running_owner_refused\":true,\"invalid_deadlines_refused\":true,\"configuration_and_identity_bytes_retained\":true,\"same_identity_after_explicit_restart\":true,\"synthetic_sample_retained\":true,\"both_normal_owned_tree_exits\":true}}");
    Ok(())
}

#[tokio::test]
async fn actual_native_completion_instructions_keep_private_text_and_owned_profile() -> TestResult {
    use sha2::{Digest, Sha256};
    use verysync_sidecar::{
        managed::NativeCompletionAction, managed::NativeCompletionOutcome, LocalProgram,
        ManagedOptions,
    };
    let root = tempfile::Builder::new()
        .prefix("vcomplete-")
        .tempdir()?
        .keep();
    let state = root.join("core");
    let selected = options(&state)?;
    let filename = if cfg!(windows) {
        "owned engine \u{4e8c}.exe"
    } else {
        "owned engine \u{4e8c}"
    };
    let program = root.join(filename);
    std::fs::copy(selected.program().path(), &program)?;
    let digest: [u8; 32] = Sha256::digest(std::fs::read(&program)?).into();
    #[cfg(unix)]
    let endpoint = verysync_sidecar::ManagementEndpoint::unix_socket(
        verysync_sidecar::LocalAbsolutePath::parse(state.join("gui.sock")).unwrap(),
    )?;
    #[cfg(windows)]
    let endpoint = {
        let listener = crate::test_net::bind_loopback_excluding_default()?;
        verysync_sidecar::ManagementEndpoint::http(&format!("http://{}/", listener.local_addr()?))?
    };
    let opts = ManagedOptions::new(
        LocalProgram::new(verysync_sidecar::LocalAbsolutePath::parse(&program)?)
            .expected_sha256(digest),
        verysync_sidecar::LocalAbsolutePath::parse(&state).unwrap(),
        crate::test_net::managed_bind_target(&state, &endpoint)?,
    )?
    .startup_timeout(verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(25)).unwrap());
    let mut core = ManagedInstance::start(opts).await?;
    let id = core.client().instance().device_id.clone();
    assert!(matches!(
        core.native_completion_instructions(
            NativeCompletionAction::Install,
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap()
        )
        .await,
        Err(verysync_sidecar::Error::ManagedFailure { .. })
    ));
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    let protected = [
        "setting.dat",
        "key.pem",
        "cert.pem",
        "https-key.pem",
        "https-cert.pem",
    ];
    let before = protected
        .iter()
        .map(|n| std::fs::read(core.state_directory().join(n)))
        .collect::<Result<Vec<_>, _>>()?;
    let sentinel = core.state_directory().join("profile").join(".zshrc");
    let bytes = b"synthetic shell customization must remain unchanged\n";
    std::fs::write(&sentinel, bytes)?;
    assert!(matches!(
        verysync_sidecar::NonZeroTimeout::new(Duration::ZERO),
        Err(verysync_sidecar::Error::InvalidInput { .. })
    ));
    #[cfg(unix)]
    {
        let outside = root.join("outside-profile.txt");
        std::fs::write(&outside, b"outside owned-state boundary")?;
        let alias = core
            .state_directory()
            .join("profile")
            .join("unexpected-alias");
        std::os::unix::fs::symlink(&outside, &alias)?;
        assert!(matches!(
            core.native_completion_instructions(
                NativeCompletionAction::Install,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap()
            )
            .await,
            Err(verysync_sidecar::Error::UnmanagedState { .. })
        ));
        assert_eq!(std::fs::read(&outside)?, b"outside owned-state boundary");
        assert_eq!(std::fs::read(&sentinel)?, bytes);
        std::fs::remove_file(alias)?;
    }
    let mut instruction_receipts = 0;
    let mut unsupported_shell_receipts = 0;
    for action in [
        NativeCompletionAction::Install,
        NativeCompletionAction::Uninstall,
    ] {
        let exit = core
            .native_completion_instructions(
                action,
                verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
            )
            .await?;
        assert_eq!(exit.action, action);
        if exit.outcome != NativeCompletionOutcome::InstructionText {
            eprintln!("native completion output diagnostic: action={action:?} code={:?} outcome={:?} shape={}", exit.code, exit.outcome, native_cli_output_shape(exit.diagnostic.body_bytes()));
        }
        assert!(exit.tree_stopped);
        if cfg!(windows) && exit.code == Some(1) {
            // This exact upstream dependency resolves Windows' COMSPEC, but
            // provides templates only for bash/zsh/fish. Other failures stay red.
            let shell = std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_owned());
            let expected = format!(": error: unsupported shell {shell}");
            let text = std::str::from_utf8(exit.diagnostic.body_bytes())?;
            assert!(text
                .lines()
                .last()
                .is_some_and(|line| line.ends_with(&expected)));
            assert_eq!(exit.outcome, NativeCompletionOutcome::Failure);
            assert!(exit.instruction_text().is_none());
            unsupported_shell_receipts += 1;
        } else {
            assert_eq!(exit.code, Some(0));
            assert_eq!(exit.outcome, NativeCompletionOutcome::InstructionText);
            let text = exit
                .instruction_text()
                .ok_or("missing native completion instructions")?;
            assert!(text.contains(filename));
            assert_eq!(text.as_bytes(), exit.diagnostic.body_bytes());
            instruction_receipts += 1;
        }
        assert!(!format!("{exit:?}").contains(filename));
        assert_eq!(std::fs::read(&sentinel)?, bytes);
        for (n, expected) in protected.iter().zip(&before) {
            assert_eq!(&std::fs::read(core.state_directory().join(n))?, expected);
        }
    }
    core.restart(
        None,
        verysync_sidecar::OperationOptions::new(
            verysync_sidecar::NonZeroTimeout::new(Duration::from_secs(10)).unwrap(),
        ),
    )
    .await?
    .transition
    .expect("restart must reach authenticated readiness");
    assert_eq!(core.client().instance().device_id, id);
    let exit = crate::lifecycle::shutdown(&mut core).await?;
    assert!(exit.tree_stopped && !exit.forced && exit.code == Some(0));
    assert_eq!(std::fs::read(&sentinel)?, bytes);
    std::fs::remove_dir_all(&root)?;
    assert_eq!(instruction_receipts + unsupported_shell_receipts, 2);
    eprintln!("native completion evidence: {{\"instruction_text_receipts\":{instruction_receipts},\"native_unsupported_shell_receipts\":{unsupported_shell_receipts},\"unicode_and_space_program_path_preserved\":true,\"no_sdk_shell_evaluation\":true,\"synthetic_shell_configuration_retained\":true,\"private_state_and_identity_bytes_retained\":true,\"same_identity_after_explicit_restart\":true,\"both_normal_owned_tree_exits\":true}}");
    Ok(())
}

#[path = "common/lifecycle.rs"]
pub mod lifecycle;
