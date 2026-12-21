//! Keep private fixture tests in this binary alone.
include!("../common/engine_fixture.rs");

use private_fixture_directory::sid_from_csv;
#[cfg(windows)]
use private_fixture_directory::windows_tool;

mod fixture_unit_tests {
    #[test]
    fn readiness_summary_keeps_io_classification_without_private_messages() {
        let secret = "synthetic-secret /private/state?token=private-value";
        let error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, secret);
        let summary = super::readiness_error_summary(&error);
        assert_eq!(summary["io_errors"][0]["kind"], "PermissionDenied");
        assert!(summary["io_errors"][0]["raw_os_error"].is_null());
        assert_eq!(summary["messages_omitted"], true);
        assert!(!summary.to_string().contains(secret));
        let native = std::io::Error::from_raw_os_error(2);
        assert_eq!(
            super::readiness_error_summary(&native)["io_errors"][0]["raw_os_error"],
            2
        );
    }

    #[test]
    fn readiness_summary_keeps_reqwest_classification_without_private_urls() {
        let error = reqwest::Client::new()
            .get("http://[synthetic-secret-invalid/?token=private-value")
            .build()
            .expect_err("the deliberately malformed private URL must be rejected");
        let summary = super::readiness_error_summary(&error);
        assert_eq!(summary["reqwest"]["builder"], true);
        assert_eq!(summary["reqwest"]["connect"], false);
        assert!(!summary.to_string().contains("synthetic-secret"));
        assert!(!summary.to_string().contains("private-value"));
    }

    #[cfg(unix)]
    fn exact_program_inventory() -> super::TestResult<Vec<u32>> {
        let python = crate::test_scripts::python();
        let output = std::process::Command::new(python)
            .arg(crate::test_scripts::directory().join("verify-owned-processes.py"))
            .arg("list-owned-processes")
            .output()?;
        if !output.status.success() {
            return Err("exact fixture-program inventory failed".into());
        }
        let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        value["pids"]
            .as_array()
            .ok_or("exact program inventory has no PID list")?
            .iter()
            .map(|pid| {
                pid.as_u64()
                    .and_then(|pid| u32::try_from(pid).ok())
                    .filter(|pid| *pid > 0)
                    .ok_or_else(|| "exact program inventory has an invalid PID".into())
            })
            .collect()
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    #[test]
    fn unix_owned_child_starts_in_its_own_process_group() -> super::TestResult {
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("1");
        let owned = super::OwnedChild::spawn(&mut command)?;
        let pid = i32::try_from(owned.child.as_ref().ok_or("missing child")?.id())?;
        // SAFETY: read-only lookup of this still-retained, unreaped child.
        let private_group = unsafe { libc::getpgid(pid) } == pid;
        drop(owned);
        assert!(
            private_group,
            "the private fixture inherited its caller's process group"
        );
        Ok(())
    }

    #[cfg(unix)]
    fn group_live_members(group: u32) -> super::TestResult<Vec<u32>> {
        let output = std::process::Command::new("/bin/ps")
            .args(["-axo", "pid=,pgid=,stat="])
            .output()?;
        if !output.status.success() {
            return Err("cannot observe the synthetic fixture's private process group".into());
        }
        let text = String::from_utf8(output.stdout)?;
        let mut members = Vec::new();
        for line in text.lines() {
            let columns: Vec<_> = line.split_whitespace().collect();
            let [pid, pgid, state] = columns.as_slice() else {
                return Err("private process-group observation has an invalid row".into());
            };
            let pid: u32 = pid.parse()?;
            let pgid: u32 = pgid.parse()?;
            if pgid == group && !state.starts_with('Z') {
                members.push(pid);
            }
        }
        Ok(members)
    }

    #[cfg(unix)]
    #[test]
    fn unix_panic_cleanup_stops_the_private_descendant_group() -> super::TestResult {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        use std::time::{Duration, Instant};
        // The finite synthetic descendant exits itself even during the RED run.
        // No global name-based cleanup or signal to a reused PID is necessary.
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", "/bin/sleep 5 & printf '%s\\n' \"$!\"; wait"])
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        let mut owned = super::OwnedChild::spawn(&mut command)?;
        let child = owned
            .child
            .as_mut()
            .ok_or("missing synthetic fixture child")?;
        let group = child.id();
        let stdout = child
            .stdout
            .take()
            .ok_or("missing private readiness pipe")?;
        let mut marker = String::new();
        std::io::BufReader::new(stdout).read_line(&mut marker)?;
        let descendant: u32 = marker.trim().parse()?;
        assert_ne!(descendant, group);
        assert!(
            group_live_members(group)?.contains(&descendant),
            "positive exact descendant inventory is required"
        );
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _owned = owned;
            panic!("synthetic fixture panic exercises private descendant cleanup");
        }));
        assert!(result.is_err());
        let deadline = Instant::now() + Duration::from_secs(1);
        while !group_live_members(group)?.is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let stopped = group_live_members(group)?.is_empty();
        // Preserve the failure while letting the bounded RED descendant finish.
        let safety_deadline = Instant::now() + Duration::from_secs(6);
        while !group_live_members(group)?.is_empty() && Instant::now() < safety_deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            group_live_members(group)?.is_empty(),
            "bounded synthetic descendant did not finish"
        );
        assert!(
            stopped,
            "the private fixture left a live descendant after panic"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_native_fixture_panic_releases_its_owned_core() -> super::TestResult {
        let before = exact_program_inventory()?;
        println!(
            "native fixture panic inventory: stage=before_start owned_count={}",
            before.len()
        );
        assert!(
            before.is_empty(),
            "a previous case left an exact program alive before this fixture"
        );
        let fixture = super::EngineFixture::start().await?;
        let group = fixture.pid();
        let during = exact_program_inventory()?;
        assert!(
            during.contains(&group),
            "positive exact native-image inventory is required"
        );
        println!(
            "native fixture panic inventory: stage=before_panic owned_count={}",
            during.len()
        );
        assert!(
            group_live_members(group)?.contains(&group),
            "positive owned-root inventory is required"
        );
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _owned = fixture;
            panic!("synthetic fixture panic exercises actual private core cleanup");
        }));
        assert!(result.is_err());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !group_live_members(group)?.is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            group_live_members(group)?.is_empty(),
            "owned native group survived fixture panic"
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut remaining = exact_program_inventory()?;
        while !remaining.is_empty() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
            remaining = exact_program_inventory()?;
        }
        println!(
            "native fixture panic inventory: stage=after_panic owned_count={}",
            remaining.len()
        );
        assert!(
            remaining.is_empty(),
            "an exact native image survived outside the original group"
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_acl_check_rejects_an_extra_reader() -> super::TestResult {
        let state = tempfile::tempdir()?;
        super::protect_directory(state.path())?;
        assert!(super::protected_windows_acl(state.path(), true)?);
        let status = super::command(&super::windows_tool("icacls.exe")?)
            .arg(state.path())
            .args(["/grant", "*S-1-1-0:R"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        assert!(status.success());
        assert!(!super::protected_windows_acl(state.path(), true)?);
        Ok(())
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_panic_cleanup_terminates_the_entire_owned_job() -> super::TestResult {
        let fixture = super::EngineFixture::start().await?;
        let probe = fixture.child.job.try_clone()?;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _owned = fixture;
            panic!("synthetic fixture failure exercises process-tree cleanup");
        }));
        assert!(result.is_err());
        probe.wait_empty(std::time::Duration::from_secs(5))?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_child_can_write_its_state_but_not_an_outside_canary() -> super::TestResult {
        let state = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let allowed = state.path().join("allowed-canary");
        let denied = outside.path().join("outside-canary");
        let mut command =
            super::engine_command(std::path::Path::new("/usr/bin/touch"), state.path())?;
        assert!(command.arg(&allowed).output()?.status.success());
        assert!(allowed.exists());
        let mut command =
            super::engine_command(std::path::Path::new("/usr/bin/touch"), state.path())?;
        assert!(!command.arg(&denied).output()?.status.success());
        assert!(!denied.exists());
        Ok(())
    }

    #[test]
    fn device_id_probe_accepts_preamble_and_requires_a_unique_canonical_line() {
        let id = "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA";
        assert_eq!(
            super::device_id_output(&format!("INF console initialization\n{id}\n")),
            Some(id)
        );
        assert_eq!(super::device_id_output(&format!("{id}\n{id}\n")), None);
        assert_eq!(
            super::device_id_output("console output is not an identity"),
            None
        );
    }

    #[test]
    fn version_probe_accepts_preamble_but_rejects_other_or_ambiguous_versions() {
        let text = "2026-11-12 INF Failed allocConsole\n2026-11-12 WRN fixConsole\nverysync v2.33.2 \"Pigeon\" (go1.23.10 windows-amd64)\n";
        assert!(super::baseline_version_output(text));
        assert!(!super::baseline_version_output(
            "verysync v2.33.20 \"Other\"\n"
        ));
        assert!(!super::baseline_version_output(
            "verysync v2.33.2 x\nverysync v2.34.0 y\n"
        ));
    }

    #[test]
    fn windows_sid_csv_accepts_quoted_and_unquoted_fields() {
        for text in [
            "\"machine\\synthetic\",\"S-1-5-21-100-200-300-1001\"\r\n",
            "machine\\synthetic,S-1-5-21-100-200-300-1001\r\n",
        ] {
            assert_eq!(super::sid_from_csv(text), Some("S-1-5-21-100-200-300-1001"));
        }
        assert_eq!(super::sid_from_csv("command failed"), None);
        assert_eq!(super::sid_from_csv("name,S-1-5-invalid"), None);
    }
}
