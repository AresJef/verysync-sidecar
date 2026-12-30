//! Keep private fixture tests in this binary alone.
include!("../common/engine_fixture.rs");

use private_fixture_directory::sid_from_csv;
#[cfg(windows)]
use private_fixture_directory::windows_tool;

mod fixture_unit_tests {
    #[test]
    fn direct_release_retains_locked_state_then_removes_the_run() -> super::TestResult {
        use super::{File, FixtureState};

        let mut state = FixtureState::create(None)?;
        let home = state.path().to_owned();
        let root = home.parent().ok_or("missing fixture parent")?;
        File::create_new(home.join(".verysync-sidecar-lease"))?;
        let lock = File::create_new(home.join("verysync.lock"))?;
        lock.try_lock()?;

        assert!(state.release().is_err());
        assert!(state.directory.is_some() && state.parent.is_some());
        assert!(home.is_dir());
        assert!(state.pending.is_file());
        assert!(root.is_dir());

        drop(lock);
        state.release()?;
        assert!(state.directory.is_none() && state.parent.is_none());
        assert!(!home.try_exists()?);
        assert!(!state.pending.try_exists()?);
        assert!(!root.try_exists()?);
        Ok(())
    }

    #[cfg(unix)]
    mod handoff {
        use super::super::*;
        use std::os::unix::fs::symlink;

        fn parent() -> TestResult<tempfile::TempDir> {
            let root = tempfile::Builder::new()
                .prefix("vs-run-")
                .tempdir_in("/tmp")?;
            protect_directory(root.path())?;
            Ok(root)
        }

        // Finite fallback even if the test fails before releasing the writer.
        const HOLD_WRITER: &str = r#"
            echo $$ > group
            (for n in 1 2 3 4 5 6 7 8 9 10; do
                test -f stop && exit 0
                /bin/sleep 1
            done) &
            exit 0
        "#;

        fn synthetic(root: Option<&Path>, script: &str) -> TestResult<EngineFixture> {
            let state = FixtureState::create(root.map(Path::to_owned))?;
            fs::write(state.path().join("key.pem"), "synthetic-private-key")?;
            let mut command = Command::new("/bin/sh");
            command
                .current_dir(state.path())
                .args(["-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let child = OwnedChild::spawn(&mut command)?;
            let pid = child.child.as_ref().ok_or("missing synthetic root")?.id();
            Ok(EngineFixture {
                state,
                child,
                pid,
                reaped: false,
                client: reqwest::Client::builder()
                    .no_proxy()
                    .timeout(Duration::from_secs(3))
                    .build()?,
                base: String::new(),
                management_address: String::new(),
                device_id: "synthetic-id".into(),
                api_key: "synthetic-secret".into(),
            })
        }

        // Run the real external verifier against this synthetic run's own
        // image selector. Do not inherit a native suite's engine or emulator.
        fn finish(root: &Path) -> TestResult<i32> {
            let status = Command::new(crate::test_scripts::python())
                .args([
                    "-I",
                    "-B",
                    "-S",
                    "-c",
                    r#"
import os, pathlib, runpy, sys
runner = runpy.run_path(sys.argv[1])
root = pathlib.Path(sys.argv[2])
identity = runner["fixture_identity"](root)
sys.exit(runner["finish_fixtures"](root, identity, os.environ, 0))
"#,
                ])
                .arg(crate::test_scripts::directory().join("run-isolated-engine-tests.py"))
                .arg(root)
                .env("VERYSYNC_TEST_BINARY", root.join("synthetic-image"))
                .env_remove("VERYSYNC_TEST_EMULATOR_SHA256")
                .status()?;
            status
                .code()
                .ok_or_else(|| "fixture verifier did not exit normally".into())
        }

        fn assert_pending(home: &Path) -> TestResult {
            assert!(home.join("key.pem").is_file());
            assert!(!home.with_extension("released").try_exists()?);
            let record = fs::read_to_string(home.with_extension("pending"))?;
            assert!(!record.contains("synthetic") && !record.contains('/'));
            Ok(())
        }

        #[test]
        fn external_release_requires_confirmed_cleanup_and_both_free_locks() -> TestResult {
            let root = parent()?;
            // Force the child to run first and keep its stdin open until stop.
            let mut fixture = synthetic(Some(root.path()), ": > ready; read stop")?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !fixture.state_dir().join("ready").try_exists()? {
                if Instant::now() >= deadline {
                    return Err("synthetic child did not become ready".into());
                }
                std::thread::yield_now();
            }
            fixture.child.stop()?;
            fixture.begin_probe();
            let released = fixture.state.home.with_extension("released");
            let error = fixture
                .state
                .release()
                .expect_err("unconfirmed probe cleanup");
            assert!(error.to_string().contains("stage=probe_cleanup"));
            assert!(fixture.state.pending.is_file() && !released.try_exists()?);
            fixture.finish_probe(
                fixture.pid,
                &mut serde_json::json!({}),
                &mut tempfile::tempfile()?,
            )?;
            let state = &mut fixture.state;
            for (name, class) in [
                (".verysync-sidecar-lease", "lease"),
                ("verysync.lock", "engine_lock"),
            ] {
                let holder = File::create_new(state.home.join(name))?;
                holder.try_lock()?;
                let error = state.release().expect_err("held lock");
                let diagnostic = error.to_string();
                assert!(diagnostic.contains(&format!("stage=lock lock={class} kind=WouldBlock")));
                assert!(!diagnostic.contains('/') && !diagnostic.contains(name));
                assert!(!diagnostic.contains(
                    state
                        .home
                        .file_name()
                        .and_then(|n| n.to_str())
                        .ok_or("missing leaf")?
                ));
                assert!(fs::read(&state.pending)? == state.record.as_bytes());
                assert!(!released.try_exists()?);
            }
            let record = state.record.clone();
            let pending = state.pending.clone();
            drop(fixture);
            assert!(!pending.try_exists()?);
            assert!(fs::read(released)? == record.as_bytes());
            assert_eq!(finish(root.path())?, 0);
            Ok(())
        }

        #[test]
        fn probe_handoff_requires_confirmed_absence_of_timeout() -> TestResult {
            for case in ["timeout", "unreadable", "clear"] {
                let root = parent()?;
                let mut fixture = synthetic(Some(root.path()), "read stop")?;
                fixture.begin_probe();
                let home = fixture.state_dir().to_owned();
                let marker = home.join(format!("owner-{}.timeout", fixture.pid));
                match case {
                    "timeout" => fs::write(&marker, "synthetic-private-timeout")?,
                    "unreadable" => symlink(&marker, &marker)?,
                    _ => {}
                }
                let pending = fixture.state.pending.clone();
                let original = fs::read(&pending)?;
                let released = home.with_extension("released");
                let mut report = serde_json::json!({"external_fallback_needed": true});
                let mut artifact = tempfile::tempfile()?;
                fixture.child.stop()?;
                let result = fixture.finish_probe(fixture.pid, &mut report, &mut artifact);
                drop(fixture);
                artifact.rewind()?;
                let saved: Json = serde_json::from_reader(artifact)?;
                assert!(saved == report);
                assert_eq!(saved["external_fallback_needed"], true);
                if case == "clear" {
                    result?;
                    assert_eq!(saved["probe_host_fallback_timeout"], false);
                    assert!(!pending.try_exists()? && fs::read(released)? == original);
                    assert_eq!(finish(root.path())?, 0);
                    assert!(!root.path().try_exists()?);
                } else {
                    let error = result.expect_err("unconfirmed timeout status");
                    assert!(!error.to_string().contains('/'));
                    assert!(saved["probe_failure"].is_string());
                    let expected = if case == "timeout" {
                        Json::Bool(true)
                    } else {
                        Json::Null
                    };
                    assert_eq!(saved["probe_host_fallback_timeout"], expected);
                    assert!(fs::read(&pending)? == original && !released.try_exists()?);
                    assert_eq!(finish(root.path())?, 1);
                    assert!(root.path().is_dir() && fs::read(&pending)? == original);
                    assert!(!released.try_exists()?);
                }
            }
            Ok(())
        }

        #[tokio::test]
        async fn shutdown_keeps_reusable_state_until_drop() -> TestResult {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let root = parent()?;
            let mut fixture = synthetic(Some(root.path()), "read stop")?;
            let listener = crate::test_net::bind_loopback_excluding_default_async().await?;
            fixture.base = format!("http://{}", listener.local_addr()?);
            let mut stop = fixture
                .child
                .child
                .as_mut()
                .and_then(|c| c.stdin.take())
                .ok_or("missing stop pipe")?;
            let server = async {
                let (mut stream, _) = listener.accept().await?;
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") && request.len() < 4096 {
                    request.push(stream.read_u8().await?);
                }
                assert!(request.starts_with(b"POST /rest/system/shutdown "));
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                writeln!(stop, "stop")?;
                Ok::<_, io::Error>(())
            };
            let (status, response) = tokio::join!(
                fixture.shutdown(),
                tokio::time::timeout(Duration::from_secs(5), server)
            );
            response??;
            assert!(status?.success() && fixture.has_reaped_process());
            let home = fixture.state_dir().to_owned();
            assert_pending(&home)?;
            assert_eq!(fs::read(home.join("key.pem"))?, b"synthetic-private-key");
            drop(fixture);
            assert!(!home.with_extension("pending").try_exists()?);
            assert!(home.with_extension("released").is_file());
            assert!(!home.join("verysync.lock").try_exists()?);
            assert_eq!(finish(root.path())?, 0);
            assert!(!root.path().try_exists()?);
            Ok(())
        }

        fn hold_lock(home: &Path, name: &str) -> TestResult<OwnedChild> {
            let mut command = Command::new(crate::test_scripts::python());
            command.current_dir(home).stdin(Stdio::piped()).args([
                "-I",
                "-B",
                "-S",
                "-c",
                r#"
import fcntl, pathlib, sys
with open(sys.argv[1], "xb") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    pathlib.Path("locked").touch()
    sys.stdin.buffer.read(1)
"#,
                name,
            ]);
            let mut owner = OwnedChild::spawn(&mut command)?;
            let child = owner.child.as_mut().ok_or("missing lock holder")?;
            let deadline = Instant::now() + Duration::from_secs(5);
            while !home.join("locked").try_exists()? {
                if child.try_wait()?.is_some() || Instant::now() >= deadline {
                    return Err("external lock holder did not become ready".into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(owner)
        }

        #[test]
        fn direct_drop_requires_both_locks_and_releases_only_its_own_home() -> TestResult {
            let direct = synthetic(None, "read stop")?;
            let home = direct.state_dir().to_owned();
            drop(direct);
            assert!(!home.try_exists()?);
            for name in ["verysync.lock", ".verysync-sidecar-lease"] {
                let root = parent()?;
                let first = synthetic(Some(root.path()), "read stop")?;
                let second = synthetic(Some(root.path()), "read stop")?;
                let released = first.state_dir().with_extension("released");
                let retained = second.state_dir().to_owned();
                let mut holder = hold_lock(&retained, name)?;
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let _fixture = second;
                    panic!("synthetic panic with a held state lock");
                }));
                assert!(caught.is_err());
                holder.stop()?;
                drop(first);
                assert!(released.is_file());
                assert_eq!(finish(root.path())?, 1);
                assert!(!released.try_exists()?);
                assert!(!released.with_extension("").try_exists()?);
                assert_pending(&retained)?;
            }
            Ok(())
        }

        #[test]
        fn anomalous_lock_or_replaced_directory_preserves_pending_state() -> TestResult {
            for case in ["fifo", "symlink", "replaced"] {
                let root = parent()?;
                let fixture = synthetic(Some(root.path()), "read stop")?;
                let home = fixture.state_dir().to_owned();
                let lock = home.join("verysync.lock");
                match case {
                    "fifo" => assert!(Command::new("mkfifo").arg(lock).status()?.success()),
                    "symlink" => symlink(home.join("key.pem"), lock)?,
                    _ => {
                        fs::rename(&home, home.with_extension("original"))?;
                        fs::create_dir(&home)?;
                        protect_directory(&home)?;
                        fs::write(home.join("key.pem"), "replacement")?;
                    }
                }
                drop(fixture);
                assert_eq!(finish(root.path())?, 1);
                assert_pending(&home)?;
            }
            Ok(())
        }

        #[test]
        fn reaped_root_never_signals_the_surviving_group() -> TestResult {
            let root = parent()?;
            let mut fixture = synthetic(Some(root.path()), HOLD_WRITER)?;
            let group = fixture.pid();
            let home = fixture.state_dir().to_owned();
            let child = fixture.child.child.as_mut().ok_or("missing root")?;
            assert!(child.wait()?.success());
            drop(fixture);
            let survived = !super::group_live_members(group)?.is_empty();
            fs::write(home.join("stop"), [])?;
            observe_exit(group)?;
            assert!(survived);
            assert_eq!(finish(root.path())?, 1);
            assert_pending(&home)
        }

        fn observe_exit(group: u32) -> TestResult {
            let deadline = Instant::now() + Duration::from_secs(6);
            while !super::group_live_members(group)?.is_empty() {
                if Instant::now() >= deadline {
                    return Err("synthetic descendant survived".into());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(())
        }

        async fn helper_output(home: &Path, script: &str) -> TestResult<String> {
            run_tool(Path::new("/bin/sh"), home, &["-c", script], None).await
        }

        fn assert_stdout_overflow(result: TestResult<String>) {
            let Err(error) = result else {
                panic!("an incomplete helper response reached the caller");
            };
            assert_eq!(
                error.downcast_ref::<io::Error>().map(io::Error::kind),
                Some(io::ErrorKind::FileTooLarge)
            );
            assert!(!format!("{error:?}").contains("private-"));
        }

        #[tokio::test]
        async fn helper_requires_complete_version_and_identity_output() -> TestResult {
            let root = parent()?;
            let exact =
                helper_output(root.path(), r#"printf '%065519d\nverysync v2.33.2' 0"#).await?;
            assert_eq!(exact.len(), 65_536);
            assert!(baseline_version_output(&exact));
            assert!(!baseline_version_output(&format!("{exact}0")));
            assert_stdout_overflow(
                helper_output(root.path(), r#"printf '%065519d\nverysync v2.33.20' 0"#).await,
            );
            let id = "AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA-AAAAAAA";
            let other = id.replace('A', "B");
            let script = format!("printf '{id}\\n%065536d\\n{other}\\n' 0");
            assert_stdout_overflow(helper_output(root.path(), &script).await);
            Ok(())
        }

        #[tokio::test]
        async fn helper_drains_both_pipes_and_limits_retained_stdout() -> TestResult {
            let root = parent()?;
            let script = r#"head -c 262144 /dev/zero >&2 & err=$!
                       printf private-stdout-sentinel
                       head -c 262144 /dev/zero || exit 1
                       wait "$err" || exit 1
                       echo private-stderr-sentinel >&2"#;
            assert_stdout_overflow(helper_output(root.path(), script).await);
            let output = helper_output(
                root.path(),
                r#"head -c 262144 /dev/zero >&2 || exit 1
                       echo private-stderr-sentinel >&2
                       printf 'verysync v2.33.2'"#,
            )
            .await?;
            assert_eq!(output, "verysync v2.33.2");
            Ok(())
        }

        #[tokio::test]
        async fn inherited_writer_cannot_extend_reader_deadline() -> TestResult {
            let root = parent()?;
            let group = root.path().join("group");
            let mut command = Command::new("/bin/sh");
            command
                .current_dir(root.path())
                .args(["-c", HOLD_WRITER])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let started = Instant::now();
            let result = run_piped(&mut command, None, Duration::from_secs(1)).await;
            let elapsed = started.elapsed();
            let group = fs::read_to_string(group)?.trim().parse()?;
            let writer_alive = !super::group_live_members(group)?.is_empty();
            fs::write(root.path().join("stop"), [])?;
            observe_exit(group)?;
            assert!(result.is_err() && writer_alive);
            assert!(elapsed >= Duration::from_secs(1));
            Ok(())
        }
    }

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
    pub(super) fn group_live_members(group: u32) -> super::TestResult<Vec<u32>> {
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

mod native_fixture_tests {
    #[cfg(unix)]
    use super::fixture_unit_tests::group_live_members;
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
}
