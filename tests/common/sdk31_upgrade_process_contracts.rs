//! End the initiating application around one native upgrade and reopen its evidence.

use super::*;
use std::process::{Child, Command, Stdio};
use verysync_sidecar::managed::ManagedLifetime;

#[path = "sdk31_process_window.rs"]
mod process_window;

const CHILD: &str =
    "upgrade_receipt_native::sdk31_upgrade_process_contracts::sdk31_upgrade_receipt_child";

struct UpgradeActor {
    child: Child,
    log: PathBuf,
}

impl Drop for UpgradeActor {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl UpgradeActor {
    fn new(
        root: &Path,
        role: &str,
        phase: &str,
        native: SocketAddr,
        proxy: SocketAddr,
    ) -> TestResult<Self> {
        let log = root.join(format!("child-{role}.log"));
        let output = std::fs::File::create(&log)?;
        let child = Command::new(std::env::current_exe()?)
            .args(["--ignored", "--exact", CHILD, "--nocapture"])
            .env("VSS31_UPGRADE_ROLE", role)
            .env("VSS31_UPGRADE_PHASE", phase)
            .env("VSS31_UPGRADE_ROOT", root)
            .env("VSS31_UPGRADE_NATIVE", native.to_string())
            .env("VSS31_UPGRADE_PROXY", proxy.to_string())
            .stdin(Stdio::null())
            .stderr(output.try_clone()?)
            .stdout(output)
            .spawn()?;
        Ok(Self { child, log })
    }

    async fn saved(&mut self, file: &Path) -> TestResult {
        tokio::time::timeout(Duration::from_secs(50), async {
            while !file.exists() {
                if let Some(status) = self.child.try_wait()? {
                    return Err(format!(
                        "upgrade actor stopped {status}: {}",
                        std::fs::read_to_string(&self.log)?
                    )
                    .into());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok(())
        })
        .await?
    }

    async fn stopped(&mut self) -> TestResult {
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                if let Some(status) = self.child.try_wait()? {
                    if !status.success() {
                        return Err(format!(
                            "upgrade observer stopped {status}: {}",
                            std::fs::read_to_string(&self.log)?
                        )
                        .into());
                    }
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?
    }
}

fn fixture_settings(root: &Path, address: SocketAddr) -> TestResult<ManagedOptions> {
    let program = upgrade_source()?;
    let name = program
        .path()
        .file_name()
        .ok_or("fixed previous program name missing")?;
    let selected = LocalProgram::new(root.join(name))?;
    Ok(ManagedOptions::new(
        selected,
        root.join("c"),
        ManagementEndpoint::http(&format!("http://{address}/"))?,
    )?
    .version_policy(VersionPolicy::AllowUnverified))
}

fn write_atomic(target: &Path, content: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let pending = target.with_extension("pending");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&pending)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(pending, target)
}

#[tokio::test]
#[ignore = "launched explicitly by this section's upgrade receipt test"]
async fn sdk31_upgrade_receipt_child() -> TestResult {
    let role = std::env::var("VSS31_UPGRADE_ROLE")?;
    let phase = std::env::var("VSS31_UPGRADE_PHASE")?;
    let root = PathBuf::from(std::env::var_os("VSS31_UPGRADE_ROOT").ok_or("missing test root")?);
    let native: SocketAddr = std::env::var("VSS31_UPGRADE_NATIVE")?.parse()?;
    let proxy: SocketAddr = std::env::var("VSS31_UPGRADE_PROXY")?.parse()?;
    assert!(native.ip().is_loopback() && proxy.ip().is_loopback());
    let before = root.join("before.json");
    if role == "B" {
        let case = format!("s31-upgrade-{phase}");
        process_window::begin(&case).await?;
        let receipt = UpgradeReceipt::decode(&std::fs::read(&before)?)?;
        let current = verysync_sidecar::managed::observe_current_upgrade_program(
            &fixture_settings(&root, proxy)?,
            &receipt,
            Duration::from_secs(5),
        )
        .await?;
        assert_eq!(receipt.dispatch(), UpgradeDispatch::Preparing);
        let request = receipt.request_evidence(UpgradeCheckpointStage::BeforeUpload);
        assert_eq!(request.dispatch, OperationDispatch::PossiblyDispatched);
        assert_eq!(request.reply, OperationReply::Unobserved);
        assert_eq!(request.final_outcome, None);
        if phase == "after-reply" {
            assert_eq!(current.comparison, UpgradeProgramMatch::Target);
        } else {
            assert_eq!(current.comparison, UpgradeProgramMatch::Previous);
        }
        process_window::end(
            &case,
            serde_json::json!({
                "comparison": format!("{:?}", current.comparison),
                "original_outcome": request.final_outcome.map(|outcome| format!("{outcome:?}"))
            }),
        )
        .await?;
        println!(
            "Upgrade B current disk: {:?}. The before-upload checkpoint leaves the original outcome unknown: {:?}.",
            current.comparison,
            request.final_outcome
        );
        return Ok(());
    }

    assert_eq!(role, "A");
    let settings = fixture_settings(&root, native)?;
    let mut core =
        ManagedInstance::start(settings.clone().lifetime(ManagedLifetime::Persistent)).await?;
    let pid = core.process_id();
    write_atomic(&root.join("engine-ready.txt"), pid.to_string().as_bytes())?;
    let identity = core.client().instance().device_id.clone();
    let value = rmpv::decode::read_value(&mut std::fs::File::open(
        settings.state_directory().join("setting.dat"),
    )?)?;
    let key = ApiKey::new(
        value["4"]["6"]
            .as_str()
            .ok_or("missing synthetic API key")?,
    )?;
    core.reconnect_management(
        ConnectOptions::new(ManagementEndpoint::http(&format!("http://{proxy}/"))?, key)
            .expected_device_id(identity)
            .version_policy(VersionPolicy::AllowUnverified),
    )
    .await?;
    let wait_before = phase == "before";
    let journal = root.clone();
    let options = OperationOptions::new(Duration::from_secs(45)).save_upgrade_checkpoints(
        move |checkpoint| {
            let journal = journal.clone();
            async move {
                match checkpoint.stage {
                    UpgradeCheckpointStage::BeforeUpload => {
                        write_atomic(
                            &journal.join("before.json"),
                            &checkpoint.receipt.encode().map_err(io::Error::other)?,
                        )?;
                        if wait_before {
                            std::future::pending::<()>().await;
                        }
                    }
                    UpgradeCheckpointStage::RequestFinished => {
                        if checkpoint.receipt.outcome() != UpgradeOutcome::Acknowledged {
                            return Err(io::Error::other(
                                "the synthetic acknowledgement was incomplete",
                            ));
                        }
                        write_atomic(&journal.join("reply.txt"), b"acknowledged")?;
                        std::future::pending::<()>().await;
                    }
                    _ => return Err(io::Error::other("unexpected checkpoint stage")),
                }
                Ok(())
            }
        },
    );
    let archive =
        PathBuf::from(std::env::var_os("VERYSYNC_TEST_ARCHIVE").ok_or("fixed archive is missing")?);
    let _ = core
        .install_kernel_upgrade(archive, &baseline_asset()?, options)
        .await?;
    Err("the initiating process should have been stopped at its selected boundary".into())
}

async fn forward_upload_reply(mut source: TcpStream, target: SocketAddr, head: &str) -> TestResult {
    let length = fixed_upload_length(head)?;
    let mut upstream = TcpStream::connect(target).await?;
    upstream
        .write_all(private_management_headers(head).as_bytes())
        .await?;
    assert_eq!(
        tokio::io::copy(&mut (&mut source).take(length), &mut upstream).await?,
        length
    );
    let mut reply = Vec::new();
    upstream.take(65_537).read_to_end(&mut reply).await?;
    let text = std::str::from_utf8(&reply)?;
    assert!(
        reply.len() <= 65_536 && text.starts_with("HTTP/1.1 200 ") && text.contains("restarting")
    );
    source.write_all(&reply).await?;
    source.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn sdk31_native_upgrade_reopen_after_three_real_initiator_exits() -> TestResult {
    for phase in ["before", "partial-reply", "after-reply"] {
        let root = tempfile::Builder::new().prefix("u31r").tempdir()?;
        let native_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let native = native_port.local_addr()?;
        let settings = fixture_settings(root.path(), native)?;
        std::fs::copy(upgrade_source()?.path(), settings.program().path())?;
        let program = settings.program().path().to_owned();
        let retained = root.path().join("retained.txt");
        std::fs::write(&retained, b"synthetic retained native file")?;
        drop(native_port);
        let proxy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let proxy_address = proxy.local_addr()?;
        let (requests, mut captured) = tokio::sync::mpsc::unbounded_channel();
        let (upload, upload_seen) = tokio::sync::oneshot::channel();
        let mut upload = Some(upload);
        let peer = tokio::spawn(async move {
            loop {
                let (mut wire, _) = proxy.accept().await?;
                let head = bounded_request_head(&mut wire).await?;
                let route = head.lines().next().ok_or("empty wire request")?;
                requests.send(route.to_owned())?;
                if route.starts_with("GET /rest/system/") {
                    forward_native_management(wire, native, head, false, "s31-native-reopen")
                        .await?;
                } else {
                    assert!(route.starts_with("POST /rest/system/upgrade/upload "));
                    if phase == "after-reply" {
                        forward_upload_reply(wire, native, &head).await?;
                    } else {
                        let body = fixed_upload_length(&head)?;
                        assert_eq!(
                            tokio::io::copy(&mut (&mut wire).take(body), &mut tokio::io::sink())
                                .await?,
                            body
                        );
                        upload
                            .take()
                            .ok_or("unexpected second upload")?
                            .send(())
                            .map_err(|_| "no upload observer")?;
                        let _ = wire.read_u8().await;
                    }
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        });
        let scenario: TestResult = async {
        let mut a = UpgradeActor::new(root.path(), "A", phase, native, proxy_address)?;
        let a_pid = a.child.id();
        let ready = root.path().join("engine-ready.txt");
        a.saved(&ready).await?;
        let engine_pid = std::fs::read_to_string(&ready)?.parse()?;
        let original = FixtureExit::open(engine_pid)?;
        if phase == "partial-reply" {
            tokio::time::timeout(Duration::from_secs(30), upload_seen).await??;
        } else {
            let marker = if phase == "before" { "before.json" } else { "reply.txt" };
            a.saved(&root.path().join(marker)).await?;
        }
        a.child.kill()?;
        if a.child.wait()?.success() {
            return Err("the initiating process did not exit at the fault boundary".into());
        }
        let sent = std::iter::from_fn(|| captured.try_recv().ok()).collect::<Vec<_>>();
        if sent.iter().filter(|line| line.starts_with("POST ")).count() != usize::from(phase != "before") {
            return Err("the original process sent an unexpected number of modifying requests".into());
        }
        if phase != "after-reply" {
            if original.exited()? {
                return Err("the fixture native process exited before the selected cleanup".into());
            }
            // The witness owns this setup and stops it explicitly outside B's interval.
            settings.connect_existing().await?.admin().request_shutdown().await?;
        }
        tokio::time::timeout(Duration::from_secs(20), async {
            while !original.exited()? || !exact_program_pids(&program).await?.is_empty() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        }).await??;
        assert!(!root.path().join("finished.json").exists());
        let before = std::fs::read(root.path().join("before.json"))?;
        let trap = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut b = UpgradeActor::new(root.path(), "B", phase, native, trap.local_addr()?)?;
        let b_pid = b.child.id();
        assert_ne!(a_pid, b_pid);
        tokio::select! {
            biased;
            _ = trap.accept() => return Err("the recovering process attempted a management request".into()),
            result = b.stopped() => result?,
        }
        assert_eq!(std::fs::read(root.path().join("before.json"))?, before);
        assert_eq!(std::fs::read(&retained)?, b"synthetic retained native file");
        assert!(exact_program_pids(&program).await?.is_empty());
        println!("section31 upgrade processes boundary={phase} A={a_pid} B={b_pid} original_engine={engine_pid} B_requests=0 B_engine_pids_after=0 final_receipt_saved=false scope=current_program");
        for (i, route) in sent.iter().enumerate() {
            println!("section31 upgrade {phase} A request {} {route}", i+1);
        }
        println!("{}", std::fs::read_to_string(&b.log)?);
        if phase == "after-reply" {
            if let Some(example) = std::env::var_os("VERYSYNC_TEST_REOPEN_RECEIPT_EXAMPLE") {
                let log = root.path().join("receipt-example.log");
                let output = std::fs::File::create(&log)?;
                let child = Command::new(example)
                    .args(["current-program", "before-upload"])
                    .arg(root.path().join("before.json"))
                    .arg(&program)
                    .arg(settings.state_directory())
                    .arg(format!("http://{}/", trap.local_addr()?))
                    .stdin(Stdio::null())
                    .stderr(output.try_clone()?)
                    .stdout(output)
                    .spawn()?;
                let mut example = UpgradeActor { child, log };
                tokio::select! {
                    biased;
                    _ = trap.accept() => return Err("the packaged recovery example attempted a management request".into()),
                    result = example.stopped() => result?,
                }
                let output = std::fs::read_to_string(&example.log)?;
                assert!(output.contains("leaves the original request and reply unconfirmed"));
                assert!(output.contains("matches the recorded target program"));
                assert!(output.contains("did not start a program or check readiness"));
                assert_eq!(std::fs::read(root.path().join("before.json"))?, before);
                println!("sdk31 01 packaged example: {output}");
            }
        }
        Ok(())
        }.await;
        peer.abort();
        let peer_result = peer.await;
        if !exact_program_pids(&program).await?.is_empty() {
            let cleanup: TestResult = async {
                settings
                    .connect_existing()
                    .await?
                    .admin()
                    .request_shutdown()
                    .await?;
                tokio::time::timeout(Duration::from_secs(20), async {
                    while !exact_program_pids(&program).await?.is_empty() {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
                })
                .await??;
                Ok(())
            }
            .await;
            if let Err(error) = cleanup {
                let retained = root.keep();
                return Err(format!(
                    "the private test instance needs cleanup at {}: {error}",
                    retained.display()
                )
                .into());
            }
        }
        root.close()?;
        scenario?;
        if !peer_result.is_err_and(|error| error.is_cancelled()) {
            return Err("the private upgrade request observer ended unexpectedly".into());
        }
    }
    Ok(())
}
