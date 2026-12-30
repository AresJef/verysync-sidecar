// Private integration-test infrastructure for the fixed upstream baseline.
//
// No fixture operation is public-library acceptance evidence. Only an explicit
// test invocation with a supplied executable and digest can start an engine.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use reqwest::header::HeaderValue;
use reqwest::{Method, RequestBuilder};
use rmpv::Value;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

#[path = "private_fixture_directory.rs"]
mod private_fixture_directory;
#[cfg(windows)]
use private_fixture_directory::windows_sid;
use private_fixture_directory::{command, protect_directory};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn readiness_error_summary(error: &(dyn std::error::Error + 'static)) -> Json {
    let mut cause = Some(error);
    let mut reqwest = None;
    let mut io_errors = Vec::new();
    let mut json_error = false;
    let mut depth = 0;
    while let Some(error) = cause {
        if depth == 8 {
            break;
        }
        depth += 1;
        if let Some(error) = error.downcast_ref::<reqwest::Error>() {
            reqwest = Some(serde_json::json!({
                "builder":error.is_builder(),"connect":error.is_connect(),
                "timeout":error.is_timeout(),"request":error.is_request(),
                "body":error.is_body(),"decode":error.is_decode(),
                "status":error.status().map(|s|s.as_u16())
            }));
        }
        if let Some(error) = error.downcast_ref::<io::Error>() {
            io_errors.push(serde_json::json!({
                "kind":format!("{:?}",error.kind()),"raw_os_error":error.raw_os_error()
            }));
        }
        json_error |= error.is::<serde_json::Error>();
        cause = error.source();
    }
    serde_json::json!({"reqwest":reqwest,"io_errors":io_errors,"json_error":json_error,
        "chain_depth":depth,"chain_limit_reached":cause.is_some(),"messages_omitted":true})
}

#[cfg(windows)]
#[path = "windows_fixture.rs"]
pub(crate) mod windows_fixture;

pub struct TestBinary {
    path: PathBuf,
    sha256: String,
}

impl TestBinary {
    pub fn new(path: Option<PathBuf>, sha256: Option<String>) -> TestResult<Self> {
        let path = path.ok_or("VERYSYNC_TEST_BINARY is required for engine tests")?;
        let sha256 = sha256.ok_or("VERYSYNC_TEST_BINARY_SHA256 is required for engine tests")?;
        if !path.is_absolute() {
            return Err("test executable must have an explicit absolute path".into());
        }
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("test executable checksum must be a SHA-256 hex digest".into());
        }
        Ok(Self {
            path,
            sha256: sha256.to_ascii_lowercase(),
        })
    }

    pub fn from_env() -> TestResult<Self> {
        Self::new(
            std::env::var_os("VERYSYNC_TEST_BINARY").map(PathBuf::from),
            std::env::var("VERYSYNC_TEST_BINARY_SHA256").ok(),
        )
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn verify(&self) -> TestResult {
        let mut file = File::open(&self.path)?;
        let mut digest = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            digest.update(&buffer[..count]);
        }
        if format!("{:x}", digest.finalize()) != self.sha256 {
            return Err("test executable checksum mismatch; engine not started".into());
        }
        Ok(())
    }
}

/// An exact child handle, retained before any asynchronous wait.
struct OwnedChild {
    child: Option<Child>,
    #[cfg(windows)]
    job: windows_fixture::Job,
}

impl OwnedChild {
    fn spawn(command: &mut Command) -> TestResult<Self> {
        #[cfg(unix)]
        configure_private_fixture_group(command);
        #[cfg(windows)]
        let job = {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};
            command.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
            windows_fixture::Job::new()?
        };
        let owned = Self {
            child: Some(command.spawn()?),
            #[cfg(windows)]
            job,
        };
        #[cfg(windows)]
        owned
            .job
            .assign_and_resume(owned.child.as_ref().ok_or("missing new child")?)?;
        Ok(owned)
    }

    fn confirm_tree_stopped(&self, _pid: u32, deadline: Instant) -> TestResult {
        #[cfg(windows)]
        self.job
            .wait_empty(deadline.saturating_duration_since(Instant::now()))?;
        #[cfg(unix)]
        {
            let group = i32::try_from(_pid)?;
            while group_present(group)? {
                if Instant::now() >= deadline {
                    return Err("private process group still present".into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        Ok(())
    }

    fn stop(&mut self) -> TestResult {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        #[cfg(windows)]
        let terminated = {
            // Assignment may have failed before the suspended root entered
            // the Job. Its exact process handle is still ours in that case.
            let result = self.job.terminate_and_wait();
            if child.try_wait()?.is_none() {
                child.kill()?;
            }
            result
        };
        #[cfg(unix)]
        let terminated = terminate_unreaped_fixture_group(&mut child);
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                return Err("fixture root did not exit".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        terminated?;
        self.confirm_tree_stopped(child.id(), deadline)
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn group_present(pid: i32) -> io::Result<bool> {
    // SAFETY: signal zero only queries existence. It delivers no signal,
    // including when this numeric group ID has already been reused.
    if unsafe { libc::kill(-pid, 0) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn configure_private_fixture_group(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: force the fork/pre-exec path so user-mode emulation cannot lose
    // the posix_spawn group attribute. Only the new child calls the
    // async-signal-safe setpgid; no allocation, locks or caller state changes.
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn terminate_unreaped_fixture_group(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_some() {
        // A reaped root no longer reserves its PID. Do not signal a group that
        // might have reused that numeric identity; exact cleanup remains a gate.
        return Err(io::Error::other("fixture root exited before cleanup"));
    }
    let pid = i32::try_from(child.id()).map_err(io::Error::other)?;
    // SAFETY: this uniquely retained, unreaped child reserves its PID even if it
    // exits now. We created its private group before exec and verify ownership.
    if unsafe { libc::getpgid(pid) } != pid {
        return Err(io::Error::other(
            "fixture no longer owns its private process group",
        ));
    }
    // SAFETY: the unreaped group leader still reserves this private group ID.
    // No caller, unrelated group or name-based process selection is involved.
    if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.stop().is_err() {
            let _ = writeln!(
                io::stderr(),
                "Private fixture process cleanup was not confirmed."
            );
        }
    }
}

#[derive(PartialEq)]
struct Identity(u64, u128);

#[cfg(unix)]
#[allow(unsafe_code)]
fn identity(file: &File) -> TestResult<Identity> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    // SAFETY: geteuid takes no arguments and only observes the current identity.
    if meta.uid() != unsafe { libc::geteuid() } || (meta.is_file() && meta.nlink() != 1) {
        return Err("unexpected fixture owner or hard link".into());
    }
    Ok(Identity(meta.dev(), u128::from(meta.ino())))
}

#[cfg(windows)]
fn identity(file: &File) -> TestResult<Identity> {
    let (volume, index) = windows_fixture::file_identity(file)?;
    Ok(Identity(volume, index))
}

fn open_entry(path: &Path, directory: bool) -> io::Result<File> {
    let mut options = File::options();
    options.read(true).write(!directory);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(
            libc::O_NOFOLLOW | libc::O_NONBLOCK | if directory { libc::O_DIRECTORY } else { 0 },
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Err(io::Error::other("unexpected fixture entry type"));
    }
    Ok(file)
}

// Keep handles to both directories until final release so an unlinked inode
// cannot be recycled into a matching replacement while the fixture is alive.
struct FixtureState {
    home: PathBuf,
    parent: Option<File>,
    directory: Option<File>,
    pending: PathBuf,
    record: String,
    external: bool,
    probe_active: bool,
    #[cfg(windows)]
    sid: String,
}

impl FixtureState {
    fn create(root: Option<PathBuf>) -> TestResult<Self> {
        let external = root.is_some();
        let root = match root {
            Some(path) => path,
            None => {
                #[cfg(unix)]
                let base = PathBuf::from("/tmp");
                #[cfg(windows)]
                let base = std::env::temp_dir();
                let private = tempfile::Builder::new()
                    .prefix("vs-run-")
                    .tempdir_in(base)?;
                protect_directory(private.path())?;
                private.keep()
            }
        };
        let run = root
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("missing fixture run")?;
        if !root.is_absolute()
            || !run.strip_prefix("vs-run-").is_some_and(|id| {
                (6..=32).contains(&id.len())
                    && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            })
        {
            return Err("invalid fixture run".into());
        }
        private_fixture_directory::verify_private_directory(&root)?;
        let parent = open_entry(&root, true)?;
        identity(&parent)?;
        let state = tempfile::Builder::new()
            .prefix("vs-test-")
            .tempdir_in(&root)?;
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            for path in [&root, &fs::canonicalize(&root)?] {
                if path.as_os_str().as_bytes().len() > 53 {
                    return Err("private fixture parent exceeds the Unix socket budget".into());
                }
            }
            if state.path().join("gui.sock").as_os_str().as_bytes().len() >= 104
                || fs::canonicalize(state.path())?
                    .join("gui.sock")
                    .as_os_str()
                    .as_bytes()
                    .len()
                    >= 104
            {
                return Err("private fixture socket exceeds the Unix limit".into());
            }
        }
        protect_directory(state.path())?;
        let directory = open_entry(state.path(), true)?;
        let Identity(device, inode) = identity(&directory)?;
        let leaf = state
            .path()
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("missing fixture leaf")?;
        let record = format!("{run} {leaf} {device} {inode}\n");
        let pending = state.path().with_extension("pending");
        let mut options = File::options();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&pending)?.write_all(record.as_bytes())?;
        private_fixture_directory::verify_private_file(&pending)?;
        Ok(Self {
            home: state.keep(),
            parent: Some(parent),
            directory: Some(directory),
            pending,
            record,
            external,
            probe_active: false,
            #[cfg(windows)]
            sid: windows_sid()?,
        })
    }

    fn path(&self) -> &Path {
        &self.home
    }

    fn verify_entry(&self, path: &Path, file: &File, directory: bool) -> TestResult<Identity> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (directory || path == self.pending)
                && file.metadata()?.permissions().mode() & 0o077 != 0
            {
                return Err("fixture privacy changed".into());
            }
        }
        #[cfg(windows)]
        if !windows_fixture::private_acl(path, directory, &self.sid)? {
            return Err("fixture permissions changed".into());
        }
        identity(file)
    }

    fn release(&mut self) -> TestResult {
        let mut stage = "identity";
        let mut lock = "none";
        self.release_checked(&mut stage, &mut lock)
            .map_err(|error| {
                let io = error.downcast_ref::<io::Error>();
                let kind = io.map_or(io::ErrorKind::InvalidData, io::Error::kind);
                let raw_os_error = io.and_then(io::Error::raw_os_error);
                format!("stage={stage} lock={lock} kind={kind:?} raw_os_error={raw_os_error:?}")
                    .into()
            })
    }

    fn release_checked(&mut self, stage: &mut &'static str, lock: &mut &'static str) -> TestResult {
        if self.probe_active {
            *stage = "probe_cleanup";
            return Err("probe cleanup unconfirmed".into());
        }
        let root = self.home.parent().ok_or("missing fixture parent")?;
        for (path, original) in [(root, &self.parent), (&self.home, &self.directory)] {
            let original = original.as_ref().ok_or("fixture directory handle closed")?;
            let current = open_entry(path, true)?;
            if self.verify_entry(path, &current, true)? != identity(original)? {
                return Err("fixture directory replaced".into());
            }
        }
        *stage = "record";
        let pending = open_entry(&self.pending, false)?;
        self.verify_entry(&self.pending, &pending, false)?;
        let mut bytes = Vec::new();
        let mut pending = pending.take(256);
        pending.read_to_end(&mut bytes)?;
        if bytes != self.record.as_bytes() {
            return Err("fixture handoff changed".into());
        }
        let mut locks = Vec::new();
        *stage = "lock";
        for (name, class) in [
            (".verysync-sidecar-lease", "lease"),
            ("verysync.lock", "engine_lock"),
        ] {
            *lock = class;
            let path = self.home.join(name);
            let file = match open_entry(&path, false) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let original = self.verify_entry(&path, &file, false)?;
            match file.try_lock() {
                Ok(()) => {}
                Err(fs::TryLockError::WouldBlock) => {
                    // One nonblocking recheck on the same handle, with no added wait budget.
                    std::thread::yield_now();
                    file.try_lock().map_err(io::Error::from)?;
                    if self.verify_entry(&path, &open_entry(&path, false)?, false)? != original {
                        return Err("fixture lock replaced".into());
                    }
                }
                Err(fs::TryLockError::Error(error)) => return Err(error.into()),
            }
            locks.push(file);
        }
        *lock = "none";
        if self.external {
            *stage = "publish";
            // Publish a complete record without overwriting an existing verdict.
            // A crash between link and unlink leaves both, which fails closed.
            fs::hard_link(&self.pending, self.home.with_extension("released"))?;
        } else {
            // Windows can defer deletion until the last handle closes.
            *stage = "remove_home";
            drop(locks);
            self.directory.take();
            fs::remove_dir_all(&self.home)?;
            drop(pending);
        }
        *stage = "remove_pending";
        fs::remove_file(&self.pending)?;
        if !self.external {
            *stage = "remove_root";
            self.parent.take();
            fs::remove_dir(root)?;
        }
        Ok(())
    }
}

impl Drop for EngineFixture {
    fn drop(&mut self) {
        if self.child.stop().is_err() {
            let _ = writeln!(
                io::stderr(),
                "Private engine fixture retained. stage=child_stop"
            );
        } else if let Err(error) = self.state.release() {
            let _ = writeln!(io::stderr(), "Private engine fixture retained. {error}");
        }
    }
}

pub struct EngineFixture {
    child: OwnedChild,
    state: FixtureState,
    client: reqwest::Client,
    base: String,
    management_address: String,
    api_key: String,
    device_id: String,
    pid: u32,
    reaped: bool,
}

impl EngineFixture {
    pub async fn start() -> TestResult<Self> {
        Self::start_from(TestBinary::from_env()?).await
    }

    pub async fn start_from(binary: TestBinary) -> TestResult<Self> {
        binary.verify()?;
        let state =
            FixtureState::create(std::env::var_os("VERYSYNC_FIXTURE_ROOT").map(PathBuf::from))?;
        #[cfg(unix)]
        let socket = state.path().join("gui.sock");
        fs::write(
            state.path().join("appconf.yaml"),
            "verysync:\n  auto_startup: false\n",
        )?;
        protect_file(&state.path().join("appconf.yaml"))?;
        for directory in ["roaming", "local", "profile", "tmp"] {
            fs::create_dir(state.path().join(directory))?;
        }
        let version = run_tool(&binary.path, state.path(), &["version"], None).await?;
        if !baseline_version_output(&version) {
            return Err("fixture requires the verified VerySync v2.33.2 baseline".into());
        }
        let mut entropy = [0; 32];
        getrandom::fill(&mut entropy).map_err(|e| io::Error::other(e.to_string()))?;
        let password: String = entropy.iter().map(|b| format!("{b:02x}")).collect();
        run_tool(
            &binary.path,
            state.path(),
            &[
                "generate",
                "--no-port-probing",
                "--gui-user",
                "sidecar-test",
                "--gui-password",
                "-",
            ],
            Some(&password),
        )
        .await?;
        let device_output = run_tool(&binary.path, state.path(), &["device-id"], None).await?;
        let device_id = device_id_output(&device_output)
            .ok_or("fixture generated no unambiguous device identity")?
            .to_owned();

        let builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5));
        #[cfg(unix)]
        let (builder, management_address, base) = {
            let builder = builder.unix_socket(socket.as_path());
            (
                builder,
                path_string(&socket)?,
                "http://localhost".to_owned(),
            )
        };
        #[cfg(windows)]
        let (builder, management_address, base) = {
            let port = crate::test_net::allocate_ephemeral_port_excluding_default()?;
            let address = format!("127.0.0.1:{port}");
            // The engine cannot inherit this listener. Verify the generated device
            // identity before issuing any mutating request after this reservation.
            (builder, address.clone(), format!("http://{address}"))
        };
        let client = builder.build()?;
        let api_key = configure_state(state.path(), &management_address)?;
        let log = File::create(state.path().join("engine.log"))?;
        protect_file(&state.path().join("engine.log"))?;
        let mut command = engine_command(&binary.path, state.path())?;
        #[cfg(target_os = "linux")]
        // Select the official direct-core mode. The Linux outer monitor can
        // move its inner core outside the fixture's private process group.
        command.env("VSMONITORED", "yes");
        command
            .arg("serve")
            .arg("--home")
            .arg(state.path())
            .args(["--no-browser", "--no-restart", "--no-upgrade"])
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log);
        let child = OwnedChild::spawn(&mut command)?;
        let pid = child.child.as_ref().ok_or("missing fixture child")?.id();
        let mut fixture = Self {
            child,
            state,
            client,
            base,
            management_address,
            api_key,
            device_id,
            pid,
            reaped: false,
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = fixture
                .child
                .child
                .as_mut()
                .ok_or("lost fixture process ownership")?
                .try_wait()?
            {
                return Err(format!(
                    "isolated engine exited before authenticated readiness ({status}): {}",
                    fixture.startup_diagnostic(&password)
                )
                .into());
            }
            let error = match fixture.read_json("/rest/system/status").await {
                Ok(status) => {
                    if status["myID"].as_str() != Some(fixture.device_id.as_str()) {
                        return Err(
                            "management endpoint identity does not belong to the fixture".into(),
                        );
                    }
                    break;
                }
                Err(error) => error,
            };
            if Instant::now() >= deadline {
                return Err(format!("isolated engine did not become authenticated and ready before its deadline; last_request_error={}: {}", readiness_error_summary(error.as_ref()), fixture.startup_diagnostic(&password)).into());
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        Ok(fixture)
    }

    #[cfg(unix)]
    pub fn begin_probe(&mut self) {
        self.state.probe_active = true;
    }

    #[cfg(unix)]
    pub fn check_probe_timeout(
        &self,
        host: u32,
        report: &mut Json,
        artifact: &mut File,
        field: &'static str,
    ) -> TestResult {
        let marker = self.state_dir().join(format!("owner-{host}.timeout"));
        let failure = match marker.try_exists() {
            Ok(false) => {
                report[field] = Json::Bool(false);
                return Ok(());
            }
            Ok(true) => {
                report[field] = Json::Bool(true);
                "probe host timed out"
            }
            Err(_) => {
                report[field] = Json::Null;
                "probe timeout marker unconfirmed"
            }
        };
        // Keep the failure evidence even though the probe cannot hand off its state.
        if report
            .get("native_entire_group_stopped_before_any_fallback")
            .is_some()
        {
            report["native_entire_group_stopped_before_any_fallback"] = Json::Bool(false);
            report["external_fallback_needed"] = Json::Bool(true);
        }
        report["probe_failure"] = Json::from(failure);
        writeln!(artifact, "{}", serde_json::to_string_pretty(report)?)?;
        Err(failure.into())
    }

    #[cfg(unix)]
    pub fn finish_probe(
        &mut self,
        host: u32,
        report: &mut Json,
        artifact: &mut File,
    ) -> TestResult {
        self.check_probe_timeout(host, report, artifact, "probe_host_fallback_timeout")?;
        writeln!(artifact, "{}", serde_json::to_string_pretty(report)?)?;
        self.state.probe_active = false;
        Ok(())
    }

    pub fn state_dir(&self) -> &Path {
        self.state.path()
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn api_key(&self) -> &str {
        &self.api_key
    }
    pub fn management_address(&self) -> &str {
        &self.management_address
    }
    pub fn pid(&self) -> u32 {
        self.pid
    }
    pub fn has_reaped_process(&self) -> bool {
        self.reaped
    }

    fn startup_diagnostic(&self, password: &str) -> String {
        let read_tail = || -> io::Result<Vec<u8>> {
            let mut file = File::open(self.state.path().join("engine.log"))?;
            let length = file.metadata()?.len();
            file.seek(SeekFrom::Start(length.saturating_sub(8192)))?;
            let mut bytes = Vec::new();
            file.take(8192).read_to_end(&mut bytes)?;
            Ok(bytes)
        };
        let Ok(bytes) = read_tail() else {
            return "private startup log unavailable".to_owned();
        };
        let mut text = String::from_utf8_lossy(&bytes).into_owned();
        if text.contains("PRIVATE KEY") {
            return "private key material suppressed".to_owned();
        }
        for secret in [&self.api_key, password] {
            if !secret.is_empty() {
                text = text.replace(secret, "[REDACTED]");
            }
        }
        let Ok(value) = crate::setting_dat::read(self.state.path()) else {
            return "private configuration unavailable for log redaction".to_owned();
        };
        if let Some(hash) = value["4"]["4"].as_str().filter(|s| !s.is_empty()) {
            text = text.replace(hash, "[REDACTED]");
        }
        text
    }

    pub fn request_with_key(
        &self,
        method: Method,
        route: &str,
        key: &str,
    ) -> TestResult<RequestBuilder> {
        if !route.starts_with("/rest/") || route.contains(['#', '?']) {
            return Err("fixture request must use an explicit local REST path".into());
        }
        let mut header = HeaderValue::from_str(key)?;
        header.set_sensitive(true);
        Ok(self
            .client
            .request(method, format!("{}{route}", self.base))
            .header("X-API-Key", header))
    }

    pub fn request(&self, method: Method, route: &str) -> TestResult<RequestBuilder> {
        self.request_with_key(method, route, &self.api_key)
    }

    pub async fn read_json(&self, route: &str) -> TestResult<Json> {
        let mut response = self.request(Method::GET, route)?.send().await?;
        if let Err(error) = response.error_for_status_ref() {
            return Err(error.without_url().into());
        }
        if !response.status().is_success() {
            return Err("fixture management read rejected".into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len() + chunk.len() > 1024 * 1024 {
                return Err("fixture response limit exceeded".into());
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub async fn shutdown(&mut self) -> TestResult<ExitStatus> {
        let acknowledged = self
            .request(Method::POST, "/rest/system/shutdown")?
            .send()
            .await?
            .status()
            .is_success();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let child = self.child.child.as_mut().ok_or("fixture already stopped")?;
            if let Some(status) = child.try_wait()? {
                self.child.confirm_tree_stopped(self.pid, deadline)?;
                self.reaped = true;
                if !acknowledged {
                    return Err("fixture shutdown was not acknowledged".into());
                }
                self.child.child.take();
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err("owned fixture process did not stop before deadline".into());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub fn private_resources_are_protected(&self) -> TestResult<bool> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [
                self.state.path().to_owned(),
                self.state.path().join("setting.dat"),
                self.state.path().join("key.pem"),
            ] {
                if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        #[cfg(windows)]
        {
            for (path, require_protected) in [
                (self.state.path().to_owned(), true),
                (self.state.path().join("setting.dat"), false),
                (self.state.path().join("key.pem"), false),
            ] {
                if !protected_windows_acl(&path, require_protected)? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }
}

fn engine_command(program: &Path, home: &Path) -> TestResult<Command> {
    #[cfg(target_os = "macos")]
    let mut c = {
        let mut c = command(Path::new("/usr/bin/sandbox-exec"));
        let canonical_home = fs::canonicalize(home)?;
        let quoted_home = serde_json::to_string(&path_string(&canonical_home)?)?;
        let profile = format!("(version 1)(allow default)(deny network-outbound (require-all (remote ip) (require-not (remote ip \"localhost:*\"))))(deny network-inbound (require-all (local ip) (require-not (local ip \"localhost:*\"))))(deny file-write* (require-not (require-any (subpath {quoted_home}) (literal \"/dev/null\"))))");
        c.args(["-p", &profile]);
        c.arg(program);
        c
    };
    #[cfg(not(target_os = "macos"))]
    let mut c = command(program);
    c.env_remove("VERYSYNC_FIXTURE_ROOT")
        .current_dir(home)
        .env("TMPDIR", home.join("tmp"));
    #[cfg(unix)]
    c.env("HOME", home.join("profile"))
        .env("XDG_CONFIG_HOME", home.join("roaming"))
        .env("XDG_CACHE_HOME", home.join("local"))
        .env("XDG_DATA_HOME", home.join("profile").join("data"));
    #[cfg(windows)]
    c.env("APPDATA", home.join("roaming"))
        .env("LOCALAPPDATA", home.join("local"))
        .env("USERPROFILE", home.join("profile"))
        .env("TEMP", home.join("tmp"))
        .env("TMP", home.join("tmp"));
    Ok(c)
}

async fn run_tool(
    program: &Path,
    home: &Path,
    args: &[&str],
    password: Option<&str>,
) -> TestResult<String> {
    let mut c = engine_command(program, home)?;
    c.args(args)
        .arg("--home")
        .arg(home)
        .stdin(if password.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    run_piped(&mut c, password, Duration::from_secs(15)).await
}

// A descendant can keep its writer open after the root exits. Bound each
// reader independently, including when the async owner is cancelled.
#[cfg(unix)]
use std::os::fd::AsRawFd as PipeHandle;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle as PipeHandle;

#[cfg(unix)]
#[allow(unsafe_code)]
fn pipe_ready(pipe: &impl PipeHandle, remaining: Duration) -> io::Result<bool> {
    let mut entry = libc::pollfd {
        fd: pipe.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one writable pollfd with a borrowed, live pipe descriptor.
    // This thread is the only reader. Hangup also wakes poll to read EOF.
    let ready = unsafe { libc::poll(&mut entry, 1, remaining.as_millis() as i32) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ready != 0)
}

enum DrainedOutput {
    Complete(Vec<u8>),
    Overflow,
}

fn drain_pipe(
    mut pipe: impl Read + PipeHandle + Send + 'static,
    capture_limit: Option<usize>,
    deadline: Instant,
) -> io::Result<std::thread::JoinHandle<io::Result<DrainedOutput>>> {
    std::thread::Builder::new().spawn(move || {
        let mut output = DrainedOutput::Complete(Vec::new());
        let mut buffer = [0; 8192];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            #[cfg(unix)]
            match pipe_ready(&pipe, remaining) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
            #[cfg(windows)]
            if !windows_fixture::pipe_ready(&pipe)? {
                std::thread::sleep(remaining.min(Duration::from_millis(2)));
                continue;
            }
            match pipe.read(&mut buffer) {
                Ok(0) => return Ok(output),
                Ok(count) => {
                    // Discard stderr and keep draining after overflow. A partial
                    // version or device identity must never reach the parser.
                    if let (Some(limit), DrainedOutput::Complete(bytes)) =
                        (capture_limit, &mut output)
                    {
                        if count > limit - bytes.len() {
                            output = DrainedOutput::Overflow;
                        } else {
                            bytes.extend_from_slice(&buffer[..count]);
                        }
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    })
}

async fn run_piped(
    command: &mut Command,
    password: Option<&str>,
    timeout: Duration,
) -> TestResult<String> {
    let mut owned = OwnedChild::spawn(command)?;
    let deadline = Instant::now() + timeout;
    let child = owned.child.as_mut().ok_or("missing helper")?;
    let stdout = drain_pipe(
        child.stdout.take().ok_or("missing stdout")?,
        Some(64 * 1024),
        deadline,
    )?;
    let stderr = drain_pipe(child.stderr.take().ok_or("missing stderr")?, None, deadline)?;
    if let Some(password) = password {
        let mut input = child
            .stdin
            .take()
            .ok_or("missing private credential input")?;
        writeln!(input, "{password}")?;
    }
    loop {
        if Instant::now() >= deadline {
            return Err("engine helper or pipe exceeded its deadline".into());
        }
        if let Some(status) = child.try_wait()? {
            if stdout.is_finished() && stderr.is_finished() {
                let output = stdout.join().map_err(|_| "stdout reader failed")??;
                stderr.join().map_err(|_| "stderr reader failed")??;
                let pid = child.id();
                owned.confirm_tree_stopped(pid, deadline)?;
                owned.child.take();
                if !status.success() {
                    return Err("isolated engine helper failed; private output omitted".into());
                }
                let DrainedOutput::Complete(bytes) = output else {
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "Engine helper stdout exceeded 64 KiB",
                    )
                    .into());
                };
                return Ok(String::from_utf8(bytes)?);
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(unix)]
fn path_string(path: &Path) -> TestResult<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        "test path cannot be represented without loss at the protocol boundary".into()
    })
}

fn field_mut<'a>(value: &'a mut Value, key: &str) -> TestResult<&'a mut Value> {
    let Value::Map(entries) = value else {
        return Err("unexpected baseline configuration map".into());
    };
    entries
        .iter_mut()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, v)| v)
        .ok_or_else(|| format!("missing baseline configuration field {key}").into())
}

fn set(value: &mut Value, key: &str, replacement: Value) -> TestResult {
    let Value::Map(entries) = value else {
        return Err("unexpected baseline configuration map".into());
    };
    if let Some((_, v)) = entries.iter_mut().find(|(k, _)| k.as_str() == Some(key)) {
        *v = replacement;
    } else {
        entries.push((Value::from(key), replacement));
    }
    Ok(())
}

fn configure_state(home: &Path, address: &str) -> TestResult<String> {
    let path = home.join("setting.dat");
    let bytes = crate::setting_dat::bytes(home)?;
    let mut cursor = io::Cursor::new(&bytes);
    let mut root = rmpv::decode::read_value(&mut cursor)?;
    if cursor.position() != bytes.len() as u64 || root["1"].as_i64() != Some(54) {
        return Err("unexpected v2.33.2 MessagePack configuration schema".into());
    }
    // These numeric wire tags are specific to the verified v2.33.2 baseline.
    // Preserve every unknown value and do not apply this schema to other versions.
    set(&mut root, "2", Value::Array(Vec::new()))?;
    let gui = field_mut(&mut root, "4")?;
    let api_key = gui["6"]
        .as_str()
        .ok_or("generated API key missing")?
        .to_owned();
    if api_key.len() < 20 || gui["4"].as_str().is_none_or(str::is_empty) {
        return Err("isolated GUI credentials were not generated".into());
    }
    for (key, value) in [("1", true), ("5", false), ("7", false), ("10", false)] {
        set(gui, key, Value::Boolean(value))?;
    }
    set(gui, "2", Value::from(address))?;
    let options = field_mut(&mut root, "5")?;
    set(
        options,
        "1",
        Value::Array(vec![Value::from("tcp://127.0.0.1:0")]),
    )?;
    set(options, "2", Value::Array(Vec::new()))?;
    for key in ["3", "4", "10", "12", "13", "59", "74", "79", "81"] {
        set(options, key, Value::Boolean(false))?;
    }
    set(options, "17", Value::from(-1))?;
    set(options, "24", Value::from(0))?;
    set(options, "99", Value::from("127.0.0.1:0"))?;
    set(field_mut(&mut root, "12")?, "0", Value::Boolean(false))?;
    let mut encoded = Vec::new();
    rmpv::encode::write_value(&mut encoded, &root)?;
    fs::write(&path, encoded)?;
    for name in ["setting.dat", "key.pem", "cert.pem"] {
        protect_file(&home.join(name))?;
    }
    Ok(api_key)
}

fn protect_file(path: &Path) -> TestResult {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        let _ = path;
    } // Files inherit the private, protected directory DACL.
    Ok(())
}

#[cfg(windows)]
fn protected_windows_acl(path: &Path, require_protected: bool) -> TestResult<bool> {
    Ok(windows_fixture::private_acl(
        path,
        require_protected,
        &windows_sid()?,
    )?)
}

fn baseline_version_output(text: &str) -> bool {
    // The verified Windows build emits console-init logs before the result.
    let mut versions = text
        .lines()
        .filter_map(|line| line.strip_prefix("verysync "));
    let version = versions
        .next()
        .and_then(|line| line.split_whitespace().next());
    version == Some(verysync_sidecar::BASELINE_ENGINE_VERSION) && versions.next().is_none()
}

fn device_id_output(text: &str) -> Option<&str> {
    let mut candidates = text.lines().map(str::trim).filter(|line| {
        let parts: Vec<_> = line.split('-').collect();
        parts.len() == 8
            && parts.iter().all(|part| {
                part.len() == 7
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c))
            })
    });
    let id = candidates.next()?;
    if candidates.next().is_some() {
        None
    } else {
        Some(id)
    }
}
