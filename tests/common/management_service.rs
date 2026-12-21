//! Exact retained child for a test-only TLS origin and private authenticated proxies.
#[allow(clippy::duplicate_mod)] // Also compiled without LDAP by the control reliability target.
#[path = "private_fixture_directory.rs"]
mod privacy;
use crate::private_peer_process::{PrivateServiceProcess, TestResult};
use std::{
    io::Read,
    path::{Path, PathBuf},
    process::Command,
};
use verysync_sidecar::{ManagementEndpoint, ManagementProxy};

pub struct ManagementService {
    child: PrivateServiceProcess,
    root: PathBuf,
    origin_port: u16,
    proxy_port: u16,
    tls_proxy_port: u16,
    password: String,
    pub python_platform: String,
}
impl ManagementService {
    pub fn start(root: &Path, backend_port: u16) -> TestResult<Self> {
        Self::start_fixture(root, backend_port, None)
    }

    pub fn start_with_lost_gui_reply(
        root: &Path,
        backend_port: u16,
        native_ca: &[u8],
    ) -> TestResult<Self> {
        Self::start_fixture(root, backend_port, Some(std::str::from_utf8(native_ca)?))
    }

    fn start_fixture(root: &Path, backend_port: u16, native_ca: Option<&str>) -> TestResult<Self> {
        std::fs::create_dir(root)?;
        privacy::protect_directory(root)?;
        let python = crate::test_scripts::service_python("VERYSYNC_STORAGE_TEST_PYTHON")
            .ok_or("explicit private management test Python required")?;
        let mut random = [0; 24];
        getrandom::fill(&mut random).map_err(|_| "management fixture entropy failed")?;
        let password: String = random.iter().map(|v| format!("{v:02x}")).collect();
        let child = PrivateServiceProcess::spawn(
            Command::new(python)
                .arg(crate::test_scripts::directory().join("management-test-service.py")),
            &root.join("private-management-peer.log"),
        )?;
        let mut service = Self {
            child,
            root: root.into(),
            origin_port: 0,
            proxy_port: 0,
            tls_proxy_port: 0,
            password,
            python_platform: String::new(),
        };
        let configuration = serde_json::json!({"root":root,"backend_port":backend_port,
            "username":"isolated-proxy-user","password":service.password,
            "native_tls_ca_for_lost_gui_reply":native_ca});
        let ready = service
            .child
            .ready(&configuration, "management")
            .inspect_err(|_| eprintln!("{}", service.startup_diagnostic()))?;
        let port = |key| -> TestResult<u16> {
            Ok(ready[key]
                .as_u64()
                .filter(|v| *v > 0 && *v <= 65535 && *v != 18886)
                .ok_or("management fixture port invalid")? as u16)
        };
        privacy::verify_private_directory(root)?;
        privacy::verify_private_file(&root.join("server.key"))?;
        service.python_platform = ready["python_platform"]
            .as_str()
            .ok_or("management peer platform absent")?
            .to_owned();
        service.origin_port = port("origin_port")?;
        service.proxy_port = port("proxy_port")?;
        service.tls_proxy_port = port("tls_proxy_port")?;
        Ok(service)
    }
    fn startup_diagnostic(&self) -> serde_json::Value {
        let mut bytes = Vec::new();
        let state = std::fs::File::open(self.root.join("management-startup.json"))
            .ok()
            .and_then(|file| file.take(1025).read_to_end(&mut bytes).ok())
            .filter(|_| bytes.len() <= 1024)
            .and_then(|_| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        let phase = state
            .as_ref()
            .and_then(|value| value["phase"].as_str())
            .filter(|phase| {
                matches!(
                    *phase,
                    "loading_crypto"
                        | "creating_certificates"
                        | "certificates_ready"
                        | "binding_origin"
                        | "binding_http_proxy"
                        | "binding_https_proxy"
                        | "ready"
                )
            })
            .unwrap_or("unavailable");
        let elapsed_millis = state
            .as_ref()
            .and_then(|value| value["elapsed_millis"].as_u64());
        let child_exited = self.child.exited();
        let private_stderr_bytes = std::fs::metadata(self.root.join("private-management-peer.log"))
            .ok()
            .map(|metadata| metadata.len());
        serde_json::json!({"management_peer_startup_failure": {
            "phase": phase, "phase_elapsed_millis": elapsed_millis,
            "child_exited": child_exited, "private_stderr_bytes": private_stderr_bytes,
            "readiness_timeout_seconds": 12
        }})
    }
    pub fn endpoint(&self, correct_hostname: bool) -> TestResult<ManagementEndpoint> {
        let host = if correct_hostname {
            "localhost"
        } else {
            "127.0.0.1"
        };
        Ok(ManagementEndpoint::http(&format!(
            "https://{host}:{}/",
            self.origin_port
        ))?)
    }
    pub fn redirect_endpoint(&self) -> TestResult<ManagementEndpoint> {
        Ok(ManagementEndpoint::http(&format!(
            "https://localhost:{}/redirect/",
            self.origin_port
        ))?)
    }
    pub fn proxy(&self, tls: bool) -> TestResult<ManagementProxy> {
        let (scheme, port) = if tls {
            ("https", self.tls_proxy_port)
        } else {
            ("http", self.proxy_port)
        };
        Ok(
            ManagementProxy::new(&format!("{scheme}://localhost:{port}/"))?
                .basic_auth("isolated-proxy-user", &self.password)?,
        )
    }
    pub fn pem(&self) -> TestResult<Vec<u8>> {
        Ok(std::fs::read(self.root.join("ca.pem"))?)
    }
    pub fn der(&self) -> TestResult<Vec<u8>> {
        Ok(std::fs::read(self.root.join("ca.der"))?)
    }
    pub fn observations(&self) -> TestResult<Vec<serde_json::Value>> {
        crate::private_peer_process::observations(&self.root.join("management-observations.jsonl"))
    }
    pub fn stop(&mut self) -> TestResult<()> {
        self.child.stop()
    }
}
