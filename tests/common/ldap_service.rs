//! Explicit test-only LDAP peer with an exact retained child and private account.
#[path = "private_fixture_directory.rs"]
pub(crate) mod private_fixture_directory;
use private_fixture_directory as privacy;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};
use verysync_sidecar::admin::GuiCredentials;
type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub struct LdapService {
    child: Option<Child>,
    pub ca_cert: Option<std::path::PathBuf>,
    pub ca_sha256: Option<String>,
    pub leaf_sha256: Option<String>,
    pub address: String,
    pub credentials: GuiCredentials,
    pub python_platform: String,
    observations: std::path::PathBuf,
    password: String,
}
impl LdapService {
    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Only the strict LDAP child reads the handoff.
    pub fn from_handoff(root: &Path, data: &serde_json::Value) -> TestResult<Self> {
        let password = data["password"]
            .as_str()
            .ok_or("missing peer credential")?
            .to_owned();
        Ok(Self {
            child: None,
            address: data["address"].as_str().ok_or("missing address")?.into(),
            observations: root.join("ldap-observations.jsonl"),
            credentials: GuiCredentials::new("ldap-test-user", password.clone())?,
            password,
            python_platform: String::new(),
            ca_cert: None,
            ca_sha256: None,
            leaf_sha256: None,
        })
    }
    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Only the strict LDAP parent writes the handoff.
    pub fn handoff(&self) -> serde_json::Value {
        serde_json::json!({"address":self.address,"password":self.password})
    }

    pub fn start(root: &Path) -> TestResult<Self> {
        Self::start_transport(root, "plain")
    }
    pub fn start_transport(root: &Path, transport: &str) -> TestResult<Self> {
        Self::start_with_fixture(root, transport, None, false, None)
    }
    #[allow(dead_code)] // Used by the separate strict public-CA native target.
    pub fn start_public_tls(root: &Path, manifest: &Path) -> TestResult<Self> {
        Self::start_with_fixture(root, "tls", Some(manifest), false, None)
    }
    #[allow(dead_code)] // Used by the separate strict public-CA native target.
    pub fn start_public_starttls(root: &Path, manifest: &Path) -> TestResult<Self> {
        Self::start_with_fixture(root, "starttls", Some(manifest), false, None)
    }
    #[allow(dead_code)] // Used by the strict LDAP target only.
    pub fn start_private_ca_tls(root: &Path) -> TestResult<Self> {
        Self::start_with_fixture(root, "tls", None, true, None)
    }
    #[allow(dead_code)] // Used by the strict LDAP target only.
    pub fn start_private_ca_starttls(root: &Path) -> TestResult<Self> {
        Self::start_with_fixture(root, "starttls", None, true, None)
    }
    #[cfg(target_os = "linux")]
    #[allow(dead_code)] // Used by the strict LDAP target only.
    pub fn start_shared_private_ca(
        root: &Path,
        transport: &str,
        shared: &SharedPrivateCa,
    ) -> TestResult<Self> {
        let service = Self::start_with_fixture(root, transport, None, false, Some(&shared.dir))?;
        if service.ca_sha256.as_ref() != Some(&shared.ca_sha256)
            || service.leaf_sha256.as_ref() != Some(&shared.leaf_sha256)
            || service.ca_cert.as_ref() != Some(&shared.ca_cert)
        {
            return Err("shared LDAP certificate changed".into());
        }
        Ok(service)
    }
    fn start_with_fixture(
        root: &Path,
        transport: &str,
        public_manifest: Option<&Path>,
        private: bool,
        shared: Option<&Path>,
    ) -> TestResult<Self> {
        privacy::protect_directory(root)?;
        let python = crate::test_scripts::service_python("VERYSYNC_STORAGE_TEST_PYTHON")
            .ok_or("explicit private LDAP test Python required")?;
        let mut random = [0; 24];
        getrandom::fill(&mut random).map_err(|_| "private LDAP randomness failed")?;
        let password: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let credentials = GuiCredentials::new("ldap-test-user", password.clone())?;
        let child = Command::new(python)
            .arg(crate::test_scripts::directory().join("ldap-test-service.py"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(root.join("private-ldap-peer.log"))?)
            .spawn()?;
        let mut service = Self {
            child: Some(child),
            ca_cert: None,
            ca_sha256: None,
            leaf_sha256: None,
            address: String::new(),
            credentials,
            python_platform: String::new(),
            observations: root.join("ldap-observations.jsonl"),
            password,
        };
        let child = service.child.as_mut().ok_or("LDAP peer owner absent")?;
        let mut input = child.stdin.take().ok_or("LDAP peer input absent")?;
        serde_json::to_writer(
            &mut input,
            &serde_json::json!({"root":root,"dn":"uid=ldap-test-user,dc=example,dc=test","password":service.password,"transport":transport,"public_tls_manifest":public_manifest,"private_ca":private,"private_ca_dir":shared}),
        )?;
        input.write_all(b"\n")?;
        drop(input);
        let output = child.stdout.take().ok_or("LDAP peer readiness absent")?;
        let (sender, receiver) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut line = Vec::new();
            let result = BufReader::new(output.take(8193))
                .read_until(b'\n', &mut line)
                .map(|_| line);
            let _ = sender.send(result);
        });
        let line = match receiver.recv_timeout(Duration::from_secs(12)) {
            Ok(result) => result?,
            Err(_) => {
                service.stop()?;
                let _ = reader.join();
                return Err("private LDAP peer readiness timed out".into());
            }
        };
        reader.join().map_err(|_| "LDAP readiness reader failed")?;
        if line.len() > 8192 || !line.ends_with(b"\n") {
            return Err("bounded LDAP readiness required".into());
        }
        let ready: serde_json::Value = serde_json::from_slice(&line)?;
        let port = ready["port"]
            .as_u64()
            .filter(|p| *p > 0 && *p <= 65535 && *p != 18886)
            .ok_or("LDAP peer port invalid")?;
        if ready["ready"] != true
            || ready["loopback_only"] != true
            || ready["protocol"] != "ldap"
            || ready["transport"] != transport
            || ready["public_ca"] != public_manifest.is_some()
        {
            return Err("private LDAP readiness contract failed".into());
        }
        privacy::verify_private_directory(root)?;
        if transport != "plain" && shared.is_none() {
            privacy::verify_private_file(&root.join("synthetic-ldap-key.pem"))?;
        }
        if ready["private_ca"] != (private || shared.is_some()) {
            return Err("unexpected LDAP trust mode".into());
        }
        if private || shared.is_some() {
            let ca = std::path::PathBuf::from(ready["ca_cert"].as_str().ok_or("missing CA path")?);
            privacy::verify_private_file(&ca)?;
            if ca.canonicalize()?
                != shared
                    .unwrap_or(root)
                    .join("private-ca.pem")
                    .canonicalize()?
            {
                return Err("unexpected LDAP CA path".into());
            }
            service.ca_cert = Some(ca);
            service.ca_sha256 = Some(
                ready["ca_sha256"]
                    .as_str()
                    .ok_or("missing CA digest")?
                    .into(),
            );
            service.leaf_sha256 = Some(
                ready["leaf_sha256"]
                    .as_str()
                    .ok_or("missing leaf digest")?
                    .into(),
            );
        }
        service.address = format!("127.0.0.1:{port}");
        service.python_platform = ready["python_platform"]
            .as_str()
            .ok_or("LDAP helper platform absent")?
            .to_owned();
        Ok(service)
    }
    pub fn unknown_user(&self) -> TestResult<GuiCredentials> {
        Ok(GuiCredentials::new(
            "unrecognized-user",
            self.password.clone(),
        )?)
    }
    pub fn observations(&self) -> TestResult<Vec<serde_json::Value>> {
        let text = std::fs::read_to_string(&self.observations)?;
        text.lines()
            .map(|line| Ok(serde_json::from_str(line)?))
            .collect()
    }
    pub fn stop(&mut self) -> TestResult<()> {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                child.kill()?;
            }
            child.wait()?;
            self.child = None;
        }
        Ok(())
    }
}
impl Drop for LdapService {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code)] // Used by the strict LDAP target only.
pub struct SharedPrivateCa {
    pub dir: std::path::PathBuf,
    pub ca_cert: std::path::PathBuf,
    pub ca_sha256: String,
    pub leaf_sha256: String,
}
#[cfg(target_os = "linux")]
#[allow(dead_code)] // Used by the strict LDAP target only.
pub fn issue_shared_private_ca_bundle(dir: &Path) -> TestResult<SharedPrivateCa> {
    std::fs::create_dir(dir)?;
    privacy::protect_directory(dir)?;
    let python = crate::test_scripts::service_python("VERYSYNC_STORAGE_TEST_PYTHON")
        .ok_or("private interpreter required")?;
    let issue = r#"import json, sys, private_tls_fixture
from pathlib import Path
bundle=private_tls_fixture.issue_ephemeral_ca_bundle(Path(sys.argv[1]), ca_cn="Isolated LDAP test CA",
    ca_pem_name="private-ca.pem",leaf_cert_name="synthetic-ldap-cert.pem",leaf_key_name="synthetic-ldap-key.pem")
print(json.dumps(bundle["sha256"]))"#;
    let result = Command::new(python)
        .current_dir(crate::test_scripts::directory())
        .args(["-B", "-c", issue])
        .arg(dir)
        .output()?;
    if !result.status.success() {
        return Err("shared LDAP issuance failed".into());
    }
    privacy::verify_private_directory(dir)?;
    privacy::verify_private_file(&dir.join("synthetic-ldap-key.pem"))?;
    let digests: std::collections::HashMap<std::path::PathBuf, String> =
        serde_json::from_slice(&result.stdout)?;
    let ca_cert = dir.join("private-ca.pem");
    Ok(SharedPrivateCa {
        ca_sha256: digests[&ca_cert].clone(),
        leaf_sha256: digests[&dir.join("synthetic-ldap-cert.pem")].clone(),
        ca_cert,
        dir: dir.into(),
    })
}
