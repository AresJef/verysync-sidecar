//! Explicit test-only protocol peer; never called by library code or Cargo build.
#[path = "private_fixture_directory.rs"]
pub(crate) mod private_fixture_directory;
#[path = "ready.rs"]
mod readiness;
use crate::private_peer_process::{PrivateServiceProcess, TestResult};
use private_fixture_directory as privacy;
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use verysync_sidecar::sync::{
    NativeTimeoutOverride, StorageBackend, StorageProtocol, StorageRemoteUri, StorageTarget,
};

pub fn remote_target(protocol: StorageProtocol, address: &str) -> TestResult<StorageTarget> {
    let uri = StorageRemoteUri::parse(protocol, address)?;
    let backend = match protocol {
        StorageProtocol::Ftp => StorageBackend::Ftp(uri),
        StorageProtocol::Sftp => StorageBackend::Sftp {
            uri,
            key: None,
            channels: None,
            compression: None,
            insecure_tls: Some(true),
        },
        StorageProtocol::WebDav => StorageBackend::WebDav {
            uri,
            insecure_tls: None,
        },
        StorageProtocol::Smb => StorageBackend::Smb {
            uri,
            guest: None,
            domain: None,
        },
    };
    Ok(StorageTarget::new(
        backend,
        1,
        NativeTimeoutOverride::Seconds(std::num::NonZeroU16::new(6).unwrap()),
    )?)
}

// Exercise the same snapshot admission as a caller editing a native readback.
pub fn configured_target(
    endpoint: &verysync_sidecar::sync::StorageEndpoint,
    settings: serde_json::Value,
) -> TestResult<StorageTarget> {
    let mut value = serde_json::to_value(endpoint)?;
    value
        .as_object_mut()
        .ok_or("expected endpoint")?
        .extend(settings.as_object().ok_or("expected settings")?.clone());
    let snapshot = serde_json::from_value(value)?;
    Ok(StorageTarget::from_snapshot(
        &snapshot,
        verysync_sidecar::PathStyle::Unix,
    )?)
}

pub struct Service {
    child: PrivateServiceProcess,
    pub ca_cert: Option<std::path::PathBuf>,
    pub ca_sha256: Option<String>,
    pub leaf_sha256: Option<String>,
    pub endpoint: StorageTarget,
    pub bad_endpoint: StorageTarget,
    pub share: PathBuf,
    #[allow(dead_code)] // Only the opt-in archive target reads peer observations.
    pub observation_log: PathBuf,
    pub python_platform: String,
}
#[derive(Clone, Copy)]
enum ServerTls {
    Off,
    SelfSigned,
    PrivateCa,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum FtpPeerMode {
    Password,
    ObservedPassword,
    Anonymous,
}

impl Service {
    pub fn start(
        protocol: StorageProtocol,
        root: &Path,
        write_delay: Duration,
    ) -> TestResult<Self> {
        Self::configured(
            protocol,
            root,
            write_delay,
            ServerTls::Off,
            None,
            FtpPeerMode::Password,
            false,
        )
    }
    #[allow(dead_code)] // Shared fixture modules are compiled by separate targets.
    pub fn start_https(root: &Path) -> TestResult<Self> {
        Self::configured(
            StorageProtocol::WebDav,
            root,
            Duration::ZERO,
            ServerTls::SelfSigned,
            None,
            FtpPeerMode::Password,
            false,
        )
    }
    #[allow(dead_code)] // Only the strict HTTPS native case selects this fixture.
    pub fn start_private_ca_https(root: &Path) -> TestResult<Self> {
        Self::configured(
            StorageProtocol::WebDav,
            root,
            Duration::ZERO,
            ServerTls::PrivateCa,
            None,
            FtpPeerMode::Password,
            false,
        )
    }
    #[allow(dead_code)] // Shared fixture module, separate native test targets.
    pub fn start_smb_auth(root: &Path, mode: &str) -> TestResult<Self> {
        if !matches!(mode, "domain" | "guest") {
            return Err("unknown explicit SMB test policy".into());
        }
        Self::configured(
            StorageProtocol::Smb,
            root,
            Duration::ZERO,
            ServerTls::Off,
            Some(mode),
            FtpPeerMode::Password,
            false,
        )
    }
    #[allow(dead_code)] // Only the archive target requests FTP observations.
    pub fn start_observed_ftp(root: &Path) -> TestResult<Self> {
        Self::configured(
            StorageProtocol::Ftp,
            root,
            Duration::ZERO,
            ServerTls::Off,
            None,
            FtpPeerMode::ObservedPassword,
            false,
        )
    }
    #[allow(dead_code)] // Only the explicit anonymous FTP native case selects it.
    pub fn start_anonymous_ftp(root: &Path) -> TestResult<Self> {
        Self::configured(
            StorageProtocol::Ftp,
            root,
            Duration::ZERO,
            ServerTls::Off,
            None,
            FtpPeerMode::Anonymous,
            false,
        )
    }
    #[allow(dead_code)] // Only the archive target requests this strict peer.
    pub fn start_key_only_sftp(root: &Path) -> TestResult<Self> {
        Self::configured(
            StorageProtocol::Sftp,
            root,
            Duration::ZERO,
            ServerTls::Off,
            None,
            FtpPeerMode::Password,
            true,
        )
    }
    fn configured(
        protocol: StorageProtocol,
        root: &Path,
        write_delay: Duration,
        tls: ServerTls,
        smb_auth: Option<&str>,
        ftp_mode: FtpPeerMode,
        sftp_key_only: bool,
    ) -> TestResult<Self> {
        if ftp_mode != FtpPeerMode::Password && protocol != StorageProtocol::Ftp {
            return Err("FTP peer policy requires the explicit FTP protocol".into());
        }
        let private = matches!(tls, ServerTls::PrivateCa);
        let tls = !matches!(tls, ServerTls::Off);
        if write_delay.as_millis() > 100 {
            return Err("bounded write delay is test-only".into());
        }
        let python = crate::test_scripts::service_python("VERYSYNC_STORAGE_TEST_PYTHON")
            .ok_or("explicit private storage test interpreter required")?;
        let share = root.join("synthetic-share");
        if share.try_exists()? {
            privacy::verify_private_directory(&share)?;
        } else {
            std::fs::create_dir_all(&share)?;
            privacy::protect_directory(&share)?;
        }
        let tls_dir = root.join("private-tls");
        if tls {
            std::fs::create_dir(&tls_dir)?;
            privacy::protect_directory(&tls_dir)?;
        }
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|_| "OS randomness unavailable")?;
        let user: String = random[..8].iter().map(|b| format!("{b:02x}")).collect();
        let password: String = random[8..].iter().map(|b| format!("{b:02x}")).collect();
        let name = match protocol {
            StorageProtocol::Ftp => "ftp",
            StorageProtocol::Sftp => "sftp",
            StorageProtocol::Smb => "smb",
            StorageProtocol::WebDav => "webdav",
        };
        let placeholder = remote_target(
            protocol,
            &format!(
                "{}://127.0.0.1/",
                if protocol == StorageProtocol::WebDav {
                    "http"
                } else {
                    name
                }
            ),
        )?;
        let observation_log = root.join("private-service.log");
        let child = PrivateServiceProcess::spawn(
            Command::new(python)
                .arg(crate::test_scripts::directory().join("storage-test-services.py"))
                .args(["--protocol", name]),
            &observation_log,
        )?;
        let mut service = Self {
            child,
            ca_cert: None,
            ca_sha256: None,
            leaf_sha256: None,
            endpoint: placeholder.clone(),
            bad_endpoint: placeholder,
            share,
            observation_log,
            python_platform: String::new(),
        };
        let mut configuration = serde_json::json!({"root":service.share,"user":user,"password":password,"write_delay_ms":write_delay.as_millis(),"tls":tls,"smb_auth":smb_auth});
        if tls {
            configuration["tls_dir"] = serde_json::to_value(&tls_dir)?;
            configuration["private_ca"] = private.into();
        }
        if ftp_mode != FtpPeerMode::Password {
            configuration["record_ftp_events"] = true.into();
        }
        if ftp_mode == FtpPeerMode::Anonymous {
            configuration["ftp_anonymous"] = true.into();
        }
        if sftp_key_only {
            configuration["sftp_key_only"] = true.into();
        }
        let ready = service.child.ready(&configuration, name)?;
        let port = ready["port"]
            .as_u64()
            .filter(|p| *p > 0 && *p <= 65535 && *p != 18886)
            .ok_or("invalid private service port")?;
        readiness::validate(&ready, name, tls)?;
        if tls {
            privacy::verify_private_directory(&tls_dir)?;
            privacy::verify_private_file(&tls_dir.join("synthetic-webdav-key.pem"))?;
            if ready["private_ca"] != private {
                return Err("unexpected WebDAV trust mode".into());
            }
            if private {
                let path = PathBuf::from(ready["ca_cert"].as_str().ok_or("missing CA")?);
                if !path.is_absolute()
                    || path.file_name() != Some("private-ca.pem".as_ref())
                    || path.parent().ok_or("missing CA parent")?.canonicalize()?
                        != tls_dir.canonicalize()?
                {
                    return Err("unexpected CA path".into());
                }
                privacy::verify_private_file(&path)?;
                service.ca_cert = Some(path);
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
        }
        service.python_platform = ready["python_platform"]
            .as_str()
            .ok_or("helper platform classification absent")?
            .to_owned();
        let scheme = if protocol == StorageProtocol::WebDav {
            if tls {
                "https"
            } else {
                "http"
            }
        } else {
            name
        };
        let path = if protocol == StorageProtocol::Smb {
            "/synthetic/"
        } else {
            "/"
        };
        let host = if private { "localhost" } else { "127.0.0.1" };
        let endpoint = remote_target(protocol, &format!("{scheme}://{host}:{port}{path}"))?;
        service.endpoint = if ftp_mode == FtpPeerMode::Anonymous {
            endpoint
                .clone()
                .credentials("anonymous", "anonymous@synthetic.invalid")?
        } else if smb_auth == Some("guest") {
            configured_target(endpoint.endpoint(), serde_json::json!({"guest":true}))?
        } else {
            let endpoint = endpoint.clone().credentials(&user, &password)?;
            if smb_auth == Some("domain") {
                configured_target(
                    endpoint.endpoint(),
                    serde_json::json!({"domain":"VS-SYNTHETIC"}),
                )?
            } else {
                endpoint
            }
        };
        service.bad_endpoint =
            endpoint.credentials(&user, "deliberately-incorrect-synthetic-password")?;
        Ok(service)
    }
    pub fn stop(&mut self) -> TestResult<()> {
        self.child.stop()
    }
}
