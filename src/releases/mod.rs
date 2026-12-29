//! Select a fixed program archive for the machine that will run it.
//!
//! Parse a [`PinnedVersion`] and choose the OS, architecture and build with
//! [`ProgramTarget`]. Use [`OfficialProgram::select`] to look up that exact
//! combination or [`official_programs`] to list the catalog offline.
//! A valid version string alone does not guarantee a catalog entry.
//!
//! Keep the archive digest separate from the extracted executable digest.
//! Selection neither downloads the archive nor certifies runtime compatibility.
//!
//! See [program sources](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/program-sources.md) for an offline example.
//! For an explicit download, follow [program preparation](https://github.com/AresJef/verysync-sidecar/blob/v0.3.0/docs/public/program-preparation.md).
use crate::{Error, Result, BASELINE_ENGINE_VERSION};
use serde::Deserialize;
use url::Url;

/// An explicitly pinned numeric upstream version. No moving version selectors.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct PinnedVersion(String);
crate::internal::redact::private_debug!(PinnedVersion);
impl std::str::FromStr for PinnedVersion {
    type Err = Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::new(value).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("PinnedVersion::from_str", Validate, Some("value")),
            )
        })
    }
}

impl PinnedVersion {
    /// Accept canonical vMAJOR.MINOR.PATCH; this does not add it to the catalog.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the release name is not a supported v-prefixed version. Returns
    /// `LimitExceeded` when input exceeds its size budget.
    pub fn new(value: &str) -> Result<Self> {
        if value.len() > 33 {
            return Err(Error::LimitExceeded {
                resource: crate::LimitResource::InputBytes,
                limit: 33,
                context: crate::error::context!("PinnedVersion::new", Validate, Some("value")),
            });
        }
        let parts: Vec<_> = value.strip_prefix('v').unwrap_or("").split('.').collect();
        if parts.len() != 3
            || parts.iter().any(|p| {
                p.is_empty()
                    || !p.bytes().all(|b| b.is_ascii_digit())
                    || (p.len() > 1 && p.starts_with('0'))
                    || p.parse::<u32>().is_err()
            })
        {
            return Err(Error::InvalidInput {
                reason: "version must be an explicit canonical vMAJOR.MINOR.PATCH",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("PinnedVersion::new", Validate, Some("value")),
            });
        }
        Ok(Self(value.to_owned()))
    }
    /// Exact pinned version, including its v prefix.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Official program OS family; independent of the Rust controller's host.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ProgramOs {
    /// Official macOS artifacts (upstream runtime reports darwin).
    MacOs,
    /// Official Windows artifacts.
    Windows,
    /// Official Linux artifacts.
    Linux,
}
impl ProgramOs {
    fn id(self) -> &'static str {
        match self {
            Self::MacOs => "macos",
            Self::Windows => "windows",
            Self::Linux => "linux",
        }
    }
}
/// Exact official architecture labels; ARM families and endianness are distinct.
/// The label alone does not establish libc, floating-point ABI or minimum OS.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ProgramArchitecture {
    /// Official 386 label.
    X86,
    /// Official amd64 label.
    Amd64,
    /// Official arm64 label.
    Arm64,
    /// Official arm label; ABI conditions require separate inspection.
    Arm,
    /// Official armhf label, not an alias of arm or armv6.
    ArmHf,
    /// Official armv6 label.
    ArmV6,
    /// Official mips label.
    Mips,
    /// Official mipsle label.
    MipsLe,
    /// Official mips64 label.
    Mips64,
    /// Official mips64le label.
    Mips64Le,
    /// Official ppc64le label.
    Ppc64Le,
    /// Official riscv64 label.
    RiscV64,
    /// Official s390x label.
    S390x,
    /// Official loong64 label.
    Loong64,
}
impl ProgramArchitecture {
    fn id(self) -> &'static str {
        match self {
            Self::X86 => "386",
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
            Self::Arm => "arm",
            Self::ArmHf => "armhf",
            Self::ArmV6 => "armv6",
            Self::Mips => "mips",
            Self::MipsLe => "mipsle",
            Self::Mips64 => "mips64",
            Self::Mips64Le => "mips64le",
            Self::Ppc64Le => "ppc64le",
            Self::RiscV64 => "riscv64",
            Self::S390x => "s390x",
            Self::Loong64 => "loong64",
        }
    }
}
/// Explicit standard/legacy selection; there is no silent fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BuildVariant {
    /// Official standard build.
    Standard,
    /// Separately published official legacy build.
    Legacy,
}
impl BuildVariant {
    fn id(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Legacy => "legacy",
        }
    }
}
/// Exact requested program tuple, without guessing from the controller triple.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ProgramTarget {
    os: ProgramOs,
    architecture: ProgramArchitecture,
    variant: BuildVariant,
}
impl ProgramTarget {
    /// Construct a request only. OfficialProgram::select checks listed availability.
    pub fn new(os: ProgramOs, architecture: ProgramArchitecture, variant: BuildVariant) -> Self {
        Self {
            os,
            architecture,
            variant,
        }
    }
    /// Selected official OS family.
    pub fn os(self) -> ProgramOs {
        self.os
    }
    /// Selected exact official architecture family.
    pub fn architecture(self) -> ProgramArchitecture {
        self.architecture
    }
    /// Explicitly selected build family.
    pub fn variant(self) -> BuildVariant {
        self.variant
    }
    /// Catalog identifier, not a native filesystem path.
    pub fn id(self) -> String {
        format!(
            "{}-{}-{}",
            self.os.id(),
            self.architecture.id(),
            self.variant.id()
        )
    }
}
/// Expected archive encoding, not inferred from a caller's local OS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArchiveFormat {
    /// ZIP archive.
    Zip,
    /// gzip-compressed tar archive.
    TarGz,
}
/// Recorded compatibility conditions; a package's existence is not runtime proof.
#[derive(Clone)]
pub struct ProgramAbi {
    /// Candidate Rust controller triples, distinct from the upstream executable ABI.
    pub controller_target_candidates: Vec<String>,
    /// Actual extent of upstream runtime ABI evidence; unknown remains explicit.
    pub runtime_abi_note: String,
    /// Mapping confidence and remaining validation conditions.
    pub mapping_note: String,
    /// Reported minimum OS family/conditions, not a tested minimum guarantee.
    pub minimum_os_note: String,
    /// Whether the exact minimum OS has separate runtime evidence.
    pub minimum_os_runtime_verified: bool,
}
crate::internal::redact::private_debug!(ProgramAbi);
/// One immutable fixed official artifact, with its archive SHA-256.
/// Construction performs no filesystem access, HTTP request or execution.
#[derive(Clone)]
pub struct OfficialProgram {
    #[cfg(feature = "download")]
    pub(crate) bundled: bool,
    version: PinnedVersion,
    target: ProgramTarget,
    url: Url,
    filename: String,
    sha256: [u8; 32],
    binary_sha256: Option<[u8; 32]>,
    bytes: u64,
    format: ArchiveFormat,
    executable_name: String,
    abi: ProgramAbi,
}

impl std::fmt::Debug for OfficialProgram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The filename is also part of the caller's URL path.
        f.debug_struct("OfficialProgram")
            .field("version", &self.version)
            .field("target", &self.target)
            .field("bytes", &self.bytes)
            .field("format", &self.format)
            .field("has_binary_pin", &self.binary_sha256.is_some())
            .finish_non_exhaustive()
    }
}

crate::internal::redact::private_debug!(PinnedProgramSpec);

/// Caller-authenticated artifact metadata. A pin does not certify the publisher
/// or change the version policy used when connecting to an engine.
#[derive(Clone)]
#[non_exhaustive]
pub struct PinnedProgramSpec {
    /// Canonical numeric version with a leading v.
    version: PinnedVersion,
    /// Exact upstream platform and build variant.
    target: ProgramTarget,
    /// HTTPS or literal loopback URL ending in the original archive filename.
    url: DownloadSourceUrl,
    /// Exact compressed size, at most 256 MiB.
    archive_bytes: u64,
    /// Lowercase hexadecimal archive SHA-256.
    archive_sha256: String,
    /// Encoding matching the archive suffix.
    format: ArchiveFormat,
    /// Single executable filename inside the archive root.
    executable_name: String,
    /// Optional independent lowercase hexadecimal executable SHA-256.
    binary_sha256: Option<String>,
}

impl PinnedProgramSpec {
    /// Describe a pinned archive. The manifest conversion checks cross-field consistency.
    pub fn new(
        version: PinnedVersion,
        target: ProgramTarget,
        url: DownloadSourceUrl,
        archive_bytes: u64,
        archive_sha256: String,
        format: ArchiveFormat,
        executable_name: String,
    ) -> Self {
        Self {
            version,
            target,
            url,
            archive_bytes,
            archive_sha256,
            format,
            executable_name,
            binary_sha256: None,
        }
    }
    /// Add an independent executable digest.
    pub fn with_binary_sha256(mut self, digest: String) -> Self {
        self.binary_sha256 = Some(digest);
        self
    }
    /// Return the selected version.
    pub fn version(&self) -> &PinnedVersion {
        &self.version
    }
    /// Return the selected target.
    pub fn target(&self) -> ProgramTarget {
        self.target
    }
    /// Return the selected url.
    pub fn url(&self) -> &DownloadSourceUrl {
        &self.url
    }
    /// Return the selected archive bytes.
    pub fn archive_bytes(&self) -> u64 {
        self.archive_bytes
    }
    /// Return the selected archive sha256.
    pub fn archive_sha256(&self) -> &str {
        &self.archive_sha256
    }
    /// Return the selected format.
    pub fn format(&self) -> ArchiveFormat {
        self.format
    }
    /// Return the selected executable name.
    pub fn executable_name(&self) -> &str {
        &self.executable_name
    }
    /// Return the selected binary sha256.
    pub fn binary_sha256(&self) -> Option<&str> {
        self.binary_sha256.as_deref()
    }
}

fn pin(text: &str) -> Result<[u8; 32]> {
    crate::internal::hex_digest::decode_fixed(text)
        .filter(|_| !text.bytes().any(|b| b.is_ascii_uppercase()))
        .ok_or(Error::InvalidInput {
            reason: "expected a lowercase SHA-256 digest",
            issue: crate::InputIssue::Format,
            context: crate::error::context!(
                "OfficialProgram::from_pinned_manifest",
                Validate,
                Some("spec")
            ),
        })
}

pub(crate) fn clean_name(name: &str) -> bool {
    !name.is_empty()
        && !name.ends_with(['.', ' '])
        && !name.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
        && !name.chars().any(char::is_control)
        && !matches!(
            name.to_ascii_lowercase().as_str(),
            "archive.part" | "program.part"
        )
}

impl OfficialProgram {
    /// Validate caller-supplied pins without I/O. This does not extend the bundled catalog.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for invalid manifest fields or `UnsupportedProgramTarget` for an
    /// unsupported build.
    pub fn from_pinned_manifest(spec: PinnedProgramSpec) -> Result<Self> {
        let version = spec.version;
        let url = spec.url.into_url();
        let filename = url.path().rsplit('/').next().unwrap_or_default();
        let suffix = match spec.format {
            ArchiveFormat::Zip => ".zip",
            ArchiveFormat::TarGz => ".tar.gz",
        };
        let architecture = spec.target.architecture();
        use ProgramArchitecture::{Amd64, Arm64, X86};
        let supported = match spec.target.os() {
            ProgramOs::Linux => true,
            ProgramOs::Windows => matches!(architecture, X86 | Amd64 | Arm64),
            ProgramOs::MacOs => matches!(architecture, Amd64 | Arm64),
        };
        if !supported {
            return Err(Error::UnsupportedProgramTarget {
                target: spec.target,
                context: crate::error::context!(
                    "OfficialProgram::from_pinned_manifest",
                    Validate,
                    Some("spec")
                ),
            });
        }
        if !(1..=256 * 1024 * 1024).contains(&spec.archive_bytes) {
            return Err(Error::InvalidInput {
                reason: "pinned archive size must be between 1 byte and 256 MiB",
                issue: crate::InputIssue::OutOfRange,
                context: crate::error::context!(
                    "OfficialProgram::from_pinned_manifest",
                    Validate,
                    Some("spec")
                ),
            });
        }
        if !clean_name(&spec.executable_name)
            || !filename.strip_suffix(suffix).is_some_and(clean_name)
            || filename.contains('%')
        {
            return Err(Error::InvalidInput {
                reason: "invalid pinned archive name or executable",
                issue: crate::InputIssue::Format,
                context: crate::error::context!(
                    "OfficialProgram::from_pinned_manifest",
                    Validate,
                    Some("spec")
                ),
            });
        }
        Ok(Self {
            version,
            #[cfg(feature = "download")]
            bundled: false,
            target: spec.target,
            filename: filename.to_owned(),
            url,
            bytes: spec.archive_bytes,
            sha256: pin(&spec.archive_sha256)?,
            binary_sha256: spec.binary_sha256.as_deref().map(pin).transpose()?,
            format: spec.format,
            executable_name: spec.executable_name,
            abi: ProgramAbi {
                controller_target_candidates: Vec::new(),
                runtime_abi_note: "Caller pin only".into(),
                mapping_note: "Not verified by the SDK".into(),
                minimum_os_note: "Unknown".into(),
                minimum_os_runtime_verified: false,
            },
        })
    }
    /// Independently pinned executable digest, if provided by the caller.
    pub fn binary_sha256(&self) -> Option<[u8; 32]> {
        self.binary_sha256
    }

    /// Select a listed version/tuple only; unknown requests never fall back.
    ///
    /// # Errors
    ///
    /// Returns `UnlistedProgramVersion` for an unknown release or `UnsupportedProgramTarget` when
    /// it lacks the requested build.
    pub fn select(version: &PinnedVersion, target: ProgramTarget) -> Result<Self> {
        if version.as_str() != BASELINE_ENGINE_VERSION {
            return Err(Error::UnlistedProgramVersion {
                context: crate::error::context!("OfficialProgram::select", Preflight),
            });
        }
        official_programs()
            .map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("OfficialProgram::select", Validate),
                )
            })?
            .into_iter()
            .find(|a| a.target == target)
            .ok_or(Error::UnsupportedProgramTarget {
                target,
                context: crate::error::context!("OfficialProgram::select", Validate),
            })
    }
    /// Fixed upstream version.
    pub fn version(&self) -> &PinnedVersion {
        &self.version
    }
    /// Exact official program target, distinct from this controller's host.
    pub fn target(&self) -> ProgramTarget {
        self.target
    }
    /// Fixed official HTTPS source. Availability is not guaranteed indefinitely.
    pub fn download_url(&self) -> &Url {
        &self.url
    }
    /// Exact single archive filename.
    pub fn archive_filename(&self) -> &str {
        &self.filename
    }
    /// Expected SHA-256 of the complete archive, not the inner executable.
    pub fn archive_sha256(&self) -> [u8; 32] {
        self.sha256
    }
    /// Published fixed archive byte length.
    pub fn archive_bytes(&self) -> u64 {
        self.bytes
    }
    /// Expected encoding of this target's archive.
    pub fn archive_format(&self) -> ArchiveFormat {
        self.format
    }
    /// Expected executable basename; no directory is accessed here.
    pub fn executable_name(&self) -> &str {
        &self.executable_name
    }
    /// Compatibility evidence and remaining ABI/minimum OS conditions.
    pub fn abi(&self) -> &ProgramAbi {
        &self.abi
    }
}

#[derive(Deserialize)]
struct Manifest {
    schema_version: u32,
    version: String,
    packages: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    id: String,
    os: String,
    upstream_arch: String,
    variant: String,
    url: String,
    filename: String,
    sha256: String,
    bytes: u64,
    archive_format: String,
    executable_name: String,
    in_scope: bool,
    controller_target_candidates: Vec<String>,
    runtime_abi_note: String,
    mapping_note: String,
    minimum_os_note: String,
    minimum_os_runtime_verified: bool,
}
fn invalid() -> Error {
    Error::InvalidInput {
        reason: "embedded fixed release catalog is inconsistent",
        issue: crate::InputIssue::Format,
        context: crate::error::context!("official_programs", Validate),
    }
}
fn target(a: &Asset) -> Result<ProgramTarget> {
    let os = match a.os.as_str() {
        "macos" => ProgramOs::MacOs,
        "windows" => ProgramOs::Windows,
        "linux" => ProgramOs::Linux,
        _ => return Err(invalid()),
    };
    let architecture = match a.upstream_arch.as_str() {
        "386" => ProgramArchitecture::X86,
        "amd64" => ProgramArchitecture::Amd64,
        "arm64" => ProgramArchitecture::Arm64,
        "arm" => ProgramArchitecture::Arm,
        "armhf" => ProgramArchitecture::ArmHf,
        "armv6" => ProgramArchitecture::ArmV6,
        "mips" => ProgramArchitecture::Mips,
        "mipsle" => ProgramArchitecture::MipsLe,
        "mips64" => ProgramArchitecture::Mips64,
        "mips64le" => ProgramArchitecture::Mips64Le,
        "ppc64le" => ProgramArchitecture::Ppc64Le,
        "riscv64" => ProgramArchitecture::RiscV64,
        "s390x" => ProgramArchitecture::S390x,
        "loong64" => ProgramArchitecture::Loong64,
        _ => return Err(invalid()),
    };
    let variant = match a.variant.as_str() {
        "standard" => BuildVariant::Standard,
        "legacy" => BuildVariant::Legacy,
        _ => return Err(invalid()),
    };
    Ok(ProgramTarget::new(os, architecture, variant))
}
/// Read the embedded 21 in-scope artifact facts, without I/O or runtime selection.
/// The two FreeBSD reference records remain outside this library's project scope.
///
/// # Errors
///
/// Propagates catalog validation errors if a pinned entry cannot be constructed.
pub fn official_programs() -> Result<Vec<OfficialProgram>> {
    let manifest: Manifest =
        serde_json::from_str(include_str!("../../releases/verysync-v2.33.2.json"))
            .map_err(|_| invalid())?;
    if manifest.schema_version != 1 || manifest.version != BASELINE_ENGINE_VERSION {
        return Err(invalid());
    }
    let version = PinnedVersion::new(&manifest.version)?;
    let mut ids = std::collections::BTreeSet::new();
    manifest
        .packages
        .into_iter()
        .filter(|a| a.in_scope)
        .map(|a| {
            let target = target(&a)?;
            if a.id != target.id()
                || !ids.insert(a.id.clone())
                || a.sha256.len() != 64
                || !a.sha256.is_ascii()
                || a.bytes == 0
                || a.filename.contains(['/', '\\'])
                || a.executable_name.contains(['/', '\\'])
            {
                return Err(invalid());
            }
            let url = Url::parse(&a.url).map_err(|_| invalid())?;
            let channel = if target.variant() == BuildVariant::Legacy {
                "releases/legacy"
            } else {
                "releases"
            };
            if url.scheme() != "https"
                || url.host_str() != Some("dl-cn.verysync.com")
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != format!("/{}/{}/{}", channel, version.as_str(), a.filename)
            {
                return Err(invalid());
            }
            let sha256 =
                crate::internal::hex_digest::decode_fixed(&a.sha256).ok_or_else(invalid)?;
            let format = match a.archive_format.as_str() {
                "zip" => ArchiveFormat::Zip,
                "tar.gz" => ArchiveFormat::TarGz,
                _ => return Err(invalid()),
            };
            Ok(OfficialProgram {
                #[cfg(feature = "download")]
                bundled: true,
                version: version.clone(),
                target,
                url,
                filename: a.filename,
                sha256,
                binary_sha256: None,
                bytes: a.bytes,
                format,
                executable_name: a.executable_name,
                abi: ProgramAbi {
                    controller_target_candidates: a.controller_target_candidates,
                    runtime_abi_note: a.runtime_abi_note,
                    mapping_note: a.mapping_note,
                    minimum_os_note: a.minimum_os_note,
                    minimum_os_runtime_verified: a.minimum_os_runtime_verified,
                },
            })
        })
        .collect()
}

/// An HTTPS or literal loopback HTTP source without credentials, query or fragment.
#[derive(Clone, Eq, PartialEq)]
pub struct DownloadSourceUrl {
    original: String,
    url: Url,
}
impl DownloadSourceUrl {
    /// Validate a download source without making a request.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if the HTTP(S) source URL is malformed or includes forbidden
    /// components. Returns `LimitExceeded` when input exceeds its size budget.
    pub fn parse(value: &str) -> crate::Result<Self> {
        let context =
            || crate::error::context!("DownloadSourceUrl::parse", Validate, Some("value"));
        let url = crate::core::validated_url(value, &["http", "https"], context())?;
        crate::internal::http::validate_source(&url).map_err(|error| match error {
            crate::Error::InvalidArtifact {
                reason,
                source: None,
                ..
            } => crate::Error::InvalidInput {
                reason,
                issue: crate::InputIssue::Forbidden,
                context: context(),
            },
            other => crate::core::validation_at(other, context()),
        })?;
        Ok(Self {
            original: value.to_owned(),
            url,
        })
    }
    /// Borrow the supplied URL spelling.
    pub fn as_str(&self) -> &str {
        &self.original
    }
    /// Consume this source and return its validated URL.
    pub fn into_url(self) -> Url {
        self.url
    }
}
impl std::str::FromStr for DownloadSourceUrl {
    type Err = crate::Error;
    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value).map_err(|error| {
            crate::core::validation_at(
                error,
                crate::error::context!("DownloadSourceUrl::from_str", Validate, Some("value")),
            )
        })
    }
}
impl std::fmt::Debug for DownloadSourceUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DownloadSourceUrl({})",
            crate::internal::redact::REDACTED_MARKER
        )
    }
}
#[test]
fn download_source_url_guards_destination_and_debug() {
    let value = DownloadSourceUrl::parse("https://example.invalid/a").unwrap();
    assert_eq!(value.as_str(), "https://example.invalid/a");
    assert_eq!(format!("{value:?}"), "DownloadSourceUrl([REDACTED])");
    assert!(DownloadSourceUrl::parse("https://example.invalid:0/a").is_err());
    assert!(DownloadSourceUrl::parse(&"a".repeat(4097)).is_err());
}

#[test]
fn both_invalid_digests_identify_the_manifest_argument() -> Result<()> {
    for (archive, binary) in [("a".into(), "a".repeat(64)), ("a".repeat(64), "a".into())] {
        let spec = PinnedProgramSpec::new(
            PinnedVersion::new("v2.33.2")?,
            ProgramTarget::new(
                ProgramOs::Linux,
                ProgramArchitecture::Amd64,
                BuildVariant::Standard,
            ),
            DownloadSourceUrl::parse("https://example.invalid/root.zip")?,
            1,
            archive,
            ArchiveFormat::Zip,
            "verysync".into(),
        )
        .with_binary_sha256(binary);
        let error = OfficialProgram::from_pinned_manifest(spec).unwrap_err();
        assert!(matches!(
            error,
            Error::InvalidInput {
                issue: crate::InputIssue::Format,
                ..
            }
        ));
        assert_eq!(
            error.location().entry(),
            "OfficialProgram::from_pinned_manifest"
        );
        assert_eq!(error.location().parameter(), Some("spec"));
    }
    Ok(())
}
