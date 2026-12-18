//! Pure source selection; no runtime, download or executable inspection.
use verysync_sidecar::{
    managed::EngineSource, releases::official_programs, releases::ArchiveFormat,
    releases::BuildVariant, releases::ProgramArchitecture, releases::ProgramOs, LocalProgram,
    OfficialProgram, PinnedVersion, ProgramTarget,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
#[test]
fn fixed_catalog_is_complete_in_scope_and_keeps_archive_identity() -> TestResult {
    let catalog = official_programs()?;
    assert_eq!(catalog.len(), 21);
    let mut ids = std::collections::BTreeSet::new();
    for asset in catalog {
        assert!(ids.insert(asset.target().id()));
        assert_eq!(asset.version().as_str(), "v2.33.2");
        assert_eq!(asset.download_url().scheme(), "https");
        assert_eq!(asset.download_url().host_str(), Some("dl-cn.verysync.com"));
        assert!(asset.download_url().path().contains("/v2.33.2/"));
        assert!(!asset.archive_sha256().iter().all(|b| *b == 0));
        assert!(asset.archive_bytes() > 0);
        assert!(!asset.abi().minimum_os_runtime_verified);
        assert!(!asset.abi().runtime_abi_note.is_empty());
        assert_eq!(
            asset.archive_format(),
            if asset.target().os() == ProgramOs::Linux {
                ArchiveFormat::TarGz
            } else {
                ArchiveFormat::Zip
            }
        );
    }
    Ok(())
}
#[test]
fn standard_legacy_arm_families_and_controller_abis_are_not_aliases() -> TestResult {
    let version = PinnedVersion::new("v2.33.2")?;
    let target = |arch, variant| ProgramTarget::new(ProgramOs::Windows, arch, variant);
    let standard = OfficialProgram::select(
        &version,
        target(ProgramArchitecture::Amd64, BuildVariant::Standard),
    )?;
    let legacy = OfficialProgram::select(
        &version,
        target(ProgramArchitecture::Amd64, BuildVariant::Legacy),
    )?;
    assert_ne!(standard.archive_sha256(), legacy.archive_sha256());
    assert_ne!(
        standard.abi().controller_target_candidates,
        legacy.abi().controller_target_candidates
    );
    let arm = OfficialProgram::select(
        &version,
        ProgramTarget::new(
            ProgramOs::Linux,
            ProgramArchitecture::Arm,
            BuildVariant::Standard,
        ),
    )?;
    let hf = OfficialProgram::select(
        &version,
        ProgramTarget::new(
            ProgramOs::Linux,
            ProgramArchitecture::ArmHf,
            BuildVariant::Standard,
        ),
    )?;
    assert_ne!(arm.target(), hf.target());
    assert_ne!(arm.archive_sha256(), hf.archive_sha256());
    assert!(arm.abi().runtime_abi_note.contains("Unknown"));
    Ok(())
}
#[test]
fn unknown_versions_and_combinations_fail_without_io_or_runtime() -> TestResult {
    assert!(PinnedVersion::new("latest").is_err());
    assert!(PinnedVersion::new("v2.33.2/escape").is_err());
    let unknown = PinnedVersion::new("v999.0.0")?;
    let target = ProgramTarget::new(
        ProgramOs::MacOs,
        ProgramArchitecture::Arm64,
        BuildVariant::Standard,
    );
    assert!(OfficialProgram::select(&unknown, target).is_err());
    let known = PinnedVersion::new("v2.33.2")?;
    assert!(OfficialProgram::select(
        &known,
        ProgramTarget::new(
            ProgramOs::MacOs,
            ProgramArchitecture::Mips,
            BuildVariant::Legacy
        )
    )
    .is_err());
    let path = std::env::temp_dir().join("synthetic-nonexistent-program");
    let source = EngineSource::Local(LocalProgram::new(path.clone())?);
    assert!(matches!(source,EngineSource::Local(p)if p.path()==path));
    let source = EngineSource::from(OfficialProgram::select(&known, target)?);
    assert!(matches!(source, EngineSource::Official(_)));
    Ok(())
}

#[test]
fn caller_pins_are_canonical_and_do_not_extend_the_catalog() -> TestResult {
    use verysync_sidecar::releases::PinnedProgramSpec;
    let spec = PinnedProgramSpec {
        version: "v2.33.3".into(),
        target: ProgramTarget::new(
            ProgramOs::Linux,
            ProgramArchitecture::Amd64,
            BuildVariant::Standard,
        ),
        url: "https://example.invalid/SYNTHETIC_PATH_TOKEN/SYNTHETIC_FILENAME.tar.gz".parse()?,
        archive_bytes: 123,
        archive_sha256: "ab".repeat(32),
        format: ArchiveFormat::TarGz,
        executable_name: "verysync".into(),
        binary_sha256: Some("cd".repeat(32)),
    };
    let asset = OfficialProgram::from_pinned_manifest(spec.clone())?;
    assert_eq!(asset.download_url(), &spec.url);
    let source = EngineSource::from(asset.clone());
    for debug in [format!("{asset:?}"), format!("{source:?}")] {
        assert!(!debug.contains("SYNTHETIC_PATH_TOKEN"));
        assert!(!debug.contains("SYNTHETIC_FILENAME"));
    }
    assert_eq!(asset.binary_sha256(), Some([0xcd; 32]));
    assert_eq!(asset.archive_sha256(), [0xab; 32]);
    assert!(OfficialProgram::select(asset.version(), asset.target()).is_err());
    let rejected = |input| assert!(OfficialProgram::from_pinned_manifest(input).is_err());
    for name in [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "a:b",
        "a\0b",
        "archive.part",
        "program.part",
    ] {
        rejected(PinnedProgramSpec {
            executable_name: name.into(),
            ..spec.clone()
        });
    }
    for version in ["latest", "2.33.2", "v02.33.2"] {
        rejected(PinnedProgramSpec {
            version: version.into(),
            ..spec.clone()
        });
    }
    for archive_bytes in [0, 256 * 1024 * 1024 + 1] {
        rejected(PinnedProgramSpec {
            archive_bytes,
            ..spec.clone()
        });
    }
    for digest in ["AA".repeat(32), "0".repeat(63), "g".repeat(64)] {
        rejected(PinnedProgramSpec {
            archive_sha256: digest.clone(),
            ..spec.clone()
        });
        rejected(PinnedProgramSpec {
            binary_sha256: Some(digest),
            ..spec.clone()
        });
    }
    for url in [
        "http://localhost/a.tar.gz",
        "https://a:b@example.invalid/a.tar.gz",
        "https://example.invalid/a.tar.gz?q",
        "https://example.invalid/a.tar.gz#f",
        "https://example.invalid/a.zip",
    ] {
        rejected(PinnedProgramSpec {
            url: url.parse()?,
            ..spec.clone()
        });
    }
    for url in ["http://127.0.0.1/a.tar.gz", "http://[::1]/a.tar.gz"] {
        OfficialProgram::from_pinned_manifest(PinnedProgramSpec {
            url: url.parse()?,
            ..spec.clone()
        })?;
    }
    rejected(PinnedProgramSpec {
        target: ProgramTarget::new(
            ProgramOs::Windows,
            ProgramArchitecture::S390x,
            BuildVariant::Standard,
        ),
        ..spec
    });
    Ok(())
}
