//! Repository-only admission checks depend on the native inspection scripts.
#[path = "common/wait.rs"]
mod wait;
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[path = "common/admission_probe.rs"]
mod admission_probe;
#[path = "common/test_scripts.rs"]
pub mod test_scripts;

#[tokio::test]
async fn admission_retries_only_valid_incomplete_demand() -> TestResult {
    let root = tempfile::tempdir()?;
    let archive = root.path().join("sample.zip");
    let probe = async || {
        admission_probe::inspect_admission(test_scripts::python(), root.path(), &archive, 32768)
            .await
    };
    let bundle = |admitted: u32, waiting: u32, cap: u32| -> TestResult {
        let status = std::process::Command::new(test_scripts::python())
            .args([
                "-I",
                "-B",
                "-c",
                r#"
import runpy, sys
from pathlib import Path
factory = runpy.run_path(sys.argv[1])["bundle"]
admitted, waiting, cap = map(int, sys.argv[3:])
Path(sys.argv[2]).write_bytes(factory(admitted=admitted, waiting=waiting, cap=cap).getvalue())
"#,
            ])
            .arg(test_scripts::directory().join("test_inspect_incoming_admission.py"))
            .arg(&archive)
            .args([admitted.to_string(), waiting.to_string(), cap.to_string()])
            .status()?;
        assert!(status.success());
        Ok(())
    };
    for (admitted, waiting) in [(255, 1), (256, 0)] {
        let mut attempts = 0;
        let receipt = wait::wait_until(
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
            std::time::Duration::from_millis(1),
            "admission control timeout",
            async || {
                attempts += 1;
                match attempts {
                    1 => bundle(admitted, waiting, 32768)?,
                    2 => bundle(256, 1, 32768)?,
                    _ => panic!("saturated sample was not accepted"),
                }
                probe().await
            },
        )
        .await?;
        assert_eq!(attempts, 2);
        assert_eq!(receipt["admitted_callback_count"], 256);
        assert_eq!(receipt["waiting_for_admission_count"], 1);
    }
    bundle(257, 1, 32768)?;
    assert!(probe().await.is_err());
    bundle(255, 1, 65536)?;
    assert!(probe().await.is_err());
    std::fs::write(&archive, b"not a ZIP")?;
    assert!(probe().await.is_err());
    Ok(())
}
