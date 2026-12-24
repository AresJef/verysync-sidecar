//! Instrument only the disposable recovering test process, never the SDK.

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

type Result = std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>;

async fn barrier(case: &str, phase: &str) -> Result {
    let Some(root) = std::env::var_os("VERYSYNC_S29_PHASE_DIR").map(PathBuf::from) else {
        return Ok(());
    };
    let stem = root.join(format!("{case}-{phase}"));
    let pending = stem.with_extension("pending");
    let mut request = File::create_new(&pending)?;
    writeln!(request, "{}", std::process::id())?;
    drop(request);
    fs::rename(pending, stem.with_extension("request"))?;
    tokio::time::timeout(Duration::from_secs(12), async {
        while !stem.with_extension("response").is_file() {
            if root.join("unavailable").is_file() {
                return Err("the independent process witness could not attach");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    })
    .await??;
    Ok(())
}

fn event(case: &str, phase: &str, detail: Value) -> Result {
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let unix_ns = u64::try_from(time)?;
    println!(
        "s31-recovery {}",
        json!({"case":case,"stage":phase,"unix_ns":unix_ns,"pid":std::process::id(),"detail":detail}),
    );
    Ok(())
}

async fn calibrate(case: &str, phase: &str) -> Result {
    if std::env::var_os("VERYSYNC_S31_TRACE_REOPEN").is_none()
        && std::env::var_os("VERYSYNC_S29_TRACE_DIR").is_none()
    {
        return Ok(());
    }
    let mut child = Command::new(std::env::current_exe()?)
        .arg("--list")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let pid = child.id();
    let status = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(status) = child.try_wait()? {
                return std::io::Result::Ok(status);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    match status {
        Ok(Ok(status)) if status.success() => event(case, phase, json!({"pid":pid})),
        _ => {
            if child.try_wait()?.is_none() {
                child.kill()?;
                child.wait()?;
            }
            Err("calibration child did not exit successfully".into())
        }
    }
}

pub(super) async fn begin(case: &str) -> Result {
    barrier(case, "before-control").await?;
    calibrate(case, "calibration-child").await?;
    barrier(case, "begin").await?;
    event(case, "begin-recovery", json!({}))
}

pub(super) async fn end(case: &str, detail: Value) -> Result {
    event(case, "end-recovery", detail)?;
    barrier(case, "end").await?;
    calibrate(case, "calibration-after").await?;
    barrier(case, "after-control").await
}
