//! Bounded support-bundle readiness and authoritative inspection.
use std::time::Duration;
type TestResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(super) async fn inspect_admission(
    python: std::ffi::OsString,
    root: &std::path::Path,
    archive: &std::path::Path,
    selected: i64,
) -> TestResult<Option<serde_json::Value>> {
    use std::io::Read;
    struct Inspector(std::process::Child);
    impl Drop for Inspector {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }
    let stdout = tempfile::NamedTempFile::new_in(root)?;
    let mut command = std::process::Command::new(python);
    command
        .args(["-I", "-B", "-c", READINESS])
        .arg(crate::test_scripts::directory().join("inspect-incoming-admission.py"))
        .arg(archive)
        .arg(selected.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(stdout.as_file().try_clone()?)
        .stderr(std::process::Stdio::null());
    let mut child = Inspector(command.spawn()?);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.0.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            return Err("owned admission inspector deadline".into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    if !status.success() {
        return Err("invalid admission evidence or inspector failure".into());
    }
    let mut output = String::new();
    stdout.reopen()?.take(4097).read_to_string(&mut output)?;
    if output.len() > 4096 {
        return Err("admission inspector output exceeded limit".into());
    }
    let result: serde_json::Value = serde_json::from_str(output.trim())?;
    if result == serde_json::json!({"pending":true}) {
        return Ok(None);
    }
    if result["admitted_bytes"].as_i64() != Some(selected * 1024)
        || !result["waiting_for_admission_count"]
            .as_u64()
            .is_some_and(|n| n > 0)
        || result["selected_kib"].as_i64() != Some(selected)
    {
        return Err("invalid strict admission receipt".into());
    }
    Ok(Some(result))
}

// Only incomplete demand can yield a pending observation. Validate the private
// input before retrying, then run the unchanged CLI on the exact saturated ZIP.
const READINESS: &str = r#"
import json, re, runpy, sys, zipfile
from pathlib import Path, PurePosixPath

script, source, selected = sys.argv[1:]
cap = int(selected)
rules = runpy.run_path(script)
require = rules["require"]
require(cap in (32768, 65536), "unknown cap")
require(Path(source).stat().st_size <= 16 * 1024 * 1024, "archive too large")
with zipfile.ZipFile(source) as archive:
    items = archive.infolist()
    names = archive.namelist()
    require(0 < len(items) <= 64 and len(set(names)) == len(items), "bad directory")
    require(sum(i.file_size for i in items) <= 16 * 1024 * 1024, "unbounded total")
    require(all(i.file_size <= 4 * 1024 * 1024 for i in items), "unbounded member")
    for name in names:
        path = PurePosixPath(name)
        require(not path.is_absolute() and ".." not in path.parts and "\\" not in name, "unsafe path")
    require(archive.testzip() is None, "invalid CRC")
    options = json.loads(archive.read("config.json.txt"))["options"]
    actual = options["maxConcurrentIncomingRequestKiB"]
    require(type(actual) is int and actual == cap, "wrong cap")
    require(options["maxSendKbps"] == 1 and options["limitBandwidthInLan"] is True, "wrong limiter")
    require(all(options[k] is False for k in rules["DISABLED_FIELDS"]), "external transport")
    require(json.loads(archive.read("version-platform.json.txt"))["version"] == "v2.33.2", "wrong version")
    profile, = [n for n in names if n.startswith("verysync-goroutine-") and n.endswith(".txt")]
    text = archive.read(profile).decode("utf-8")
    require(re.match(r"goroutine profile: total \d+\n", text), "bad profile")
    admitted = waiting = 0
    for stack in text.split("\n\n"):
        if "model.newLimitedRequestResponse" not in stack:
            continue
        callback = "model.newLimitedRequestResponse.func1" in stack
        taker = "takeInner" in stack
        if callback or taker:
            count = int(re.search(r"(?m)^(\d+) @", stack).group(1))
            if callback:
                require("(*requestResponse).Wait" in stack, "bad callback")
                admitted += count
            if taker:
                waiting += count
require(admitted * 128 <= cap, "excess admission")
if admitted * 128 < cap or waiting == 0:
    print(json.dumps({"pending": True}))
else:
    sys.argv = [script, source, selected]
    runpy.run_path(script, run_name="__main__")
"#;
