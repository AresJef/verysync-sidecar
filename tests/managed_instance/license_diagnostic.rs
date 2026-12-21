//! Fail closed on private diagnostics. Keep only known diagnostic vocabulary.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

fn redact(text: &str, settings: &rmpv::Value) -> String {
    let mut masked = text.to_owned();
    for field in ["3", "4", "6"] {
        if let Some(secret) = settings["4"][field].as_str().filter(|s| !s.is_empty()) {
            masked = masked.replace(secret, "[redacted]");
        }
    }
    let mut words = Vec::new();
    for word in masked.split_whitespace() {
        let safe = match word {
            "license" | "License" | "required" | "expired" | "invalid" | "Pro" | "error"
            | "failed" | "startup" | "shutdown" | "denied" | "feature" | "access" | "3000"
            | "3001" => word,
            _ => "[redacted]",
        };
        if safe != "[redacted]" || words.last() != Some(&safe) {
            words.push(safe);
        }
    }
    words.join(" ").chars().take(256).collect()
}

pub fn envelope(body: &[u8], expected: i64, settings: &rmpv::Value) -> Option<String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        error: String,
        code: i64,
    }
    // Serde also accepts positional arrays for structs. Only objects are envelopes.
    if body.trim_ascii_start().first() != Some(&b'{') {
        return None;
    }
    let parsed: Envelope = serde_json::from_slice(body).ok()?;
    (parsed.code == expected).then(|| redact(&parsed.error, settings))
}

pub fn summary(state: &Path, persistent: bool, body: &[u8], code: i64) -> io::Result<String> {
    let settings =
        rmpv::decode::read_value(&mut open_regular(&state.join("setting.dat"))?.take(1024 * 1024))
            .map_err(|_| io::ErrorKind::InvalidData)?;
    let error = envelope(body, code, &settings).unwrap_or_else(|| "[invalid]".into());
    let mut bytes = Vec::new();
    if !persistent {
        match open_regular(&state.join(".verysync-sidecar-core.log")) {
            Ok(mut file) => {
                let start = file.metadata()?.len().saturating_sub(16384);
                file.seek(SeekFrom::Start(start))?;
                file.take(16384).read_to_end(&mut bytes)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    let tail = redact(&String::from_utf8_lossy(&bytes), &settings);
    Ok(format!(
        "envelope_error={error} core_log_bytes={} tail={tail}",
        bytes.len()
    ))
}
