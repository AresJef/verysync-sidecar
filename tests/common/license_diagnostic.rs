//! Fail closed on private diagnostics. Keep only known diagnostic vocabulary.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

use verysync_sidecar::Error;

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
            masked = masked.replace(secret, "[REDACTED]");
        }
    }
    let mut words = Vec::new();
    for word in masked.split_whitespace() {
        let safe = match word {
            "license" | "License" | "required" | "expired" | "invalid" | "Pro" | "error"
            | "failed" | "startup" | "shutdown" | "denied" | "feature" | "access" | "3000"
            | "3001" => word,
            _ => "[REDACTED]",
        };
        if safe != "[REDACTED]" || words.last() != Some(&safe) {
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

pub fn stage_detail(state: &Path, omit_log: bool, context: &str, error: &Error) -> String {
    let length = match error {
        Error::LicenseRequired { response, .. }
        | Error::Http { response, .. }
        | Error::Api { response, .. }
        | Error::InvalidResponse {
            response: Some(response),
            ..
        }
        | Error::AccessDenied { response, .. } => Some(response.body_bytes().len()),
        _ => None,
    };
    let mut output = format!("{context} body_len={length:?}");
    if let Error::LicenseRequired { code, response, .. } = error {
        let summary = summary(state, omit_log, response.body_bytes(), *code)
            .unwrap_or_else(|e| format!("private diagnostic unavailable kind={:?}", e.kind()));
        output.push(' ');
        output.push_str(&summary);
    } else if let Error::ManagedProcessExited {
        code, diagnostic, ..
    } = error
    {
        output.push(' ');
        output.push_str(&process_exit_summary(omit_log, *code, || {
            diagnostic.as_ref().map(|d| d.body_bytes())
        }));
    }
    output
}

pub fn process_exit_summary<'a>(
    omit_log: bool,
    code: Option<i32>,
    diagnostic_bytes: impl FnOnce() -> Option<&'a [u8]>,
) -> String {
    if omit_log {
        return format!("process_exit_code={code:?} process_diag=omitted");
    }
    let Some(bytes) = diagnostic_bytes() else {
        return format!("process_exit_code={code:?} process_diag=none");
    };
    format!(
        "process_exit_code={code:?} process_diag_bytes={} process_diag_category={}",
        bytes.len(),
        process_categories(bytes)
    )
}

fn process_categories(bytes: &[u8]) -> String {
    const CATEGORIES: &[(&str, &[&str])] = &[
        (
            "address_in_use",
            &[
                "address already in use",
                "eaddrinuse",
                "wsaeaddrinuse",
                "only one usage of each socket address",
            ],
        ),
        (
            "database_lock",
            &[
                "verysync.lock",
                "database is locked",
                "lock file",
                "/lock: resource temporarily unavailable",
                "\\lock: resource temporarily unavailable",
                "/lock: try again",
                "\\lock: try again",
                "already running",
                "another instance",
                "flock",
                "fcntl",
            ],
        ),
        (
            "database_recovery",
            &[
                "leveldb",
                "corrupt",
                "corruption",
                "corrupted",
                "missing manifest",
                "bad checksum",
                "index-v",
                "recovery",
            ],
        ),
        (
            "permission_denied",
            &[
                "permission denied",
                "access is denied",
                "operation not permitted",
                "eacces",
                "eperm",
            ],
        ),
        (
            "resource_exhausted",
            &[
                "too many open files",
                "no space left on device",
                "cannot allocate memory",
                "out of memory",
                "emfile",
                "enfile",
                "enospc",
                "enomem",
            ],
        ),
        (
            "config_error",
            &[
                "invalid config",
                "invalid configuration",
                "config error",
                "failed to load config",
                "corrupt config",
                "xml syntax",
                "decode config",
                "parse config",
                "unmarshal",
            ],
        ),
        (
            "panic_or_fatal",
            &[
                "panic:",
                "fatal:",
                "fatal error:",
                "runtime error:",
                "sigsegv",
                "segmentation fault",
            ],
        ),
    ];

    // Match bytes directly so invalid UTF-8 and split code points cannot hide other markers.
    let bounded = &bytes[..bytes.len().min(65_536)];
    if bounded.trim_ascii().is_empty() {
        return "empty".into();
    }
    let mut labels = Vec::new();
    for &(label, markers) in CATEGORIES {
        if markers
            .iter()
            .any(|marker| contains_marker(bounded, marker.as_bytes()))
            || (label == "config_error" && has_settings_failure(bounded))
        {
            labels.push(label);
        }
    }
    if labels.is_empty() {
        "unknown".into()
    } else {
        labels.join("+")
    }
}

fn has_settings_failure(bytes: &[u8]) -> bool {
    bytes
        .split(|byte| matches!(byte, b'\n' | b'\r'))
        .any(|line| {
            contains_marker(line, b"setting.dat")
                && ["decode", "parse", "corrupt", "invalid", "failed"]
                    .iter()
                    .any(|word| contains_marker(line, word.as_bytes()))
        })
}

fn settings_filename_boundary(before: &[u8], after: &[u8]) -> bool {
    // Decode only the adjacent scalar. Invalid bytes elsewhere must not hide a match.
    let left = (1..=before.len().min(4)).find_map(|width| {
        std::str::from_utf8(&before[before.len() - width..])
            .ok()?
            .chars()
            .next_back()
    });
    let right = (1..=after.len().min(4))
        .find_map(|width| std::str::from_utf8(&after[..width]).ok()?.chars().next());
    let identifier = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.');
    !left.is_some_and(|c| identifier(c) || c == '-') && !right.is_some_and(identifier)
}

fn contains_marker(bytes: &[u8], marker: &[u8]) -> bool {
    let identifier = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    // Punctuation delimits its own edge. The index-v prefix accepts a version suffix.
    let check_left = marker.first().is_some_and(identifier);
    let check_right = marker != b"index-v" && marker.last().is_some_and(identifier);
    bytes
        .windows(marker.len())
        .enumerate()
        .any(|(start, window)| {
            if !window.eq_ignore_ascii_case(marker) {
                return false;
            }
            let end = start + marker.len();
            if marker == b"setting.dat" {
                return settings_filename_boundary(&bytes[..start], &bytes[end..]);
            }
            (!check_left || start == 0 || !identifier(&bytes[start - 1]))
                && (!check_right || !bytes.get(end).is_some_and(identifier))
        })
}
