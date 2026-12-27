//! Pure validation. Callers choose the public error and operation context.

use super::limits::*;
use crate::PathStyle;
use std::{path::Path, time::Duration};
use url::Url;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FailureKind {
    Invalid,
    LimitExceeded,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ValidationFailure {
    pub(crate) kind: FailureKind,
    pub(crate) detail: &'static str,
    pub(crate) limit: Option<u64>,
}

type Check<T = ()> = Result<T, ValidationFailure>;

fn invalid(detail: &'static str) -> ValidationFailure {
    ValidationFailure {
        kind: FailureKind::Invalid,
        detail,
        limit: None,
    }
}

pub(crate) fn bounded(value: usize, limit: usize, detail: &'static str) -> Check {
    if value > limit {
        return Err(ValidationFailure {
            kind: FailureKind::LimitExceeded,
            detail,
            limit: Some(limit as u64),
        });
    }
    Ok(())
}

pub(crate) fn local_absolute(path: &Path) -> Check {
    let raw = path.as_os_str().as_encoded_bytes();
    bounded(
        raw.len(),
        MAX_TARGET_PATH_BYTES,
        "local path exceeds the byte limit",
    )?;
    if !path.is_absolute()
        || path.file_name().is_none()
        || raw.contains(&0)
        || raw
            .split(|byte| std::path::is_separator(char::from(*byte)))
            .any(|part| matches!(part, b"." | b".."))
    {
        return Err(invalid(
            "expected an absolute path with a file name and no dot components or NUL",
        ));
    }
    Ok(())
}

pub(crate) fn download_leaf(path: &Path) -> Check {
    local_absolute(path)?;
    let leaf = path
        .file_name()
        .ok_or_else(|| invalid("missing output file name"))?
        .as_encoded_bytes();
    let raw = path.as_os_str().as_encoded_bytes();
    if raw
        .strip_suffix(leaf)
        .and_then(|prefix| prefix.last())
        .is_none_or(|b| !std::path::is_separator(char::from(*b)))
        || cfg!(windows) && (leaf.contains(&b':') || matches!(leaf.last(), Some(b'.' | b' ')))
    {
        return Err(invalid(
            "download path must end at the exact output file name",
        ));
    }
    Ok(())
}

pub(crate) fn relative_subpath(value: &str, style: PathStyle) -> Check {
    bounded(
        value.len(),
        MAX_TARGET_PATH_BYTES,
        "relative path exceeds the byte limit",
    )?;
    let drive = matches!(value.as_bytes(), [b'a'..=b'z' | b'A'..=b'Z', b':', ..]);
    let separator = |c| c == '/' || (style == PathStyle::Windows && c == '\\');
    if drive
        || value.contains('\0')
        || value.split(separator).any(|part| {
            matches!(part, "" | "." | "..") || style == PathStyle::Windows && part.contains(':')
        })
    {
        return Err(invalid(
            "expected a relative path without empty or dot components, drive prefixes or NUL",
        ));
    }
    Ok(())
}

pub(crate) fn authority(value: &str, schemes: &[&str]) -> Check<Url> {
    bounded(value.len(), MAX_URL_BYTES, "URL exceeds the byte limit")?;
    let bad_url = || {
        invalid(
            "expected an absolute URL with a host, no credentials and a nonzero destination port",
        )
    };
    let (_, rest) = value.split_once("://").ok_or_else(bad_url)?;
    let host = rest.split(['/', '?', '#']).next().ok_or_else(bad_url)?;
    if host.is_empty()
        || host.contains('@')
        || host.ends_with(':')
        || value.contains('\\')
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(bad_url());
    }
    let url = Url::parse(value).map_err(|_| bad_url())?;
    if !schemes.contains(&url.scheme())
        || !url.has_host()
        || url.port() == Some(0)
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(bad_url());
    }
    Ok(url)
}

/// Append validated components without replacing a reverse proxy prefix.
pub(crate) fn append_segments<'a>(
    base: &Url,
    segments: impl IntoIterator<Item = &'a str>,
) -> Check<Url> {
    let mut url = base.clone();
    let mut parts = segments.into_iter().peekable();
    if parts.peek().is_some() {
        url.path_segments_mut()
            .map_err(|_| invalid("URL cannot be a base"))?
            .pop_if_empty()
            .extend(parts);
    }
    Ok(url)
}

pub(crate) fn raw_component(value: &str) -> Check {
    if matches!(value, "" | "." | "..") || value.chars().any(char::is_control) {
        return Err(invalid(
            "raw path components must be nonempty, non-dot and free of controls",
        ));
    }
    Ok(())
}

pub(crate) fn is_legacy_dot_folder_id(id: &str) -> bool {
    matches!(id, "." | "..")
}

pub(crate) fn folder_id_write(id: &str) -> Check {
    bounded(
        id.len(),
        MAX_FOLDER_ID_BYTES,
        "folder identifier exceeds the byte limit",
    )?;
    if id.is_empty() || is_legacy_dot_folder_id(id) || id.chars().any(char::is_control) {
        return Err(invalid(
            "expected a nonempty, non-dot folder identifier without controls",
        ));
    }
    Ok(())
}

pub(crate) fn api_key_format(key: &str) -> Check {
    if key.is_empty() || !key.is_ascii() || key.bytes().any(|b| b.is_ascii_control()) {
        return Err(invalid(
            "API key must be nonempty ASCII without control characters",
        ));
    }
    Ok(())
}

pub(crate) fn api_key(key: &str) -> Check {
    bounded(
        key.len(),
        MAX_API_KEY_BYTES,
        "API key exceeds the byte limit",
    )?;
    api_key_format(key)
}

pub(crate) fn replacement_api_key(key: &str) -> Check {
    api_key(key)?;
    if key.len() < MIN_REPLACEMENT_API_KEY_BYTES || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid(
            "replacement API key requires at least 20 printable non-space ASCII bytes",
        ));
    }
    Ok(())
}

pub(crate) fn timeout(duration: Duration) -> Check {
    if duration.is_zero() || duration > Duration::from_secs(MAX_TIMEOUT_SECS) {
        return Err(invalid("timeout must be positive and at most one day"));
    }
    Ok(())
}

pub(crate) fn byte_limit(bytes: u64) -> Check {
    if bytes == 0 {
        return Err(invalid("byte limit must be positive"));
    }
    Ok(())
}

pub(crate) fn response_limit(bytes: usize) -> Check {
    bounded(
        bytes,
        MAX_RESPONSE_LIMIT_BYTES,
        "response limit exceeds the maximum",
    )?;
    byte_limit(bytes as u64)
}

pub(crate) fn port(value: u16) -> Check {
    if value == 0 {
        return Err(invalid("port must be nonzero"));
    }
    Ok(())
}

pub(crate) fn page_size(value: u16) -> Check {
    if !(1..=MAX_PAGE_SIZE).contains(&value) {
        return Err(invalid("page size must be between 1 and 1000"));
    }
    Ok(())
}

pub(crate) fn page_offset(number: u64, per_page: u64) -> Check {
    if number == 0
        || per_page == 0
        || number
            .checked_mul(per_page)
            .is_none_or(|v| v > MAX_PAGE_OFFSET_PRODUCT)
    {
        return Err(invalid(
            "page and size must be positive with a signed 32-bit product",
        ));
    }
    Ok(())
}

pub(crate) fn patch_text(value: &str) -> Check {
    bounded(
        value.len(),
        MAX_PATCH_TEXT_BYTES,
        "patch text exceeds the byte limit",
    )
}

pub(crate) fn patch_array(items: usize, transports: bool) -> Check {
    let limit = if transports {
        MAX_PATCH_ALLOWED_TRANSPORTS
    } else {
        MAX_PATCH_ARRAY_ITEMS
    };
    bounded(items, limit, "patch array exceeds the item limit")
}

pub(crate) struct BoundedBuffer(pub(crate) Vec<u8>, pub(crate) usize);
impl std::io::Write for BoundedBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        bounded(
            self.0.len().saturating_add(bytes.len()),
            self.1,
            "encoded body exceeds the byte limit",
        )
        .map_err(|failure| std::io::Error::other(failure.detail))?;
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_path_preserves_raw_components_and_exact_leaf() {
        let root = std::env::temp_dir();
        for name in ["a/./b", "a/../b", "bad\0name", "a/."] {
            assert!(local_absolute(&root.join(name)).is_err());
        }
        assert!(download_leaf(&root.join("file/")).is_err());
        assert!(download_leaf(&root.join("file")).is_ok());
        #[cfg(windows)]
        for name in ["file\\", "file:stream", "file.", "file "] {
            assert!(download_leaf(&root.join(name)).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert!(download_leaf(&root.join(std::ffi::OsStr::from_bytes(b"\xff"))).is_ok());
        }
        assert!(relative_subpath(r"a\..\b", PathStyle::Windows).is_err());
        assert!(relative_subpath(r"a\..\b", PathStyle::Unix).is_ok());
    }

    #[test]
    fn management_prefix_and_remote_port_rules() {
        for (suffix, expected) in [
            ("", "/rest/status"),
            ("/api", "/api/rest/status"),
            ("/api/", "/api/rest/status"),
        ] {
            let value = format!("http://127.0.0.1:8384{suffix}");
            assert_eq!(
                crate::ManagementEndpoint::http(&value)
                    .unwrap()
                    .http_address(),
                Some(value.as_str())
            );
            let url = Url::parse(&value).unwrap();
            assert_eq!(append_segments(&url, []).unwrap(), url);
            assert_eq!(
                append_segments(&url, ["rest", "status"]).unwrap().path(),
                expected
            );
        }
        for scheme in ["ftp", "sftp", "http", "https"] {
            assert!(authority(&format!("{scheme}://host:0"), &[scheme]).is_err());
        }
        for bad in [
            "http://@host",
            "http://x:y@host",
            "http://host/a b",
            "http://host?x",
            "http://host#x",
            "http://host\n",
        ] {
            assert!(crate::ManagementEndpoint::http(bad).is_err());
        }
    }

    #[test]
    fn new_writes_credentials_patches_and_page_overflow() {
        for id in [".", ".."] {
            assert!(is_legacy_dot_folder_id(id));
            assert!(folder_id_write(id).is_err());
        }
        assert!(folder_id_write("a.b").is_ok());
        assert!(folder_id_write(&"a".repeat(256)).is_ok());
        assert_eq!(
            folder_id_write(&"a".repeat(257)).unwrap_err().limit,
            Some(256)
        );
        assert!(api_key("a").is_ok());
        assert!(api_key(&"a".repeat(4097)).is_err());
        assert!(replacement_api_key(&"a".repeat(20)).is_ok());
        assert!(replacement_api_key(&"a".repeat(19)).is_err());
        assert!(replacement_api_key(&" ".repeat(20)).is_err());
        assert!(page_offset(u64::MAX, 2).is_err());
        assert!(patch_text(&"a".repeat(1025)).is_err());
        assert!(patch_array(17, true).is_err());
        assert!(patch_array(64, false).is_ok());
        assert!(bounded(MAX_PATCH_TOTAL_BYTES + 1, MAX_PATCH_TOTAL_BYTES, "patch").is_err());
    }
}
