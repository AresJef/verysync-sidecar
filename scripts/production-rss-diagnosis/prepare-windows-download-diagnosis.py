"""Add checked private Windows diagnostics to an unpacked copy of the frozen crate."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import sys


FIXTURE = Path("tests/common/production_reliability.rs")
ORIGINAL = "204127b69466a4e629696c74e5ec1485837fc82ed7ca4ecda06960dec0072984"
STAGING = Path("src/managed/transfer_staging.rs")
STAGING_ORIGINAL = "a1b6770f023bc920c6736f654446deb69e10b36db542f470f440833453419b12"
NEEDLE = b"            assert!(report.cleanup_error.is_none());\n            assert_eq!(report.data_requests, 1);\n"
DIAGNOSTIC = b"""            if report.data_requests == 0 {
                use verysync_sidecar::Error;
                let cause = match report.error.as_ref() {
                    Some(Error::LocalIo { operation, source }) => json!({
                        "kind": "local_io", "operation": operation,
                        "io_kind": format!("{:?}", source.kind()), "os_code": source.raw_os_error(),
                    }),
                    Some(Error::ResourceTransferRejected { reason }) =>
                        json!({"kind": "transfer_rejected", "reason": reason}),
                    Some(Error::Timeout { operation }) =>
                        json!({"kind": "timeout", "operation": operation}),
                    Some(Error::Transport { operation, source }) => json!({
                        "kind": "transport", "operation": operation,
                        "timeout": source.is_timeout(), "connect": source.is_connect(),
                    }),
                    Some(Error::Authentication { status }) =>
                        json!({"kind": "authentication", "status": status}),
                    Some(Error::AccessDenied { response }) =>
                        json!({"kind": "access_denied", "status": response.status()}),
                    Some(Error::Http { response }) =>
                        json!({"kind": "http", "status": response.status()}),
                    Some(Error::Api { operation, response }) =>
                        json!({"kind": "api", "operation": operation, "status": response.status()}),
                    Some(Error::InvalidResponse { operation, response }) => json!({
                        "kind": "invalid_response", "operation": operation, "status": response.status(),
                    }),
                    Some(_) => json!({"kind": "other"}),
                    None => json!({"kind": "absent"}),
                };
                eprintln!("section32_pre_body_failure {}", json!({
                    "file": name, "expected_bytes": size, "staged_bytes": report.staged_bytes,
                    "source_checksum_present": report.source_sha256.is_some(),
                    "staging_retained": report.retained_staging_path().is_some(),
                    "cleanup_failed": report.cleanup_error.is_some(),
                    "data_requests": report.data_requests, "cause": cause,
                }));
            }
"""


CHECKS = (
    ("native::retain_private_directory(&directory)", "retain-directory"),
    ("dunce::canonicalize(parent)", "canonicalize-parent"),
    ("native::open_observed_resource(&parent_path, true)", "open-parent"),
    ("native::create_private(&directory.join(REGISTRATION))", "create-lease"),
    ("native::observed_file_stamp(&lease)", "stamp-lease"),
    ("lease.try_lock_exclusive()", "lock-lease"),
    ("native::create_private(&path)", "create-payload"),
    ("native::observed_file_stamp(&file)", "stamp-payload"),
    ("fs::hard_link(&path, directory.join(FILE_ANCHOR))", "create-anchor"),
    ("native::observed_file_stamp(&parent_handle)", "stamp-parent"),
    ("native::observed_file_stamp(&owned.directory)", "stamp-directory"),
    ("file.sync_all()", "sync-payload"),
    ("lease.write_all(&[WRITING])", "write-phase"),
    ("serde_json::to_writer(&mut lease, &registration).map_err(io::Error::from)", "write-registration"),
    ("lease.sync_all()", "sync-lease"),
    ("owned.discard(&directory)", "rollback"),
)
TRACE = """    fn trace_register<T>(
        output: &OsStr,
        stage: &'static str,
        result: io::Result<T>,
    ) -> io::Result<T> {
        if cfg!(windows) {
            if let (Some(name @ ("empty" | "small" | "medium" | "large")), Err(error)) =
                (output.to_str(), &result)
            {
                if error.raw_os_error() == Some(32) {
                    eprintln!("section32_register_conflict {stage} {name} 32");
                }
            }
        }
        result
    }

"""


def replace_once(body, needle, update):
    if body.count(needle) != 1:
        raise ValueError("expected exactly one frozen Windows diagnostic insertion point")
    return body.replace(needle, update, 1)


def staged_details(body):
    begin = body.index("    fn register(\n")
    end = body.index("    pub(crate) fn write_lease", begin)
    scope = body[begin:end]
    scope = replace_once(
        scope,
        "        let parent_handle = native::open_observed_resource(&dunce::canonicalize(parent)?, true)?;",
        "        let parent_path = dunce::canonicalize(parent)?;\n"
        "        #[cfg(windows)]\n"
        "        let parent_handle = native::open_observed_resource(&parent_path, true)?;",
    )
    scope = replace_once(
        scope, "serde_json::to_writer(&mut lease, &registration)?;",
        "serde_json::to_writer(&mut lease, &registration).map_err(io::Error::from)?;",
    )
    for expression, stage in CHECKS:
        scope = replace_once(scope, expression, f'Self::trace_register(output, "{stage}", {expression})')
    return (body[:begin] + TRACE + scope + body[end:]).encode("utf-8")


def prepare_annotation(source, member, original, annotate):
    file = source / member
    body = file.read_bytes()
    if hashlib.sha256(body).hexdigest() != original:
        raise ValueError(f"Windows diagnostic input does not match the frozen {member.as_posix()}")
    changed = annotate(body)
    receipt = {"path": member.as_posix(), "original_sha256": original,
               "annotated_sha256": hashlib.sha256(changed).hexdigest()}
    return file, changed, receipt


def overlay(source, registration_stages=False):
    fixture = prepare_annotation(source, FIXTURE, ORIGINAL,
                                 lambda body: replace_once(body, NEEDLE, DIAGNOSTIC + NEEDLE))
    touched = [fixture]
    if registration_stages:
        touched.append(prepare_annotation(source, STAGING, STAGING_ORIGINAL,
                                          lambda body: staged_details(body.decode("utf-8"))))
    for file, body, _ in touched:
        file.write_bytes(body)
    return [receipt for _, _, receipt in touched]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--registration-stages", action="store_true")
    options, arguments = parser.parse_known_args()
    if not arguments or arguments[0] != "--":
        parser.error("pass the frozen build arguments after --")
    build = runpy.run_path("scripts/prepare-production-run.py")["main"]
    original_unpack = build.__globals__["unpack"]
    annotated = []

    def unpack_then_annotate(*args):
        source = original_unpack(*args)
        annotated.append(overlay(source, options.registration_stages))
        return source

    build.__globals__["unpack"] = unpack_then_annotate
    sys.argv[1:] = arguments[1:]
    build()
    if len(annotated) != 1:
        raise ValueError("expected exactly one frozen workload fixture overlay")
    with options.receipt.open("x", encoding="utf-8") as stream:
        json.dump({"formal_eligible": False, "archive_changed": False,
                   "private_source_annotation_only": annotated[0]}, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
