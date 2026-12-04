"""Build the frozen package with one diagnostic print in the unpacked test only."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import sys


FIXTURE = Path("tests/common/production_reliability.rs")
ORIGINAL = "204127b69466a4e629696c74e5ec1485837fc82ed7ca4ecda06960dec0072984"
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


def overlay(source):
    fixture = source / FIXTURE
    body = fixture.read_bytes()
    if hashlib.sha256(body).hexdigest() != ORIGINAL or body.count(NEEDLE) != 1:
        raise ValueError("Windows diagnostic fixture does not match the frozen test")
    changed = body.replace(NEEDLE, DIAGNOSTIC + NEEDLE, 1)
    fixture.write_bytes(changed)
    return {"path": FIXTURE.as_posix(), "original_sha256": ORIGINAL,
            "annotated_sha256": hashlib.sha256(changed).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    options, arguments = parser.parse_known_args()
    if not arguments or arguments[0] != "--":
        parser.error("pass the frozen build arguments after --")
    build = runpy.run_path("scripts/prepare-production-run.py")["main"]
    original_unpack = build.__globals__["unpack"]
    annotated = []

    def unpack_then_annotate(*args):
        source = original_unpack(*args)
        annotated.append(overlay(source))
        return source

    build.__globals__["unpack"] = unpack_then_annotate
    sys.argv[1:] = arguments[1:]
    build()
    if len(annotated) != 1:
        raise ValueError("expected exactly one frozen workload fixture overlay")
    with options.receipt.open("x", encoding="utf-8") as stream:
        json.dump({"formal_eligible": False, "product_sources_changed": False,
                   "test_only": annotated[0]}, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
