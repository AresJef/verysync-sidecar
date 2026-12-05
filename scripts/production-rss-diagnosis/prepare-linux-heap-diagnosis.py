"""Add a bounded diagnostic allocator only to the privately unpacked test binary."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import sys


ENTRY = Path("tests/file_transfer_engine.rs")
DRIVER = Path("tests/common/production_reliability.rs")
ENTRY_SHA = "8717caf5db0d9f133db4f20cdbeecd5208d8b1edd038cc5120c6f5f7cceb4f50"
DRIVER_SHA = "204127b69466a4e629696c74e5ec1485837fc82ed7ca4ecda06960dec0072984"
MODULE = b'#[path = "common/section32_heap_observation.rs"]\nmod section32_heap_observation;\n'
ENTRY_START = b"//! Actual file payloads through public APIs, independent of raw characterization.\n"
ADDED = Path("tests/common/section32_heap_observation.rs")
EVENT = b"    fn log(&mut self, mut record: Value) -> TestResult {\n"
CONTROL = b"    let mut core = ManagedInstance::start(options(&root.join(\"coredata\").join(\"c\"))?).await?;\n"


def annotate(source):
    helpers = runpy.run_path(str(Path(__file__).with_name("prepare-windows-download-diagnosis.py")))
    insertion = helpers["replace_once"]

    def annotate_driver(body):
        body = insertion(body, EVENT, EVENT + b"""        let (heap_bytes, allocations) = crate::section32_heap_observation::snapshot();
        record["observed_rust_heap_bytes"] = json!(heap_bytes);
        record["observed_rust_allocations"] = json!(allocations);
""")
        return insertion(body, CONTROL, b"""    let allocation_control = crate::section32_heap_observation::control();
    journal.log(json!({"event":"independent_heap_control","bytes_before_touch_and_after_release":allocation_control}))?;
""" + CONTROL)

    plan = [helpers["prepare_annotation"](source, ENTRY, ENTRY_SHA,
                                          lambda body: insertion(body, ENTRY_START, ENTRY_START + MODULE)),
            helpers["prepare_annotation"](source, DRIVER, DRIVER_SHA, annotate_driver)]
    extra = source / ADDED
    content = Path(__file__).with_name("heap-observation.rs").read_bytes()
    with extra.open("xb") as dest:
        dest.write(content)
    for file, body, _ in plan:
        file.write_bytes(body)
    return [receipt for _, _, receipt in plan] + [
        {"path": ADDED.as_posix(), "annotated_sha256": hashlib.sha256(content).hexdigest()}]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, required=True)
    options, arguments = parser.parse_known_args()
    if not arguments or arguments[0] != "--":
        parser.error("pass the frozen build arguments after --")
    build = runpy.run_path("scripts/prepare-production-run.py")["main"]
    unpack = build.__globals__["unpack"]
    modified = []

    def build_private_test(*args):
        source = unpack(*args)
        modified.extend(annotate(source))
        return source

    build.__globals__["unpack"] = build_private_test
    sys.argv[1:] = arguments[1:]
    build()
    with options.receipt.open("x", encoding="utf-8") as stream:
        json.dump({"formal_eligible": False, "product_members_changed": False,
                   "test_only": modified}, stream, indent=2, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    main()
