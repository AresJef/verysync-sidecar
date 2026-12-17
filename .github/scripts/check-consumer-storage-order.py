#!/usr/bin/env python3
"""Verify the packaged recovery example's storage order using isolated processes."""

import argparse
from contextlib import ExitStack, contextmanager, suppress
import socket
from difflib import unified_diff
from hashlib import file_digest, sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time


EXAMPLE = "gui_listener_recovery"
PROBE = "section271_storage_probe"
OWN = "-".join(["AAAAAAA"] * 8)
PEER = "B" + OWN[1:]
API_KEY = "section271-synthetic-control-key"
OLD_ADDRESS = "127.0.0.1:42101"
NEW_ADDRESS = "127.0.0.1:42102"
LOOPBACK_READS = {
    "/rest/system/version",
    "/rest/system/status",
    "/rest/config",
    "/rest/config/gui",
}
WAIT = 20


TEST_ONLY_HELPER = r'''
// Instrumentation belongs only to the private executable built by the test.
struct TestStorageCompletion(PathBuf);

impl Drop for TestStorageCompletion {
    fn drop(&mut self) {
        let _ = fs::write(self.0.join("test-old-worker-done"), b"done");
    }
}

fn test_storage_before_replace(
    directory: &Path,
    bytes: &[u8],
    initial: bool,
) -> io::Result<Option<TestStorageCompletion>> {
    if initial {
        return Ok(None);
    }
    let receipt: Value = serde_json::from_slice(bytes).map_err(io::Error::other)?;
    if directory.join("test-deny-final").is_file()
        && receipt["submission"]["state"] == "acknowledged"
    {
        fs::write(directory.join("test-final-storage-error"), b"before-replace")?;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "test-only final replacement error"));
    }
    if directory.join("test-gate-old").is_file()
        && receipt["intent"]["progress"]["pause_request"]["state"] == "possibly_submitted"
    {
        fs::copy(directory.join(RECEIPT_NAME), directory.join("test-prior-receipt"))?;
        fs::write(directory.join("test-old-worker-ready"), b"ready")?;
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !directory.join("test-release-old").is_file() {
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "test-only gate was never released"));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        return Ok(Some(TestStorageCompletion(directory.to_path_buf())));
    }
    Ok(None)
}

'''


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def digest(path):
    with path.open("rb") as source:
        return file_digest(source, "sha256").hexdigest()


def instrument(text):
    candidates = (
        (
            "            let temporary = stage_file(&self.directory, &bytes)?;\n",
            "            let _test_storage_done = test_storage_before_replace(&self.directory, &bytes, initial)?;\n",
            "journal-worker-before-commit-lock",
        ),
        (
            "    temporary.as_file().sync_all()?;\n    let destination = directory.join(name);\n",
            "    let _test_storage_done = if name == RECEIPT_NAME {\n"
            "        test_storage_before_replace(directory, bytes, initial)?\n"
            "    } else { None };\n",
            "rc6-before-replace",
        ),
    )
    for anchor, injection, name in candidates:
        if text.count(anchor) != 1:
            continue
        insertion = anchor.splitlines(keepends=True)[0]
        updated = text.replace(anchor, insertion + injection + anchor[len(insertion):], 1)
        return updated + TEST_ONLY_HELPER, name
    raise ValueError("the archived example no longer has a recognized pre-commit instrumentation anchor")


def prepare_probe(args):
    work = args.consumer_work.resolve(strict=True)
    identity = json.loads(args.consumer_build.read_text(encoding="utf-8"))
    require(
        identity["candidate_crate_sha256"] == digest(args.crate)
        and identity["candidate_crate_bytes"] == args.crate.stat().st_size
        and identity["consumer_uses_independently_unpacked_candidate"]
        and identity["used_shared_candidate_archive"],
        "the provided consumer did not build from this frozen archive",
    )
    unpacked = work / "unpacked" / f'verysync-sidecar-{identity["version"]}'
    stamp = json.loads((unpacked / ".cargo_vcs_info.json").read_text(encoding="utf-8"))["git"]
    require(stamp["sha1"] == identity["source"] and not stamp.get("dirty"), "wrong archive source")
    fixture = work / "consumer"
    target = work / "consumer-target"
    suffix = ".exe" if os.name == "nt" else ""
    executables = target / "debug" / "examples"
    original_executable = executables / (EXAMPLE + suffix)
    require(
        digest(original_executable) == identity["example_executables_sha256"][EXAMPLE],
        "the unmodified recovery executable no longer matches its recorded package build",
    )
    original = unpacked / "examples" / (EXAMPLE + ".rs")
    equivalent = fixture / "examples" / original.name
    require(
        digest(original) == digest(equivalent) == identity["example_sources_sha256"][EXAMPLE],
        "the package example source differs from the recorded example in the independent build",
    )
    text = original.read_text(encoding="utf-8")
    modified, anchor = instrument(text)
    test_patch = args.output / "test-only-storage-instrumentation.patch"
    test_patch.write_text(
        "".join(unified_diff(text.splitlines(True), modified.splitlines(True),
                             fromfile="a/examples/gui_listener_recovery.rs",
                             tofile="b/examples/gui_listener_recovery.rs")),
        encoding="utf-8",
        newline="\n",
    )
    probe_source = fixture / "examples" / (PROBE + ".rs")
    probe_code = modified.encode()
    with probe_source.open("xb") as file:
        file.write(probe_code)
    try:
        cargo = args.cargo or shutil.which("cargo")
        with (args.output / "instrumented-build.log").open("xb") as log:
            result = subprocess.run(
                [
                    cargo, "+" + args.toolchain, "build", "--locked", "--offline", "--example",
                    PROBE, "--target-dir", str(target),
                ],
                cwd=fixture,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=900,
                check=False,
            )
        require(result.returncode == 0, "test-only build failed; see instrumented-build.log")
    finally:
        probe_source.unlink()
    probe = executables / (PROBE + suffix)
    evidence = {
        "source_commit": identity["source"],
        "crate_sha256": identity["candidate_crate_sha256"],
        "packaged_example_source_sha256": digest(original),
        "unmodified_recovery_executable_sha256": digest(original_executable),
        "probe_source_sha256": sha256(probe_code).hexdigest(),
        "probe_executable_sha256": digest(probe),
        "instrumentation_patch_sha256": digest(test_patch),
        "instrumentation_anchor": anchor,
    }
    (args.output / "storage-binaries.json").write_text(
        json.dumps(evidence, indent=2) + "\n", encoding="utf-8", newline="\n",
    )
    return original_executable, probe


class Origin:
    def __init__(self, hold=None):
        self.hold = hold
        self.requests = []
        self.address = OLD_ADDRESS
        self.entered = threading.Event()
        self.release = threading.Event()

    def wait_if_selected(self, method, path):
        if (method, path) == self.hold and not self.entered.is_set():
            self.entered.set()
            self.release.wait(WAIT)


@contextmanager
def origin(hold=None):
    fixture = Origin(hold)
    os_name = {"win32": "windows", "darwin": "darwin"}.get(sys.platform, "linux")
    machine = platform.machine().lower()
    architecture = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "amd64",
                    "amd64": "amd64"}.get(machine, machine)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self, status, value):
            raw = json.dumps(value).encode()
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self):
            fixture.requests.append(("GET", self.path))
            if self.headers.get("X-API-Key") != API_KEY:
                return self.respond(401, {})
            if self.path == "/rest/system/version":
                value = {"version": "v2.33.2", "os": os_name, "arch": architecture}
            elif self.path == "/rest/system/status":
                value = {"myID": OWN}
            elif self.path == "/rest/config":
                value = {
                    "devices": [{"deviceID": PEER, "name": "Synthetic peer", "addresses": [],
                                 "compression": "metadata", "paused": False}],
                    "folders": [],
                }
            elif self.path == "/rest/config/gui":
                fixture.wait_if_selected("GET", self.path)
                value = {
                    "enabled": True, "authMode": "static", "user": "", "password": "",
                    "apiKey": API_KEY, "address": fixture.address,
                    "useTLS": False, "unixSocketPermissions": "",
                }
            else:
                return self.respond(404, {})
            self.respond(200, value)

        def do_PATCH(self):
            fixture.requests.append(("PATCH", self.path))
            if self.headers.get("X-API-Key") != API_KEY:
                return self.respond(401, {})
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path != "/rest/config/gui" or data != {"address": NEW_ADDRESS}:
                return self.respond(400, {})
            fixture.address = data["address"]
            fixture.wait_if_selected("PATCH", self.path)
            self.respond(200, {})

        def do_DELETE(self):
            fixture.requests.append(("DELETE", self.path))
            self.respond(500, {})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    connection = {
        "endpoint": f"http://127.0.0.1:{server.server_port}",
        "api_key": API_KEY,
        "expected_device_id": OWN,
        "timeout_ms": 5000,
    }
    try:
        yield fixture, connection
    finally:
        fixture.release.set()
        server.shutdown()
        server.server_close()
        worker.join(WAIT)
        require(not worker.is_alive(), "loopback fixture did not exit")


def verify_redaction(contents):
    require(API_KEY.encode() not in contents, "synthetic management credential was exposed")


def child_environment():
    return {key: value for key, value in os.environ.items()
            if key.lower() not in {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}}


@contextmanager
def running(executable, command, directory, data):
    stdout = directory / "probe.stdout"
    stderr = directory / "probe.stderr"
    with stdout.open("xb") as output, stderr.open("xb") as errors:
        child = subprocess.Popen(
            [executable, command, directory],
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=errors,
            env=child_environment(),
        )
    assert child.stdin is not None
    try:
        child.stdin.write(json.dumps(data).encode())
        child.stdin.close()
        yield child, stdout, stderr
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=WAIT)


def until(condition, explanation):
    deadline = time.monotonic() + WAIT
    while time.monotonic() < deadline:
        value = condition()
        if value:
            return value
        time.sleep(0.015)
    raise AssertionError(explanation)


def read_result(stdout):
    value = stdout.read_bytes()
    if not value.endswith(b"\n"):
        return None
    return json.loads(value)


def process_result(child, stdout, stderr):
    status = child.wait(timeout=WAIT)
    raw_stdout = stdout.read_bytes()
    raw_stderr = stderr.read_bytes()
    verify_redaction(raw_stdout + raw_stderr)
    require(raw_stdout.endswith(b"\n"), "example did not print a complete JSON result")
    return {
        "pid": child.pid,
        "exit_code": status,
        "stdout": raw_stdout.decode(),
        "stderr": raw_stderr.decode(),
        "json": json.loads(raw_stdout),
    }


def disk_receipt(directory, name="receipt.json"):
    raw = (directory / name).read_bytes()
    verify_redaction(raw)
    value = json.loads(raw)
    progress = value["intent"].get("progress")
    return {
        "sha256": sha256(raw).hexdigest(),
        "operation_id": value["operation_id"],
        "submission": value["submission"],
        "response_status": value["response_status"],
        "pause": progress["pause_request"] if progress else None,
        "elapsed_millis": value["elapsed_millis"],
    }


def recover(executable, command, directory, connection, fixture):
    start = len(fixture.requests)
    with subprocess.Popen(
        [executable, command, directory],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=child_environment(),
    ) as child:
        try:
            stdout, stderr = child.communicate(json.dumps(connection).encode(), timeout=WAIT)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise
    verify_redaction(stdout + stderr)
    requests = fixture.requests[start:]
    require(
        child.returncode == 0 and len(requests) == 6
        and all(method == "GET" and path in LOOPBACK_READS for method, path in requests),
        f"the second process did not perform precisely six allowed reads: {child.returncode}, {requests}",
    )
    return {
        "pid": child.pid,
        "exit_code": child.returncode,
        "stdout": stdout.decode(),
        "stderr": stderr.decode(),
        "json": json.loads(stdout),
        "requests": requests,
        "modifications": 0,
    }


def write_counts(requests):
    return {method: sum(current == method for current, _ in requests)
            for method in ("PATCH", "DELETE")}


def delayed_checkpoint(directory, app, probe):
    (directory / "test-gate-old").touch()
    with origin() as (fixture, connection):
        request = {**connection, "peer_id": PEER, "disconnect_timeout_ms": 2000}
        with running(probe, "remove-device", directory, request) as (child, stdout, stderr):
            try:
                until(lambda: (directory / "test-old-worker-ready").is_file(),
                      "the original pause checkpoint never entered the filesystem worker")
                first_disk = disk_receipt(directory, "test-prior-receipt")
                require(first_disk["submission"]["state"] == "prepared", "the initial intent was not preserved")
                public_before_release = until(
                    lambda: read_result(stdout),
                    "the final result was not emitted while the older worker was blocked",
                )
                final_disk = disk_receipt(directory)
                require(
                    public_before_release["final_receipt_saved"] is True
                    and public_before_release["submission"] == "not_submitted"
                    and final_disk["submission"]["state"] == final_disk["pause"]["state"] == "not_submitted"
                    and final_disk["elapsed_millis"] >= request["disconnect_timeout_ms"]
                    and not (directory / "test-old-worker-done").exists()
                    and child.poll() is None,
                    "the final receipt was not committed with the earlier storage worker still blocked",
                )
            finally:
                (directory / "test-release-old").touch()
            until(lambda: (directory / "test-old-worker-done").is_file(), "the older filesystem worker never finished")
            original = process_result(child, stdout, stderr)
        reopened_before_reads = disk_receipt(directory)
        reopened = recover(app, "observe-device", directory, connection, fixture)
        writes = write_counts(fixture.requests)
        identity = first_disk["operation_id"]
        linked = all(
            info["operation_id"] == identity for info in
            (final_disk, reopened_before_reads, original["json"], reopened["json"])
        )
        require(
            linked and writes == {"PATCH": 0, "DELETE": 0} and reopened["pid"] != original["pid"],
            "operation identity, process separation or zero-write evidence changed",
        )
        passed = (
            original["exit_code"] == 1
            and reopened_before_reads == final_disk
            and reopened_before_reads["submission"]["state"] == "not_submitted"
            and reopened_before_reads["pause"]["state"] == "not_submitted"
            and reopened["json"]["submission"] == "not_submitted"
            and reopened["json"]["device_removal_progress"]["pause_request"]["state"] == "not_submitted"
        )
        return {
            "case": "A1_late_pause_checkpoint",
            "passed": passed,
            "evidence": {
                "initial_disk": first_disk,
                "operation_deadline_ms": request["disconnect_timeout_ms"],
                "final_summary_before_release": public_before_release,
                "final_disk_before_release": final_disk,
                "older_worker_finished_after_release": True,
                "disk_after_worker_finished": reopened_before_reads,
                "initiating_process": original,
                "separately_started_recovery_process": reopened,
                "write_counts": writes,
                "all_requests": fixture.requests,
            },
        }


def final_store_denied(directory, app, probe):
    (directory / "test-deny-final").touch()
    with origin(("PATCH", "/rest/config/gui")) as (fixture, connection):
        with running(probe, "submit", directory, {**connection, "bind": NEW_ADDRESS}) as (child, stdout, stderr):
            require(fixture.entered.wait(WAIT), "the synthetic origin did not receive the listener PATCH")
            earlier = disk_receipt(directory)
            fixture.release.set()
            original = process_result(child, stdout, stderr)
        after = disk_receipt(directory)
        reopened = recover(app, "observe", directory, connection, fixture)
        writes = write_counts(fixture.requests)
        passed = (
            (directory / "test-final-storage-error").read_bytes() == b"before-replace"
            and original["exit_code"] == 1
            and original["json"]["failure"] == "receipt_storage"
            and not original["json"].get("final_receipt_saved", False)
            and original["json"]["submission"] == "acknowledged"
            and earlier == after and after["submission"]["state"] == "possibly_submitted"
            and original["json"]["operation_id"] == reopened["json"]["operation_id"] == after["operation_id"]
            and reopened["json"]["submission"] == "possibly_submitted"
            and reopened["json"]["requested_fields_match"]
            and writes == {"PATCH": 1, "DELETE": 0}
        )
        return {
            "case": "A2_final_storage_error",
            "passed": passed,
            "evidence": {
                "earlier_checkpoint": earlier, "disk_after_replacement_error": after,
                "initiating_process": original, "separately_started_recovery_process": reopened,
                "write_counts": writes, "all_requests": fixture.requests,
            },
        }


def existing_intent(directory, app):
    with origin() as (fixture, connection):
        with running(app, "submit", directory, {**connection, "bind": NEW_ADDRESS}) as (child, stdout, stderr):
            first = process_result(child, stdout, stderr)
        require(first["exit_code"] == 0, "first operation must create a complete valid receipt")
        before = disk_receipt(directory)
        stdout.unlink()
        stderr.unlink()
        start = len(fixture.requests)
        with running(app, "submit", directory, {**connection, "bind": OLD_ADDRESS}) as (child, stdout, stderr):
            refused = process_result(child, stdout, stderr)
        after = disk_receipt(directory)
        second_requests = fixture.requests[start:]
        second_writes = write_counts(second_requests)
        reopened = recover(app, "observe", directory, connection, fixture)
        passed = (
            refused["exit_code"] == 1
            and refused["json"]["failure"] == "receipt_storage"
            and refused["json"]["submission"] == "not_submitted"
            and refused["json"]["operation_id"] != first["json"]["operation_id"]
            and before == after
            and reopened["json"]["operation_id"] == first["json"]["operation_id"]
            and second_writes == {"PATCH": 0, "DELETE": 0}
        )
        return {
            "case": "A2_initial_no_overwrite",
            "passed": passed,
            "evidence": {
                "original_process": first, "disk_before_refused_operation": before,
                "second_process": refused, "disk_after_refused_operation": after,
                "separately_started_recovery_process": reopened,
                "second_process_requests": second_requests, "second_process_write_counts": second_writes,
            },
        }


def terminated(directory, app, dispatched):
    method = "PATCH" if dispatched else "GET"
    with origin((method, "/rest/config/gui")) as (fixture, connection):
        with running(app, "submit", directory, {**connection, "bind": NEW_ADDRESS}) as (child, stdout, stderr):
            require(fixture.entered.wait(WAIT), "the interrupted operation did not reach its selected boundary")
            before = disk_receipt(directory)
            child.kill()
            exit_status = child.wait(timeout=WAIT)
            raw_output = stdout.read_bytes() + stderr.read_bytes()
            verify_redaction(raw_output)
            require(not stdout.read_bytes(), "the killed process published a final receipt summary")
            fixture.release.set()
        original_requests = list(fixture.requests)
        reopened = recover(app, "observe", directory, connection, fixture)
        after = disk_receipt(directory)
        expected = "possibly_submitted" if dispatched else "prepared"
        passed = (
            exit_status != 0 and before == after and after["submission"]["state"] == expected
            and reopened["json"]["operation_id"] == after["operation_id"]
            and reopened["json"]["submission"] == expected
            and reopened["json"]["requested_fields_match"] is dispatched
            and write_counts(original_requests) == {"PATCH": int(dispatched), "DELETE": 0}
        )
        return {
            "case": "A2_process_exit_after_write" if dispatched else "A2_process_exit_before_write",
            "passed": passed,
            "evidence": {
                "terminated_process": {"pid": child.pid, "exit_code": exit_status, "stdout": "",
                                       "stderr": stderr.read_text(encoding="utf-8")},
                "disk_before_termination": before, "disk_after_recovery": after,
                "separately_started_recovery_process": reopened,
                "initiating_requests": original_requests,
                "initiating_write_counts": write_counts(original_requests),
            },
        }


def check_storage(args):
    args.output.mkdir(mode=0o700, parents=True)
    app, probe = prepare_probe(args)
    cases = {
        "A1": lambda directory: delayed_checkpoint(directory, app, probe),
        "A2_final_storage_error": lambda directory: final_store_denied(directory, app, probe),
        "A2_initial_no_overwrite": lambda directory: existing_intent(directory, app),
        "A2_exit_before": lambda directory: terminated(directory, app, False),
        "A2_exit_after": lambda directory: terminated(directory, app, True),
    }
    overall = True
    with (args.output / "storage-results.jsonl").open("x", encoding="utf-8", newline="\n") as log:
        for name, run in cases.items():
            with tempfile.TemporaryDirectory(prefix="vss-control-storage-") as root:
                try:
                    receipt = run(Path(root))
                except (AssertionError, OSError, ValueError, subprocess.SubprocessError) as error:
                    receipt = {"case": name, "passed": False, "test_error": str(error)}
            receipt["private_case_directory_removed"] = not Path(root).exists()
            overall &= receipt["passed"] and receipt["private_case_directory_removed"]
            record = json.dumps(receipt, ensure_ascii=False)
            log.write(record + "\n")
            print(record, flush=True)
    return 0 if overall else 1


KEY = "synthetic-section27-one-time-fixture-key"
GUI = "/rest/config/gui"
CONFIG = "/rest/config"
DEVICE = CONFIG + "/devices/" + PEER
CONNECTIONS = "/rest/system/connections"
FOLDERS = CONFIG + "/folders/"
BODY_DEADLINE_MS = 1500
FIXTURE_LIMIT = 15


class Fixture:
    def __init__(self, *, gui_reply=200, delete_reply=200, config_read=None,
                 prior_address=OLD_ADDRESS, failed_readback=False,
                 rejected_folder=None):
        self.address = prior_address
        self.gui_reply = gui_reply
        self.delete_reply = delete_reply
        self.config_read = config_read
        self.failed_readback = failed_readback
        self.rejected_folder = rejected_folder
        self.registered = True
        self.paused = False
        self.folders = {
            name: {"id": name, "label": "synthetic-original-label", "paused": False}
            for name in ("folder-a", "folder-b", "folder-c")
        }
        self.requests = []
        self.barrier = threading.Event()
        self.release = threading.Event()
        self.block_at = None
        self.lock = threading.Lock()

    def answer(self, role, method, route, request):
        with self.lock:
            action, data = self._answer(role, method, route, request)
            self.requests.append((role, method, route, action))
            return action, data

    def _answer(self, role, method, route, request):
        if method == "GET":
            if route == "/rest/system/version":
                return 200, {"version": "v2.33.2", "os": "darwin", "arch": "arm64"}
            if route == "/rest/system/status":
                return 200, {"myID": OWN}
            if route == GUI:
                if role == "readback" and self.failed_readback:
                    return 503, {}
                return 200, {
                    "enabled": True, "authMode": "static", "user": "",
                    "password": "", "apiKey": KEY, "address": self.address,
                    "useTLS": False, "unixSocketPermissions": "",
                }
            if route == CONFIG:
                rejected = (
                    self.config_read == "before"
                    or self.config_read == "post_delete" and not self.registered
                    or self.config_read == "after_pause" and self.paused
                )
                if role == "submit" and rejected:
                    return 403, {}
                device = {
                    "deviceID": PEER, "name": "synthetic-peer",
                    "addresses": [], "compression": "metadata", "paused": self.paused,
                }
                return 200, {"devices": [device] if self.registered else [], "folders": []}
            if route == CONNECTIONS:
                return 200, {"connections": {PEER: {"connected": not self.paused}}}
            if route.startswith(FOLDERS) and route[len(FOLDERS):] in self.folders:
                return 200, self.folders[route[len(FOLDERS):]].copy()
        if method == "PATCH" and route == GUI:
            if self.gui_reply in (200, "drop"):
                self.address = request["address"]
            return self.gui_reply, {}
        if method == "PATCH" and route == DEVICE and request == {"paused": True}:
            self.paused = True
            return 200, {}
        if method == "DELETE" and route == DEVICE:
            if self.delete_reply in (200, "drop"):
                self.registered = False
            return self.delete_reply, {}
        if method == "PATCH" and route.startswith(FOLDERS):
            folder = route[len(FOLDERS):]
            if folder == self.rejected_folder:
                return 403, {}
            if folder in self.folders:
                self.folders[folder].update(request)
                return 200, {}
        return "unexpected", {}


@contextmanager
def serving(fixture, role):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args):
            pass

        def process(self):
            length = int(self.headers.get("Content-Length", 0))
            request = json.loads(self.rfile.read(length)) if length else None
            action, payload = fixture.answer(role, self.command, self.path, request)
            if role == "submit" and fixture.block_at == self.command:
                fixture.barrier.set()
                fixture.release.wait(FIXTURE_LIMIT)
            if action == "drop":
                self.close_connection = True
                with suppress(OSError):
                    self.connection.shutdown(socket.SHUT_RDWR)
                return
            try:
                if action == "headers_403":
                    self.send_response(403)
                    self.send_header("Content-Length", "512")
                    self.end_headers()
                    self.wfile.write(b"{")
                    self.wfile.flush()
                    fixture.barrier.set()
                    fixture.release.wait(FIXTURE_LIMIT)
                    return
                body = json.dumps(payload).encode()
                self.send_response(404 if action == "unexpected" else action)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        do_GET = process
        do_PATCH = process
        do_DELETE = process

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            fixture.release.set()
            server.shutdown()
            thread.join(timeout=FIXTURE_LIMIT)
            if thread.is_alive():
                raise RuntimeError("the isolated HTTP server did not exit")


def connection(endpoint):
    return {"endpoint": endpoint, "api_key": KEY, "expected_device_id": OWN}


def run(executable, command, data, *, approval=None):
    lines = json.dumps(data)
    if approval is not None:
        lines += "\n" + approval + "\n"
    return subprocess.run([str(executable), *map(str, command)], input=lines,
                          encoding="utf-8", capture_output=True, timeout=FIXTURE_LIMIT)


def result(process):
    return {"exit": process.returncode, "stdout": process.stdout, "stderr": process.stderr}


def public(process):
    try:
        return json.loads(process.stdout)
    except json.JSONDecodeError:
        return {}


def visible_receipt(path):
    if not path.is_file():
        return {}
    receipt = json.loads(path.read_text(encoding="utf-8"))
    facts = {key: receipt.get(key) for key in ("operation_id", "submission", "response_status")}
    progress = receipt.get("intent", {}).get("progress")
    if progress is not None:
        facts["device_removal_progress"] = progress
    return facts


class Evidence:
    def __init__(self, name):
        self.name = name
        self.failures = []

    def require(self, effect, description):
        if not effect:
            self.failures.append(description)

    def write(self, fixture, **facts):
        self.require(all(action != "unexpected" for _, _, _, action in fixture.requests),
                     "all upstream routes were expected")
        record = {"case": self.name, **facts, "ordered_requests": fixture.requests,
                  "unmet_assertions": self.failures}
        encoded = json.dumps(record, ensure_ascii=True)
        if KEY in encoded:
            self.failures.append("fixture credential appeared in the public evidence")
            encoded = json.dumps(record, ensure_ascii=True).replace(KEY, "<redacted>")
        print(encoded, flush=True)
        return not self.failures


def assert_wire(evidence, fixture, expected):
    mutations = [(method, route) for role, method, route, _ in fixture.requests
                 if role == "submit" and method != "GET"]
    evidence.require(mutations == expected, f"upstream writes must be exactly {expected}")
    evidence.require(all(method == "GET" for role, method, _, _ in fixture.requests
                         if role == "readback"), "recovery sent zero writes")


def assert_independent_read(evidence, fixture, route):
    writes = [index for index, (role, method, _, _) in enumerate(fixture.requests)
              if role == "submit" and method != "GET"]
    reads = [index for index, (role, method, path, _) in enumerate(fixture.requests)
             if role == "readback" and method == "GET" and path == route]
    evidence.require(len(reads) == 1 and (not writes or writes[-1] < reads[0]),
                     "independent readback reached the selected resource after submission")


def assert_public(evidence, summary, process, *, code, stage, failure,
                  status=None, complete=None, message_parts=()):
    evidence.require(process.returncode == code, f"exit status {code}")
    evidence.require(summary.get("failure_stage") == stage, f"failure stage {stage!r}")
    evidence.require(summary.get("failure") == failure, f"failure classification {failure!r}")
    if status is not None:
        evidence.require(summary.get("http_status") == status, f"observed HTTP status {status}")
    if complete is not None:
        evidence.require(summary.get("response_complete") is complete,
                         f"response completeness {complete}")
    message = summary.get("message", "").lower()
    for fragment in message_parts:
        evidence.require(fragment.lower() in message, f"public message contains {fragment!r}")


def submission_case(executable, scenario):
    evidence = Evidence("B-" + scenario)
    is_removal = scenario.startswith("device")
    command = "remove-device" if is_removal else "submit"
    observe = "observe-device" if is_removal else "observe"
    parts = scenario.split("-")
    reply = 200
    if parts[-1] in ("401", "403") and "headers" not in parts and "read" not in parts:
        reply = int(parts[-1])
    elif "headers" in parts:
        reply = "headers_403"
    elif "drop" in parts:
        reply = "drop"
    config_read = {
        "device-pre-read-403": "before",
        "device-post-read-403": "post_delete",
        "device-pause-read-403": "after_pause",
    }.get(scenario)
    fixture = Fixture(gui_reply=200 if is_removal else reply,
                      delete_reply=reply if is_removal else 200,
                      config_read=config_read)
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="vs-output-")))
        submit_endpoint = stack.enter_context(serving(fixture, "submit"))
        readback_endpoint = stack.enter_context(serving(fixture, "readback"))
        data = connection(submit_endpoint)
        recovery_data = connection(readback_endpoint)
        if is_removal:
            data["peer_id"] = PEER
        else:
            data["bind"] = NEW_ADDRESS
        if scenario == "device-pause-read-403":
            data["disconnect_timeout_ms"] = 5000
        if reply == "headers_403":
            data["timeout_ms"] = BODY_DEADLINE_MS
        start = time.monotonic()
        submitted = run(executable, (command, root), data)
        elapsed = time.monotonic() - start
        summary = public(submitted)
        receipt = visible_receipt(root / "receipt.json")
        observed_process = run(executable, (observe, root), recovery_data)
        observed = public(observed_process)
        evidence.require(observed_process.returncode == 0, "second process reopened the receipt")
        evidence.require(observed.get("operation_id") == summary.get("operation_id") is not None,
                         "second process retained the operation identity")
        requested = [("DELETE", DEVICE)] if is_removal else [("PATCH", GUI)]
        if config_read == "before":
            requested = []
            assert_public(evidence, summary, submitted, code=1, stage="pre_submit_read",
                          failure="authentication", message_parts=("read",))
            evidence.require(summary.get("http_status") is None
                             and summary.get("response_complete") is None,
                             "the pre-submit denial is not recorded as a write response")
            msg = summary.get("message", "").lower()
            evidence.require("not submitted" in msg or "no removal" in msg or "was not sent" in msg,
                             "the failed read did not dispatch a removal")
        elif config_read == "after_pause":
            requested = [("PATCH", DEVICE)]
            assert_public(evidence, summary, submitted, code=2, stage="pause_read",
                          failure="mutation_outcome_unknown", message_parts=("paus", "read"))
            evidence.require(summary.get("device_removal_progress", {}).get("pause_request")
                             == {"state": "acknowledged", "status": 200},
                             "acknowledged pause remained visible")
        elif config_read == "post_delete":
            assert_public(evidence, summary, submitted, code=2, stage="post_submit_read",
                          failure="mutation_outcome_unknown", status=200, complete=True,
                          message_parts=("acknowledged", "cannot read the device registration",
                                         "check read permissions", "after access is restored",
                                         "use observe-device"))
            evidence.require(summary.get("read_http_status") == 403, "readback HTTP 403")
            message = summary.get("message", "").lower()
            evidence.require(
                0 <= message.find("check read permissions")
                < message.find("after access is restored")
                < message.find("use observe-device"),
                "public guidance restores permissions before asking for a read-only check",
            )
        elif reply in (401, 403):
            fragment = "authenticat" if reply == 401 else "refus"
            assert_public(evidence, summary, submitted, code=1, stage="submit",
                          failure="authentication", status=reply, complete=True,
                          message_parts=(fragment,))
            evidence.require(receipt.get("response_status") == reply,
                             "durable receipt retains refusal response status")
        elif reply == "headers_403":
            assert_public(evidence, summary, submitted, code=2, stage="submit",
                          failure="mutation_outcome_unknown", status=403, complete=False)
            message = summary.get("message", "").lower()
            evidence.require("headers" in message and
                             ("did not finish" in message or "incomplete" in message),
                             "the public message reports received headers and incomplete reply")
            evidence.require(fixture.barrier.is_set(), "fixture actually flushed partial response")
            evidence.require(elapsed >= BODY_DEADLINE_MS / 1000,
                             "the held response expired at the request deadline")
            evidence.require(receipt.get("response_status") == 403,
                             "receipt retains the observed header")
        elif reply == "drop":
            assert_public(evidence, summary, submitted, code=2, stage="submit",
                          failure="mutation_outcome_unknown", complete=False,
                          message_parts=("observe",))
            evidence.require(receipt.get("response_status") is None,
                             "no response status was fabricated")
        else:
            evidence.require(submitted.returncode == 0, "acknowledged positive control")
            evidence.require(summary.get("submission") == "acknowledged",
                             "positive control is acknowledged")
        assert_wire(evidence, fixture, requested)
        assert_independent_read(evidence, fixture, CONFIG if is_removal else GUI)
        if is_removal:
            evidence.require(observed.get("configuration_absent") is (not fixture.registered),
                             "readback matches actual fixture registration state")
        else:
            evidence.require(observed.get("requested_fields_match") is (fixture.address == NEW_ADDRESS),
                             "readback matches actual fixture listener state")
        evidence.require(summary.get("submission") == receipt.get("submission", {}).get("state"),
                         "the published summary preserves the durable submission state")
        return evidence.write(fixture, submit=result(submitted), reopened=result(observed_process),
                              receipt=receipt, elapsed_ms=round(elapsed * 1000))


def preview_case(executable, scenario):
    evidence = Evidence("C-" + scenario)
    refusal = 401 if scenario == "refused-401" else 403
    if scenario.startswith("refused"):
        reply = refusal
    elif scenario == "drop":
        reply = "drop"
    else:
        reply = 200
    fixture = Fixture(gui_reply=reply,
                      prior_address=NEW_ADDRESS if scenario == "refused-403-equal" else OLD_ADDRESS,
                      failed_readback=scenario == "readback-failed",
                      rejected_folder="folder-b" if scenario == "partial-folder" else None)
    with serving(fixture, "submit") as submit_endpoint, serving(fixture, "readback") as readback:
        data = {"connection": connection(submit_endpoint), "readback": connection(readback)}
        if scenario == "partial-folder":
            data["folders"] = [
                {"id": name, "label": "synthetic-new-label"} for name in fixture.folders
            ]
        else:
            data["listener"] = {"bind": NEW_ADDRESS}
        process = run(executable, (), data,
                      approval="decline" if scenario == "preview-only" else "apply")
        output = process.stdout.lower()
        expected = [("PATCH", GUI)]
        if scenario.startswith("refused"):
            evidence.require(process.returncode == 1, "an explicit refusal exits one")
            evidence.require(f"http {refusal}" in output, "the original HTTP rejection is visible")
            evidence.require("refus" in output if refusal == 403 else "authenticat" in output,
                             "permission refusal and authentication rejection are distinguished")
            evidence.require("acknowledgement is still unknown" not in output,
                             "a complete refusal is not called an unknown acknowledgement")
            field_lines = [line for line in output.splitlines()
                           if line.startswith("management listener address.")]
            field_line = field_lines[-1] if field_lines else ""
            if scenario == "refused-403-equal":
                evidence.require("matches" in field_line or "reports the requested value" in field_line,
                                 "independent current value matches")
            else:
                evidence.require("differs" in field_line, "independent current value differs")
        elif scenario == "preview-only":
            expected = []
            evidence.require(process.returncode == 0, "user declined the preview")
            evidence.require("without sending any changes" in output, "pre-approval preview remains read only")
        elif scenario == "drop":
            evidence.require("unknown" in output, "the missing acknowledgement remains visible")
            evidence.require("reports the requested value" in output or "currently matches" in output,
                             "independent current value is separately confirmed")
        elif scenario == "readback-failed":
            evidence.require(process.returncode == 1, "failed verification exits one")
            evidence.require("acknowledged" in output, "the original acknowledgement remains visible")
            evidence.require("could not be checked" in output and "unconfirmed" in output,
                             "failed verification leaves the current value unconfirmed")
        elif scenario == "partial-folder":
            expected = [("PATCH", FOLDERS + "folder-a"), ("PATCH", FOLDERS + "folder-b")]
            evidence.require(process.returncode == 1, "partial commit exits one")
            stages = output.split("result for resource ")
            if len(stages) == 4:
                _, first, second, last = stages
            else:
                first = second = last = ""
            evidence.require(first.startswith("1.") and "acknowledged" in first
                             and ("reports the requested value" in first or "currently matches" in first),
                             "the first step independently reports its acknowledged, matching result")
            evidence.require(second.startswith("2.") and "http 403" in second and "refus" in second,
                             "the second step records the original refusal")
            evidence.require(last.startswith("3.") and "no change was sent" in last,
                             "the final step remains unexecuted")
            labels = [profile["label"] for profile in fixture.folders.values()]
            evidence.require(labels == ["synthetic-new-label", "synthetic-original-label",
                                        "synthetic-original-label"],
                             "actual folder data confirms no implicit rollback or retry")
        else:
            evidence.require(process.returncode == 0, "acknowledged matching fields exit zero")
            evidence.require("acknowledged" in output and
                             ("reports the requested value" in output or "currently matches" in output),
                             "original acknowledgement and current values are both reported")
        assert_wire(evidence, fixture, expected)
        if scenario not in ("preview-only", "partial-folder"):
            assert_independent_read(evidence, fixture, GUI)
        return evidence.write(fixture, command=result(process))


def interrupted_case(executable, after_write):
    evidence = Evidence("A2-interrupted-after" if after_write else "A2-interrupted-before")
    fixture = Fixture(gui_reply="drop" if after_write else 200)
    fixture.block_at = "PATCH" if after_write else None
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="vs-output-exit-")))
        submit_endpoint = stack.enter_context(serving(fixture, "submit"))
        readback = stack.enter_context(serving(fixture, "readback"))
        if not after_write:
            upstream = fixture.answer

            def signal_before_write(role, method, route, payload):
                reply = upstream(role, method, route, payload)
                if role == "submit" and method == "GET" and route == GUI:
                    fixture.barrier.set()
                    fixture.release.wait(FIXTURE_LIMIT)
                return reply

            fixture.answer = signal_before_write
        with subprocess.Popen([str(executable), "submit", str(root)], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              encoding="utf-8") as proc:
            try:
                proc.stdin.write(json.dumps({**connection(submit_endpoint), "bind": NEW_ADDRESS}))
                proc.stdin.close()
                if not fixture.barrier.wait(FIXTURE_LIMIT):
                    raise RuntimeError("the selected process did not reach the fixture barrier")
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=FIXTURE_LIMIT)
                fixture.release.set()
            exit_code = proc.returncode
        receipt = visible_receipt(root / "receipt.json")
        observed_process = run(executable, ("observe", root), connection(readback))
        observation = public(observed_process)
        expected = "possibly_submitted" if after_write else "prepared"
        evidence.require(receipt.get("submission", {}).get("state") == expected,
                         f"the durable process-exit checkpoint is {expected}")
        evidence.require(observed_process.returncode == 0,
                         "a second process independently reopened the prior checkpoint")
        evidence.require(observation.get("submission") == expected,
                         "read-only reopening preserves the original uncertainty")
        evidence.require(observation.get("operation_id") == receipt.get("operation_id") is not None,
                         "recovery preserves the interrupted operation identity")
        evidence.require(observation.get("requested_fields_match") is after_write,
                         "actual state independently distinguishes the interruption stages")
        assert_wire(evidence, fixture, [("PATCH", GUI)] if after_write else [])
        assert_independent_read(evidence, fixture, GUI)
        return evidence.write(fixture, killed_process_exit=exit_code,
                              reopened=result(observed_process), receipt=receipt)


def initial_storage_failure(executable):
    evidence = Evidence("A2-initial-save-no-clobber")
    fixture = Fixture()
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="vs-output-existing-")))
        first_endpoint = stack.enter_context(serving(fixture, "previous_operation"))
        endpoint = stack.enter_context(serving(fixture, "submit"))
        readback_endpoint = stack.enter_context(serving(fixture, "readback"))
        first = run(executable, ("submit", root),
                    {**connection(first_endpoint), "bind": OLD_ADDRESS})
        saved = root / "receipt.json"
        evidence.require(first.returncode == 0 and saved.is_file(),
                         "a real earlier operation created a valid private receipt")
        digest = sha256(saved.read_bytes()).hexdigest()
        process = run(executable, ("submit", root),
                      {**connection(endpoint), "bind": NEW_ADDRESS})
        observed = run(executable, ("observe", root), connection(readback_endpoint))
        evidence.require(process.returncode == 1, "initial save refusal exits one")
        evidence.require(public(process).get("failure") == "receipt_storage",
                         "initial save refusal is attributed to receipt storage")
        evidence.require(sha256(saved.read_bytes()).hexdigest() == digest,
                         "the preexisting operation record is byte-identical")
        evidence.require(observed.returncode == 0
                         and public(observed).get("operation_id") == public(first).get("operation_id"),
                         "a second process reopened the earlier operation rather than the refused one")
        assert_wire(evidence, fixture, [])
        assert_independent_read(evidence, fixture, GUI)
        return evidence.write(fixture, previous=result(first), submit=result(process),
                              reopened=result(observed), preserved_sha256=digest)


def check_output(args):
    # Keep all synthetic requests on loopback independently of inherited proxy configuration.
    for key in tuple(os.environ):
        if key.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
            os.environ.pop(key)
    results = []
    if args.only in (None, "A2"):
        results.append(initial_storage_failure(args.listener))
        results.extend(interrupted_case(args.listener, after) for after in (False, True))
    if args.only in (None, "B"):
        for scenario in (
            "gui-401", "gui-403", "gui-headers-403", "gui-drop", "gui-success",
            "device-401", "device-403", "device-headers-403", "device-drop",
            "device-success", "device-pre-read-403", "device-post-read-403",
            "device-pause-read-403",
        ):
            results.append(submission_case(args.listener, scenario))
    if args.only in (None, "C"):
        for scenario in (
            "refused-403-equal", "refused-403-different", "refused-401", "preview-only",
            "success", "drop", "readback-failed", "partial-folder",
        ):
            results.append(preview_case(args.preview, scenario))
    print(json.dumps({"summary": {"passed": sum(results), "total": len(results)}}), flush=True)
    return 0 if all(results) else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(required=True)
    output = modes.add_parser("output")
    output.set_defaults(check=check_output)
    output.add_argument("--listener", type=Path, required=True)
    output.add_argument("--preview", type=Path, required=True)
    output.add_argument("--only", choices=("A2", "B", "C"))
    storage = modes.add_parser("storage")
    storage.set_defaults(check=check_storage)
    storage.add_argument("--consumer-work", type=Path, required=True)
    storage.add_argument("--consumer-build", type=Path, required=True)
    storage.add_argument("--crate", type=Path, required=True)
    storage.add_argument("--output", type=Path, required=True)
    storage.add_argument("--cargo")
    storage.add_argument("--toolchain", default="1.89.0")
    args = parser.parse_args()
    return args.check(args)


if __name__ == "__main__":
    raise SystemExit(main())
