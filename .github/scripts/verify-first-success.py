#!/usr/bin/env python3
"""Run the first-use guide's three empty consumers against an isolated engine."""

import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Thread
import time
import tomllib
import urllib.parse


USE_CASES = {
    "first-read": "examples/connect_existing.rs",
    "first-owned": "examples/first_owned.rs",
    "first-delivery": "examples/first_delivery.rs",
    "fixture-owner": "tests/fixtures/first_use_owner.rs",
}
MAX_FIXTURE_BODY = 1024 * 1024
SELECTED = b"one synthetic file for the first delivery\n"
UNSELECTED = b"an independent file outside the selection\n"
SENTINEL = b"existing synthetic file at the target\n"


def record(result, destination, *private_values):
    content = f"exit={result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    for value in private_values:
        if value:
            content = content.replace(value, "[redacted]")
    destination.write_text(content, encoding="utf-8")


def call(command, cwd, environment, log, expected=0, private_values=(), timeout=50):
    result = subprocess.run(
        list(map(str, command)), cwd=cwd, env=environment, capture_output=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )
    record(result, log, *private_values)
    if expected is not None and result.returncode != expected:
        raise RuntimeError(f"{log.name} exited {result.returncode}; expected {expected}")
    return result


def build_consumers(args, env):
    with (args.source / "Cargo.toml").open("rb") as source_manifest:
        crate_version = tomllib.load(source_manifest)["package"]["version"]
    cargo = [args.cargo, f"+{args.toolchain}"]
    names = {}
    for name, source in USE_CASES.items():
        path = args.work / name
        call(cargo + ["new", "--bin", "--vcs", "none", "--edition", "2021", path],
             args.work, env, args.evidence / f"{name}-new.log")
        manifest = path / "Cargo.toml"
        base = manifest.read_text().replace(
            'edition = "2021"', 'edition = "2021"\nrust-version = "1.89"\nresolver = "3"',
        )
        deps = (
            f"verysync-sidecar = {{ path = {json.dumps(args.source.as_posix())}, version = \"={crate_version}\" }}\n"
            'tokio = { version = "1.54", features = ["macros", "rt-multi-thread"] }\n'
        )
        if name == "first-delivery":
            deps += 'sha2 = "0.10"\n'
        if name == "fixture-owner":
            deps += 'rmpv = "1.3"\nserde_json = "1.0"\n'
        manifest.write_text(base.rstrip() + "\n" + deps, encoding="utf-8")
        shutil.copyfile(args.source / source, path / "src/main.rs")
        call(cargo + ["generate-lockfile", "--offline"], path, env,
             args.evidence / f"{name}-lock.log")
        call(cargo + ["build", "--locked", "--offline"], path, env,
             args.evidence / f"{name}-build.log", timeout=480)
        names[name] = Path(env["CARGO_TARGET_DIR"]) / "debug" / (name + (".exe" if os.name == "nt" else ""))
    return names


def loopback_url():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{reservation.getsockname()[1]}/"


class Observer(ThreadingHTTPServer):
    """Record only methods and fixture routes. Never record headers or bodies."""

    def __init__(self, upstream):
        super().__init__(("127.0.0.1", 0), ObservedRequest)
        self.upstream = upstream
        self.records = []
        self.deny_one_page = False

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_port}/"


class ObservedRequest(BaseHTTPRequestHandler):
    def log_message(self, pattern, *args):
        pass

    def do_GET(self):
        self.forward()

    def do_POST(self):
        self.forward()

    def do_PATCH(self):
        self.forward()

    def do_PUT(self):
        self.forward()

    def do_DELETE(self):
        self.forward()

    def forward(self):
        route = urllib.parse.urlsplit(self.path).path
        local_sync = re.fullmatch(r"/rest/localsync/jobs/[^/]+/(run|runs/[^/]+/results)", route)
        label = (
            "local-sync-" + local_sync[1].rsplit("/", 1)[-1]
            if local_sync
            else re.sub(r"/(jobs|previews|runs)/[^/]+", r"/\1/:id", route)
        )
        denied = self.command == "GET" and label == "local-sync-results" and self.server.deny_one_page
        if denied:
            self.server.deny_one_page = False
        attempt = {"method": self.command, "route": label, "injected": denied}
        self.server.records.append(attempt)
        if denied:
            self.respond(503, b'{"error":"synthetic readback failure"}', "application/json")
            attempt["status"] = 503
            return
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= MAX_FIXTURE_BODY:
            self.send_error(413)
            raise ValueError("fixture request exceeded its bound")
        body = self.rfile.read(length) if length else None
        fields = {key: self.headers[key] for key in ("X-API-Key", "Content-Type") if key in self.headers}
        upstream = http.client.HTTPConnection("127.0.0.1", self.server.upstream, timeout=10)
        try:
            upstream.request(self.command, self.path, body, fields)
            response = upstream.getresponse()
            data = response.read(MAX_FIXTURE_BODY + 1)
            if len(data) > MAX_FIXTURE_BODY:
                raise ValueError("fixture reply exceeded its bound")
            self.respond(response.status, data, response.getheader("Content-Type"))
            attempt["status"] = response.status
        finally:
            upstream.close()

    def respond(self, status, data, content_type):
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def checked_bytes(directory):
    source = directory / "source"
    received = directory / "received"
    assert (source / "selected.txt").read_bytes() == (received / "selected.txt").read_bytes() == SELECTED
    assert (source / "leave-at-source.txt").read_bytes() == UNSELECTED
    assert not (received / "leave-at-source.txt").exists()
    assert (received / "keep-at-target.txt").read_bytes() == SENTINEL
    return {"length": len(SELECTED), "sha256": hashlib.sha256(SELECTED).hexdigest(),
            "unselected_and_sentinel_preserved": True}


def ready_metadata(owner, path):
    deadline = time.monotonic() + 40
    while not path.exists() and owner.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    if not path.exists() or owner.poll() is not None:
        raise RuntimeError("the isolated owner did not establish readiness")
    return json.loads(path.read_text())


def run_borrowed_tasks(args, apps, env, fixture):
    native = loopback_url()
    ready = fixture / "private-ready.json"
    owner = subprocess.Popen(
        [str(apps["fixture-owner"]), str(args.program), str(fixture / "borrowed"), native, str(ready)],
        cwd=args.work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
    )
    private = {}
    results = {}
    try:
        private = ready_metadata(owner, ready)
        ready.unlink()
        assert private["version"] == "v2.33.2"
        test_env = dict(env, VERYSYNC_EXAMPLE_API_KEY=private["key"])
        proxy = Observer(urllib.parse.urlsplit(native).port)
        serving = Thread(target=proxy.serve_forever, daemon=True)
        serving.start()
        try:
            def client(name, tail, log, *, exit_code=0, chosen_env=test_env):
                start = len(proxy.records)
                result = call(
                    [apps[name], *tail], args.work, chosen_env, args.evidence / (log + ".log"),
                    expected=None, private_values=(private["key"],),
                )
                results[log] = {"exit": result.returncode, "requests": proxy.records[start:]}
                if result.returncode != exit_code:
                    raise RuntimeError(f"{log}.log exited {result.returncode}; expected {exit_code}")
                return result

            connection = ["http", proxy.url, private["device_id"]]
            good = client("first-read", connection, "read")
            assert "Connected:" in good.stdout and private["device_id"] in good.stdout
            assert owner.poll() is None
            wrong = dict(env, VERYSYNC_EXAMPLE_API_KEY="synthetic-rejected-example-key")
            client("first-read", connection, "read-rejected", exit_code=1, chosen_env=wrong)
            assert any(entry["status"] in (401, 403) for entry in results["read-rejected"]["requests"])
            reread = client("first-read", connection, "read-after-exit")
            assert private["device_id"] in reread.stdout and owner.poll() is None
            assert all(entry["method"] == "GET"
                       for name in ("read", "read-rejected", "read-after-exit")
                       for entry in results[name]["requests"])
            results["read-after-exit"]["same_owned_engine_pid"] = private["pid"]

            delivery = fixture / "delivery"
            delivery.mkdir(mode=0o700)
            completed = client("first-delivery", ["copy", proxy.url, private["device_id"], delivery], "deliver")
            results["deliver"]["actual_file"] = checked_bytes(delivery)
            assert results["deliver"]["actual_file"]["sha256"] in completed.stdout

            fault = fixture / "delivery-fault"
            fault.mkdir(mode=0o700)
            proxy.deny_one_page = True
            limited = client("first-delivery", ["copy", proxy.url, private["device_id"], fault],
                             "deliver-readback-failed", exit_code=1)
            assert "Saved the original run" in limited.stdout and "use observe" in limited.stderr
            assert (fault / "local-sync-receipt.json").is_file()
            assert sum(entry["injected"] for entry in results["deliver-readback-failed"]["requests"]) == 1
            for name in ("deliver", "deliver-readback-failed"):
                assert sum(entry["method"] == "POST" and entry["route"] == "local-sync-run"
                           for entry in results[name]["requests"]) == 1
            observed = client("first-delivery", ["observe", proxy.url, private["device_id"], fault],
                              "deliver-reopened")
            assert "Read the original run" in observed.stdout
            assert results["deliver-reopened"]["requests"]
            assert all(entry["method"] == "GET" for entry in results["deliver-reopened"]["requests"])
            results["deliver-reopened"]["actual_file"] = checked_bytes(fault)
        finally:
            proxy.shutdown()
            serving.join()
            proxy.server_close()
    finally:
        try:
            stdout, stderr = owner.communicate("\n", timeout=30)
        except subprocess.TimeoutExpired:
            owner.kill()
            stdout, stderr = owner.communicate(timeout=10)
        record(subprocess.CompletedProcess([], owner.returncode, stdout, stderr),
               args.evidence / "fixture-owner-close.log", private.get("key"))
        ready.unlink(missing_ok=True)
        if owner.returncode != 0:
            raise RuntimeError("the fixture owner did not complete its exit check")
        results["fixture_owner"] = {"engine_pid": private.get("pid"), "normal_exit": True}
        (args.evidence / "requests.json").write_text(json.dumps(results, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--program", type=Path, required=True)
    parser.add_argument("--program-sha256", required=True)
    parser.add_argument("--toolchain", default="1.89.0")
    parser.add_argument("--cargo", default=shutil.which("cargo") or "cargo")
    args = parser.parse_args()
    args.source = args.source.resolve(strict=True)
    args.program = args.program.resolve(strict=True)
    args.work = args.work.resolve()
    args.evidence = args.evidence.resolve()
    with args.program.open("rb") as program:
        assert hashlib.file_digest(program, "sha256").hexdigest() == args.program_sha256
    args.work.mkdir(mode=0o700)
    args.evidence.mkdir(mode=0o700)
    # Keep the runner's compiler environment for Cargo. On Windows Rust needs
    # it to locate the MSVC linker instead of Git Bash's unrelated link.exe.
    # The launched example and its native engine use the smaller runtime env.
    build_env = dict(os.environ, CARGO_NET_OFFLINE="true",
                     CARGO_TARGET_DIR=str(args.work / "target"))
    apps = build_consumers(args, build_env)
    env = {key: value for key, value in os.environ.items()
           if key in {"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SystemRoot", "USER", "LOGNAME",
                      "TEMP", "TMP", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME", "LANG", "LC_ALL"}}
    checked = os.environ.get("VERYSYNC_TEST_BINARY")
    if checked and Path(checked).resolve() != args.program:
        raise RuntimeError("the expected cleanup image differs from the tested program")
    fixture_env = dict(env, VERYSYNC_TEST_BINARY=str(args.program),
                       VERYSYNC_TEST_BINARY_SHA256=args.program_sha256)
    cleanup = [sys.executable, args.source / ".github/scripts/verify-owned-processes.py", "check-cleanup"]
    call(cleanup, args.work, fixture_env, args.evidence / "exact-engine-before.log")
    blocked_proxy = runpy.run_path(str(args.source / ".github/scripts/run-isolated-engine-tests.py"))["BlockedProxy"]
    with blocked_proxy(None, None, False, None) as blocker:
        address = f"http://127.0.0.1:{blocker.server_address[1]}"
        env.update(HTTP_PROXY=address, HTTPS_PROXY=address, ALL_PROXY=address,
                   NO_PROXY="127.0.0.1,localhost,::1")
        if os.name != "nt":
            env.update({key.lower(): env[key] for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")})
        thread = Thread(target=blocker.serve_forever, daemon=True)
        thread.start()
        try:
            run_help(args, apps, env, fixture_env, cleanup, blocker)
            run_native(args, apps, env, fixture_env, cleanup)
        finally:
            blocker.shutdown()
            thread.join(timeout=2)
            with blocker.guard:
                requests = [
                    {"method": method, "hostname": hostname, "count": count}
                    for (method, hostname), count in sorted(blocker.observed.items())
                ]
                errors = blocker.errors
            (args.evidence / "blocked-outbound-http.json").write_text(json.dumps({
                "scope": "The loopback HTTP proxy denies forwarded requests. Other protocols are not observed here.",
                "requests": requests,
                "handler_errors": errors,
            }, indent=2) + "\n", encoding="utf-8")
    print("Three independent Rust consumers verified, including one saved run reopened without a write.")


def run_help(args, apps, env, fixture_env, cleanup, blocker):
    assert "VERYSYNC_EXAMPLE_API_KEY" not in env
    entries = sorted(item.name for item in args.work.iterdir())
    for name in ("first-read", "first-owned", "first-delivery"):
        help_result = call([apps[name], "--help"], args.work, env,
                           args.evidence / f"{name}-help.log")
        assert "Usage:" in help_result.stdout and not help_result.stderr
        if name == "first-read":
            for phrase in ("http|socket", "expected-device-id", "folder-id",
                           "VERYSYNC_EXAMPLE_API_KEY", "docs/public/first-success.md"):
                assert phrase in help_result.stdout
    call([apps["first-read"], "--help", "unexpected"], args.work, env,
         args.evidence / "first-read-extra-argument.log", expected=1)
    call(cleanup, args.work, fixture_env, args.evidence / "exact-engine-after-help.log")
    assert sorted(item.name for item in args.work.iterdir()) == entries
    with blocker.guard:
        assert not blocker.observed and not blocker.errors
    (args.evidence / "help-receipt.json").write_text(json.dumps({
        "address_supplied": False, "key_supplied": False, "program_supplied": False,
        "blocked_proxy_requests": 0, "new_work_entries": 0,
        "exact_image_checks": ["exact-engine-before.log", "exact-engine-after-help.log"],
        "runs": {"first-read": 0, "first-owned": 0, "first-delivery": 0, "extra_argument": 1},
    }, indent=2) + "\n", encoding="utf-8")


def run_native(args, apps, env, fixture_env, cleanup):
    private = Path(tempfile.mkdtemp(prefix="native-", dir=args.work))
    try:
        owned = call([apps["first-owned"], args.program, private / "owned", loopback_url()],
                     args.work, env, args.evidence / "owned.log")
        assert "Normal exit and state release confirmed" in owned.stdout
        assert (private / "owned" / "setting.dat").is_file()
        rejected = call([apps["first-owned"], args.program, private / "invalid", "http://127.0.0.1/"],
                        args.work, env, args.evidence / "owned-invalid-address.log", expected=1)
        assert "explicit nondefault port" in rejected.stderr and not (private / "invalid").exists()
        run_borrowed_tasks(args, apps, env, private)
    finally:
        call(cleanup, args.work, fixture_env, args.evidence / "exact-engine-cleanup.log")
        shutil.rmtree(private)
    assert not private.exists()


if __name__ == "__main__":
    main()
