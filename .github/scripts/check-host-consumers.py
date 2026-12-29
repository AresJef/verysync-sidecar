#!/usr/bin/env python3
"""Run independent offline example consumers against synthetic loopback processes."""
import argparse
from contextlib import contextmanager
import http.client
import http.server
import importlib
import json
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import socket
from socketserver import TCPServer, ThreadingMixIn
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from urllib.parse import urlsplit

from consumer_harness import REPOSITORY, checkout, locked_versions, sha256

compat = importlib.import_module("check-control-candidate-compatibility")
PROBE = Path(__file__).with_name("host_consumer_probe") / "managed_host.rs"
VERSION = "/rest/system/version"
STATUS = "/rest/system/status"
EVENTS = "/rest/events"
GUI = "/rest/config/gui"
SHUTDOWN = "/rest/system/shutdown"
HEAD = EVENTS + "?since=0&limit=1&timeout=0"
BATCH = EVENTS + "?since=7&limit=256&timeout=0"
STARTED = "2026-01-01T00:00:00Z"
EXPECTED = {
    "H2-idle", "H2-idle-eof", "H3-stop-exit", "F5-engine-lock", "F3-cursor", "F3-resume",
    "H1", "H1-folder", "H2", "H2-gap", "H2-gap-denied", "H3", "preview", "preview-invalid",
    "F1", "F2", "F3", "F4-cursor", "F4", "F5", "F6",
    "F1-recovered", "F2-recovered", "F3-recovered", "F4-recovered",
    "F5-recovered", "F6-recovered", "H2-folder",
    "H3-arity", "H3-extra", "H3-short", "H3-hex", "H3-mismatch",
    *(f"{host}-{case}" for host in ("H1", "H2")
      for case in ("missing", "unknown", "duplicate", "extra", "remote", "hostname", "zero")),
}


class ContractError(ValueError):
    """Only fixed diagnostics without external data may reach the report."""


def require(condition, reason):
    if not condition:
        raise ContractError(reason)


def verify_cases(records):
    require(len(records) == len(EXPECTED) and {row["id"] for row in records} == EXPECTED
            and all(row["result"] == "passed" for row in records), "incomplete host matrix")


def require_external_baseline(baseline):
    reason = "expected an external baseline archive"
    try:
        repository = REPOSITORY.stat()
        require(baseline.is_file(), reason)
        # A checkout alias can retain its spelling even after symlink resolution.
        for path in (Path(os.path.abspath(baseline)), baseline.resolve(strict=True)):
            require(not path.is_relative_to(REPOSITORY), reason)
            for ancestor in path.parents:
                require(not os.path.samestat(ancestor.stat(), repository), reason)
    except OSError as error:
        raise ContractError(reason) from error


def select_packages(plan, baseline, candidate_only=False):
    if candidate_only:
        require(plan and baseline is None, "editing mode requires only a candidate")
        require(plan.host_mode == "C" or plan.compatibility_line == "0.2",
                "patch candidate requires an external baseline")
        return ["C"]
    if plan and plan.host_mode == "C":
        require(baseline is None, "candidate-only host mode rejects a host baseline")
        return ["C"]
    require(baseline is not None, "missing external baseline archive")
    require_external_baseline(baseline)
    return ["B", "C"] if plan else ["B"]


def package_pins(root):
    packages = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf8"))["package"]
    return {(p["name"], p["version"], p.get("source"), p.get("checksum"))
            for p in packages}


# Inspect typed stream outcomes and transfer only the validated synthetic checkpoint.
CURSOR_PROBE = r'''#[path = "common/host_connection.rs"]
pub mod host_connection;

use host_connection::{diagnostic, run, status};
use std::process::ExitCode;
use verysync_sidecar::sync::{EventGapReason, EventStreamItem};
use verysync_sidecar::{Client, Error};

#[tokio::main]
async fn main() -> ExitCode {
    run("Cursor check", host_connection::events, |options, (source, policy)| async move {
        let client = Client::connect(options).await.map_err(diagnostic)?;
        let mut stream = client
            .sync()
            .subscribe_events(source, policy)
            .await
            .map_err(diagnostic)?;
        let initial = stream.cursor().clone();
        status("Subscribed.")?;
        let failed = "Cursor check failed.";
        let outcome = match stream.next().await {
            Some(Err(Error::AccessDenied { .. })) => "Cursor unchanged.",
            Some(Ok(EventStreamItem::Gap(gap))) if gap.previous == initial
                && gap.resume_from == initial => match gap.reason {
                EventGapReason::ResumedContinuityUnverified => {
                    status("Gap.")?;
                    client.system_status().await.map_err(diagnostic)?;
                    status("Refreshed.")?;
                    if !matches!(stream.next().await, Some(Ok(EventStreamItem::Event(event)))
                        if event.cursor.last_id() == 8) {
                        return Err(failed);
                    }
                    stream.close().await.map_err(diagnostic)?;
                    return Ok(());
                }
                EventGapReason::ConnectionInterrupted => {
                    if !matches!(stream.next().await,
                        Some(Ok(EventStreamItem::Reconnected { attempts_used: 1, .. })))
                        || !matches!(stream.next().await, Some(Ok(EventStreamItem::Gap(next)))
                            if matches!(next.reason, EventGapReason::ConnectionInterrupted)
                            && next.previous == initial && next.resume_from == initial)
                        || !matches!(stream.next().await, Some(Err(Error::Transport { .. })))
                    {
                        return Err(failed);
                    }
                    "Transport exhausted."
                }
                _ => return Err(failed),
            },
            _ => return Err(failed),
        };
        if initial.last_id() != 7
            || initial.engine_started_at() != Some("2026-01-01T00:00:00Z")
            || stream.cursor() != &initial || stream.next().await.is_some() || stream.cursor() != &initial
        {
            return Err(failed);
        }
        let cursor = stream.cursor().clone();
        stream.close().await.map_err(diagnostic)?;
        status(outcome)?;
        if outcome == "Transport exhausted." {
            status(&serde_json::json!({
                "last_id": cursor.last_id(),
                "engine_started_at": cursor.engine_started_at(),
            }).to_string())?;
        }
        Ok(())
    })
    .await
}
'''


def build(project, source, toolchain, *, examples_from=None):
    versions = locked_versions(source)
    version = tomllib.loads((source / "Cargo.toml").read_text(encoding="utf8"))["package"]["version"]
    project.mkdir(mode=0o700)
    probe = examples_from is None
    if probe:
        name = "managed_host"
        dependencies = f'rmpv = "={versions["rmpv"]}"'
        (project / "src").mkdir()
        shutil.copyfile(PROBE, project / "src/main.rs")
    else:
        name = "host_consumer"
        dependencies = f'''verysync-sidecar = {{ path = {json.dumps(source.as_posix())}, version = "={version}" }}
serde = {{ version = "={versions["serde"]}", features = ["derive"] }}
serde_json = "={versions["serde_json"]}"
tokio = {{ version = "={versions["tokio"]}", features = ["macros", "rt-multi-thread", "time", "sync"] }}'''
        examples = project / "examples"
        (examples / "common").mkdir(parents=True)
        (examples / "event_cursor.rs").write_text(CURSOR_PROBE, encoding="utf8")
        for path in ("diagnose_instance.rs", "desktop_events.rs", "owned_service.rs",
                     "common/host_connection.rs", "preview_control.rs"):
            example = examples_from / "examples" / path
            require(example.is_file(), "missing consumer example")
            shutil.copyfile(example, examples / path)
    (project / "Cargo.toml").write_text(f'''[workspace]
[package]
name = "{name}"
version = "0.0.0"
edition = "2021"
rust-version = "1.89"
resolver = "3"

[dependencies]
{dependencies}
''', encoding="utf8")
    shutil.copyfile(source / "Cargo.lock", project / "Cargo.lock")
    env = dict(os.environ, CARGO_TARGET_DIR=str(project / "target"), CARGO_NET_OFFLINE="true",
               RUSTUP_AUTO_INSTALL="0")
    env.pop("CARGO_BUILD_BUILD_DIR", None)
    # Cargo prunes unused packages and adds the new root. Reject any other resolution change.
    for command in (["metadata", "--format-version", "1", "--offline"],
                    ["build", "--frozen", *([] if probe else ["--examples"])]):
        result = subprocess.run(["cargo", f"+{toolchain}", *command], cwd=project, env=env, timeout=600,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        require(result.returncode == 0, f"offline cargo {command[0]} failed")
        extra = package_pins(project) - package_pins(source)
        require(extra == {(name, "0.0.0", None, None)}, "dependency escaped archive lock")
    output = project / "target/debug"
    return output / ("managed_host" + EXE) if probe else output / "examples"


EXE = ".exe" if os.name == "nt" else ""


def allowed_port(port):
    return 0 < port <= 65535 and port not in (18886, 21027)


def authority():
    for _ in range(32):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
            if allowed_port(port):
                return f"127.0.0.1:{port}"
    raise ValueError("no isolated port")


def device():
    return "-".join("".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
                            for _ in range(7)) for _ in range(8))


def check_private(output, markers):
    require(all(value.encode() not in output for value in markers), "private output detected")


def self_check(markers):
    for value in markers:
        try:
            check_private(b"leaked " + value.encode(), markers)
        except ContractError:
            continue
        raise ValueError("redaction guard accepted a leak")


def preview_inputs(markdown, replacements):
    sections = re.split(r"(?m)^### Private preview input[ \t]*$", markdown)
    require(len(sections) == 2, "missing or repeated preview section")
    section = re.split(r"(?m)^#{1,3} ", sections[1], maxsplit=1)[0]
    blocks = re.findall(r"(?ms)^\x60{3}json[ \t]*\n(.*?)\n\x60{3}[ \t]*$", section)
    require(len(blocks) == 1 and "\n" not in blocks[0], "expected one JSON line")
    line = blocks[0]
    require(set(re.findall(r"<([^<>]+)>", line)) == set(replacements), "wrong placeholders")
    for key, value in replacements.items():
        line = line.replace(f'"<{key}>"', json.dumps(value))
    require("folder" in json.loads(line), "missing folder input")
    invalid, count = re.subn(r'"folder"(?=\s*:)', '"folders().get"', line)
    require(count == 1, "ambiguous folder input")
    return line, invalid


class Host:
    """Observe flushed milestones without closing an owned service's stdin."""

    def __init__(self, command, markers, env=None):
        self.markers = markers
        self.lines = queue.Queue()
        self.output = bytearray()
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, env=env)
        self.reader = threading.Thread(target=self.read)
        self.reader.start()

    def read(self):
        while True:
            line = self.process.stdout.readline(65537)
            if not line:
                break
            if len(self.output) <= 65536:
                self.output.extend(line)
                self.lines.put(line)
        self.lines.put(None)

    def expect(self, line):
        require(self.lines.get(timeout=40) == (line + "\n").encode(), "wrong host milestone")

    def send(self, line, *, eof=True):
        self.process.stdin.write((line + "\n").encode())
        self.process.stdin.flush()
        if eof:
            self.process.stdin.close()

    def finish(self, code, lines, error=None):
        actual = self.process.wait(timeout=40)
        self.reader.join(5)
        stderr = self.process.stderr.read(65537)
        check_private(bytes(self.output) + stderr, self.markers)
        require(not self.reader.is_alive() and len(self.output) <= 65536 and actual == code,
                "unexpected host exit or excessive output")
        if error is None and code == 1:
            require(stderr.strip() and len(stderr) <= 65536, "missing or excessive diagnostic")
        else:
            require(stderr == ((error + "\n").encode() if error else b""), "unexpected diagnostic")
        if lines is not None:
            require(self.output == "".join(line + "\n" for line in lines).encode(),
                    "unexpected host output")
        return bytes(self.output)

    def close(self):
        if self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.reader.join(5)
        for pipe in (self.process.stdin, self.process.stdout, self.process.stderr):
            pipe.close()


@contextmanager
def host(command, markers, env=None):
    child = Host(command, markers, env)
    try:
        yield child
    finally:
        child.close()


class BorrowedServer(ThreadingMixIn, http.server.HTTPServer):
    def server_bind(self):
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def __init__(self, address, handler):
        self.failed = threading.Event()
        super().__init__(address, handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(2)
        return connection, address

    def handle_error(self, request, client_address):
        # The default implementation prints the client address and a traceback.
        self.failed.set()


class Handler(http.server.BaseHTTPRequestHandler):
    def log_error(self, *args):
        # BaseHTTPRequestHandler catches socket timeouts before handle_error.
        self.server.failed.set()

    def log_message(self, *args):
        pass

    def __getattr__(self, name):
        # Include unexpected methods in the ledger, even if the client ignores the result.
        if name.startswith("do_"):
            return self.respond
        raise AttributeError(name)

    def respond(self):
        fixture = self.server.fixture
        authenticated = self.headers.get_all("X-API-Key") == [fixture.key]
        empty = (self.headers.get_all("Content-Length") in (None, ["0"])
                 and "Transfer-Encoding" not in self.headers)
        if not empty:
            code, body = 400, {}
        elif authenticated and self.command == "GET" and self.server.wrong and self.path == STATUS:
            code, body = 200, {"myID": fixture.other}
        elif authenticated and self.command == "GET":
            code, body = fixture.reply(self.path)
        else:
            code, body = 401, fixture.body
        route = fixture.route(self.path)
        method = self.command if self.command in ("GET", "POST") else "unexpected"
        fixture.ledger.append((method, route, authenticated, code, empty, self.server.wrong))
        if code is None:
            self.close_connection = True
            return
        raw = json.dumps(body).encode()
        # On resume the SDK may prefetch concurrently with the view refresh.
        # Hold the batch response until the view has acknowledged that refresh.
        resuming = fixture.case in ("F3-recovered", "F3-resume")
        if resuming and self.path == STATUS and fixture.polls == 1 and not fixture.refreshed.is_set():
            # The first status after HEAD is part of subscription setup.
            if sum(row[1] == STATUS for row in fixture.ledger) == 4 and not fixture.gap.wait(10):
                self.server.failed.set()
                return
        if self.path == BATCH and resuming:
            if not fixture.refreshed.wait(10):
                self.server.failed.set()
                return
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
        if self.path == STATUS and fixture.case.startswith("H2-idle") and fixture.polls == 2:
            fixture.idle.set()


class Borrowed:
    def __init__(self, bins, records, markers, document=None):
        self.document = document
        self.case = ""
        self.bins = bins
        self.records = records
        self.markers = markers
        self.key, self.wrong, self.folder, self.second, self.body, self.payload, self.path = (
            secrets.token_hex(16) for _ in range(7))
        self.identity, self.other = device(), device()
        self.subscribed = threading.Event()
        self.gap = threading.Event()
        self.refreshed = threading.Event()
        self.idle = threading.Event()
        self.markers.extend([self.key, self.wrong, self.folder, self.second, self.body,
                             self.payload, self.path, self.identity, self.other])

    def route(self, target):
        if target in (VERSION, STATUS, HEAD, BATCH, GUI, SHUTDOWN):
            return target
        if target == "/rest/db/status?folder=" + self.folder:
            return "folder status"
        if target == "/rest/config/folders/" + self.folder:
            return "first folder"
        if target == "/rest/config/folders/" + self.second:
            return "second folder"
        return "unexpected"

    def reply(self, target):
        path = urlsplit(target).path
        if path == VERSION:
            return 200, dict(version="v2.33.2", os="linux", arch="amd64")
        if path == STATUS:
            # The SDK checks the generation immediately after the batch.
            # Refuse the subsequent view read so premature success is observable.
            if self.case == "H2-gap-denied" and [row[1] for row in self.ledger[-2:]] == [BATCH, STATUS]:
                return 403, self.body
            return 200, {"myID": self.identity, "startTime": STARTED}
        if path == "/rest/db/status":
            return 200, {"state": "idle"}
        if path == EVENTS:
            if target == HEAD:
                self.polls += 1
                if self.polls == 2 and not self.subscribed.wait(10):
                    return 500, self.body
                if self.case in ("F4", "F4-cursor") and self.polls == 2:
                    return 403, self.body
                if self.case in ("F3", "F3-cursor") and self.polls in (2, 4):
                    return None, None
                advanced = self.case in ("F3-recovered", "F3-resume") or (
                    self.polls > 1 and self.case in ("H2", "H2-gap", "H2-gap-denied", "F4-recovered"))
                ids = [9 if advanced else 7]
            elif target == BATCH:
                ids = [9] if self.case in ("H2-gap", "H2-gap-denied") else [8, 9]
            else:
                return 400, {}
            return 200, [{"id": sequence, "type": "StateChanged", "time": STARTED,
                          "data": {"payload": self.payload}} for sequence in ids]
        if path == GUI:
            return 200, dict(enabled=True, authMode="static", user="", password=self.key,
                             apiKey=self.key, address=self.address, useTLS=False, unixSocketPermissions="")
        if path.startswith("/rest/config/folders/"):
            return 200, dict(id=path.rsplit("/", 1)[1], label=self.body, paused=False,
                             path="/" + self.path)
        return 404, self.body

    def run(self, case, binary, line, routes, lines, code=0, error=None, args=()):
        self.case = case
        self.ledger = []
        self.polls = 0
        self.subscribed.clear()
        self.gap.clear()
        self.refreshed.clear()
        self.idle.clear()
        desktop = binary == "desktop_events"
        with host([self.bins / (binary + EXE), *args], self.markers) as child:
            child.send(line, eof=not desktop)
            if lines and lines[0] == "Subscribed.":
                for milestone in lines:
                    if milestone == "Stopped.":
                        if case.startswith("H2-idle"):
                            require(self.idle.wait(10), "missing idle observation")
                        require(child.process.poll() is None, "premature subscription exit")
                        if case in ("H2-gap", "H2-idle-eof"):
                            child.process.stdin.close()
                        else:
                            child.send("stop", eof=False)
                    child.expect(milestone)
                    if milestone == "Subscribed.":
                        self.subscribed.set()
                    if milestone == "Gap.":
                        self.gap.set()
                    if milestone == "Refreshed.":
                        self.refreshed.set()
            output = child.finish(code, None if case == "F3-cursor" else lines, error)
        if case == "preview":
            require(output.strip(), "missing preview output")
        if desktop and code == 0:
            # A fresh authenticated request after child exit also fences the ledger.
            connection = http.client.HTTPConnection(self.address, timeout=5)
            try:
                connection.request("GET", STATUS, headers={"X-API-Key": self.key})
                response = connection.getresponse()
                require(response.status == 200 and json.loads(response.read(4096))["myID"] == self.identity,
                        "borrowed instance unavailable")
            finally:
                connection.close()
            routes = routes + [STATUS]
        self.verify_routes(case, routes)
        if case == "F3-cursor":
            subscribed, exhausted, saved = output.splitlines()
            require((subscribed, exhausted) == (b"Subscribed.", b"Transport exhausted."),
                    "unexpected cursor result")
            self.checkpoint = json.loads(saved)
            require(self.checkpoint == dict(engine_started_at=STARTED, last_id=7),
                    "unexpected terminal cursor")
        self.records.append(dict(id=case, result="passed", exit=code, reads=len(routes), writes=0))

    def verify_routes(self, case, routes):
        expected = [("GET", self.route(route), True, 200, True, case == "F2") for route in routes]
        if case == "F1":
            expected[0] = ("GET", VERSION, False, 401, True, False)
        if case in ("F3", "F3-cursor"):
            polls = [index for index, route in enumerate(routes) if route == HEAD]
            require(len(polls) == 4, "wrong reconnect poll count")
            for index in polls[1::2]:
                expected[index] = ("GET", HEAD, True, None, True, False)
        if case in ("F4", "F4-cursor"):
            expected[-1] = ("GET", HEAD, True, 403, True, False)
        if case == "H2-gap-denied":
            expected[-1] = ("GET", STATUS, True, 403, True, False)
        if case in ("F3-recovered", "F3-resume"):
            batch = routes.index(BATCH)
            if len(self.ledger) > batch and self.ledger[batch][1] == STATUS:
                expected[batch:batch + 2] = reversed(expected[batch:batch + 2])
        require(self.ledger == expected, "unexpected borrowed request sequence")

    def gap_cases(self, line, routes):
        self.run("H2-gap", "desktop_events", line, routes,
                 ["Subscribed.", "Gap.", "Refreshed.", "Events applied: 1.", "Stopped."])
        self.run("H2-gap-denied", "desktop_events", line, routes,
                 ["Subscribed.", "Gap."], 1, "Event access denied.")

    def matrix(self):
        diagnosis = "diagnose_instance"
        desktop = "desktop_events"
        connection = dict(endpoint="http://" + self.address, api_key=self.key,
                          expected_device_id=self.identity)
        line = json.dumps(connection)
        folder = json.dumps(dict(connection, folder_id=self.folder))
        connect = [VERSION, STATUS]
        reads = connect + [STATUS]
        complete = ["Diagnosis complete."]
        self.run("H1", diagnosis, line, reads, complete)
        self.run("H1-folder", diagnosis, folder, reads + ["/rest/db/status?folder=" + self.folder], complete)
        self.run("F1", diagnosis, json.dumps(dict(connection, api_key=self.wrong)),
                 [VERSION], [], 1, "Authentication failed.")
        self.run("F1-recovered", diagnosis, line, reads, complete)
        wrong = dict(json.loads(folder), endpoint="http://" + self.wrong_address)
        self.run("F2", diagnosis, json.dumps(wrong), connect, [], 1, "Device mismatch.")
        self.run("F2-recovered", diagnosis, folder, reads + ["/rest/db/status?folder=" + self.folder],
                 complete)

        initial = connect + [VERSION, STATUS, HEAD, STATUS]
        poll = [STATUS, HEAD]
        success = initial + poll + [STATUS, BATCH, STATUS]
        applied = ["Events applied: 1.", "Events applied: 2."]
        received = ["Subscribed.", *applied, "Stopped."]
        self.run("H2", desktop, line, success, received)
        self.gap_cases(line, success + [STATUS])
        for case in ("H2-idle", "H2-idle-eof"):
            self.run(case, desktop, line, initial + poll + [STATUS], ["Subscribed.", "Stopped."])
        interrupted = initial + poll + [STATUS, VERSION, STATUS, HEAD, STATUS] + poll + [STATUS]
        self.run("F3", desktop, line, interrupted,
                 ["Subscribed.", "Gap.", "Refreshed.", "Reconnected.", "Gap.", "Refreshed."],
                 1, "Reconnect budget exhausted.")
        self.run("F3-cursor", "event_cursor", line, initial + poll + [VERSION, STATUS, HEAD, STATUS] + poll,
                 ["Subscribed.", "Transport exhausted."])
        resume = json.dumps(dict(connection, resume_after=self.checkpoint))
        resumed = initial + [BATCH, STATUS, STATUS]
        refresh = ["Subscribed.", "Gap.", "Refreshed."]
        self.run("F3-resume", "event_cursor", resume, resumed, refresh)
        self.run("F3-recovered", desktop, resume, resumed, refresh + applied + ["Stopped."])
        self.run("F4-cursor", "event_cursor", line, initial + poll,
                 ["Subscribed.", "Cursor unchanged."])
        self.run("F4", desktop, line, initial + poll, ["Subscribed."], 1, "Event access denied.")
        self.run("F4-recovered", desktop, line, success, received)

        port = self.address.split(":")[1]
        for prefix, binary in (("H1", diagnosis), ("H2", desktop)):
            for suffix, invalid, args in (
                ("remote", json.dumps(dict(connection, endpoint="http://0.0.0.0:" + port)), ()),
                ("hostname", json.dumps(dict(connection, endpoint="http://localhost:" + port)), ()),
                ("zero", json.dumps(dict(connection, endpoint="http://127.0.0.1:0")), ()),
                ("missing", json.dumps({k: v for k, v in connection.items() if k != "api_key"}), ()),
                ("unknown", json.dumps(dict(connection, unexpected="extra")), ()),
                ("duplicate", line[:-1] + ', "api_key": "' + self.key + '"}', ()),
                ("extra", line, ("extra",)),
            ):
                self.run(prefix + "-" + suffix, binary, invalid, [], [], 2, "Invalid input.", args)
        self.run("H2-folder", desktop, folder, [], [], 2, "Invalid input.")
        bind = authority()
        self.markers.append(bind)
        good, bad = preview_inputs(self.document, {
            "endpoint": connection["endpoint"], "api-key": self.key, "device-id": self.identity,
            "folder-id": self.folder, "second-folder-id": self.second, "bind": bind,
            "readback-endpoint": "http://" + bind,
        })
        preview = json.loads(good)
        require(preview["connection"] == connection
                and preview["readback"] == dict(connection, endpoint="http://" + bind)
                and preview["listener"]["bind"] == bind, "unexpected preview endpoint")
        for item in [preview["folder"], *preview["folders"]]:
            if "label" in item:
                self.markers.append(item["label"])
        folders = ["/rest/config/folders/" + item for item in (self.folder, self.second)]
        self.run("preview", "preview_control", good, connect * 2 + folders + [STATUS, GUI] + connect, None)
        self.run("preview-invalid", "preview_control", bad, [], [], 1)

    def execute(self):
        with self.endpoint(False) as self.address, self.endpoint(True) as self.wrong_address:
            self.matrix()

    @contextmanager
    def endpoint(self, wrong):
        for _ in range(32):
            server = BorrowedServer(("127.0.0.1", 0), Handler)
            if allowed_port(server.server_port):
                break
            server.server_close()
        else:
            raise ContractError("no isolated HTTP port")
        with server:
            server.fixture = self
            server.wrong = wrong
            address = f"127.0.0.1:{server.server_port}"
            self.markers.append(address)
            thread = threading.Thread(target=server.serve_forever, args=(0.05,))
            thread.start()
            try:
                yield address
            finally:
                self.subscribed.set()
                self.gap.set()
                self.refreshed.set()
                server.shutdown()
                thread.join()
        require(not server.failed.is_set(), "borrowed HTTP handler failed")


class Managed:
    def __init__(self, root, probe, markers):
        root.mkdir(mode=0o700)
        self.state = root / "state"
        self.channel = root / "channel"
        self.channel.mkdir(mode=0o700)
        self.probe = probe
        self.address = authority()
        self.identity = device()
        self.key = secrets.token_hex(24)
        self.env = dict(os.environ, HOST_PROBE_CHANNEL=str(self.channel))
        self.markers = markers
        markers.extend([self.identity, self.key, self.address, str(root), str(probe)])
        for name, value in (("address", self.address), ("identity", self.identity),
                            ("credential", self.key)):
            (self.channel / name).write_text(value, encoding="ascii")

    def cli(self, command, code=0, output=b"", data=b""):
        result = subprocess.run([self.probe, command, "--home", self.state], env=self.env,
                                input=data, capture_output=True, timeout=10)
        require(result.returncode == code and result.stdout == output and not result.stderr,
                "synthetic CLI contract failed")

    def request(self, method, path):
        connection = http.client.HTTPConnection(self.address, timeout=5)
        try:
            connection.request(method, path, headers={"X-API-Key": self.key})
            response = connection.getresponse()
            require(response.status == 200, "synthetic API refused request")
            return json.loads(response.read(4096))
        finally:
            connection.close()

    def ledger(self, generation, routes, stopped, *, malformed=False):
        path = self.channel / f"serve-{generation}"
        header, *rows = path.read_text(encoding="ascii").splitlines()
        require(header.startswith("locked\t"), "missing lock evidence")
        expected = [f"GET\t{route}\ttrue\ttrue\t200" for route in routes]
        if malformed:
            expected.extend(f"POST\t{SHUTDOWN}\tfalse\ttrue\t400" for _ in range(3))
            expected.append(f"POST\t{SHUTDOWN}\ttrue\tfalse\t401")
        if stopped:
            expected.append(f"POST\t{SHUTDOWN}\ttrue\ttrue\t200")
        if (self.channel / "exit-on-preflight").exists():
            expected.extend([f"GET\t{VERSION}\ttrue\ttrue\t0", "exit\t3"])
        require(rows == expected, "unexpected managed request sequence")

    def verify_release(self):
        ledgers = list(self.channel.glob("serve-*"))
        if not ledgers and not (self.state / "verysync.lock").exists():
            require("serve" not in self.commands(), "missing generation ledger")
            return
        failures = []
        try:
            self.cli("check-lock")
        except Exception as error:
            failures.append(error)
        for path in ledgers:
            try:
                self.check_process(path)
            except Exception as error:
                failures.append(error)
        if failures:
            raise ExceptionGroup("managed release checks failed", failures)
        require(len(ledgers) == self.commands().count("serve"), "missing generation ledger")

    @staticmethod
    def check_process(path):
        with path.open(encoding="ascii") as stream:
            lock, pid = stream.readline(128).strip().split("\t")
        require(lock == "locked" and int(pid) > 0, "missing registered process")
        if os.name == "posix":
            try:
                os.kill(int(pid), 0)
            except ProcessLookupError:
                return
            raise ContractError("synthetic process still running")

    def commands(self):
        path = self.channel / "commands"
        return path.read_text(encoding="ascii").splitlines() if path.exists() else []

    def released(self, generations, *, malformed=False):
        self.verify_release()
        for name in ("setting.dat", "cert.pem", "key.pem"):
            require((self.state / name).stat().st_size > 0, "lost private state")
        require((self.state / "cert.pem").read_text(encoding="ascii") == self.identity,
                "lost private identity")
        commands = self.commands()
        require(commands.count("serve") == len(generations) and commands.count("generate") == 1
                and len(list(self.channel.glob("serve-*"))) == len(generations),
                "unexpected serve or generation count")
        for generation, (routes, stopped) in enumerate(generations, 1):
            self.ledger(generation, routes, stopped, malformed=malformed)

    def reject_malformed(self):
        sentinel = secrets.token_hex(16)
        self.markers.append(sentinel)
        for headers, body, status in (
            (f"Content-Length: {len(sentinel)}", sentinel, 400),
            ("Content-Length: 0\r\nContent-Length: 0", "", 400),
            ("Transfer-Encoding: chunked", "", 400),
            ("X-API-Key: invalid", "", 401),
        ):
            with socket.create_connection(("127.0.0.1", int(self.address.split(":")[1])), timeout=5) as sock:
                request = (f"POST {SHUTDOWN} HTTP/1.1\r\n{headers}\r\nX-API-Key: {self.key}\r\n\r\n"
                           + body)
                sock.sendall(request.encode())
                with http.client.HTTPResponse(sock) as response:
                    response.begin()
                    require(response.status == status and response.read(4096) == b"{}",
                            "malformed request accepted")
        check_private((self.channel / "serve-1").read_bytes(), self.markers)

    def smoke(self):
        self.state.mkdir(mode=0o700)
        self.cli("version", output=b"verysync v2.33.2\n")
        self.cli("generate", data=secrets.token_hex(32).encode() + b"\n")
        self.cli("device-id", output=(self.identity + "\n").encode())
        with host([self.probe, "serve", "--home", self.state, "--no-upgrade"],
                  self.markers, self.env) as child:
            deadline = time.monotonic() + 10
            ledger = self.channel / "serve-1"
            while not ledger.exists() or not ledger.read_bytes().endswith(b"\n"):
                require(child.process.poll() is None and time.monotonic() < deadline,
                        "probe did not listen")
                threading.Event().wait(0.01)
            self.cli("check-lock", 1)
            require(self.request("GET", VERSION)["version"] == "v2.33.2", "wrong version")
            require(self.request("GET", STATUS)["myID"] == self.identity, "wrong identity")
            self.reject_malformed()
            self.request("POST", SHUTDOWN)
            child.finish(0, [])
        self.released([([VERSION, STATUS], True)], malformed=True)

    def control(self, code):
        pending = self.channel / "pending"
        pending.write_text(str(code), encoding="ascii")
        pending.rename(self.channel / "exit-1")

    def run(self, binary, case, records):
        digest = sha256(self.probe)
        args = [binary, self.probe, digest, self.state, "http://" + self.address]
        if case.startswith("H3-") and case != "H3-stop-exit":
            invalid = {
                "H3-arity": args[:-1], "H3-extra": args + ["extra"],
                "H3-short": [*args[:2], digest[:-1], *args[3:]],
                "H3-hex": [*args[:2], "g" * 64, *args[3:]],
                "H3-mismatch": [*args[:2], "0" * 64, *args[3:]],
            }
            mismatch = case == "H3-mismatch"
            code = 1 if mismatch else 2
            with host(invalid[case], self.markers, self.env) as child:
                child.finish(code, [], "Program digest mismatch." if mismatch else "Invalid input.")
            require(not (self.channel / "commands").exists(), "unexpected program execution")
            require(mismatch or not self.state.exists(), "invalid input opened state")
            records.append(dict(id=case, result="passed", exit=code, executions=0))
            return

        ready = [VERSION, STATUS, STATUS]
        # SDK shutdown authenticates the selected endpoint again before dispatch.
        stopping = ready + [VERSION, STATUS]
        generations = []
        with host(args, self.markers, self.env) as owner:
            owner.expect("Ready.")
            self.cli("check-lock", 1)
            self.ledger(1, ready, False)
            if case == "H3":
                self.control(3)
                owner.expect("Restarted.")
                self.cli("check-lock", 1)
                self.ledger(2, ready, False)
                owner.send("stop")
                owner.finish(0, ["Ready.", "Restarted.", "Stopped."])
                generations = [(ready, False), (stopping, True)]
            elif case == "H3-stop-exit":
                (self.channel / "exit-on-preflight").touch()
                owner.send("stop")
                owner.finish(1, ["Ready."], "Unexpected engine exit.")
                generations = [(ready, False)]
            elif case == "F5":
                self.contend(args)
                self.cli("check-lock", 1)
                require(self.request("GET", STATUS)["myID"] == self.identity, "owner unhealthy")
                owner.send("stop")
                owner.finish(0, ["Ready.", "Stopped."])
                generations = [(ready + [STATUS, VERSION, STATUS], True)]
            elif case == "F6":
                self.control(9)
                owner.finish(1, ["Ready."], "Unexpected engine exit.")
                generations = [(ready, False)]
        self.released(generations)
        records.append(dict(id=case, result="passed", exit=0 if case == "H3" else 1,
                            shutdown_posts=[int(stop) for _, stop in generations]))
        if case == "F5":
            with host([self.probe, "hold-lock", "--home", self.state], self.markers, self.env) as lock:
                lock.expect("Locked.")
                self.cli("check-lock", 1)
                with host(args, self.markers, self.env) as second:
                    second.finish(1, [], "Engine lock held.")
                lock.send("release")
                lock.finish(0, ["Locked."])
            self.verify_release()
            records.append(dict(id="F5-engine-lock", result="passed", exit=1))
        if case in ("F5", "F6"):
            with host(args, self.markers, self.env) as recovered:
                recovered.expect("Ready.")
                self.cli("check-lock", 1)
                recovered.send("stop")
                recovered.finish(0, ["Ready.", "Stopped."])
            self.released(generations + [(stopping, True)])
            records.append(dict(id=case + "-recovered", result="passed", exit=0, shutdown_posts=[1]))

    def contend(self, args):
        before = len(self.commands())
        with host(args, self.markers, self.env) as second:
            second.finish(1, [], "State busy.")
        require(len(self.commands()) == before, "contender executed a command")


class ReleaseUncertain(ContractError):
    """Leave the private workspace intact for the owner."""


@contextmanager
def managed(root, probe, markers):
    fixture = Managed(root, probe, markers)
    try:
        yield fixture
    finally:
        original = sys.exception()
        try:
            try:
                (fixture.channel / "abort").touch()
            finally:
                fixture.verify_release()
        except Exception as failure:
            reason = str(original) if isinstance(original, ContractError) else type(original).__name__
            prefix = f"{reason}. " if original else ""
            raise ReleaseUncertain(prefix + "Managed release uncertain. Private sandbox retained.") from failure


@contextmanager
def sandbox(target):
    scratch = Path(tempfile.mkdtemp(prefix="host-consumers-", dir=target))
    retained = False
    try:
        yield scratch
    except ReleaseUncertain:
        retained = True
        raise
    finally:
        if not retained:
            shutil.rmtree(scratch)


def matrix(root, bins, probe, markers, document):
    records = []
    borrowed = Borrowed(bins, records, markers, document)
    borrowed.execute()
    for case in ("H3-arity", "H3-extra", "H3-short", "H3-hex", "H3-mismatch", "H3", "H3-stop-exit", "F5", "F6"):
        with managed(root / case, probe, markers) as fixture:
            fixture.run(bins / ("owned_service" + EXE), case, records)
    verify_cases(records)
    return records


def check(args):
    require(Path.cwd().resolve() == REPOSITORY, "run from the repository root")
    if args.ci_baseline is not None:
        require(args.candidate and args.identity and not (args.baseline or args.smoke or args.candidate_only),
                "CI baseline requires a candidate pair and no other mode")
    require(bool(args.candidate) == bool(args.identity), "candidate and identity must be paired")
    baseline = args.ci_baseline or args.baseline
    identity = compat.candidate_identity(args) if args.candidate and not args.smoke else None
    plan = compat.comparison_plan(identity["version"]) if identity else None
    if args.smoke:
        require(not (baseline or args.candidate or args.candidate_only), "smoke runs alone")
        labels = []
    else:
        labels = select_packages(plan, baseline, args.candidate_only)
    baseline_version = plan.baseline if plan else "0.2.0"
    commit, tree = checkout()
    target = REPOSITORY / "target"
    target.mkdir(exist_ok=True)
    require(target.resolve() == target, "unexpected target alias")
    markers = []
    report = dict(source=commit, tree=tree, platform=sys.platform,
                  scope="Offline synthetic v2.33.2 protocol only. Official engine effects unverified.",
                  mode="smoke" if args.smoke else "editing" if args.candidate_only else "+".join(labels),
                  compatibility_line=plan.compatibility_line if plan else None,
                  pairing_policy=plan.host_mode if plan else None, packages={})
    with sandbox(target) as scratch:
        markers.append(str(scratch))
        sources = {}
        for label in labels:
            package = scratch / label
            package.mkdir(mode=0o700)
            if label == "B":
                sources[label] = compat.unpack_baseline(baseline, package / "archive", baseline_version)
            else:
                sources[label] = compat.unpack_clean(args.candidate, package / "archive", identity)
        probe = build(scratch / "probe", REPOSITORY, args.toolchain)
        report["probe_sha256"] = sha256(probe)
        with managed(scratch / "smoke", probe, markers) as fixture:
            fixture.smoke()
        report["smoke"] = dict(commands=["version", "generate", "device-id", "serve"],
                               lock_held=True, lock_released=True, shutdown_posts=1, exit=0)
        if sources:
            examples_from = sources.get("C") or sources["B"]
            document = (examples_from / "docs/public/control-preview.md").read_text(encoding="utf8")
        for label, source in sources.items():
            package = scratch / label
            project = package / "consumer"
            bins = build(project, source, args.toolchain, examples_from=examples_from)
            records = matrix(package, bins, probe, markers, document)
            report["packages"][label] = dict(
                version=baseline_version if label == "B" else identity["version"],
                crate_sha256=compat.BASELINES[baseline_version][1] if label == "B"
                else identity["candidate_crate_sha256"],
                source_lock_sha256=sha256(source / "Cargo.lock"),
                consumer_lock_sha256=sha256(project / "Cargo.lock"),
                cases=records, passed=len(records), skipped=0)
    require(not scratch.exists(), "sandbox cleanup failed")
    report["isolated_materials_removed"] = True
    self_check(markers)
    output = json.dumps(report, sort_keys=True)
    check_private(output.encode(), markers)
    if args.evidence:
        args.evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (args.evidence / "host-consumers.json").open("x", encoding="utf8") as stream:
            stream.write(output + "\n")
    print(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", choices=("1.89.0", "1.99.1"), default="1.89.0")
    parser.add_argument("--ci-baseline", type=Path, help="external published archive for paired host checks")
    parser.add_argument("--baseline", type=Path, help="external pinned published .crate")
    parser.add_argument("--candidate", type=Path, help="frozen candidate .crate")
    parser.add_argument("--identity", type=Path, help="candidate identity JSON")
    parser.add_argument("--candidate-only", action="store_true", help="editing check only")
    parser.add_argument("--smoke", action="store_true", help="compile and exercise only the probe")
    parser.add_argument("--evidence", type=Path, help="directory for host-consumers.json")
    args = parser.parse_args()
    try:
        check(args)
    except Exception as error:
        # Do not print raw Cargo, HTTP, subprocess or filesystem diagnostics.
        reason = str(error) if isinstance(error, ContractError) else type(error).__name__
        print(json.dumps({"result": "failed", "error": reason}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
