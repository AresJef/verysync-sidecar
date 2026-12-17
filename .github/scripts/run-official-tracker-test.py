#!/usr/bin/env python3
"""Explicit specialist tracker test: genuine TLS, owned connection cut, private metadata."""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

HOSTS = frozenset({"control.verysync.cn", "control-v4.verysync.cn", "control-v6.verysync.cn"})
ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("tracker_isolation_primitive", ROOT / ".github/scripts/run-isolated-engine-tests.py")
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)


class TrackerRequest(BASE.BlockRequest):
    @contextmanager
    def official_relay(self, upstream, deadline):
        self.upstream = upstream
        self.deadline = deadline
        self.io_lock = threading.Lock()
        with self.server.guard:
            if self.server.fault.is_set():
                raise ConnectionAbortedError("tracker cut already activated")
            self.server.relays[self.request] = self
        try:
            yield
        finally:
            with self.server.guard:
                self.server.relays.pop(self.request, None)

    @contextmanager
    def transfer(self):
        # Exclude concurrent reads between the readiness check and MSG_PEEK.
        with self.io_lock:
            try:
                yield
            except (OSError, ValueError):
                with self.server.guard:
                    self.server.relays.pop(self.request, None)
                raise

    def cut_if_live(self):
        # The caller holds the registry guard. Never wait for a transfer that
        # may itself need that guard to record bytes or unregister an error.
        if not self.io_lock.acquire(blocking=False):
            return False
        try:
            for endpoint in (self.request, self.upstream):
                if endpoint.fileno() < 0:
                    return False
                readable, _, errors = select.select([endpoint], [], [endpoint], 0)
                if errors:
                    return False
                if readable:
                    timeout = endpoint.gettimeout()
                    try:
                        endpoint.setblocking(False)
                        if not endpoint.recv(1, socket.MSG_PEEK):
                            return False
                    finally:
                        endpoint.settimeout(timeout)
            if time.monotonic() >= self.deadline:
                return False
            self.upstream.shutdown(socket.SHUT_RDWR)
            self.request.shutdown(socket.SHUT_RDWR)
            return True
        except (OSError, ValueError):
            return False
        finally:
            self.io_lock.release()


class TrackerProxy(BASE.BlockedProxy):
    def __init__(self, control, token):
        super().__init__(upgrade_metadata=True, relay_timeout_seconds=60)
        self.RequestHandlerClass = TrackerRequest
        self.control, self.token = control, token
        self.ack = control.with_suffix(".ack")
        self.relays = {}
        self.active_tunnels = self.relays.keys()
        self.active_tunnels_cut_count = 0
        self.cut_ack_written = False
        self.fault = threading.Event()

    def upgrade_metadata_target(self, method, target):
        if self.fault.is_set() or method != "CONNECT":
            return None
        try:
            value = urlsplit("//" + target)
            if value.hostname in HOSTS and target.lower() == value.hostname + ":443":
                return value.hostname, 443
        except ValueError:
            pass
        return None

    def activate_fault_if_requested(self):
        if self.fault.is_set() or self.control.is_symlink():
            return False
        try:
            with self.control.open("rb") as source:
                value = source.read(65)
        except OSError:
            return False
        if not secrets.compare_digest(value, self.token.encode("ascii")):
            return False
        with self.guard:
            if self.fault.is_set():
                return False
            self.fault.set()
            self.active_tunnels_cut_count = sum(relay.cut_if_live() for relay in self.relays.values())
            if self.active_tunnels_cut_count:
                pending = self.ack.with_suffix(".pending")
                try:
                    pending.write_bytes(value)
                    pending.replace(self.ack)
                    self.cut_ack_written = True
                finally:
                    pending.unlink(missing_ok=True)
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-official-tracker", action="store_true", required=True,
                        help="explicit authorization for native registration metadata to official services")
    parser.add_argument("--cargo", default=shutil.which("cargo"))
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    args = parser.parse_args()
    if not args.cargo or not Path(args.cargo).is_absolute() or not args.evidence_dir.is_absolute():
        raise ValueError("explicit absolute Cargo and evidence paths required")
    BASE.validate_unix_socket_tmpdir()
    binary = Path(os.environ["VERYSYNC_TEST_BINARY"])
    expected = os.environ["VERYSYNC_TEST_BINARY_SHA256"]
    if not binary.is_absolute() or len(expected) != 64 or hashlib.sha256(binary.read_bytes()).hexdigest() != expected:
        raise ValueError("explicit private executable digest differs")
    args.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    control, token = args.evidence_dir / "owned-tracker-cut", secrets.token_hex(32)
    stop = threading.Event()
    with TrackerProxy(control, token) as proxy:
        server = threading.Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        server.start()

        def monitor():
            while not stop.wait(0.05):
                proxy.activate_fault_if_requested()

        watcher = threading.Thread(target=monitor, daemon=True)
        watcher.start()
        env = os.environ.copy()
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
            env.pop(name, None)
            env.pop(name.lower(), None)
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            env[name] = f"http://127.0.0.1:{proxy.server_address[1]}"
        env["NO_PROXY"] = "127.0.0.1,localhost,::1"
        env.update({"CARGO_NET_OFFLINE": "true", "VERYSYNC_TEST_TRACKER": "explicit-official-network-test",
                    "VERYSYNC_TEST_TRACKER_CUT_ACK_FILE": str(proxy.ack),
                    "VERYSYNC_TEST_TRACKER_CUT_FILE": str(control), "VERYSYNC_TEST_TRACKER_CUT_TOKEN": token})
        command = [args.cargo, "+" + args.toolchain, "test", "--offline", "--locked", "--features", "engine-tests",
                   "--test", "network", "tracker_observation_cases::native_tracker_registers_and_exposes_controlled_disconnect",
                   "--", "--test-threads=1", "--nocapture"]
        case_seen = summary_seen = False
        try:
            with (args.evidence_dir / "native-tracker.log").open("w", encoding="utf-8") as output:
                with subprocess.Popen(command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                      encoding="utf-8", errors="replace") as process:
                    for line in process.stdout:
                        case_seen |= "native tracker registration and controlled disconnect: " in line
                        summary_seen |= "test result: ok. 1 passed; 0 failed; 0 ignored;" in line
                        output.write(line)
                        output.flush()
                        print(line, end="", flush=True)
                    result = process.wait()
        finally:
            stop.set()
            watcher.join()
            control.unlink(missing_ok=True)
            proxy.ack.unlink(missing_ok=True)
            proxy.shutdown()
            server.join(timeout=2)
        report = {"explicit_official_tracker_network_opt_in": True,
                  "scope": "specialist child HTTP proxy; no OS-wide no-egress claim",
                  "allowed_official_https_hosts": sorted(HOSTS), "native_TLS_preserved": True,
                  "official_bootstrap_tls_connections": proxy.upgrade_connections,
                  "active_tunnels_cut_count": proxy.active_tunnels_cut_count,
                  "cut_ack_written": proxy.cut_ack_written,
                  "nonce_controlled_cut_activated": proxy.fault.is_set(),
                  "blocked_requests": [{"method": method, "hostname": host, "count": count}
                                       for (method, host), count in sorted(proxy.observed.items())],
                  "handler_errors": proxy.errors, "native_cargo_exit_code": result,
                  "strict_case_receipt_seen": case_seen, "one_actual_test_passed": summary_seen,
                  "default_isolation_wrapper_changed": False}
        (args.evidence_dir / "proxy-observations.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("Official tracker specialist proxy: " + json.dumps(report, sort_keys=True), flush=True)
        return result if result else (0 if case_seen and summary_seen and proxy.fault.is_set()
                                     and proxy.cut_ack_written and proxy.upgrade_connections > 0 and not proxy.errors else 1)


if __name__ == "__main__":
    raise SystemExit(main())
