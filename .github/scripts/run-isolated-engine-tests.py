#!/usr/bin/env python3
"""Run engine tests with blocked HTTP egress and optional private discovery routing."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import socket
import socketserver
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

DISCOVERY_HOSTS = frozenset({
    "discovery.verysync.cn", "discovery-v4.verysync.cn",
    "discovery-v4-1.verysync.cn", "discovery-v4-2.verysync.cn",
    "discovery-v4-3.verysync.cn", "discovery-v6.verysync.cn",
    "discovery-v6-1.verysync.cn",
})

def windows_pe_machine(path):
    """Read the bounded PE signature and COFF machine; never execute the image.

    Format: https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
    """
    with path.open("rb") as source:
        header = source.read(64)
        if len(header) != 64 or header[:2] != b"MZ":
            raise ValueError("regular PE image required")
        offset = struct.unpack_from("<I", header, 0x3c)[0]
        if not 64 <= offset <= 1024 * 1024:
            raise ValueError("bounded PE header offset required")
        source.seek(offset)
        coff = source.read(6)
        if len(coff) != 6 or coff[:4] != b"PE\0\0":
            raise ValueError("exact PE signature required")
        return struct.unpack_from("<H", coff, 4)[0]


def windows_wow64_directory():
    import ctypes
    query = ctypes.WinDLL("kernel32", use_last_error=True).GetSystemWow64DirectoryW
    query.argtypes = [ctypes.POINTER(ctypes.c_wchar), ctypes.c_uint]
    query.restype = ctypes.c_uint
    capacity = 260
    for _ in range(2):
        buffer = ctypes.create_unicode_buffer(capacity)
        size = query(buffer, len(buffer))
        if not 0 < size < 32767:
            raise OSError("bounded x86 Windows system directory query failed")
        if size >= capacity:
            capacity = size+1
            continue
        value = buffer.value
        if not value or len(value.encode("utf-16-le", "surrogatepass"))//2 != size:
            raise OSError("x86 Windows system directory output is empty or incomplete")
        return Path(value)
    raise OSError("x86 Windows system directory output changed during bounded sizing")


def windows_socket_provider(executable):
    machine = windows_pe_machine(executable)
    if machine not in {0x014c, 0x8664, 0xaa64}:
        raise ValueError("verified Windows opener architecture required")
    runtime = Path(os.environ["SYSTEMROOT"]) / "System32" / "mswsock.dll"
    if machine == 0x014c and windows_pe_machine(runtime) != machine:
        # Query the actual x86 directory rather than copying the Python host's
        # 64-bit provider. Only the owned child adopts the private SystemRoot.
        runtime = windows_wow64_directory() / "mswsock.dll"
    if not runtime.is_absolute() or not runtime.is_file() or runtime.is_symlink():
        raise ValueError("exact native Windows socket provider required")
    if machine == 0x014c and windows_pe_machine(runtime) != machine:
        raise ValueError("x86 opener requires an actual x86 socket provider")
    return runtime, machine


def probe_windows_opener_runtime(executable, env, machine):
    target = {0x014c: ("x86", 32), 0x8664: ("x86_64", 64), 0xaa64: ("aarch64", 64)}[machine]
    probe = subprocess.run(
        [str(executable), "--verysync-test-loopback-runtime"],
        env=dict(env, VERYSYNC_TEST_OPENER_RUNTIME_PROBE="1"),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
    )
    if probe.returncode != 0:
        raise ValueError(f"owned Windows socket preflight failed: machine={hex(machine)}, "
                         f"exit={probe.returncode}, diagnostic={probe.stderr.decode('utf-8', errors='replace')[-512:]!r}")
    expected = {"owned_opener_runtime_probe": True, "target_arch": target[0],
                "pointer_bits": target[1], "loopback_bind": True}
    if json.loads(probe.stdout) != expected:
        raise ValueError("owned Windows socket preflight returned a mismatched target receipt")


def prepare_native_opener(cargo, toolchain, evidence_dir, env):
    """Capture explicit native desktop dispatch using a task-owned executable."""
    import importlib.util
    module_path = Path(__file__).with_name("prepare-test-examples.py")
    spec = importlib.util.spec_from_file_location("native_opener_artifacts", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    artifacts = module.build_artifacts(
        [cargo, f"+{toolchain}"],
        ["--example", "native_folder_opener", "--features", "engine-tests", "--offline",
         "--manifest-path", str(Path(__file__).resolve().parents[2] / "Cargo.toml")],
        env=env,
    )
    source = artifacts.get("native_folder_opener")
    if source is None or not source.is_absolute() or not source.is_file() or source.is_symlink():
        raise ValueError("Cargo did not identify the exact regular native opener fixture")
    directory = evidence_dir / "owned-native-opener"
    capture = directory / "captured"
    capture.mkdir(mode=0o700, parents=True, exist_ok=False)
    # The pinned Windows core's actual process-start trace dispatches rundll32,
    # rather than Explorer. Keep the owned capture ahead of the system command.
    name = "rundll32.exe" if os.name == "nt" else ("open" if sys.platform == "darwin" else "xdg-open")
    if os.name == "nt":
        system_root = directory / "windows-root"
        executable = system_root / "System32" / name
        executable.parent.mkdir(parents=True)
        # Winsock's registered provider expands SystemRoot too. Preserve that
        # native OS runtime in the private copy; never modify the OS directory.
        runtime, machine = windows_socket_provider(source)
        runtime_copy = executable.parent / runtime.name
        shutil.copy2(runtime, runtime_copy)
        if hashlib.sha256(runtime.read_bytes()).digest() != hashlib.sha256(runtime_copy.read_bytes()).digest():
            raise ValueError("owned native socket provider copy differs")
        # Only the exact dispatch test's separate child adopts this value.
        # Do not change SystemRoot for Cargo, the suite, or the caller.
        env["VERYSYNC_TEST_OPENER_SYSTEM_ROOT"] = str(system_root)
    else:
        executable = directory / name
    shutil.copy2(source, executable)
    if hashlib.sha256(executable.read_bytes()).digest() != hashlib.sha256(source.read_bytes()).digest():
        raise ValueError("owned native opener copy differs")
    receipt = {"fixture_only": True, "name": name, "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
    if os.name == "nt":
        print("Owned Windows socket provider candidate: " + json.dumps({
            "target_pe_machine": hex(machine),
            "socket_provider_pe_machine": hex(windows_pe_machine(runtime_copy)),
            "socket_provider_sha256": hashlib.sha256(runtime_copy.read_bytes()).hexdigest(),
            "owned_copy_byte_verified": True,
        }), flush=True)
        probe_windows_opener_runtime(executable, dict(env, SYSTEMROOT=str(system_root)), machine)
        receipt.update(target_pe_machine=hex(machine),
                       socket_provider_pe_machine=hex(windows_pe_machine(runtime_copy)),
                       target_runtime_preflight=True)
    env["PATH"] = str(executable.parent) + os.pathsep + env.get("PATH", "")
    env["VERYSYNC_TEST_OPENER_CAPTURE_DIR"] = str(capture)
    env["VERYSYNC_TEST_OPENER_EXECUTABLE"] = str(executable)
    return receipt

def mount_namespace_identity():
    return os.readlink("/proc/self/ns/mnt")


def isolate_linux_browser(command, evidence_dir, env, cwd=None):
    if env.get("GITHUB_ACTIONS") != "true" or env.get("RUNNER_OS") != "Linux" or os.getuid() == 0:
        raise ValueError("browser mount isolation requires an unprivileged isolated GitHub Linux VM")
    runner_temp = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    if not evidence_dir.resolve(strict=True).is_relative_to(runner_temp):
        raise ValueError("browser fixture must be inside the explicit runner temporary root")
    invalid = evidence_dir / "owned-native-opener" / "invalid-native-browser"
    invalid.write_bytes(b"owned invalid browser executable; deliberately no executable header\n")
    invalid.chmod(0o755)
    env["VERYSYNC_TEST_BROWSER_ISOLATION"] = "linux-private-mount-fallback-v1"
    allowed = {"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL",
               "CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_NET_OFFLINE", "CARGO_TERM_COLOR",
               "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
               "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
               "http_proxy", "https_proxy", "all_proxy", "no_proxy",
               "GITHUB_ACTIONS", "RUNNER_OS", "RUNNER_TEMP", "RUNNER_TRACKING_ID",
               "VERYSYNC_TEST_BINARY", "VERYSYNC_TEST_BINARY_SHA256",
               "VERYSYNC_TEST_OPENER_CAPTURE_DIR", "VERYSYNC_TEST_OPENER_EXECUTABLE",
               "VERYSYNC_TEST_BROWSER_HOLD", "VERYSYNC_TEST_BROWSER_ISOLATION", "BROWSER"}
    plan = {"uid": os.getuid(), "gid": os.getgid(), "groups": os.getgroups(), "caller_pid": os.getpid(),
            "parent_namespace": mount_namespace_identity(), "invalid_source": str(invalid),
            "command": command, "cwd": str(cwd or Path(__file__).resolve().parents[2]),
            "receipt": str(evidence_dir / "browser-mount-namespace.json"),
            "env": {key: value for key, value in env.items() if key in allowed}}
    payload = evidence_dir / "private-browser-mount-plan.json"
    with open(payload, "x", encoding="utf-8", opener=lambda p, f: os.open(p, f, 0o600)) as output:
        json.dump(plan, output)
    return ["sudo", "--non-interactive", "/usr/bin/unshare", "--mount", "--propagation", "private", "--fork",
            sys.executable, str(Path(__file__).with_name("browser-linux-namespace.py")), str(payload)]


def isolate_browser_command(command, evidence_dir, env, cwd=None):
    """Test-only pinned macOS native Chrome rejection and owned open fallback."""
    if sys.platform == "linux":
        return isolate_linux_browser(command, evidence_dir, env, cwd)
    if sys.platform != "darwin":
        raise ValueError("native browser selector isolation not verified on this platform")
    profile = evidence_dir / "browser-exec.sb"
    profile.write_text('''(version 1)
(allow default)
(deny process-exec (subpath "/Applications/Google Chrome.app")
 (subpath "/Applications/Google Chrome Canary.app")
 (subpath "/Applications/Chromium.app")
 (subpath "/Applications/Microsoft Edge.app")
 (literal "/usr/bin/google-chrome-stable")
 (literal "/usr/bin/google-chrome")
 (literal "/usr/bin/chromium")
 (literal "/usr/bin/chromium-browser"))
''', encoding="utf-8")
    env["VERYSYNC_TEST_BROWSER_ISOLATION"] = "macos-seatbelt-fallback-v1"
    return ["/usr/bin/sandbox-exec", "-f", str(profile)] + command

def finish_browser_actors(directory):
    """Observe only PIDs emitted by the exact owned browser actor fixture."""
    calls = list((directory / "captured").glob("*.argv"))
    actors = list((directory / "captured").glob("*.owned"))
    owned = {call.stem: call for call in calls + actors}
    if len(owned) > 16 or any(not pid.isdecimal() or not 1 < int(pid) <= 0xffffffff for pid in owned):
        raise ValueError("bounded exact owned actor PIDs required")
    must_exit = list((directory / "captured").glob("*.must-exit"))
    native_roots = list((directory / "captured").glob("*.native-root"))
    detached_actors = list((directory / "captured").glob("*.detached"))
    detached_openers = list((directory / "captured").glob("*.detached-opener"))
    required = {call.stem for call in must_exit + native_roots}
    detached = {call.stem for call in detached_actors + detached_openers}
    if len(required | detached) > 16 or any(
            not pid.isdecimal() or not 1 < int(pid) <= 0xffffffff for pid in required | detached):
        raise ValueError("exact native cancellation PIDs required")
    if (must_exit or detached) and len(native_roots) != 1:
        raise ValueError("one exact cancelled native root required")
    if detached and (len(detached_actors) != 1 or len(detached_openers) != 1 or required & detached):
        raise ValueError("exact separate native-detached opener and actor required")

    def alive(pid):
        result = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "stat="],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, timeout=2)
        if result.returncode not in (0, 1):
            raise OSError("owned browser exit observation unavailable")
        state = result.stdout.strip()
        return bool(state) and not state.startswith("Z")

    def observe_ended(pids):
        pending = {int(pid) for pid in pids}
        deadline = time.monotonic() + 3
        while pending and time.monotonic() < deadline:
            for pid in list(pending):
                if not alive(pid):
                    pending.remove(pid)
            if pending:
                time.sleep(0.01)
        if pending:
            raise RuntimeError("owned browser process still alive; preserve fixture")

    # Cancellation must already have ended these processes. Never turn a
    # missing SDK cleanup into a pass by sending our actor's normal stop first.
    observe_ended(required)
    # Linux's native opener can establish a separate process group. Observe
    # those exact fixture PIDs before sending any cleanup marker; GUI rollback
    # is not promised by the browser API. Never report their survival as exit.
    detached_alive = {pid: alive(pid) for pid in sorted(detached)}
    if detached:
        (directory / "captured" / "release-native-root").write_bytes(b"outer exact opener cleanup")
    for call in owned.values():
        if call.stem not in required:
            call.with_suffix(".stop").write_bytes(b"outer test-owned cleanup")
    observe_ended(set(owned) | detached)
    return {"captured_actor_count": len(calls), "journaled_actor_count": len(actors),
            "cancellation_actor_count": len(must_exit), "native_cancelled_root_count": len(native_roots),
            "cancellation_detached_actor_count": len(detached_actors),
            "cancellation_detached_opener_count": len(detached_openers),
            "cancellation_native_root_exit_before_outer_cleanup": True if native_roots else None,
            "cancellation_native_exit_before_outer_cleanup": not any(detached_alive.values()) if required else None,
            "cancellation_desktop_outlived_native_root": any(detached_alive.values()) if detached else None,
            "detached_pid_alive_before_outer_cleanup": detached_alive,
            "every_actor_native_exit_observed": True, "observer_outside_browser_sandbox": True}

def controlled_metadata_payload():
    releases = Path(__file__).resolve().parents[2] / "releases"
    binaries = json.loads((releases / "verysync-v2.33.2-standard-binaries.json").read_text(encoding="utf-8"))
    catalog = json.loads((releases / "verysync-v2.33.2.json").read_text(encoding="utf-8"))
    packages = {p["id"]: p for p in catalog["packages"]}
    assets = []
    # The Windows ARM64 binary exists, but the upgrade feed lacks its asset.
    hashes = {p["id"]: p["archive_sha256"] for p in binaries["packages"]}
    for platform in ("linux-amd64", "linux-arm64", "macos-amd64", "macos-arm64", "windows-amd64"):
        package = packages[platform + "-standard"]
        if package["sha256"] != hashes[package["id"]]:
            raise ValueError("upgrade catalog archive mismatch")
        name = package["filename"]
        url = f"http://dl-cn.verysync.com/releases/v2.33.2/{name}"
        assets.append({"name": name, "url": url, "browser_download_url": url})
    return json.dumps([{"tag_name": "v2.33.2", "prerelease": False, "assets": assets}]).encode()


class MetadataRequest(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_error(self, code, *args):
        # BaseHTTPRequestHandler dispatches unsupported methods to 501.
        super().send_error(404 if code == 501 else code)

    def do_GET(self):
        if self.path != "/meta.json":
            self.send_error(404)
            return
        payload = self.server.payload
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
        with self.server.proxy.guard:
            self.server.proxy.controlled_upgrade_metadata_served += 1


class DrainingHandlers:
    """Count scheduled requests until handler cleanup and error reporting finish."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.errors = 0
        self.guard = threading.Lock()
        self.drained = threading.Condition(self.guard)
        self.active_handlers = 0

    def process_request(self, request, client_address):
        # Reserve before starting the thread so shutdown cannot miss a late start.
        with self.drained:
            self.active_handlers += 1
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.handler_finished()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.handler_finished()

    def handler_finished(self):
        with self.drained:
            self.active_handlers -= 1
            self.drained.notify_all()

    def drain(self, timeout=35):
        with self.drained:
            if not self.drained.wait_for(lambda: self.active_handlers == 0, timeout):
                raise TimeoutError("Isolated proxy handlers did not finish")
            if self.errors:
                raise RuntimeError(f"Isolated proxy handler failures: {self.errors}")

    def stop_and_drain(self, server):
        self.shutdown()
        server.join(timeout=5)
        if server.is_alive():
            raise TimeoutError("Isolated proxy did not stop")
        self.drain()

    def handle_error(self, request, client_address):
        # No request headers, targets, environment or credential-bearing trace.
        with self.guard:
            self.errors += 1


class MetadataServer(DrainingHandlers, http.server.ThreadingHTTPServer):
    pass


@contextmanager
def controlled_metadata(proxy):
    openssl = shutil.which("openssl")
    if not openssl and os.name == "nt":
        for candidate in (r"C:\Program Files\Git\usr\bin\openssl.exe", "/usr/bin/openssl"):
            if Path(candidate).is_file():
                openssl = candidate
                break
    if not openssl:
        raise ValueError("OpenSSL is required for controlled upgrade metadata")
    with tempfile.TemporaryDirectory(prefix="upgrade-metadata-") as directory:
        root = Path(directory)
        cert, key = root / "cert.pem", root / "key.pem"
        config = root / "openssl.cnf"
        config.write_text("[req]\ndistinguished_name=dn\nx509_extensions=extensions\n"
                          "[dn]\n[extensions]\nsubjectAltName=DNS:upgrades.verysync.cn,"
                          "DNS:localhost,IP:127.0.0.1\n", encoding="ascii")
        subprocess.run([openssl, "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-config", str(config), "-subj", "/CN=upgrades.verysync.cn",
                        "-keyout", str(key), "-out", str(cert)], check=True, timeout=30,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with MetadataServer(("127.0.0.1", 0), MetadataRequest) as server:
            server.payload = controlled_metadata_payload()
            server.proxy = proxy
            server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
            proxy.controlled_upgrade_metadata_port = server.server_port
            thread = threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True)
            thread.start()
            try:
                yield cert
            finally:
                server.stop_and_drain(thread)
                proxy.controlled_upgrade_metadata_port = None


class BlockedProxy(DrainingHandlers, socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, discovery_file=None, discovery_token=None, upgrade_metadata=False,
                 upgrade_archive=None, relay_timeout_seconds=30):
        self.relay_timeout_seconds = relay_timeout_seconds
        super().__init__(("127.0.0.1", 0), BlockRequest)
        self.observed = {}
        self.discovery_file = discovery_file
        self.discovery_token = discovery_token
        self.forwarded = 0
        self.upgrade_metadata = upgrade_metadata
        self.controlled_upgrade_metadata_port = None
        self.controlled_upgrade_metadata_connections = 0
        self.controlled_upgrade_metadata_served = 0
        self.upgrade_connections = 0
        self.upgrade_tunnels = []
        self.upgrade_tunnels_omitted = 0
        self.started_at = time.monotonic()
        self.upgrade_archive = upgrade_archive
        self.upgrade_archives_served = 0

    def private_discovery_port(self, method, target):
        if method != "CONNECT" or not self.discovery_file or not self.discovery_token:
            return None
        try:
            parsed = urlsplit("//" + target)
            if (parsed.hostname not in DISCOVERY_HOSTS or parsed.port != 443
                    or parsed.username or parsed.password or parsed.path
                    or parsed.query or parsed.fragment):
                return None
            with self.discovery_file.open("rb") as source:
                data = source.read(4097)
            if len(data) > 4096:
                return None
            record = json.loads(data)
            port = record.get("port")
            if (not secrets.compare_digest(str(record.get("token", "")), self.discovery_token)
                    or type(port) is not int or not 1 <= port <= 65535 or port == 18886):
                return None
            return port
        except (OSError, ValueError, TypeError, AttributeError):
            return None

    def controlled_upgrade_metadata_target(self, method, target):
        if (self.controlled_upgrade_metadata_port is not None
                and method == "CONNECT" and target == "upgrades.verysync.cn:443"):
            return ("127.0.0.1", self.controlled_upgrade_metadata_port)
        return None

    def upgrade_metadata_target(self, method, target):
        if self.controlled_upgrade_metadata_port is not None:
            return None
        if not self.upgrade_metadata or method != "CONNECT":
            return None
        try:
            parsed = urlsplit("//" + target)
            if (parsed.hostname == "upgrades.verysync.cn" and parsed.port == 443
                    and not parsed.username and not parsed.password and not parsed.path
                    and not parsed.query and not parsed.fragment):
                return ("upgrades.verysync.cn", 443)
        except ValueError:
            pass
        return None

    def pinned_archive(self, method, target):
        if not self.upgrade_archive or method != "GET":
            return None
        try:
            parsed = urlsplit(target)
            archive, package = self.upgrade_archive
            if (parsed.scheme == "http" and parsed.hostname in {"dl.verysync.com", "dl-cn.verysync.com"}
                    and parsed.port in {None, 80} and not parsed.username and not parsed.password
                    and parsed.path == "/releases/v2.33.2/" + package["filename"]
                    and not parsed.query and not parsed.fragment):
                return archive, package
        except ValueError:
            pass
        return None

class BlockRequest(socketserver.StreamRequestHandler):
    def official_relay(self, upstream, deadline):
        # Specialist handlers may coordinate each transfer with a controlled cut.
        return nullcontext()

    def transfer(self):
        return nullcontext()

    def handle(self):
        self.request.settimeout(1)
        first = self.rfile.readline(8193)
        if len(first) > 8192:
            return
        parts = first.decode("ascii", errors="replace").split()
        if len(parts) < 2:
            return
        method = parts[0] if parts[0] in {"CONNECT", "GET", "POST", "HEAD", "PUT", "DELETE"} else "other"
        try:
            host = urlsplit("//" + parts[1] if method == "CONNECT" else parts[1]).hostname
        except ValueError:
            host = None
        port = self.server.private_discovery_port(method, parts[1])
        controlled = self.server.controlled_upgrade_metadata_target(method, parts[1])
        official = None if controlled is not None else self.server.upgrade_metadata_target(method, parts[1])
        pinned = self.server.pinned_archive(method, parts[1])
        if pinned is not None:
            remaining = 16384
            while remaining > 0:
                header = self.rfile.readline(min(remaining + 1, 8193))
                remaining -= len(header)
                if header == b"\r\n":
                    break
                if not header or len(header) > 8192:
                    return
            else:
                return
            archive, package = pinned
            try:
                self.wfile.write(("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                                  "Content-Length: " + str(package["bytes"]) +
                                  "\r\nConnection: close\r\n\r\n").encode("ascii"))
            except OSError:
                return
            # Only socket writes may fail benignly when the peer disconnects.
            # Archive I/O and integrity failures must reach handle_error.
            count = 0
            digest = hashlib.sha256()
            with archive.open("rb") as source:
                while chunk := source.read(65536):
                    count += len(chunk)
                    if count > package["bytes"]:
                        raise ValueError("pinned test archive changed")
                    digest.update(chunk)
                    try:
                        self.wfile.write(chunk)
                    except OSError:
                        return
            if count != package["bytes"] or digest.hexdigest() != package["sha256"]:
                raise ValueError("pinned test archive changed")
            try:
                self.wfile.flush()
            except OSError:
                return
            with self.server.guard:
                self.server.upgrade_archives_served += 1
            return
        if port is not None or controlled is not None or official is not None:
            # Consume bounded CONNECT headers before switching to raw TLS bytes.
            remaining = 16384
            while remaining > 0:
                header = self.rfile.readline(min(remaining + 1, 8193))
                remaining -= len(header)
                if header == b"\r\n":
                    break
                if not header or len(header) > 8192:
                    return
            else:
                return
            # Only the live probe records provider tunnel timings.
            started = time.monotonic()
            tunnel = None
            outcome = "relay_deadline"
            if official:
                with self.server.guard:
                    if len(self.server.upgrade_tunnels) < 64:
                        tunnel = {"started_s": round(started - self.server.started_at, 3),
                                  "connected": False, "completed": False,
                                  "connect_s": None, "elapsed_s": None,
                                  "client_bytes": 0, "provider_bytes": 0,
                                  "outcome": "pending"}
                        self.server.upgrade_tunnels.append(tunnel)
                    else:
                        self.server.upgrade_tunnels_omitted += 1
            try:
                target = controlled or official or ("127.0.0.1", port)
                with socket.create_connection(target, timeout=10 if official else 2) as upstream:
                    if tunnel is not None:
                        with self.server.guard:
                            tunnel["connected"] = True
                            tunnel["connect_s"] = round(time.monotonic() - started, 3)
                    self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    self.wfile.flush()
                    with self.server.guard:
                        if official:
                            self.server.upgrade_connections += 1
                        elif controlled:
                            self.server.controlled_upgrade_metadata_connections += 1
                        else:
                            self.server.forwarded += 1
                    deadline = time.monotonic() + self.server.relay_timeout_seconds
                    relay = self.official_relay(upstream, deadline) if official else nullcontext()
                    with relay:
                        while time.monotonic() < deadline:
                            readable, _, _ = select.select([self.request, upstream], [], [], 0.2)
                            for source in readable:
                                with self.transfer():
                                    data = source.recv(65536)
                                    if not data:
                                        outcome = "client_eof" if source is self.request else "provider_eof"
                                        return
                                    if tunnel is not None:
                                        with self.server.guard:
                                            field = "client_bytes" if source is self.request else "provider_bytes"
                                            tunnel[field] += len(data)
                                    (upstream if source is self.request else self.request).sendall(data)
                return
            except (OSError, ValueError) as error:
                outcome = ("socket_timeout" if isinstance(error, TimeoutError) else
                           "connection_reset" if isinstance(error, ConnectionResetError) else
                           "broken_pipe" if isinstance(error, BrokenPipeError) else
                           "io_error")
                return
            finally:
                if tunnel is not None:
                    with self.server.guard:
                        tunnel["completed"] = True
                        tunnel["elapsed_s"] = round(time.monotonic() - started, 3)
                        tunnel["outcome"] = outcome
        # Retain only a hostname and method, never credentials, queries or headers.
        key = (method, host if host and len(host) <= 253 else "unparsed")
        with self.server.guard:
            if key not in self.server.observed and len(self.server.observed) >= 63:
                key = ("other", "overflow")
            self.server.observed[key] = self.server.observed.get(key, 0) + 1
        if self.server.controlled_upgrade_metadata_port is not None:
            self.wfile.write(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")


BUSINESS_UPGRADE_TRACES = {
    "native_business_install_reports_verified_target_after_lost_reply": "s30-install-drop",
    "native_business_install_reports_previous_after_unanswered_upload": "s30-install-previous",
    "native_business_install_preserves_unknown_when_program_file_is_unavailable": "s30-install-missing",
}
REOPEN_UPGRADE_TRACE = "native_upgrade_reopen_after_three_real_initiator_exits"


UNIX_SOCKET_PATH_LIMIT_BYTES = 104
RESERVED_UNIX_SOCKET_SUFFIX_BYTES = 50
MAX_UNIX_TMPDIR_BYTES = UNIX_SOCKET_PATH_LIMIT_BYTES - 1 - RESERVED_UNIX_SOCKET_SUFFIX_BYTES


def validate_unix_socket_tmpdir(env=None):
    if os.name == "nt":
        return
    env = os.environ if env is None else env
    path = env.get("TMPDIR") or tempfile.gettempdir()
    length = max(len(os.fsencode(value.rstrip("/"))) for value in (path, os.path.realpath(path)))
    if length > MAX_UNIX_TMPDIR_BYTES:
        raise ValueError(
            f"TMPDIR uses {length} bytes, exceeding the Unix socket directory limit of "
            f"{MAX_UNIX_TMPDIR_BYTES} bytes. Set TMPDIR to a shorter private directory."
        )


FIXTURE_ROOT = "VERYSYNC_FIXTURE_ROOT"


def fixture_entry(path, directory):
    info = path.lstat()
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise ValueError("Unexpected fixture entry type")
    if not directory and info.st_nlink != 1:
        raise ValueError("Unexpected fixture hard link")
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Unexpected fixture reparse point")
    if not info.st_ino:
        raise ValueError("Missing fixture identity")
    return info


@contextmanager
def windows_fixture_handle(path, identity, directory, access):
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32")
    open_file = kernel.CreateFileW
    open_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                          wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    open_file.restype = wintypes.HANDLE
    # Deny delete sharing. Open the entry itself, including directories and reparse points.
    handle = wintypes.HANDLE(open_file(str(path), access | 0x80, 3, None, 3, 0x02200000, None))
    if handle.value in (None, ctypes.c_void_p(-1).value):
        raise OSError("Fixture open failed")
    try:
        # FileAttributeTagInfo and FileStandardInfo describe the pinned entry.
        attributes = (ctypes.c_uint32 * 2)()
        standard = (ctypes.c_uint64 * 3)()
        if not kernel.GetFileInformationByHandleEx(handle, 9, ctypes.byref(attributes), ctypes.sizeof(attributes)):
            raise OSError("Fixture attributes unavailable")
        if not kernel.GetFileInformationByHandleEx(handle, 1, ctypes.byref(standard), ctypes.sizeof(standard)):
            raise OSError("Fixture link information unavailable")
        links, deleting, is_directory = struct.unpack_from("<IBB", standard, 16)
        if (attributes[0] & stat.FILE_ATTRIBUTE_REPARSE_POINT or deleting
                or bool(is_directory) != directory or (not directory and links != 1)):
            raise ValueError("Unexpected fixture handle")
        # FileIdInfo preserves the entire 64-bit volume and 128-bit file identifier.
        record = (ctypes.c_ulonglong * 3)()
        if not kernel.GetFileInformationByHandleEx(handle, 18, ctypes.byref(record), ctypes.sizeof(record)):
            raise OSError("Fixture identity unavailable")
        info = fixture_entry(path, directory)
        if (record[0], record[1] | record[2] << 64) != identity or (info.st_dev, info.st_ino) != identity:
            raise ValueError("Fixture changed during open")
        yield handle
    finally:
        if not kernel.CloseHandle(handle):
            raise OSError("Fixture close failed")


SYSTEM_SID = bytes.fromhex("010100000000000512000000")


def fixture_ace(sid, flags):
    # ACCESS_ALLOWED_ACE, FILE_ALL_ACCESS, followed by the complete binary SID.
    return struct.pack("<BBHI", 0, flags, 8 + len(sid), 0x001f01ff) + sid


def verify_fixture_dacl(acl, protected, directory, user):
    # Rust creates the release marker under the protected root. Its two file
    # ACEs can be inherited, but no inherited ACE is allowed on a directory.
    if directory and not protected:
        raise ValueError("Unprotected fixture directory")
    count = struct.unpack_from("<H", acl, 4)[0]
    if count != 2 or user == SYSTEM_SID:
        raise ValueError("Unexpected fixture principals")
    flags = 3 if directory else 0
    if not directory and not protected and acl[9:10] == b"\x10":
        flags = 0x10
    first = fixture_ace(user, flags)
    second = fixture_ace(SYSTEM_SID, flags)
    if acl[8:8 + len(first) + len(second)] not in (first + second, second + first):
        raise ValueError("Unexpected fixture permissions")


def acl_diagnostic(stage, started, outcome, finished=None):
    elapsed = ((finished or time.monotonic_ns()) - started) // 1_000_000
    print(f"fixture_acl stage={stage} outcome={outcome} elapsed_ms={elapsed}",
          file=sys.stderr, flush=True)


def windows_acl_worker():
    # Isolate synchronous Win32 calls in a bounded, single-purpose interpreter.
    # It never launches descendants. Only static timings may reach stderr.
    import ctypes
    from ctypes import byref, c_void_p

    try:
        path, identity, directory, initialize = json.loads(os.environ.pop("FIXTURE_ACL_REQUEST"))
        security = ctypes.WinDLL("advapi32")
        kernel = ctypes.WinDLL("kernel32")
        token_user = ctypes.create_string_buffer(256)  # TOKEN_USER plus SECURITY_MAX_SID_SIZE
        size = ctypes.c_uint32()
        # GetCurrentProcessToken pseudo-handle, TokenUser.
        if not security.GetTokenInformation(c_void_p(-4), 1, token_user, len(token_user), byref(size)):
            raise OSError
        sid = c_void_p.from_buffer(token_user)
        user = ctypes.string_at(sid, security.GetLengthSid(sid))
        print("startup", time.monotonic_ns(), flush=True)
        # READ_CONTROL, plus WRITE_DAC and WRITE_OWNER only for new directories.
        access = 0x20000 | (0xc0000 if initialize else 0)
        with windows_fixture_handle(Path(path), tuple(identity), directory, access) as handle:
            if initialize:
                if not directory or any(Path(path).iterdir()):
                    raise ValueError
                entries = fixture_ace(user, 3) + fixture_ace(SYSTEM_SID, 3)
                acl = ctypes.create_string_buffer(struct.pack("<BBHHH", 2, 0, 8 + len(entries), 2, 0) + entries)
                # SE_FILE_OBJECT, OWNER | DACL | PROTECTED_DACL_SECURITY_INFORMATION.
                if security.SetSecurityInfo(handle, 1, ctypes.c_uint32(0x80000005), sid, None, acl, None):
                    raise OSError
                print("initialize", time.monotonic_ns(), flush=True)
            owner, dacl, descriptor = c_void_p(), c_void_p(), c_void_p()
            if security.GetSecurityInfo(handle, 1, 5, byref(owner), None, byref(dacl), None, byref(descriptor)):
                raise OSError
            try:
                control = ctypes.c_ushort()
                if not dacl or not owner or not security.EqualSid(owner, sid):
                    raise ValueError
                if not security.GetSecurityDescriptorControl(descriptor, byref(control), byref(size)):
                    raise OSError
                length = ctypes.c_ushort.from_address(dacl.value + 2).value
                verify_fixture_dacl(ctypes.string_at(dacl, length), control.value & 0x1000, directory, user)
            finally:
                kernel.LocalFree(descriptor)
        print("readback", time.monotonic_ns(), flush=True)
        return 0
    except Exception:
        return 1


def windows_fixture_acl(path, identity, directory, initialize):
    started = time.monotonic_ns()
    request = json.dumps([str(path), identity, directory, initialize])
    stages = ["startup", "initialize", "readback"] if initialize else ["startup", "readback"]
    timed_out = False
    try:
        with subprocess.Popen([sys.executable, "-I", "-S", "-B", __file__, "--fixture-acl"],
                              env=dict(os.environ, FIXTURE_ACL_REQUEST=request),
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as worker:
            try:
                remaining = 15 - (time.monotonic_ns() - started) / 1e9
                worker.wait(timeout=max(0, remaining))
            except subprocess.TimeoutExpired:
                timed_out = True
            finally:
                if worker.returncode is None:
                    worker.kill()
                    worker.wait()
            # The worker writes at most three short records, well below pipe capacity.
            records = worker.stdout.read(256).splitlines()
    except OSError:
        acl_diagnostic("startup", started, "failed")
        raise ValueError("Fixture ACL helper unavailable") from None
    for stage in stages:
        if not records:
            break
        fields = records.pop(0).split()
        if len(fields) != 2 or fields[0] != stage.encode() or not fields[1].isdigit():
            raise ValueError("Invalid fixture ACL response")
        acl_diagnostic(stage, started, "ok", int(fields[1]))
    else:
        if not timed_out and worker.returncode == 0 and not records:
            return
    acl_diagnostic(stage, started, "timeout" if timed_out else "failed")
    raise ValueError("Fixture ACL verification failed")


def fixture_identity(path, *, directory=True, initialize=False, expected=None):
    info = fixture_entry(path, directory)
    identity = info.st_dev, info.st_ino
    if expected is not None and identity != expected:
        raise ValueError("Fixture changed before initialization")
    if os.name == "nt":
        windows_fixture_acl(path, identity, directory, initialize)
        current = fixture_entry(path, directory)
        if (current.st_dev, current.st_ino) != identity:
            raise ValueError("Fixture changed during ACL verification")
    elif info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Unexpected fixture permissions")
    return identity


def rollback_fixture_root(root, original):
    try:
        if os.name == "nt":
            import ctypes
            # DELETE, FileDispositionInfo. The kernel refuses a nonempty directory.
            with windows_fixture_handle(root, original, True, 0x10000) as handle:
                delete = ctypes.c_ubyte(1)
                if not ctypes.WinDLL("kernel32").SetFileInformationByHandle(handle, 4, ctypes.byref(delete), 1):
                    raise OSError
        elif fixture_identity(root) == original:
            root.rmdir()
        else:
            raise ValueError
    except (OSError, ValueError):
        fixture_diagnostic("rollback_unconfirmed")


def create_fixture_root(env, evidence):
    # Never nest retained state under the workflow's unconditional TMPDIR
    # cleanup or under the evidence directory uploaded by the runner.
    root = Path(tempfile.mkdtemp(prefix="vs-run-", dir=None if os.name == "nt" else "/tmp"))
    try:
        info = fixture_entry(root, True)
    except (OSError, ValueError):
        fixture_diagnostic("creation_identity_unconfirmed")
        raise ValueError("New fixture identity unavailable") from None
    original = info.st_dev, info.st_ino
    try:
        resolved = root.resolve(strict=True)
        for other in (evidence, env.get("VERYSYNC_SHORT_TMPDIR")):
            if other and resolved.is_relative_to(Path(other).resolve()):
                raise ValueError("Fixture root overlaps a cleanup or upload directory")
        validate_unix_socket_tmpdir({"TMPDIR": str(root)})
        fixture_identity(root, initialize=True, expected=original)
    except OSError:
        rollback_fixture_root(root, original)
        raise ValueError("Fixture initialization failed") from None
    except BaseException:
        rollback_fixture_root(root, original)
        raise
    env[FIXTURE_ROOT] = str(root)
    return root, original


def verify_fixture_processes(env):
    subprocess.run([sys.executable, "-B", "-S", str(Path(__file__).with_name("verify-owned-processes.py")),
                    "check-cleanup"], env=env, timeout=30, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def fixture_diagnostic(stage, error=None, *, device_match=None, inode_match=None):
    # Exception messages and fixture records can contain private paths and identifiers.
    fields = [f"fixture_cleanup stage={stage}"]
    if device_match is not None:
        fields.extend((f"device_match={device_match}", f"inode_match={inode_match}"))
    for name in ("winerror", "errno"):
        code = getattr(error, name, None)
        if type(code) is int:
            fields.append(f"{name}={code}")
    print(*fields, file=sys.stderr)


def finish_fixtures(root, original, env, returncode):
    try:
        stage = "processes"
        verify_fixture_processes(env)
        stage = "root_identity"
        if fixture_identity(root) != original:
            raise ValueError("Fixture parent changed")
        stage = "list_root"
        entries = {entry.name for entry in root.iterdir()}
        for name in sorted(entries):
            if not re.fullmatch(r"vs-test-[A-Za-z0-9]{6}", name):
                if not name.endswith(".released") or name.removesuffix(".released") not in entries:
                    fixture_diagnostic("unexpected_entry")
                continue
            home = root / name
            marker = home.with_suffix(".released")
            if {entry for entry in entries if entry.startswith(name + ".")} != {marker.name}:
                fixture_diagnostic("marker_set")
                continue
            stage = "home_identity"
            device, inode = fixture_identity(home)
            expected = f"{root.name} {name} {device} {inode}\n".encode("ascii")
            stage = "marker_identity"
            marker_id = fixture_identity(marker, directory=False)
            flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
            if os.name != "nt":
                flags |= os.O_NONBLOCK | os.O_NOFOLLOW
            stage = "open_marker"
            with os.fdopen(os.open(marker, flags), "rb") as record:
                stage = "stat_marker"
                info = os.fstat(record.fileno())
                if (info.st_dev, info.st_ino) != marker_id:
                    fixture_diagnostic("marker_changed", device_match=info.st_dev == marker_id[0],
                                       inode_match=info.st_ino == marker_id[1])
                    continue
                stage = "read_marker"
                actual = record.read(256)
                if actual != expected:
                    # Compare fields for diagnostics only. Admission requires exact bytes.
                    fields = actual.split()
                    fixture_diagnostic("record_mismatch",
                                       device_match=len(fields) == 4 and fields[2] == str(device).encode(),
                                       inode_match=len(fields) == 4 and fields[3] == str(inode).encode())
                    continue
            stage = "recheck_root"
            if fixture_identity(root) != original:
                raise ValueError("Fixture parent changed")
            stage = "recheck_home"
            if fixture_identity(home) != (device, inode):
                raise ValueError("Fixture changed before removal")
            stage = "recheck_marker"
            if fixture_identity(marker, directory=False) != marker_id:
                raise ValueError("Fixture marker changed before removal")
            stage = "remove_home"
            shutil.rmtree(home)
            stage = "remove_marker"
            marker.unlink()
        # Includes unpaired, malformed, pending and unknown entries.
        stage = "final_root"
        if fixture_identity(root) != original:
            raise ValueError("Fixture parent changed before removal")
        stage = "remove_root"
        root.rmdir()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        fixture_diagnostic(stage, error)
        print("Private fixture cleanup was not confirmed. Inspect retained state locally.", file=sys.stderr)
        return returncode or 1
    return returncode


def verify_log(args, log_path):
    # Keep runpy users of the socket preflight independent of sibling imports.
    from libtest_verify import cargo_result, check_probe_runs, native_contract, probe_selectors

    system = {"darwin": "macos", "win32": "windows"}.get(sys.platform, sys.platform)
    target = args.test_target or ("mechanism" if args.mechanism else "managed-repair-regressions")
    case = native_contract(target, system, args.test_filter, args.exact_case)
    text = log_path.read_text(encoding="utf-8")
    if args.mechanism:
        check_probe_runs(text, probe_selectors(target, system, case["runs"][system]))
    else:
        cargo_result(text, case)


def main():
    # Cargo/native diagnostics are decoded as UTF-8 below. Windows redirected
    # console defaults can be a legacy code page; preserve Unicode diagnostics
    # instead of raising while forwarding an otherwise valid test output line.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", required=True, help="Rust toolchain for building and running the selected suite")
    parser.add_argument("--cargo", default=shutil.which("cargo"), help="path to the Cargo executable")
    parser.add_argument("--evidence-dir", required=True, type=Path, help="directory for this suite's private test records")
    suite = parser.add_mutually_exclusive_group(required=True)
    parser.add_argument("--release", action="store_true", help="explicit optimized test build")
    suite.add_argument("--test-target", choices=[
        "browser_engine", "managed_lifetime", "managed_instance", "engine_control", "runtime_engine",
        "peers_engine", "download_engine", "cache_engine", "network", "sync_observation", "upgrade_engine",
        "files_engine", "file_transfer_engine", "disk_full_engine", "resource_usage_engine",
        "file_history_engine", "maintenance_engine", "local_sync_engine", "configuration_engine",
        "authentication_engine", "ldap_trusted_ca_engine", "wallpaper_engine", "host_control_engine",
        "control_reliability_engine", "control_workflows_engine", "transport_contract",
    ])
    suite.add_argument("--managed-repair-regressions", action="store_true",
                       help="run the isolated managed lifecycle regressions")
    suite.add_argument("--mechanism", choices=["macos", "linux", "windows"])
    parser.add_argument("--blocked-upgrade-check", action="store_true",
                        help="run the dedicated CLI check with vendor metadata blocked")
    parser.add_argument("--upgrade-process-trace", type=Path,
                        help="collect independent process events for the two native upgrade recovery cases")
    parser.add_argument("--upgrade-consumer", type=Path,
                        help="separately unpacked crate consumer directory for the upgrade suite")
    parser.add_argument("--sdk-completion-consumer", type=Path,
                        help="separately unpacked crate consumer for the selected SDK workflow test")
    filters = parser.add_mutually_exclusive_group()
    filters.add_argument("--test-filter", help="run only tests matching this name in the selected suite")
    filters.add_argument("--exact-case", action="append", default=[],
                         help="run this exact Cargo test name; repeat to select multiple cases")
    parser.add_argument("--allow-private-discovery", action="store_true",
                        help="route only allowlisted discovery CONNECTs to a nonce-selected loopback fixture")
    parser.add_argument("--serve-controlled-upgrade-metadata", action="store_true",
                        help="serve the pinned upgrade feed over loopback TLS")
    parser.add_argument("--allow-upgrade-metadata", action="store_true",
                        help="allow genuine end-to-end TLS only to upgrades.verysync.cn:443")
    parser.add_argument("--serve-pinned-upgrade-archive", action="store_true",
                        help="serve only the verified local v2.33.2 archive for its exact official HTTP URL")
    parser.add_argument("--allow-wallpaper-source", action="store_true",
                        help="explicit wallpaper suite only: permit target Bing HTTPS through a child-only proxy bypass")
    args = parser.parse_args()
    if args.test_target == "managed_lifetime" and sys.platform not in {"darwin", "linux", "win32"}:
        raise RuntimeError("owned-host acceptance requires native macOS, Linux or Windows")
    if args.mechanism and {"macos": "darwin", "linux": "linux", "windows": "win32"}[args.mechanism] != sys.platform:
        raise RuntimeError("mechanism investigation requires its actual native platform")
    if (args.test_filter or args.exact_case) and not args.test_target:
        raise ValueError("a test filter requires an explicit Cargo test target")
    if args.allow_private_discovery and args.test_target != "network":
        raise ValueError("private discovery routing is restricted to the explicit network suite")
    if args.serve_controlled_upgrade_metadata and (
        args.allow_upgrade_metadata or args.blocked_upgrade_check or not args.serve_pinned_upgrade_archive
    ):
        raise ValueError("controlled metadata requires the pinned archive and excludes live or blocked checks")
    if args.blocked_upgrade_check and (
        args.test_target != "upgrade_engine"
        or args.test_filter != "stopped_cli_blocked_check"
        or args.allow_upgrade_metadata
        or args.serve_pinned_upgrade_archive
    ):
        raise ValueError("the blocked CLI check requires its dedicated selector and blocked metadata")
    if args.test_filter == "stopped_cli_blocked_check" and not args.blocked_upgrade_check:
        raise ValueError("use --blocked-upgrade-check to select the provider-blocked CLI case")
    trace_controls = (args.test_target == "transport_contract" and args.test_filter == "receipt_trace_"
                      and args.sdk_completion_consumer)
    trace_upgrade = (
        args.test_target == "upgrade_engine" and args.upgrade_consumer
        and args.test_filter in {"native_same_attempt_observes", *BUSINESS_UPGRADE_TRACES, REOPEN_UPGRADE_TRACE}
    )
    if args.upgrade_process_trace and (
        not (trace_controls or trace_upgrade) or os.environ.get("GITHUB_ACTIONS") != "true"
    ):
        raise ValueError("process tracing requires a named packaged recovery test on GitHub")
    if args.upgrade_consumer and args.test_target != "upgrade_engine":
        raise ValueError("the independent upgrade consumer requires the upgrade suite")
    if args.sdk_completion_consumer:
        if args.upgrade_consumer or not args.test_target:
            raise ValueError("select one segregated SDK consumer and a supported Cargo test suite")
        consumer = args.sdk_completion_consumer
        selected = consumer / "tests" / f"{args.test_target}.rs"
        if (not consumer.is_absolute() or not (consumer / "Cargo.toml").is_file()
                or not selected.is_file() or selected.is_symlink()):
            raise ValueError("the prepared SDK consumer does not contain the selected test suite")
    if (args.allow_upgrade_metadata or args.serve_pinned_upgrade_archive) and args.test_target != "upgrade_engine":
        raise ValueError("upgrade routing is restricted to the explicit upgrade suite")
    if args.allow_wallpaper_source and args.test_target != "wallpaper_engine":
        raise ValueError("wallpaper source access is restricted to its explicit native suite")
    if not args.cargo or not Path(args.cargo).is_absolute():
        raise ValueError("an explicit resolved Cargo executable is required")
    binary = os.environ.get("VERYSYNC_TEST_BINARY")
    if not binary or not Path(binary).is_absolute():
        raise ValueError("an explicit private engine executable is required")
    if len(os.environ.get("VERYSYNC_TEST_BINARY_SHA256", "")) != 64:
        raise ValueError("the fixed executable SHA-256 is required")
    if not args.evidence_dir.is_absolute():
        raise ValueError("an absolute private evidence directory is required")
    validate_unix_socket_tmpdir()
    args.evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    discovery_file = args.evidence_dir / "private-discovery-target.json" if args.allow_private_discovery else None
    discovery_token = secrets.token_hex(32) if args.allow_private_discovery else None
    upgrade_archive = None
    if args.serve_pinned_upgrade_archive:
        archive = Path(os.environ["VERYSYNC_TEST_ARCHIVE"]).resolve(strict=True)
        manifest = json.loads((Path(__file__).resolve().parents[2] / "releases" /
                               "verysync-v2.33.2.json").read_text(encoding="utf-8"))
        matches = [p for p in manifest["packages"] if p["filename"] == archive.name]
        if len(matches) != 1:
            raise ValueError("pinned upgrade archive has no exact fixed catalog identity")
        package = matches[0]
        digest = hashlib.sha256()
        with archive.open("rb") as source:
            while chunk := source.read(65536):
                digest.update(chunk)
        if archive.stat().st_size != package["bytes"] or digest.hexdigest() != package["sha256"]:
            raise ValueError("pinned upgrade archive differs before testing")
        upgrade_archive = archive, package
    with BlockedProxy(discovery_file, discovery_token, args.allow_upgrade_metadata,
                      upgrade_archive) as proxy, (
        controlled_metadata(proxy) if args.serve_controlled_upgrade_metadata else nullcontext()
    ):
        server = threading.Thread(target=proxy.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        server.start()
        env = os.environ.copy()
        env.pop(FIXTURE_ROOT, None)
        address = f"http://127.0.0.1:{proxy.server_address[1]}"
        proxy_names = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"]
        bypass_names = ["NO_PROXY"]
        if os.name != "nt":
            proxy_names += [name.lower() for name in proxy_names]
            bypass_names += ["no_proxy"]
        for name in proxy_names:
            env[name] = address
        for name in bypass_names:
            env[name] = "127.0.0.1,localhost,::1" + (",bing.com" if args.allow_wallpaper_source else "")
        env["CARGO_NET_OFFLINE"] = "true"
        env["VERYSYNC_TEST_WALLPAPER_SOURCE_ALLOWED"] = "1" if args.allow_wallpaper_source else "0"
        # Short-lived external-versioner fixture only; the library installs no helper.
        env["VERYSYNC_TEST_PYTHON"] = str(Path(sys.executable).resolve(strict=True))
        # Never accept a target supplied by an unrelated parent environment.
        env.pop("VERYSYNC_TEST_DISCOVERY_FORWARD_TARGET_FILE", None)
        env.pop("VERYSYNC_TEST_DISCOVERY_FORWARD_TOKEN", None)
        if discovery_file:
            env["VERYSYNC_TEST_DISCOVERY_FORWARD_TARGET_FILE"] = str(discovery_file)
            env["VERYSYNC_TEST_DISCOVERY_FORWARD_TOKEN"] = discovery_token
        if args.upgrade_process_trace:
            host = subprocess.check_output(
                ["rustc", f"+{args.toolchain}", "-vV"], text=True, timeout=30
            ).splitlines()
            host = next(row.split(": ", 1)[1] for row in host if row.startswith("host: "))
            runner = "CARGO_TARGET_" + host.replace("-", "_").upper() + "_RUNNER"
            witness = Path(__file__).with_name("trace-upgrade-recovery.py").resolve(strict=True)
            launcher = [str(Path(sys.executable).resolve(strict=True)), str(witness)]
            if any(any(character.isspace() for character in path) for path in launcher):
                raise ValueError("the private native tracing runner requires launcher paths without spaces")
            env[runner] = " ".join(launcher)
            env["VERYSYNC_S29_TRACE_DIR"] = str(args.upgrade_process_trace)
            if args.test_filter in BUSINESS_UPGRADE_TRACES:
                env["VERYSYNC_S30_TRACE"] = BUSINESS_UPGRADE_TRACES[args.test_filter]
            if args.test_filter == REOPEN_UPGRADE_TRACE:
                env["VERYSYNC_S31_TRACE_REOPEN"] = "upgrade"
            elif trace_controls:
                env["VERYSYNC_S31_TRACE_REOPEN"] = "control"
        opener = None
        for name in ("VERYSYNC_TEST_OPENER_CAPTURE_DIR", "VERYSYNC_TEST_OPENER_EXECUTABLE", "VERYSYNC_TEST_OPENER_SYSTEM_ROOT", "VERYSYNC_TEST_OPENER_OWNED_CHILD", "VERYSYNC_TEST_OPENER_RUNTIME_PROBE", "VERYSYNC_TEST_BROWSER_HOLD", "VERYSYNC_TEST_BROWSER_ACTOR", "VERYSYNC_TEST_BROWSER_ISOLATION"):
            env.pop(name, None)
        if args.test_target in {"engine_control", "browser_engine"}:
            opener = prepare_native_opener(args.cargo, args.toolchain, args.evidence_dir, env)
            (args.evidence_dir / "native-opener-fixture.json").write_text(json.dumps(opener), encoding="utf-8")
            if args.test_target == "browser_engine":
                env["BROWSER"] = env["VERYSYNC_TEST_OPENER_EXECUTABLE"]
                env["VERYSYNC_TEST_BROWSER_HOLD"] = "1"
        label = args.test_target
        if args.managed_repair_regressions:
            label = "managed-repair-regressions"
        elif args.mechanism:
            label = "mechanism-" + args.mechanism
        log_path = args.evidence_dir / (label.replace("_", "-") + ".log")
        try:
            if args.managed_repair_regressions:
                command = [args.cargo, f"+{args.toolchain}", "test", "--features", "engine-tests",
                           "--lib", "--offline", "--locked", "instance_regressions::deep_repair_",
                           "--", "--ignored", "--test-threads=1", "--nocapture"]
            elif args.test_target:
                features = "engine-tests,download" if args.test_target in {"download_engine", "cache_engine", "file_transfer_engine", "disk_full_engine", "resource_usage_engine", "maintenance_engine"} else "engine-tests"
                command = [args.cargo, f"+{args.toolchain}", "test", "--features", features,
                           "--test", args.test_target, "--offline", "--locked"]
                if args.release:
                    command += ["--release"]
                if args.test_filter:
                    command += [args.test_filter]
                command += ["--", "--test-threads=1", "--nocapture"]
                if args.exact_case:
                    command += ["--exact", *args.exact_case]
                if args.blocked_upgrade_check:
                    command += ["--ignored"]
                if args.test_target == "browser_engine":
                    command = isolate_browser_command(command, args.evidence_dir, env, args.sdk_completion_consumer)
            else:
                command = [sys.executable, str(Path(__file__).with_name(f"run-{args.mechanism}-lifetime-probes.py")),
                           "--toolchain", args.toolchain, "--evidence-dir", str(args.evidence_dir / "mechanism")]
            fixture = None
            if args.test_target in {"engine_control", "runtime_engine"} or args.mechanism:
                fixture = create_fixture_root(env, args.evidence_dir)
            with log_path.open("w", encoding="utf-8") as log:
                cwd = args.upgrade_consumer or args.sdk_completion_consumer or Path(__file__).resolve().parents[2]
                with subprocess.Popen(command, cwd=cwd,
                                      env=env, stdout=subprocess.PIPE,
                                      text=True, encoding="utf-8", errors="replace") as process:
                    for line in process.stdout:
                        log.write(line)
                        log.flush()
                        print(line, end="", flush=True)
                    returncode = process.wait()
                if fixture:
                    returncode = finish_fixtures(*fixture, env, returncode)
        finally:
            try:
                if opener is not None:
                    owned_opener = args.evidence_dir / "owned-native-opener"
                    captures = sum(1 for _ in (owned_opener / "captured").glob("*.argv"))
                    if args.test_target == "browser_engine":
                        actor_report = finish_browser_actors(owned_opener)
                        (args.evidence_dir / "browser-actor-exits.json").write_text(json.dumps(actor_report), encoding="utf-8")
                        print("Isolated browser actor exits: " + json.dumps(actor_report), flush=True)
                    if owned_opener.exists():
                        shutil.rmtree(owned_opener)
                    opener["captured_calls"] = captures
                    opener["owned_capture_and_executable_removed"] = not owned_opener.exists()
                    (args.evidence_dir / "native-opener-fixture.json").write_text(json.dumps(opener), encoding="utf-8")
                    print("Isolated native opener observations: " + json.dumps({key: opener[key] for key in ("fixture_only", "name", "sha256", "captured_calls", "owned_capture_and_executable_removed", "target_pe_machine", "socket_provider_pe_machine", "target_runtime_preflight") if key in opener}, sort_keys=True), flush=True)
            finally:
                proxy.stop_and_drain(server)
    with proxy.guard:
        observed = [{"method": method, "hostname": host, "count": count}
                    for (method, host), count in sorted(proxy.observed.items())]
        errors = proxy.errors
        upgrade_tunnels = [dict(record) for record in proxy.upgrade_tunnels]
        upgrade_tunnels_omitted = proxy.upgrade_tunnels_omitted
    report = {"scope": "test-only HTTP proxy observations; not an OS-wide no-egress proof",
              "loopback_only": not args.allow_upgrade_metadata, "listener_loopback_only": True,
              "forwarding_implemented": (args.allow_private_discovery or args.allow_upgrade_metadata
                                         or args.serve_controlled_upgrade_metadata),
              "controlled_upgrade_metadata_enabled": args.serve_controlled_upgrade_metadata,
              "controlled_upgrade_metadata_connections": proxy.controlled_upgrade_metadata_connections,
              "controlled_upgrade_metadata_served": proxy.controlled_upgrade_metadata_served,
              "external_forwarding_implemented": args.allow_upgrade_metadata,
              "official_upgrade_metadata_host": "upgrades.verysync.cn:443" if args.allow_upgrade_metadata else None,
              "official_upgrade_metadata_connections": proxy.upgrade_connections,
              "official_upgrade_metadata_tunnels": upgrade_tunnels,
              "official_upgrade_metadata_tunnels_omitted": upgrade_tunnels_omitted,
              "pinned_upgrade_archives_served": proxy.upgrade_archives_served,
              "private_discovery_forwarding_enabled": args.allow_private_discovery,
              "private_connections_forwarded": proxy.forwarded,
              "requests_blocked": observed, "handler_errors": errors,
              "wallpaper_source_proxy_bypass_suffix": "bing.com" if args.allow_wallpaper_source else None,
              "test_target": args.test_target,
              "test_filter": args.test_filter,
              "exact_cases": args.exact_case,
              "package_consumer": (args.sdk_completion_consumer is not None
                                   or args.upgrade_consumer is not None),
              "test_exit_code": returncode}
    if returncode == 0:
        try:
            verify_log(args, log_path)
        except (ValueError, OSError, KeyError):
            # Never copy native output, test names or filesystem paths into the report.
            report["log_verification_error"] = "Libtest output did not satisfy the selected test contract"
            returncode = 1
    (args.evidence_dir / "proxy-observations.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Isolated engine HTTP proxy observations: " + json.dumps(report, sort_keys=True))
    return returncode


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture-acl"]:
        raise SystemExit(windows_acl_worker())
    raise SystemExit(main())
