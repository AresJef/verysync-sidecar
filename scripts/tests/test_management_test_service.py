"""Exercise the actual management fixture's binding code without peer packages."""
import ast
import http.client
import http.server
import importlib.util
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import stat
import tempfile
import threading
import time
import unittest
from unittest import mock


def forwarding_code():
    source = Path(__file__).resolve().parents[1] / "management-test-service.py"
    parsed = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    classes = [node for node in parsed.body if isinstance(node, ast.ClassDef)
               and node.name in {"LoopbackHTTPSConnection", "Handler"}]
    namespace = {"http": http, "socket": socket, "ssl": ssl, "record": mock.Mock(), "HOP": set()}
    exec(compile(ast.Module(body=classes, type_ignores=[]), str(source), "exec"), namespace)
    return namespace


class ManagementBindingTests(unittest.TestCase):
    def test_native_tls_dials_ipv4_with_localhost_identity(self):
        connection = forwarding_code()["LoopbackHTTPSConnection"]("localhost", 12345, timeout=8)
        with mock.patch("socket.create_connection") as dial, mock.patch.object(connection._context, "wrap_socket") as wrap:
            connection.connect()
            dial.assert_called_once_with(("127.0.0.1", 12345), timeout=8)
            wrap.assert_called_once_with(dial.return_value.__enter__.return_value, server_hostname="localhost")

    def test_explicit_loopback_binding_does_not_resolve_hostnames(self):
        source = Path(__file__).resolve().parents[1] / "management-test-service.py"
        parsed = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
        server_class = next(
            node for node in parsed.body if isinstance(node, ast.ClassDef) and node.name == "Server"
        )
        namespace = {"http": http, "socketserver": socketserver}
        exec(compile(ast.Module(body=[server_class], type_ignores=[]), str(source), "exec"), namespace)
        with mock.patch("socket.getfqdn", side_effect=AssertionError("reverse DNS is prohibited")):
            with namespace["Server"](("127.0.0.1", 0), http.server.BaseHTTPRequestHandler) as server:
                self.assertEqual(server.server_address[0], "127.0.0.1")
                self.assertGreater(server.server_port, 0)
                self.assertNotEqual(server.server_port, 18886)
                self.assertEqual(server.server_name, "localhost")

    def test_startup_phase_replaces_private_bounded_state(self):
        source = Path(__file__).resolve().parents[1] / "management-test-service.py"
        parsed = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
        function = next(
            node for node in parsed.body if isinstance(node, ast.FunctionDef) and node.name == "startup_phase"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            namespace = {"root": root, "os": os, "json": json, "time": time,
                         "startup_started": time.monotonic()}
            exec(compile(ast.Module(body=[function], type_ignores=[]), str(source), "exec"), namespace)
            for phase in ["loading_crypto", "ready"]:
                namespace["startup_phase"](phase)
                path = root / "management-startup.json"
                state = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(set(state), {"phase", "elapsed_millis"})
                self.assertEqual(state["phase"], phase)
                self.assertGreaterEqual(state["elapsed_millis"], 0)
                self.assertLess(path.stat().st_size, 1024)
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertFalse((root / ".management-startup.tmp").exists())


spec = importlib.util.spec_from_file_location(
    "private_tls_fixture", Path(__file__).resolve().parents[1] / "private_tls_fixture.py"
)
tls = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tls)


class PrivateTlsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    # The bare interpreter exercises binding and validation without peer packages.
    # The private peer interpreter also issues certificates for real TLS handshakes.
    if importlib.util.find_spec("cryptography") is not None:
        def test_lost_reply_backend_checks_localhost_over_ipv4(self):
            tls.issue_ephemeral_ca_bundle(self.root, key_algorithm="p256", extra_leaves=[
                {"filename": "wrong.pem", "cn": "wrong.invalid", "leaf_dns": ("wrong.invalid",)},
            ])
            code = forwarding_code()
            code["backend_tls"] = ssl.create_default_context(cafile=self.root / "ca.pem")
            handler = mock.Mock(command="GET", headers={})
            handler.server.role = "origin"

            class Backend(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(204)
                    self.end_headers()

                def log_message(self, *args):
                    pass

            for leaf in ("server.pem", "wrong.pem"):
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(self.root / leaf, self.root / "server.key")
                with http.server.HTTPServer(("127.0.0.1", 0), Backend) as server:
                    server.socket = context.wrap_socket(server.socket, server_side=True)
                    server.timeout = 3
                    code["backend"] = server.server_port
                    thread = threading.Thread(target=server.handle_request)
                    thread.start()
                    try:
                        with mock.patch("socket.create_connection", wraps=socket.create_connection) as dial:
                            if leaf == "server.pem":
                                code["Handler"].forward(handler, "/")
                                handler.send_response.assert_called_once_with(204)
                            else:
                                with self.assertRaises(ssl.SSLCertVerificationError) as rejected:
                                    code["Handler"].forward(handler, "/")
                                self.assertIn("hostname mismatch", rejected.exception.verify_message.lower())
                                code["record"].assert_called_with(
                                    role="origin", operation="native_tls_rejected",
                                    verify_code=rejected.exception.verify_code)
                            dial.assert_called_once_with(("127.0.0.1", server.server_port), timeout=8)
                    finally:
                        thread.join(4)
                        self.assertFalse(thread.is_alive())

    def test_private_exclusive_write(self):
        path = self.root / "key"
        tls.write_private(path, b"original")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            tls.write_private(path, b"replacement")
        self.assertEqual(path.read_bytes(), b"original")

    def test_reject_file_and_directory_links(self):
        link = self.root / "link"
        directory = self.root / "alias"
        if os.name == "nt":
            # Unprivileged Windows runners may not create symlinks.
            with mock.patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaises(ValueError):
                    tls.write_private(link, b"data")
            return
        link.symlink_to(self.root / "absent")
        directory.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            tls.write_private(link, b"data")
        with self.assertRaises(ValueError):
            tls.write_private(directory / "key", b"data")
        self.assertFalse((self.root / "absent").exists())
        self.assertFalse((self.root / "key").exists())

    def test_invalid_common_names_fail_before_crypto(self):
        for cn in ("", 123, "a" * 65):
            extra = {"filename": "extra.pem", "cn": cn, "leaf_dns": ("localhost",)}
            for options in ({"ca_cn": cn}, {"leaf_cn": cn}, {"extra_leaves": [extra]}):
                with self.subTest(options=options):
                    with self.assertRaisesRegex(ValueError, "common name"):
                        tls.issue_ephemeral_ca_bundle(self.root, **options)
                    self.assertEqual(list(self.root.iterdir()), [])
            with self.subTest(self_signed=cn):
                with self.assertRaisesRegex(ValueError, "common name"):
                    tls.issue_self_signed_leaf(self.root / "cert", self.root / "key", cn=cn)
                self.assertEqual(list(self.root.iterdir()), [])

    def test_invalid_inputs_fail_before_crypto(self):
        for options in [
            {"key_algorithm": "unknown"}, {"leaf_dns": ()}, {"leaf_ips": ("bad",)},
            {"leaf_dns": ("bad name",)}, {"leaf_cert_name": "../leaf"},
            {"leaf_key_name": "folder\\key"}, {"ca_pem_name": ".."},
            {"leaf_key_name": "SERVER.pem"}, {"write_ca_der": True, "ca_der_name": "ca.pem"},
            {"extra_leaves": [{"filename": "extra", "cn": "extra"}]},
            {"extra_leaves": [{"filename": "extra", "cn": "extra", "leaf_ips": ("bad",)}]},
        ]:
            with self.subTest(options=options), self.assertRaises(ValueError):
                tls.issue_ephemeral_ca_bundle(self.root, **options)
        with self.assertRaises(ValueError):
            tls.issue_ephemeral_ca_bundle(self.root / "missing")
        cert = self.root / "cert"
        with self.assertRaises(ValueError):
            tls.issue_self_signed_leaf(cert, cert)
        with self.assertRaises(ValueError):
            tls.issue_self_signed_leaf(cert, self.root / "key", leaf_ips=())
        self.assertEqual(list(self.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
