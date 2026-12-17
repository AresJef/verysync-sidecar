"""Real TLS handshakes for the isolated management peer."""
import http.server
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_management_test_service import forwarding_code, tls
sys.path.pop(0)


class ManagementTlsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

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
