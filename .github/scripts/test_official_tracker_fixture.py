"""The explicit tracker fixture restricts destinations and owns its fault injection."""
from contextlib import contextmanager
import importlib.util
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("official_tracker", ROOT / ".github/scripts/run-official-tracker-test.py")
FIXTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURE)


class TrackerFixture(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.control = Path(self.directory.name) / "cut"
        self.proxy = FIXTURE.TrackerProxy(self.control, "a" * 64)
        self.addCleanup(self.proxy.server_close)

    def socket_pair(self):
        pair = socket.socketpair()
        for sock in pair:
            self.addCleanup(sock.close)
            sock.settimeout(2)
        return pair

    def established_tunnel(self):
        # Hold the real handler between registration and its first select.
        # Either peer can now finish before the relay unregisters the pair.
        registered = threading.Event()
        resume = threading.Event()

        class ParkedRequest(FIXTURE.TrackerRequest):
            @contextmanager
            def official_relay(self, upstream, deadline):
                with super().official_relay(upstream, deadline):
                    registered.set()
                    if not resume.wait(5):
                        raise TimeoutError("test did not release the relay")
                    yield

        client, request = self.socket_pair()
        upstream, provider = self.socket_pair()
        handler = threading.Thread(target=ParkedRequest, args=(request, None, self.proxy))

        def finish():
            resume.set()
            client.close()
            provider.close()
            handler.join(3)
            self.assertFalse(handler.is_alive())
            self.assertNotIn(request, self.proxy.active_tunnels)

        with patch.object(socket, "create_connection", return_value=upstream):
            handler.start()
            self.addCleanup(finish)
            client.sendall(b"CONNECT control.verysync.cn:443 HTTP/1.1\r\n\r\n")
            self.assertIn(b"200 Connection Established", client.recv(1024))
            self.assertTrue(registered.wait(2))
        self.assertIn(request, self.proxy.active_tunnels)
        return client, request, upstream, provider

    def test_only_the_three_exact_official_tls_targets_are_forwardable(self):
        for host in FIXTURE.HOSTS:
            self.assertEqual(self.proxy.upgrade_metadata_target("CONNECT", host + ":443"), (host, 443))
        for target in ["example.com:443", "control.verysync.cn:80", "control.verysync.cn:444",
                       "control.verysync.cn.evil.example:443", "user@control.verysync.cn:443",
                       "control.verysync.cn:443/path", "control.verysync.cn:443?key=private",
                       "control.verysync.cn:443#fragment", "127.0.0.1:18886", "[::1]:18886"]:
            self.assertIsNone(self.proxy.upgrade_metadata_target("CONNECT", target))
        self.assertIsNone(self.proxy.upgrade_metadata_target("GET", "control.verysync.cn:443"))

    def test_wrong_or_oversized_nonce_cannot_cut_an_owned_connection(self):
        peer, owned, upstream, provider = self.established_tunnel()
        self.control.write_text("b" * 64)
        self.assertFalse(self.proxy.activate_fault_if_requested())
        self.control.write_text("a" * 4097)
        self.assertFalse(self.proxy.activate_fault_if_requested())
        self.assertFalse(self.proxy.fault.is_set())
        self.assertFalse(self.proxy.ack.exists())
        upstream.sendall(b"y")
        self.assertEqual(provider.recv(1), b"y")
        owned.sendall(b"x")
        self.assertEqual(peer.recv(1), b"x")

    def test_runner_requires_explicit_opt_in_before_reading_program_or_creating_evidence(self):
        destination = Path(self.directory.name) / "not-created"
        result = subprocess.run([sys.executable, str(ROOT / ".github/scripts/run-official-tracker-test.py"),
                                 "--toolchain", "1.89.0", "--evidence-dir", str(destination)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--allow-official-tracker", result.stderr)
        self.assertFalse(destination.exists())

    def test_authorized_cut_closes_only_registered_sockets_and_blocks_reconnection(self):
        peer, _, _, provider = self.established_tunnel()
        unrelated, unrelated_peer = self.socket_pair()
        self.control.write_text("a" * 64)
        self.assertTrue(self.proxy.activate_fault_if_requested())
        self.assertEqual(provider.recv(1), b"")
        self.assertEqual(peer.recv(1), b"")
        unrelated.sendall(b"x")
        self.assertEqual(unrelated_peer.recv(1), b"x")
        self.assertIsNone(self.proxy.upgrade_metadata_target("CONNECT", "control.verysync.cn:443"))
        self.assertTrue(self.proxy.fault.is_set())
        self.assertEqual(self.proxy.ack.read_bytes(), b"a" * 64)
        self.assertEqual(self.proxy.active_tunnels_cut_count, 1)
        self.assertTrue(self.proxy.cut_ack_written)

    def assert_no_cut(self):
        self.control.write_bytes(b"a" * 64)
        self.assertTrue(self.proxy.activate_fault_if_requested())
        self.assertFalse(self.proxy.ack.exists())
        self.assertFalse(self.proxy.cut_ack_written)
        self.assertEqual(self.proxy.active_tunnels_cut_count, 0)

    def test_empty_set_cannot_acknowledge(self):
        self.assert_no_cut()

    def test_provider_eof_before_unregistration_cannot_acknowledge(self):
        _, request, upstream, provider = self.established_tunnel()
        provider.close()
        self.assertEqual(upstream.recv(1, socket.MSG_PEEK), b"")
        self.assertIn(request, self.proxy.active_tunnels)
        self.assert_no_cut()

    def test_client_eof_and_closed_upstream_cannot_acknowledge(self):
        client, request, _, _ = self.established_tunnel()
        client.close()
        self.assertEqual(request.recv(1, socket.MSG_PEEK), b"")
        _, _, upstream, _ = self.established_tunnel()
        upstream.close()
        self.assert_no_cut()

    def test_mixed_tunnels_count_only_live_pair_and_never_republish(self):
        _, _, upstream, provider = self.established_tunnel()
        provider.close()
        self.assertEqual(upstream.recv(1, socket.MSG_PEEK), b"")
        client, _, _, live_provider = self.established_tunnel()
        self.control.write_bytes(b"a" * 64)
        self.assertTrue(self.proxy.activate_fault_if_requested())
        self.assertEqual(self.proxy.active_tunnels_cut_count, 1)
        self.assertEqual(self.proxy.ack.read_bytes(), b"a" * 64)
        self.assertEqual(client.recv(1), b"")
        self.assertEqual(live_provider.recv(1), b"")
        self.proxy.ack.unlink()
        self.assertFalse(self.proxy.activate_fault_if_requested())
        self.assertFalse(self.proxy.ack.exists())
        self.assertEqual(self.proxy.active_tunnels_cut_count, 1)

    def test_failed_shutdown_cannot_acknowledge(self):
        self.established_tunnel()
        self.established_tunnel()
        with patch.object(socket.socket, "shutdown", side_effect=OSError) as shutdown:
            self.assert_no_cut()
            self.assertEqual(shutdown.call_count, 2)

    def test_second_shutdown_failure_cannot_acknowledge(self):
        self.established_tunnel()
        with patch.object(socket.socket, "shutdown", side_effect=[None, OSError]) as shutdown:
            self.assert_no_cut()
            self.assertEqual(shutdown.call_count, 2)

    def test_busy_relay_does_not_block_or_certify_a_cut(self):
        _, request, _, _ = self.established_tunnel()
        with self.proxy.relays[request].io_lock:
            self.assert_no_cut()

    def test_pending_bytes_are_not_consumed_by_liveness_checks(self):
        client, request, upstream, provider = self.established_tunnel()
        client.sendall(b"x")
        provider.sendall(b"y")
        with patch.object(socket.socket, "shutdown", side_effect=OSError):
            self.assert_no_cut()
        self.assertEqual(request.recv(1), b"x")
        self.assertEqual(upstream.recv(1), b"y")

    def test_expired_relay_cannot_acknowledge(self):
        self.proxy.relay_timeout_seconds = 0
        self.established_tunnel()
        self.assert_no_cut()

    def test_only_tracker_extends_relay_deadline(self):
        with FIXTURE.BASE.BlockedProxy() as base:
            self.assertEqual(base.relay_timeout_seconds, 30)
        self.assertEqual(self.proxy.relay_timeout_seconds, 60)

    def test_real_handler_tracks_only_established_relay_until_exit(self):
        self.exercise_relay(cut=True)

    def test_natural_exit_removes_relay_before_activation(self):
        self.exercise_relay(cut=False)

    def exercise_relay(self, cut):
        client, request = self.socket_pair()
        upstream, provider = self.socket_pair()
        with patch.object(socket, "create_connection", return_value=upstream):
            handler = threading.Thread(target=FIXTURE.TrackerRequest, args=(request, None, self.proxy))
            handler.start()
            try:
                self.assertFalse(self.proxy.active_tunnels)
                client.sendall(b"CONNECT control.verysync.cn:443 HTTP/1.1\r\n\r\n")
                self.assertIn(b"200 Connection Established", client.recv(1024))
                client.sendall(b"x")
                self.assertEqual(provider.recv(1), b"x")
                provider.sendall(b"y")
                self.assertEqual(client.recv(1), b"y")
                self.assertEqual(self.proxy.active_tunnels, {request})
                if not cut:
                    provider.close()
                    handler.join(3)
                    self.assertFalse(handler.is_alive())
                    self.assertFalse(self.proxy.active_tunnels)
                    self.assert_no_cut()
                    return
                self.control.write_bytes(b"a" * 64)
                self.assertTrue(self.proxy.activate_fault_if_requested())
                self.assertEqual(self.proxy.ack.read_bytes(), b"a" * 64)
                self.assertEqual(client.recv(1), b"")
                self.assertEqual(provider.recv(1), b"")
            finally:
                provider.close()
                handler.join(3)
            self.assertFalse(handler.is_alive())
            self.assertFalse(self.proxy.active_tunnels)


if __name__ == "__main__":
    unittest.main()
