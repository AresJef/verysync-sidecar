"""Safety contracts for the explicit CI download helper, with synthetic archives."""
import importlib.util
import ctypes
import json
import os
from pathlib import Path
import shutil
import stat
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace
import warnings
import zipfile
import hashlib

SOURCE = Path(__file__).resolve().parents[1] / "prepare-test-engine.py"
SPEC = importlib.util.spec_from_file_location("prepare_test_engine", SOURCE)
HELPER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPER)
ROOT = "verysync-macos-arm64-v2.33.2"


class ProcessInventoryContracts(unittest.TestCase):
    def test_passive_native_tcp_snapshot_contains_only_the_selected_pid(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            with patch.object(HELPER, "owned_processes", return_value=[os.getpid()]):
                observed = HELPER.owned_tcp_listeners()
            self.assertTrue(any(row["pid"] == os.getpid() and row["address"] == "127.0.0.1"
                                and row["port"] == port for row in observed["tcp_listeners"]))
            self.assertTrue(all(row["pid"] == os.getpid() for row in observed["tcp_listeners"]))

    def test_windows_query_failure_requires_proven_exit_and_live_failure_is_not_empty(self):
        # Synthetic native-call verdicts, distinct from the real OS inventory test.
        for wait in [0, 258, 0xffffffff]:
            kernel = SimpleNamespace(QueryFullProcessImageNameW=Mock(return_value=False),
                                     WaitForSingleObject=Mock(return_value=wait))
            with patch.object(ctypes, "get_last_error", return_value=5, create=True), \
                 patch.object(ctypes, "WinError", side_effect=lambda code: OSError(code, "synthetic query failure"), create=True):
                if wait == 0:
                    self.assertIsNone(HELPER.windows_retained_process_image(kernel, 123))
                else:
                    with self.assertRaises(OSError) as raised:
                        HELPER.windows_retained_process_image(kernel, 123)
                    self.assertEqual(raised.exception.errno, 5)
                    self.assertEqual(raised.exception.native_operation, "query_full_process_image")
                    self.assertEqual(raised.exception.native_wait, wait)
            kernel.WaitForSingleObject.assert_called_once_with(123, 0)

    def test_windows_transition_wait_only_excludes_a_signaled_exact_handle(self):
        for terminal in [0, 258, 0xffffffff]:
            kernel = SimpleNamespace(QueryFullProcessImageNameW=Mock(return_value=False),
                                     WaitForSingleObject=Mock(side_effect=[258, terminal]))
            with patch.object(ctypes, "get_last_error", return_value=5, create=True), \
                 patch.object(ctypes, "WinError", side_effect=lambda code: OSError(code, "synthetic query failure"), create=True):
                if terminal == 0:
                    self.assertIsNone(HELPER.windows_retained_process_image(kernel, 123, 250))
                else:
                    with self.assertRaises(OSError) as raised:
                        HELPER.windows_retained_process_image(kernel, 123, 250)
                    self.assertEqual(raised.exception.native_wait, terminal)
                    self.assertEqual(raised.exception.native_transition_wait_ms, 250)
            self.assertEqual([tuple(c.args) for c in kernel.WaitForSingleObject.call_args_list],
                             [(123, 0), (123, 250)])

    def test_windows_successful_image_read_does_not_require_or_infer_exit(self):
        image_path = r"C:\private owned\program.exe"
        def query(handle, flags, image, size):
            image.value = image_path
            return True
        kernel = SimpleNamespace(QueryFullProcessImageNameW=Mock(side_effect=query),
                                 WaitForSingleObject=Mock())
        self.assertEqual(HELPER.windows_retained_process_image(kernel, 123), image_path)
        kernel.WaitForSingleObject.assert_not_called()

    def test_live_private_process_is_found_through_an_absolute_path_alias(self):
        with tempfile.TemporaryDirectory(prefix="vs-process-test-") as root:
            parent = Path(root)
            unused = parent / "unused"
            unused.mkdir()
            if os.name == "nt":
                source = Path(os.environ["SystemRoot"]) / "System32" / "ping.exe"
                binary = parent / "private-liveness.exe"
                arguments = ["-n", "60", "127.0.0.1"]
                flags = subprocess.CREATE_NO_WINDOW
                shutil.copyfile(source, binary)
            elif sys.platform == "darwin":
                # Copied system executables can violate macOS launch constraints.
                binary = parent / "private-liveness"
                subprocess.run(
                    ["/usr/bin/cc", "-x", "c", "-", "-o", str(binary)],
                    input=b"#include <unistd.h>\nint main(void){pause();return 0;}\n",
                    timeout=15, check=True,
                )
                arguments = []
                flags = 0
            else:
                source = Path("/bin/sleep")
                binary = parent / "private-liveness"
                arguments = ["60"]
                flags = 0
                shutil.copyfile(source, binary)
            binary.chmod(0o700)
            other = unused / binary.name
            shutil.copyfile(binary, other)
            alias = unused / ".." / binary.name
            process = subprocess.Popen(
                [str(binary.resolve()), *arguments], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=flags,
            )
            try:
                deadline = time.monotonic() + 5
                while process.pid not in HELPER.owned_processes(str(alias)):
                    if process.poll() is not None or time.monotonic() >= deadline:
                        self.fail("the retained exact private live process was not observed")
                    time.sleep(0.01)
                self.assertIn(process.pid, HELPER.owned_processes(str(binary.resolve())))
                if sys.platform == "darwin":
                    # Independently confirm the kernel image behind the argv match.
                    image = ctypes.create_string_buffer(4096)
                    proc_pidpath = ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
                    proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
                    self.assertGreater(proc_pidpath(process.pid, image, len(image)), 0)
                    self.assertEqual(Path(os.fsdecode(image.value)), binary.resolve())
                self.assertEqual(HELPER.owned_processes(str(other)), [])
                with patch.dict(os.environ, {"VERYSYNC_TEST_BINARY": str(alias)}):
                    with self.assertRaises(RuntimeError):
                        HELPER.check_cleanup()
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            self.assertEqual(HELPER.owned_processes(str(alias)), [])


class ExtractionContracts(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="vs-archive-test-")
        self.parent = Path(self.temp.name)
        self.archive = self.parent / "synthetic.zip"
        self.destination = self.parent / "output"
        self.destination.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def extract(self):
        return HELPER.extract_executable(
            self.archive, self.destination, ROOT, "verysync", "zip"
        )

    def test_service_sample_with_same_basename_is_not_selected(self):
        with zipfile.ZipFile(self.archive, "w") as archive:
            archive.writestr(ROOT + "/etc/linux-init.d/verysync", b"service sample")
            archive.writestr(ROOT + "/verysync", b"synthetic binary payload")
        path = self.extract()
        self.assertEqual(path.read_bytes(), b"synthetic binary payload")

    def test_traversal_is_rejected_before_writing_output(self):
        with zipfile.ZipFile(self.archive, "w") as archive:
            archive.writestr(ROOT + "/verysync", b"synthetic payload")
            archive.writestr("../outside", b"must not be extracted")
        with self.assertRaises(ValueError):
            self.extract()
        self.assertFalse((self.parent / "outside").exists())
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_symlink_cannot_be_the_selected_executable(self):
        info = zipfile.ZipInfo(ROOT + "/verysync")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(self.archive, "w") as archive:
            archive.writestr(info, "unrelated-target")
        with self.assertRaises(ValueError):
            self.extract()

    def test_duplicate_selected_entries_are_rejected(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.archive, "w") as archive:
                archive.writestr(ROOT + "/verysync", b"first")
                archive.writestr(ROOT + "/verysync", b"second")
        with self.assertRaises(ValueError):
            self.extract()

    def test_existing_destination_file_is_not_overwritten(self):
        existing = self.destination / "verysync"
        existing.write_bytes(b"keep existing bytes")
        with zipfile.ZipFile(self.archive, "w") as archive:
            archive.writestr(ROOT + "/verysync", b"new bytes")
        with self.assertRaises(FileExistsError):
            self.extract()
        self.assertEqual(existing.read_bytes(), b"keep existing bytes")


class CatalogSelectionContracts(unittest.TestCase):
    def test_prepare_uses_the_exact_fixed_legacy_archive_root(self):
        for arch in ("386", "amd64"):
            with self.subTest(architecture=arch), tempfile.TemporaryDirectory() as tmp:
                parent = Path(tmp)
                archive_root = f"verysync-windows-{arch}-v2.33.2.legacy"
                archive = parent / (archive_root + ".zip")
                payload = b"synthetic Windows test executable"
                with zipfile.ZipFile(archive, "w") as output:
                    output.writestr(f"{archive_root}/verysync.exe", payload)
                    output.writestr(f"verysync-windows-{arch}-v2.33.2/verysync.exe", b"wrong member")
                record = {
                    "id": f"windows-{arch}-legacy", "os": "windows", "upstream_arch": arch,
                    "archive_format": "zip", "executable_name": "verysync.exe",
                    "in_scope": True, "filename": archive.name,
                    "url": f"https://dl-cn.verysync.com/releases/legacy/v2.33.2/{archive.name}",
                    "bytes": archive.stat().st_size, "sha256": HELPER.sha256(archive),
                }
                manifest = json.dumps({"version": "v2.33.2", "packages": [record]})
                args = SimpleNamespace(package=record["id"], parent=parent, archive=archive,
                                       github_env=None, upgrade_source=False)
                with patch.object(Path, "read_text", return_value=manifest), patch("builtins.print"):
                    HELPER.prepare(args)
                matches = list(parent.glob("verysync-test-engine-*/verysync.exe"))
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0].read_bytes(), payload)

    def test_non_alpha_in_scope_package_uses_only_its_fixed_download_and_cleans_failure(self):
        class StopBeforeDownload(Exception):
            pass
        for package in ["linux-386-standard", "windows-386-standard"]:
            with self.subTest(package=package), tempfile.TemporaryDirectory() as parent:
                args = SimpleNamespace(package=package, parent=parent, archive=None,
                                       github_env=None, upgrade_source=False)
                with patch.object(HELPER, "download", side_effect=StopBeforeDownload) as fetch:
                    with self.assertRaises(StopBeforeDownload):
                        HELPER.prepare(args)
                selected, destination = fetch.call_args.args
                self.assertEqual(selected["id"], package)
                self.assertTrue(selected["in_scope"])
                self.assertFalse(selected["alpha_target"])
                self.assertIn("/v2.33.2/", selected["url"])
                self.assertEqual(destination.name, selected["filename"])
                self.assertEqual(list(Path(parent).iterdir()), [])

    def test_out_of_scope_unknown_and_unavailable_older_targets_never_download(self):
        for package, older in [("freebsd-amd64-standard", False),
                               ("unknown-synthetic-target", False),
                               ("linux-386-standard", True)]:
            with self.subTest(package=package, older=older), tempfile.TemporaryDirectory() as parent:
                args = SimpleNamespace(package=package, parent=parent, archive=None,
                                       github_env=None, upgrade_source=older)
                with patch.object(HELPER, "download") as fetch:
                    with self.assertRaises(ValueError):
                        HELPER.prepare(args)
                fetch.assert_not_called()
                self.assertEqual(list(Path(parent).iterdir()), [])


class EmulatedOwnershipContracts(unittest.TestCase):
    def setUp(self):
        # Procfs device numbers are synthetic on every host, including Windows.
        for name, value in [("major", 42), ("minor", 17)]:
            patcher = patch.object(HELPER.os, name, return_value=value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.temp = tempfile.TemporaryDirectory(prefix="vs-emulator-observer-")
        self.root = Path(self.temp.name)
        self.core = self.root / "private core"
        self.core.write_bytes(b"synthetic mapped core")
        self.core = self.core.resolve()
        self.proc = self.root / "proc"
        self.pid = self.proc / "123"
        self.pid.mkdir(parents=True)
        (self.pid / "stat").write_text("123 (qemu-arm) " + " ".join(["S"] + ["0"] * 18 + ["42"]))
        (self.pid / "cmdline").write_bytes(b"/private/qemu-arm\0" + os.fsencode(self.core) + b"\0serve\0")
        info = self.core.stat()
        self.mapping = f"1000-2000 r-xp 00000000 {os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x} {info.st_ino} private core\n"
        (self.pid / "maps").write_text(self.mapping)
        (self.pid / "exe").write_bytes(b"synthetic pinned emulator")
        self.digest = hashlib.sha256((self.pid / "exe").read_bytes()).hexdigest()

    def tearDown(self):
        self.temp.cleanup()

    def observed(self):
        return HELPER.linux_emulated_processes(self.core, self.digest, self.proc)

    def test_emulator_identity_mapped_core_and_exact_argument_are_all_required(self):
        self.assertEqual(self.observed(), [123])
        (self.pid / "exe").write_bytes(b"unrelated emulator image")
        self.assertEqual(self.observed(), [])
        (self.pid / "exe").write_bytes(b"synthetic pinned emulator")
        (self.pid / "maps").write_text("")
        self.assertEqual(self.observed(), [])
        (self.pid / "maps").write_text(self.mapping)
        (self.pid / "cmdline").write_bytes(b"/private/qemu-arm\0" + os.fsencode(self.core) + b"-other\0")
        self.assertEqual(self.observed(), [])

    def test_changed_process_birth_is_not_reported_as_a_stable_owner(self):
        with patch.object(HELPER, "linux_process_stamp", side_effect=[42, 43]):
            self.assertEqual(self.observed(), [])

    def test_original_core_image_identity_is_retained_when_binfmt_preserves_it(self):
        (self.pid / "exe").unlink()
        (self.pid / "exe").hardlink_to(self.core)
        self.assertEqual(self.observed(), [123])


if __name__ == "__main__":
    unittest.main()
