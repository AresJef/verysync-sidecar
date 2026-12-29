"""Provisioning guards preserve host filesystems and actual failure outcomes."""
import importlib.util
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch

SPEC = importlib.util.spec_from_file_location(
    "bounded_disk", Path(__file__).resolve().parent / "run-bounded-disk-full-tests.py")
DRIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DRIVER)


class BoundedDiskContracts(unittest.TestCase):
    def test_driver_passes_absolute_interpreter_and_owned_mount(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            args = ["driver", "--parent", folder, "--evidence-dir", folder, "--toolchain", "1.89.0"]
            with patch.object(sys, "argv", args), patch.object(DRIVER, "OwnedVolume") as owned, \
                    patch.object(DRIVER.subprocess, "run") as run, patch.object(DRIVER.shutil, "which", return_value="cargo"):
                volume = owned.return_value
                volume.mount = root / "bounded"
                volume.nonce = "a" * 64
                volume.binding = None
                volume.attach.return_value = {}
                volume.cleanup_verified = True
                run.return_value.returncode = 0
                self.assertEqual(DRIVER.main(), 0)
                env = run.call_args.kwargs["env"]
                self.assertTrue(Path(env["VERYSYNC_TEST_PYTHON"]).is_absolute())
                self.assertEqual(env["VERYSYNC_TEST_PYTHON"], sys.executable)
                self.assertEqual(env["VERYSYNC_TEST_BOUNDED_FS"], str(volume.mount))
                self.assertEqual(env["VERYSYNC_TEST_BOUNDED_FS_NONCE"], volume.nonce)

    def test_live_capacity_query(self):
        import re
        source = (Path(__file__).resolve().parents[2] / "tests/disk_full_engine.rs").read_text()
        sample = re.search(r'const SAMPLE\s*:\s*&str\s*=\s*"([^"]+)"', source).group(1)
        with tempfile.TemporaryDirectory(prefix="disk usage ") as folder:
            result = subprocess.run([sys.executable, "-I", "-S", "-c", sample, folder],
                                    check=True, stdout=subprocess.PIPE)
            self.assertLessEqual(len(result.stdout), 256)
            total, free = json.loads(result.stdout)
            self.assertEqual(total, DRIVER.shutil.disk_usage(folder).total)
            self.assertIs(type(free), int)
            self.assertTrue(0 <= free <= total)


    def test_local_invocation_cannot_provision_a_filesystem(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with patch.dict(os.environ, {}, clear=True), patch.object(DRIVER.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    DRIVER.OwnedVolume(root, root / "evidence")
                run.assert_not_called()
                self.assertEqual(list(root.iterdir()), [])

    def test_wrong_parent_and_reused_evidence_are_rejected_before_commands(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            reused = root / "evidence"
            reused.mkdir()
            env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux", "RUNNER_TEMP": str(root)}
            with patch.dict(os.environ, env), patch.object(sys, "platform", "linux"), patch.object(DRIVER.subprocess, "run") as run:
                for parent, evidence in [(root, reused), (root.parent, root / "fresh")]:
                    with self.assertRaises(ValueError):
                        DRIVER.OwnedVolume(parent, evidence)
                run.assert_not_called()

    def test_large_host_capacity_is_rejected_before_payload_marker(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux", "RUNNER_TEMP": str(root)}
            with patch.dict(os.environ, env), patch.object(sys, "platform", "linux"):
                volume = DRIVER.OwnedVolume(root, root / "evidence")
                usage = type("Usage", (), {"total": 1024**4, "free": 1024**3})()
                with patch.object(volume, "command"), patch.object(volume, "linux_mount", return_value=True), patch.object(DRIVER.shutil, "disk_usage", return_value=usage):
                    with self.assertRaisesRegex(RuntimeError, "capacity"):
                        volume.attach()
                self.assertEqual(list(volume.mount.iterdir()), [])

    def test_foreign_mount_is_never_unmounted_or_deleted(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux", "RUNNER_TEMP": str(root)}
            with patch.dict(os.environ, env), patch.object(sys, "platform", "linux"):
                volume = DRIVER.OwnedVolume(root, root / "evidence")
                mountinfo = f"42 1 0:1 / {volume.mount} rw - tmpfs another-owner rw\n"
                with patch.object(Path, "read_text", return_value=mountinfo), patch.object(volume, "command") as command:
                    with self.assertRaisesRegex(RuntimeError, "ownership"):
                        volume.cleanup()
                    command.assert_not_called()
                self.assertTrue(volume.mount.exists())
                self.assertFalse(volume.cleanup_verified)


class WindowsVolumeContracts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name).resolve()
        binary = root / "fixture.exe"
        binary.touch()
        env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Windows", "RUNNER_TEMP": str(root),
               "VERYSYNC_TEST_BINARY": str(binary)}
        self.enterContext(patch.dict(os.environ, env))
        self.enterContext(patch.object(sys, "platform", "win32"))
        self.inventory = self.enterContext(patch.object(DRIVER.ENGINE, "owned_processes", return_value=[]))
        self.run = self.enterContext(patch.object(subprocess, "run"))
        self.sleep = self.enterContext(patch.object(DRIVER.time, "sleep"))
        self.volume = DRIVER.OwnedVolume(root, root / "evidence")
        self.volume.letter = "Z"
        self.volume.binding = {"disk": 7, "partition": 1, "letter": "Z",
                               "volume": "\\\\?\\Volume{12345678-1234-1234-1234-123456789abc}\\"}
        self.volume.image.touch()
        self.volume.image_identity = self.volume.image.stat()
        (self.volume.root / "attach.txt").touch()

    def result(self, data, code=0):
        return subprocess.CompletedProcess([], code, json.dumps(data).encode(), b"first error" if code else b"")

    def query(self, attached):
        return self.result({"ImagePath": str(self.volume.image), "Attached": attached})

    def assert_retained(self):
        self.assertTrue(self.volume.root.is_dir())
        self.assertTrue(self.volume.image.exists())
        self.assertFalse(self.volume.cleanup_verified)

    def test_inventory_precedes_storage_operations(self):
        for inventory in ([1234], None, OSError("unavailable")):
            self.inventory.side_effect = [inventory]
            with self.assertRaises(RuntimeError):
                self.volume.cleanup()
            self.assert_retained()
        for path in ("", "relative.exe", str(self.volume.root / "missing.exe")):
            with patch.dict(os.environ, {"VERYSYNC_TEST_BINARY": path}), self.assertRaises(RuntimeError):
                self.volume.cleanup()
        self.run.assert_not_called()

    def test_query_requires_known_identity_and_boolean(self):
        for attached in (True, False):
            self.run.return_value = self.query(attached)
            self.assertIs(self.volume.windows_image(), attached)
        for invalid in (self.query(None), self.query("false"), self.query(0), self.result([]),
                        self.result({"ImagePath": str(self.volume.image)}),
                        self.result({"ImagePath": "", "Attached": False}),
                        self.result({"ImagePath": sys.executable, "Attached": False}),
                        self.result(None, 1), subprocess.TimeoutExpired("powershell.exe", 60)):
            self.run.side_effect = [invalid]
            with self.assertRaises(RuntimeError):
                self.volume.cleanup()
            self.assert_retained()

    def snapshot(self, assigned=True):
        guid = self.volume.binding["volume"]
        data = dict(ImagePath=str(self.volume.image), Device=r"\\.\PhysicalDrive7",
                    Disk=7, PartitionDisk=7, Partition=1, Volume=guid,
                    Letter="Z" if assigned else "", Filesystem="NTFS", Access=[guid])
        if assigned:
            data.update(ReverseDisk=7, ReversePartition=1, ReverseVolume=guid)
            data["Access"].append("Z:\\")
        return data

    def test_letter_inventory_rejects_unknown_or_exhausted_drives(self):
        with patch.object(self.volume, "storage_command") as query:
            query.return_value = json.dumps(["C:\\", "z:\\"])
            self.assertEqual(self.volume.free_letter(), "Y")
            for data in (None, [], ["Z"], ["C:\\", None], [c + ":\\" for c in "DEFGHIJKLMNOPQRSTUVWXYZ"]):
                query.return_value = json.dumps(data)
                with self.assertRaises(RuntimeError):
                    self.volume.free_letter()

    def test_attach_assigns_only_a_free_letter_and_checks_directory_binding(self):
        from types import SimpleNamespace
        normal = SimpleNamespace(st_mode=DRIVER.stat.S_IFDIR, st_file_attributes=0)
        with patch.object(self.volume, "free_letter", return_value="Z"), \
                patch.object(self.volume, "attach_vhd") as diskpart, \
                patch.object(self.volume, "windows_image", return_value=True), \
                patch.object(self.volume, "storage_command") as query, \
                patch.object(Path, "lstat", return_value=normal):
            query.side_effect = [json.dumps(self.snapshot()), b"", json.dumps(self.snapshot())]
            self.volume.attach_windows()
            self.assertEqual(diskpart.call_args.args[0][-1], "assign letter=Z")
            self.assertEqual(self.volume.mount, Path("Z:\\") / self.volume.source)
            self.assertEqual(self.volume.binding["partition"], 1)
            self.assertEqual(query.call_count, 3)

    def test_bidirectional_binding_refuses_ambiguous_or_changed_mount(self):
        with patch.object(self.volume, "storage_command") as query:
            query.return_value = json.dumps(self.snapshot())
            self.assertEqual(self.volume.windows_binding(), self.volume.binding)
            for key, value in (("ImagePath", sys.executable), ("Disk", False), ("Device", "unknown"),
                               ("PartitionDisk", 8), ("Partition", 0), ("Volume", ""), ("Letter", "Y"),
                               ("ReverseVolume", "foreign"), ("ReversePartition", 2), ("ReverseDisk", 9),
                               ("Access", self.snapshot()["Access"] + ["D:\\alias"]), ("Filesystem", "FAT")):
                with self.subTest(key=key):
                    query.reset_mock()
                    query.return_value = json.dumps({**self.snapshot(), key: value})
                    with self.assertRaises(RuntimeError):
                        self.volume.release_letter()
                    self.assertEqual(query.call_count, 1)
                    self.assert_retained()
            self.volume.binding = None
            query.reset_mock()
            with self.assertRaises(RuntimeError):
                self.volume.release_letter()
            query.assert_not_called()

    def test_reparse_and_foreign_directory_are_rejected(self):
        from types import SimpleNamespace
        normal = SimpleNamespace(st_mode=DRIVER.stat.S_IFDIR, st_file_attributes=0)
        alias = SimpleNamespace(st_mode=DRIVER.stat.S_IFDIR, st_file_attributes=DRIVER.stat.FILE_ATTRIBUTE_REPARSE_POINT)
        self.volume.mount = Path("Z:\\") / self.volume.source
        with patch.object(Path, "lstat") as lookup:
            lookup.side_effect = [normal, normal]
            self.volume.check_windows_directory()
            for pair in ([alias], [normal, alias]):
                lookup.side_effect = pair
                with self.assertRaises(RuntimeError):
                    self.volume.check_windows_directory()
            self.volume.mount = self.volume.root
            with self.assertRaises(RuntimeError):
                self.volume.check_windows_directory()

    def test_removal_requires_matching_marker_and_exact_partition(self):
        from types import SimpleNamespace
        marker = SimpleNamespace(st_file_attributes=0)
        self.volume.mount = self.volume.root
        original = Path.lstat
        with patch.object(self.volume, "check_windows_directory"), \
                patch.object(self.volume, "storage_command") as query, \
                patch.object(Path, "lstat", lambda path: original(path) if path == self.volume.image else marker), \
                patch.object(Path, "read_bytes") as read:
            query.return_value = json.dumps(self.snapshot())
            read.return_value = b"wrong"
            with self.assertRaises(RuntimeError):
                self.volume.release_letter()
            self.assertEqual(query.call_count, 1)
            read.return_value = self.volume.nonce.encode()
            self.volume.release_letter()
            self.assertIn("Remove-PartitionAccessPath", query.call_args.args[0])
            self.assertEqual(query.call_count, 3)

    def test_letter_and_attachment_readback_required(self):
        with patch.object(self.volume, "storage_command") as query:
            query.side_effect = [json.dumps(["C:\\"]), json.dumps(self.snapshot(False))]
            self.volume.verify_released()
            for responses in ([["Z:\\"]], [["C:\\"], self.snapshot()], [["C:\\"], {}]):
                query.side_effect = [json.dumps(value) for value in responses]
                with self.assertRaises(RuntimeError):
                    self.volume.verify_released()
        with patch.object(self.volume, "release_letter"), patch.object(self.volume, "verify_released"), \
                patch.object(self.volume, "used_letters", return_value={"Z"}):
            self.run.side_effect = [self.query(True), self.result(None), self.query(False)]
            with self.assertRaises(RuntimeError):
                self.volume.cleanup()
            self.assert_retained()

    def test_unknown_binding_stops_before_dismount(self):
        self.run.side_effect = [self.query(True), self.result({})]
        with self.assertRaises(RuntimeError):
            self.volume.cleanup()
        self.assertEqual(self.run.call_count, 2)
        self.assert_retained()

    def isolate_dismount(self):
        self.enterContext(patch.object(self.volume, "release_letter"))
        self.enterContext(patch.object(self.volume, "verify_released"))
        self.enterContext(patch.object(self.volume, "used_letters", return_value={"C"}))

    def test_retry_only_while_attached(self):
        self.isolate_dismount()
        self.run.side_effect = [self.query(True)] + [self.result(None, 1), self.query(True)] * 3 + [
            self.result(None), self.query(False)]
        self.volume.cleanup()
        self.assertTrue(self.volume.cleanup_verified)
        self.assertFalse(self.volume.root.exists())
        self.assertEqual(self.sleep.call_args_list, [call(1), call(2), call(4)])
        self.assertEqual(self.run.call_count, 9)
        for index, invocation in enumerate(self.run.call_args_list):
            script = invocation.args[0][-1]
            self.assertIn("Dismount-DiskImage" if index % 2 else "Get-DiskImage", script)
            self.assertNotIn(str(self.volume.image), script)
            self.assertIn("$env:VERYSYNC_OWNED_VHD_QUERY", script)
            self.assertEqual(invocation.kwargs["env"]["VERYSYNC_OWNED_VHD_QUERY"], str(self.volume.image))
            self.assertEqual(invocation.kwargs["timeout"], 60)

    def test_unconfirmed_detach_preserves_first_failure(self):
        self.isolate_dismount()
        for code, diagnostic in ((0, "remained attached"), (1, "first error")):
            self.run.reset_mock()
            self.run.side_effect = [self.query(True), self.result(None, code), self.query(True)] + [
                self.result(None), self.query(True)] * 3
            with self.assertRaisesRegex(RuntimeError, diagnostic):
                self.volume.cleanup()
            self.assertEqual(self.run.call_count, 9)
            self.assert_retained()

    def test_failed_command_with_confirmed_detach_is_logged_without_retry(self):
        self.isolate_dismount()
        self.run.side_effect = [self.query(True), self.result(None, 1), self.query(False)]
        self.volume.cleanup()
        self.assertTrue(self.volume.cleanup_verified)
        self.sleep.assert_not_called()
        self.assertIn(b"first error", (self.volume.evidence / "filesystem-commands.log").read_bytes())

    def test_unknown_postcondition_stops_before_retry_or_deletion(self):
        self.isolate_dismount()
        self.run.side_effect = [self.query(True), self.result(None, 1), self.query(None)]
        with self.assertRaisesRegex(RuntimeError, "first error"):
            self.volume.cleanup()
        self.sleep.assert_not_called()
        self.assert_retained()


if __name__ == "__main__":
    unittest.main()
