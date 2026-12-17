#!/usr/bin/env python3
"""Provision one small, owned CI filesystem for a real native ENOSPC case.

This is an explicit GitHub-hosted test operation, never a build hook. No physical
disk is selected, and cleanup verifies the exact mount/image before detaching.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import secrets
import shutil
import subprocess
import sys
import time

SPEC = importlib.util.spec_from_file_location("prepare_engine", Path(__file__).with_name("verify-owned-processes.py"))
ENGINE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ENGINE)


def require_ci(parent, evidence):
    expected = {"linux": "Linux", "darwin": "macOS", "win32": "Windows"}.get(sys.platform)
    if not expected or os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_OS") != expected:
        raise ValueError("bounded filesystem provisioning requires the matching explicit GitHub CI host")
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    if not parent.is_absolute() or parent.resolve(strict=True) != runner:
        raise ValueError("parent must be the exact current RUNNER_TEMP directory")
    if not evidence.is_absolute() or evidence.parent.resolve(strict=True) != runner or evidence.exists():
        raise ValueError("evidence must be a fresh direct child of RUNNER_TEMP")


class OwnedVolume:
    def __init__(self, parent, evidence):
        require_ci(parent, evidence)
        evidence.mkdir(mode=0o700)
        self.nonce = secrets.token_hex(32)
        self.root = parent.resolve(strict=True) / ("vs-bounded-" + self.nonce)
        self.root.mkdir(mode=0o700)
        self.mount = self.root / "volume"
        self.mount.mkdir()
        self.evidence = evidence
        self.image = self.root / ("owned.vhd" if sys.platform == "win32" else "owned.dmg")
        self.source = "verysync-owned-" + self.nonce
        self.device = None
        self.cleanup_verified = False

    def command(self, argv, **options):
        with (self.evidence / "filesystem-commands.log").open("ab") as log:
            log.write((json.dumps(argv) + "\n").encode())
            try:
                result = subprocess.run(argv, capture_output=True, check=False, **options)
            except subprocess.TimeoutExpired as error:
                log.write((error.stdout or b"") + (error.stderr or b"") + b"\nTimed out\n")
                raise
            log.write(f"exit={result.returncode}\n".encode())
            log.write(result.stdout + result.stderr + b"\n")
        if result.returncode:
            print(json.dumps({"owned_filesystem_command": Path(argv[0]).name,
                              "exit_code": result.returncode,
                              "stderr": result.stderr.decode("utf-8", errors="replace")[-2000:]}), flush=True)
        result.check_returncode()
        return result.stdout

    def linux_mount(self):
        matches = []
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            left, right = line.split(" - ", 1)
            fields, filesystem = left.split(), right.split()
            path = fields[4]
            for old, new in [("\\040", " "), ("\\011", "\t"), ("\\134", "\\")]:
                path = path.replace(old, new)
            if Path(path) == self.mount:
                matches.append((filesystem[0], filesystem[1]))
        if not matches:
            return False
        if matches != [("tmpfs", self.source)]:
            raise RuntimeError("mount ownership differs; refuse cleanup")
        return True

    def mac_image(self):
        info = plistlib.loads(self.command(["/usr/bin/hdiutil", "info", "-plist"]))
        images = [x for x in info.get("images", []) if Path(x.get("image-path", "")) == self.image]
        if not images:
            return False
        if len(images) != 1:
            raise RuntimeError("ambiguous owned image identity")
        entities = images[0].get("system-entities", [])
        if not any(x.get("mount-point") == str(self.mount) for x in entities):
            # A partially attached image is still detachable by its exact image
            # relation. Never infer a disk number from host inventory ordering.
            if any(x.get("mount-point") for x in entities):
                raise RuntimeError("owned image mounted at an unexpected location")
        devices = [x["dev-entry"] for x in entities if x.get("dev-entry")]
        if not devices or any(not x.startswith("/dev/disk") for x in devices):
            raise RuntimeError("missing exact owned image device relation")
        self.device = devices[0]
        return True

    def attach_vhd(self, lines):
        # DiskPart has its own quoted-string grammar; reject control characters
        # instead of treating JSON encoding as command-language escaping.
        for path in (self.image, self.mount):
            if any(c in str(path) for c in '\r\n"'):
                raise ValueError("unsupported DiskPart path syntax")
        script = self.root / "attach.txt"
        script.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return self.command([str(Path(os.environ["SystemRoot"]) / "System32" / "diskpart.exe"), "/s", str(script)])

    def storage_command(self, operation):
        env = dict(os.environ, VERYSYNC_OWNED_VHD_QUERY=str(self.image))
        script = ("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; "
                  + operation)
        try:
            return self.command(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                                env=env, timeout=60)
        except subprocess.CalledProcessError as error:
            detail = error.stderr.decode("utf-8", errors="replace")[-2000:]
            raise RuntimeError(f"{operation.split()[0]} exited {error.returncode}: {detail}") from error
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"{operation.split()[0]} failed: {error}") from error

    def windows_image(self):
        output = self.storage_command(
            "Get-DiskImage -ImagePath $env:VERYSYNC_OWNED_VHD_QUERY | "
            "Select-Object ImagePath,Attached | ConvertTo-Json -Compress"
        )
        try:
            info = json.loads(output)
            path = info.get("ImagePath") if isinstance(info, dict) else None
            if not isinstance(path, str) or not path or not Path(path).is_absolute():
                raise ValueError("missing absolute ImagePath")
            if Path(path).resolve(strict=True) != self.image.resolve(strict=True):
                raise ValueError("image identity differs")
            if type(info.get("Attached")) is not bool:
                raise ValueError("Attached must be a boolean")
        except (ValueError, OSError) as error:
            raise RuntimeError(f"Cannot verify the owned VHD: {error}") from error
        return info["Attached"]

    def detach_windows_image(self):
        binary = os.environ.get("VERYSYNC_TEST_BINARY")
        if not binary or not Path(binary).is_absolute() or not Path(binary).is_file():
            raise RuntimeError("Cannot verify the private engine executable. Retaining the VHD.")
        try:
            processes = ENGINE.owned_processes(binary)
        except (ValueError, OSError, subprocess.SubprocessError, RuntimeError) as error:
            raise RuntimeError(f"Cannot verify private engine cleanup: {error}") from error
        if processes != []:
            raise RuntimeError(f"Private engine inventory is not empty: {processes}. Retaining the VHD.")

        attached = self.windows_image()
        first_failure = None
        for delay in (0, 1, 2, 4):
            if attached is not True:
                break
            if delay:
                time.sleep(delay)
            try:
                self.storage_command("Dismount-DiskImage -ImagePath $env:VERYSYNC_OWNED_VHD_QUERY")
            except RuntimeError as error:
                first_failure = first_failure or str(error)
                print(f"VHD dismount failed: {error}. Checking attachment independently.", flush=True)
            try:
                attached = self.windows_image()
            except RuntimeError as error:
                if first_failure:
                    raise RuntimeError(f"First dismount failure: {first_failure}. {error}") from error
                raise
            if attached is True and not first_failure:
                first_failure = "Dismount-DiskImage exited 0 but the VHD remained attached"
        if attached is not False:
            raise RuntimeError(f"VHD detachment is unconfirmed. First failure: {first_failure}")

    def attach(self):
        if sys.platform == "linux":
            self.command(["sudo", "-n", "mount", "-t", "tmpfs", "-o",
                          f"size=8m,mode=0700,nodev,nosuid,noexec,uid={os.getuid()},gid={os.getgid()}",
                          self.source, str(self.mount)])
            if not self.linux_mount():
                raise RuntimeError("owned tmpfs did not attach")
        elif sys.platform == "darwin":
            self.command(["/usr/bin/hdiutil", "create", "-size", "16m", "-fs", "HFS+",
                          "-layout", "NONE", "-nospotlight", "-volname", "VerySyncOwned",
                          "-type", "UDIF", str(self.image)])
            self.command(["/usr/bin/hdiutil", "attach", "-nobrowse", "-owners", "off", "-plist",
                          "-mountpoint", str(self.mount), str(self.image)])
            if not self.mac_image():
                raise RuntimeError("owned disk image did not attach")
        else:
            self.attach_vhd([
                f'create vdisk file="{self.image}" maximum=32 type=expandable',
                f'select vdisk file="{self.image}"', "attach vdisk",
                "create partition primary", "format fs=ntfs quick label=VerySyncOwned",
                f'assign mount="{self.mount}"',
            ])
            if not self.windows_image():
                raise RuntimeError("owned VHD did not attach")
        usage = shutil.disk_usage(self.mount)
        if not 4 * 1024**2 <= usage.total <= 40 * 1024**2 or usage.free < 2 * 1024**2:
            raise RuntimeError("actual capacity is not bounded; refuse payload creation")
        (self.mount / "owned-volume.txt").write_text(self.nonce, encoding="ascii")
        return {"capacity_bytes": usage.total, "free_bytes": usage.free,
                "mount": str(self.mount), "image": str(self.image) if self.image.exists() else None}

    def cleanup(self):
        if sys.platform == "linux":
            if self.linux_mount():
                self.command(["sudo", "-n", "umount", str(self.mount)])
            if self.linux_mount():
                raise RuntimeError("owned tmpfs is still mounted")
        elif sys.platform == "darwin":
            if self.mac_image():
                self.command(["/usr/bin/hdiutil", "detach", self.device])
            if self.mac_image():
                raise RuntimeError("owned disk image is still attached")
        elif self.image.exists():
            if self.image.is_symlink() or not self.image.is_file():
                raise RuntimeError("Cannot verify the owned VHD file. Retaining the fixture.")
            self.detach_windows_image()
        # No recursive deletion across a mount point. Failure leaves evidence
        # and the owned image for diagnosis instead of touching another volume.
        # A detached Windows volume may leave a dangling directory mount point:
        # exists() follows its missing target and is false, while lexists() still
        # observes our exact entry. rmdir removes only that entry after detach.
        if os.path.lexists(self.mount):
            self.mount.rmdir()
        children = list(self.root.iterdir())
        for child in children:
            if child not in {self.image, self.root / "attach.txt"} or child.is_symlink():
                raise RuntimeError("unexpected fixture child; refuse deletion: "+child.name)
        for child in children:
            for attempt in range(9):
                try:
                    child.unlink()
                    break
                except OSError as error:
                    if child != self.image or getattr(error, "winerror", None) != 32 or attempt == 8:
                        raise
                    time.sleep(0.25)
        self.root.rmdir()
        self.cleanup_verified = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--toolchain", required=True)
    args = parser.parse_args()
    volume = OwnedVolume(args.parent, args.evidence_dir)
    report = {"actual_native_suite_exit": None, "cleanup_verified": False}
    try:
        report["filesystem"] = volume.attach()
        env = os.environ.copy()
        env["VERYSYNC_TEST_PYTHON"] = sys.executable
        env["VERYSYNC_TEST_BOUNDED_FS"] = str(volume.mount)
        env["VERYSYNC_TEST_BOUNDED_FS_NONCE"] = volume.nonce
        command = [sys.executable, str(Path(__file__).with_name("run-isolated-engine-tests.py")),
                   "--cargo", str(Path(shutil.which("cargo")).absolute()),
                   "--toolchain", args.toolchain, "--test-target", "disk_full_engine",
                   "--evidence-dir", str(args.evidence_dir / "native")]
        result = subprocess.run(command, env=env, check=False)
        report["actual_native_suite_exit"] = result.returncode
        return result.returncode
    finally:
        try:
            volume.cleanup()
        finally:
            report["cleanup_verified"] = volume.cleanup_verified
            (args.evidence_dir / "bounded-filesystem-result.json").write_text(json.dumps(report, indent=2) + "\n")
            print(json.dumps(report))


if __name__ == "__main__":
    sys.exit(main())
