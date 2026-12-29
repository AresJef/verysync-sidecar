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
import re
import secrets
import stat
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
        self.letter = None
        self.binding = None
        self.image_identity = None
        if sys.platform != "win32":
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
        env.update(VERYSYNC_OWNED_LETTER=self.letter or "", VERYSYNC_OWNED_DIRECTORY=str(self.mount),
                   VERYSYNC_OWNED_BINDING=json.dumps(self.binding))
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

    def used_letters(self):
        output = self.storage_command(
            "ConvertTo-Json -Compress -InputObject @([Environment]::GetLogicalDrives())"
        )
        drives = json.loads(output)
        if not isinstance(drives, list) or not drives or not all(
                isinstance(d, str) and re.fullmatch(r"[A-Za-z]:\\", d) for d in drives):
            raise RuntimeError("unknown Windows drive inventory")
        return {drive[0].upper() for drive in drives}

    def free_letter(self):
        used = self.used_letters()
        for letter in "ZYXWVUTSRQPONMLKJIHGFED":
            if letter not in used:
                return letter
        raise RuntimeError("no free drive letter for the owned VHD")

    def windows_binding(self, assigned=True):
        # Traverse both directions. A matching label or a small drive alone
        # never authorizes writing to a volume or removing an access path.
        script = r"""
        $image = Get-DiskImage -ImagePath $env:VERYSYNC_OWNED_VHD_QUERY
        $disk = @($image | Get-Disk)
        $part = @($disk | Get-Partition)
        $vol = @($part | Get-Volume)
        if (!$image.Attached -or $disk.Count -ne 1 -or $part.Count -ne 1 -or $vol.Count -ne 1) {
            throw 'ambiguous VHD topology'
        }
        $binding = @{
            ImagePath=$image.ImagePath; Device=$image.DevicePath; Disk=$disk[0].Number
            PartitionDisk=$part[0].DiskNumber; Partition=$part[0].PartitionNumber
            Volume=$vol[0].UniqueId; Access=@($part[0].AccessPaths)
            Letter=[string]$part[0].DriveLetter; Filesystem=$vol[0].FileSystem
        }
        """
        if assigned:
            script += r"""
            $reverse = @(Get-Partition -DriveLetter $env:VERYSYNC_OWNED_LETTER)
            $drive = @(Get-Volume -DriveLetter $env:VERYSYNC_OWNED_LETTER)
            if ($reverse.Count -ne 1 -or $drive.Count -ne 1) { throw 'ambiguous drive' }
            $binding.ReverseDisk=$reverse[0].DiskNumber
            $binding.ReversePartition=$reverse[0].PartitionNumber
            $binding.ReverseVolume=$drive[0].UniqueId
            """
        info = json.loads(self.storage_command(script + "ConvertTo-Json -Compress -InputObject $binding"))
        if not isinstance(info, dict) or info.get("ImagePath") != str(self.image):
            raise RuntimeError("unexpected VHD image")
        disk, part, volume = info.get("Disk"), info.get("Partition"), info.get("Volume")
        if (type(disk) is not int or disk < 0 or type(part) is not int or part <= 0
                or info.get("Device") != rf"\\.\PhysicalDrive{disk}"
                or type(info.get("PartitionDisk")) is not int or info["PartitionDisk"] != disk
                or info.get("Filesystem") != "NTFS" or not isinstance(volume, str)
                or not re.fullmatch(r"\\\\\?\\Volume\{[0-9a-fA-F-]{36}\}\\", volume)):
            raise RuntimeError("invalid VHD disk, partition or volume")
        paths = [volume]
        if assigned:
            paths.append(self.letter + ":\\")
            if (info.get("Letter") != self.letter or info.get("ReverseVolume") != volume
                    or type(info.get("ReverseDisk")) is not int or info["ReverseDisk"] != disk
                    or type(info.get("ReversePartition")) is not int or info["ReversePartition"] != part):
                raise RuntimeError("drive does not identify the owned partition")
        elif info.get("Letter") not in ("", "\0"):
            raise RuntimeError("unexpected drive after removal")
        if info.get("Access") not in (paths, paths[::-1]):
            raise RuntimeError("unexpected VHD access paths")
        return {"disk": disk, "partition": part, "volume": volume, "letter": self.letter}

    def check_windows_directory(self):
        root = Path(self.letter + ":\\")
        if self.mount != root / self.source:
            raise RuntimeError("unexpected VHD fixture path")
        for path in (root, self.mount):
            metadata = path.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise RuntimeError("unsafe VHD directory")

    def attach_windows(self):
        self.letter = self.free_letter()
        self.attach_vhd([
            f'create vdisk file="{self.image}" maximum=32 type=expandable',
            f'select vdisk file="{self.image}"', "attach vdisk",
            "create partition primary", "format fs=ntfs quick label=VerySyncOwned",
            f"assign letter={self.letter}",
        ])
        if not self.windows_image():
            raise RuntimeError("owned VHD did not attach")
        self.image_identity = self.image.stat()
        self.binding = self.windows_binding()
        root = Path(self.letter + ":\\")
        self.mount = root / self.source
        if root.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise RuntimeError("unsafe VHD root")
        # Create with a protected owner-only DACL even on Python before 3.13.
        self.storage_command(r"""
            $path = $env:VERYSYNC_OWNED_DIRECTORY
            if (Test-Path -LiteralPath $path) { throw 'fixture already exists' }
            $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
            $acl = New-Object Security.AccessControl.DirectorySecurity
            $acl.SetAccessRuleProtection($true,$false)
            $acl.SetOwner($sid)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
            [IO.Directory]::CreateDirectory($path,$acl) | Out-Null
            $actual = Get-Acl -LiteralPath $path
            if (!$actual.AreAccessRulesProtected -or $actual.Access.Count -ne 1 -or
                $actual.Access[0].IdentityReference.Translate([Security.Principal.SecurityIdentifier]) -ne $sid) {
                throw 'unexpected fixture ACL'
            }
        """)
        self.check_windows_directory()
        if self.windows_binding() != self.binding:
            raise RuntimeError("VHD changed during directory creation")

    def release_letter(self):
        if (not self.binding or not self.image_identity
                or not os.path.samestat(self.image_identity, self.image.lstat())
                or self.windows_binding() != self.binding):
            raise RuntimeError("unconfirmed VHD assignment")
        self.check_windows_directory()
        marker = self.mount / "owned-volume.txt"
        if marker.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or marker.read_bytes() != self.nonce.encode():
            raise RuntimeError("unexpected VHD sentinel")
        # Select by image again at mutation time. Never remove by letter alone.
        self.storage_command(r"""
            $expected = $env:VERYSYNC_OWNED_BINDING | ConvertFrom-Json
            $p = @(Get-DiskImage -ImagePath $env:VERYSYNC_OWNED_VHD_QUERY | Get-Disk | Get-Partition)
            if ($p.Count -ne 1 -or $p[0].DiskNumber -ne $expected.disk -or
                $p[0].PartitionNumber -ne $expected.partition -or $p[0].DriveLetter -ne $expected.letter -or
                ($p[0] | Get-Volume).UniqueId -ne $expected.volume) { throw 'VHD changed' }
            $p[0] | Remove-PartitionAccessPath -AccessPath ($expected.letter + ':\') -Confirm:$false
        """)

    def verify_released(self):
        if (self.letter in self.used_letters() or self.windows_binding(assigned=False) != self.binding
                or not os.path.samestat(self.image_identity, self.image.lstat())):
            raise RuntimeError("VHD letter release unconfirmed")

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
        if not attached:
            raise RuntimeError("unexpected detached VHD before cleanup")
        self.release_letter()
        first_failure = None
        for delay in (0, 1, 2, 4):
            if attached is not True:
                break
            if delay:
                time.sleep(delay)
            self.verify_released()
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

        if self.letter in self.used_letters():
            raise RuntimeError("drive letter still occupied after detach")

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
            self.attach_windows()
        usage = shutil.disk_usage(self.mount)
        if not 4 * 1024**2 <= usage.total <= 40 * 1024**2 or usage.free < 2 * 1024**2:
            raise RuntimeError("actual capacity is not bounded; refuse payload creation")
        marker = self.mount / "owned-volume.txt"
        with marker.open("x", encoding="ascii") as output:
            output.write(self.nonce)
        if marker.read_bytes() != self.nonce.encode():
            raise RuntimeError("volume marker readback failed")
        return {"capacity_bytes": usage.total, "free_bytes": usage.free,
                "mount": str(self.mount), "assignment": self.binding, "image": str(self.image) if self.image.exists() else None}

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
        elif self.image.exists() or self.letter is not None:
            if self.image.is_symlink() or not self.image.is_file():
                raise RuntimeError("Cannot verify the owned VHD file. Retaining the fixture.")
            self.detach_windows_image()
        # No recursive deletion across a mount point. Failure leaves evidence
        # and the owned image for diagnosis instead of touching another volume.
        if sys.platform != "win32" and os.path.lexists(self.mount):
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
            if sys.platform == "win32":
                report["assignment"] = volume.binding
            (args.evidence_dir / "bounded-filesystem-result.json").write_text(json.dumps(report, indent=2) + "\n")
            print(json.dumps(report))


if __name__ == "__main__":
    sys.exit(main())
