"""Run a discovered unittest suite and require actual passing cases."""
import argparse
from collections import Counter
import os
from pathlib import Path
import stat
import sys
import unittest


def platform_skip(test, reason):
    name = test.id()
    if name.startswith("test_calibrate_arm_core.PrivateVersionProbeContracts."):
        return sys.platform == "win32" and reason == "private Unix terminal contract"
    resource = "test_sample_production_resources.ResourceControls."
    allowed = {
        resource + "test_real_reusable_pages_distinguish_residency_from_footprint":
            (sys.platform != "darwin", "requires Darwin reusable pages"),
        resource + "test_windows_counts_same_handle_sizes_after_a_write_between_stat_and_open":
            (sys.platform != "win32", "checks the native Windows file information query"),
        resource + "test_disk_observer_preserves_and_does_not_follow_external_links":
            (sys.platform == "win32", "symlink creation can require Windows privileges"),
    }
    return allowed.get(name) == (True, reason)


class Evidence(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.started = Counter()
        self.passed = Counter()

    def startTest(self, test):
        self.started[test.id()] += 1
        super().startTest(test)

    def addSuccess(self, test):
        self.passed[test.id()] += 1
        super().addSuccess(test)

    def verified(self, allow_platform_skips):
        if not self.wasSuccessful() or not self.testsRun or not self.passed:
            return False
        if self.skipped and not (allow_platform_skips and all(platform_skip(*skip) for skip in self.skipped)):
            return False
        # A skipped subtest has its own id. A skipped class has no startTest.
        # Neither can stand in for a completed test method.
        finished = self.passed.copy()
        finished.update(test.id() for test, _ in self.skipped + self.expectedFailures)
        return (self.started == finished and self.testsRun == len(self.started)
                and all(count == 1 for count in self.started.values()))


def check_discovery_tree(start):
    pending = [start]
    while pending:
        path = pending.pop()
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            relative = path.relative_to(start).as_posix() if path != start else start.name
            sys.exit(f"{relative}:1 [link] expected a regular file or directory")
        if stat.S_ISDIR(info.st_mode):
            pending.extend(path.iterdir())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start-dir", required=True, type=Path)
    parser.add_argument("--pattern", required=True)
    parser.add_argument("--allow-platform-skips", action="store_true")
    parser.add_argument("--interpreter")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()
    if args.interpreter and os.path.abspath(args.interpreter) != os.path.abspath(sys.executable):
        parser.error("unexpected test interpreter")
    check_discovery_tree(args.start_dir)
    start = str(args.start_dir.resolve())
    sys.path.insert(0, start)
    suite = unittest.TestLoader().discover(start, pattern=args.pattern)
    runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1, resultclass=Evidence)
    result = runner.run(suite)
    print(f"testsRun={result.testsRun} actual_passed={len(result.passed)} skipped={len(result.skipped)} "
          f"expected_failures={len(result.expectedFailures)}")
    if not result.verified(args.allow_platform_skips):
        sys.exit("Python test evidence is incomplete or contains unauthorized skips")


if __name__ == "__main__":
    main()
