import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "upgrade_witness", Path(__file__).resolve().parents[1] / "trace-upgrade-recovery.py"
)
witness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(witness)


def inputs():
    name, owner, op = "cli-partial", 50, [1, 2, 3]
    digest = [4] * 32
    hex_digest = bytes(digest).hex()
    rows = [
        {"case": name, "stage": name_of_stage, "pid": owner, "unix_ns": stamp, "detail": detail}
        for name_of_stage, stamp, detail in [
            ("before-dispatch", 8_000, {"old_sha256": hex_digest}),
            ("original-receipt", 10_000, {"receipt": {"operation_id": op, "outcome": "unknown",
                                                       "previous_program_sha256": digest}}),
            ("calibration-child", 16_000, {"pid": 51}),
            ("begin-recovery", 20_000, {"operation_id": op, "requests_seen": 1}),
            ("end-recovery", 30_000, {"operation_id": op, "requests_seen": 1, "comparison": "Previous",
                                      "sdk_sha256": hex_digest, "true_sha256": hex_digest,
                                      "original_outcome": "Unknown"}),
            ("calibration-after", 40_000, {"pid": 52}),
        ]
    ]
    events = [
        {"event": "create", "time": stamp, "parent": parent, "pid": pid}
        for stamp, parent, pid in [(13_000, owner, 51), (32_000, owner, 52), (25_000, 9, 10)]
    ]
    return name, rows, events


class UpgradeProcessWitnessTests(unittest.TestCase):
    def test_business_window_requires_matching_disk_and_no_caller_spawn(self):
        name, owner, operation = "s30-install-drop", 50, list(range(16))
        target, old = "a" * 64, "b" * 64
        rows = [
            {"case": name, "pid": owner, "stage": key, "unix_ns": stamp, "detail": values}
            for key, stamp, values in [
                ("calibration-child", 16_000, {"pid": 51}),
                ("begin-business-operation", 20_000, {}),
                ("first-admission-read-withheld", 21_000, {"forwarded_reads": 0, "reply_bytes": 0}),
                ("admission-retry-native-reply", 24_000, {
                    "forwarded_reads": 1, "native_status": 200, "native_version": "v2.33.1",
                }),
                ("native-response-withheld", 26_000, {"upstream_status": 200, "downstream_bytes": 0}),
                ("end-business-operation", 30_000, {"operation_id": operation}),
                ("calibration-after", 40_000, {"pid": 52}),
                ("verified-within-original-call", 42_000, {
                    "operation_id": operation, "payload_preserved": True,
                    "disk_operation_id": operation, "admission_attempts": 2,
                    "first_admission_timed_out": True, "comparison": "Target",
                    "forwarded_uploads": 1, "fixture_shutdowns": 0,
                    "original_reply_unknown": True, "observed_disk_sha256": target,
                    "target_sha256": target, "previous_sha256": old,
                    "routes": [["GET", "/rest/system/version"], ["GET", "/rest/system/version"],
                               ["GET", "/rest/system/status"], ["POST", "/rest/system/upgrade/upload"]],
                }),
            ]
        ]
        events = [
            {"event": "create", "time": stamp, "parent": parent, "pid": pid}
            for stamp, parent, pid in [(14_000, owner, 51), (33_000, owner, 52), (25_000, 9, 10)]
        ]
        self.assertEqual(witness.verify_business_case(name, rows, events, "strace", [])["sdk_process_creations"], 0)
        rows[-1]["detail"]["observed_disk_sha256"] = old
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            witness.verify_business_case(name, rows, events, "strace", [])
        rows[-1]["detail"]["observed_disk_sha256"] = target
        events.append({"event": "create", "time": 27_000, "parent": owner, "pid": 53})
        with self.assertRaisesRegex(ValueError, "caller created a process"):
            witness.verify_business_case(name, rows, events, "strace", [])

    def test_accepts_calibrated_empty_interval(self):
        name, rows, events = inputs()
        evidence = witness.check_case(name, rows, witness.scoped_events(rows, events))
        self.assertEqual(evidence["additional_started_processes"], 0)
        self.assertEqual(evidence["additional_upgrade_requests"], 0)

    def test_rejects_missing_short_child(self):
        name, rows, events = inputs()
        with self.assertRaisesRegex(ValueError, "short-lived calibration"):
            witness.check_case(name, rows, events[1:])

    def test_rejects_extra_exec(self):
        name, rows, events = inputs()
        events.append({"event": "exec", "time": 26_000, "parent": 50, "pid": 53})
        with self.assertRaisesRegex(ValueError, "started a program"):
            witness.check_case(name, rows, witness.scoped_events(rows, events))

    def test_rejects_new_request_and_wrong_receipt(self):
        name, rows, events = inputs()
        rows[4]["detail"]["requests_seen"] = 2
        with self.assertRaisesRegex(ValueError, "new request"):
            witness.check_case(name, rows, events)
        rows[4]["detail"].update(requests_seen=1, operation_id=[4])
        with self.assertRaisesRegex(ValueError, "different attempt"):
            witness.check_case(name, rows, events)

    def test_reopening_witness_requires_one_caller_with_no_new_process(self):
        name, rows, events = inputs()
        name = "s31-local-sync-partial-reply"
        rows = [{**row, "case": name} for row in rows[2:]]
        rows[2]["detail"] = {"scope": "unverified"}
        self.assertEqual(witness.verify_reopen(name, rows, events, "strace", [])["recovering_pid"], 50)
        with self.assertRaisesRegex(ValueError, f"{name}: strace missed"):
            witness.verify_reopen(name, rows, events[1:], "strace", [])
        events.append({"event": "create", "time": 24_000, "parent": 50, "pid": 62})
        with self.assertRaisesRegex(ValueError, f"{name}: the recovering process started"):
            witness.verify_reopen(name, rows, events, "strace", [])
        events.pop()
        rows[2]["detail"] = {"scope": "original_operation"}
        with self.assertRaisesRegex(ValueError, f"{name}: recovery evidence disagrees"):
            witness.verify_reopen(name, rows, events, "strace", [])
        rows[2]["detail"] = {"scope": "unverified"}
        rows[0]["pid"] = 500
        with self.assertRaisesRegex(ValueError, f"{name}: missing calibration"):
            witness.verify_reopen(name, rows, events, "strace", [])

    def test_linux_recovery_tracks_os_task_threads_without_counting_them_as_programs(self):
        name = "s31-device-before"
        _, rows, _ = inputs()
        rows = [{**row, "case": name} for row in rows[2:]]
        rows[2]["detail"] = {"scope": "current_state", "expected_fields": False}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "calls.50").write_text(
                "0.000010000 clone(flags=CLONE_VM|CLONE_THREAD) = 70\n"
                "0.000023000 clone3({flags=CLONE_VM|CLONE_THREAD}) = 72\n"
            )
            (root / "calls.70").write_text(
                "0.000013000 clone(flags=CLONE_VM|CLONE_VFORK <unfinished ...>\n"
                "0.000015000 <... clone resumed>) = 51\n"
                "0.000032000 clone(flags=CLONE_VM|CLONE_VFORK) = 52\n"
            )
            with patch.object(witness.shutil, "which", return_value="strace"), \
                 patch.object(witness.subprocess, "call", return_value=0):
                outcome, events, diagnostic = witness.record_linux(["fixture"], root, include_threads=True)
        self.assertEqual((outcome, diagnostic), (0, None))
        tied = witness.scoped_events(rows, events)
        self.assertEqual(witness.verify_reopen(name, rows, tied, "strace", [])["additional_started_processes"], 0)
        tied.append({"event": "create", "time": 25_000, "parent": 72, "pid": 88})
        with self.assertRaisesRegex(ValueError, "recovering process started"):
            witness.verify_reopen(name, rows, tied, "strace", [])

    def test_request_witness_rejects_a_recovering_write_and_a_different_actor(self):
        proof = {"case": "s31-upgrade-partial-reply", "recovering_pid": 50}
        lines = [
            "section31 upgrade processes boundary=partial-reply A=45 B=50 B_requests=0 cleanup=ok",
            "section31 upgrade partial-reply A request 1 POST /rest/system/upgrade/upload HTTP/1.1",
        ]
        witness.verify_reopen_wire(proof, lines)
        self.assertEqual((proof["initiating_writes"], proof["recovering_writes"]), (1, 0))
        with self.assertRaisesRegex(ValueError, "recovering wire requests"):
            witness.verify_reopen_wire(proof, lines + [
                "section31 upgrade partial-reply B request 1 POST /rest/system/upgrade/upload HTTP/1.1"
            ])
        with self.assertRaisesRegex(ValueError, "different recovering process"):
            witness.verify_reopen_wire({**proof, "recovering_pid": 77}, lines)


    def test_bracketed_job_counts_and_fork_flags_require_independent_controls(self):
        name, rows, _ = inputs()
        windows = [
            {"case": name, "phase": phase, "pid": 50, "unix_ns": stamp,
             "observed": {"active": 1, "total": total}}
            for phase, stamp, total in zip(witness.PHASES, (11_000, 18_000, 31_000, 41_000), (9, 10, 10, 11))
        ]
        witness.check_case(name, rows, [], "windows_job_total", windows)
        windows[2]["observed"]["total"] = 11
        with self.assertRaisesRegex(ValueError, "zero creation"):
            witness.check_case(name, rows, [], "windows_job_total", windows)
        mac = [
            {**row, "observed": {"fork": index in {1, 3}, "root_exec": False}}
            for index, row in enumerate(windows)
        ]
        witness.check_case(name, rows, [], "darwin_kqueue", mac)
        mac[0]["pid"] = 100
        with self.assertRaisesRegex(ValueError, "caller"):
            witness.check_case(name, rows, [], "darwin_kqueue", mac)


if __name__ == "__main__":
    unittest.main()
