"""Expand the hosted native matrix and run one shard with fresh case evidence."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / ".github/native-shards.json"
PREPARATION = {"baseline_engine", "storage_peer", "test_examples",
               "control_consumer", "upgrade_source", "upgrade_consumer"}
DRIVERS = {
    "windows_managed_permissions": "windows_managed_permissions",
    "managed_repair": "managed-repair-regressions",
    "lifetime_probe": "mechanism",
    "bounded_disk_full": "disk_full_engine",
    "upgrade_recovery_consumer": "upgrade_engine",
    "upgrade_blocked_cli": "upgrade_engine",
}
SUMMARY = re.compile(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; "
                     r"(\d+) ignored; (\d+) measured; (\d+) filtered out;.*")
SLEEP = "sleep_prevention_cases::native_sleep_prevention_tracks_actual_owned_assertions_during_transfer"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def expected_jobs(data):
    """Map each Actions display name to its mandatory successful steps."""
    jobs = [data["static_job"], *data["host_jobs"]]
    result = {job["name"]: job["required_steps"] for job in jobs}
    for platform in data["platforms"]:
        for shard in data["shards"]:
            name = data["native_job"]["name"].format(package=platform["package"], shard=shard["id"])
            result[name] = shard["required_steps"]
    return result


def validate_case(case, shard, platforms):
    target, kind = case["target"], case["kind"]
    if kind == "isolated_cargo_test":
        valid = re.fullmatch(r"\w+", target) and (ROOT / "tests" / (target + ".rs")).is_file()
        require(valid, f"unknown target {target}")
        require(target != "disk_full_engine", "bounded filesystem driver required")
    else:
        require(DRIVERS.get(kind) == target, f"unknown driver or target: {kind} / {target}")
    require(set(case.get("platforms", [])) <= platforms, "unknown platform selector")
    require(set(case.get("os", [])) <= {"linux", "macos", "windows"}, "unknown OS selector")
    args = case.get("args", [])
    expected = []
    if target in {"download_engine", "upgrade_engine", "wallpaper_engine"}:
        require(shard == "external-egress", "external case outside external-egress")
    if (shard, kind, target, case.get("test_filter")) == (
            "files-storage-p2p", "isolated_cargo_test", "network", "actual_"):
        expected = ["--allow-private-discovery"]
    elif kind == "isolated_cargo_test" and target == "upgrade_engine":
        expected = ["--serve-controlled-upgrade-metadata", "--serve-pinned-upgrade-archive"]
    elif kind == "upgrade_blocked_cli":
        expected = ["--blocked-upgrade-check"]
    require(args == expected, "invalid native case arguments")
    if target == "wallpaper_engine":
        require("native_wallpaper_source_denial_preserved=true source_bypass_not_enabled=true normal_owned_tree_exit=true"
                in case.get("witnesses", []), "missing offline wallpaper denial")
    if kind == "upgrade_recovery_consumer":
        require(not args and case["test_filter"] == "native_same_attempt_observes", "invalid recovery selector")
    if kind == "upgrade_blocked_cli":
        require(not case.get("env") and args == ["--blocked-upgrade-check"] and case["test_filter"] == "stopped_cli_blocked_check",
                "blocked upgrade must not allow metadata or archives")
    env = case.get("env", {})
    if target == "sync_observation":
        require(env.get("VERYSYNC_BANDWIDTH_PHASE") == "acceptance", "missing bandwidth switch")
    if target == "authentication_engine":
        require(env.get("VERYSYNC_TEST_EXPLICIT_TUNNEL") == "github-actions-isolated-vm", "missing tunnel scope")
        if case.get("test_filter"):
            require(env.get("VERYSYNC_TEST_GUI_RESTORE_LOST_REPLY") == "isolated-native-case"
                    and case.get("witnesses"), "missing lost-reply switch or witness")
    if target == "network":
        if case.get("test_filter") == "acceptance_pair_observes_real_files_and_disconnect_recovery":
            require(shard == "files-storage-p2p" and not env and case.get("expected_passed") == 1
                    and case.get("witnesses"), "missing private TCP acceptance contract")
        else:
            require(env.get("VERYSYNC_TEST_LOCAL_ANNOUNCEMENT") == "github-actions-isolated-vm",
                    "missing announcement scope")
    if target.startswith("control_") and target.endswith("_engine"):
        require(case.get("unix_env", {}).get("VERYSYNC_TEST_REQUIRE_DIRECT_REQUEST_CAPTURE") == "1",
                "missing capture switch")
        if target == "control_reliability_engine":
            require(case.get("unix_witnesses"), "missing capture witness")


def matrix(data):
    require(data["schema_version"] == 1 and data["workflow"] == ".github/workflows/engine-tests.yml",
            "unsupported native manifest")
    packages = {p["package"] for p in data["platforms"]}
    require(len(packages) == len(data["platforms"]) == 6 and len(data["host_jobs"]) == 4
            and len(data["shards"]) == 4 and len(expected_jobs(data)) == 29, "incomplete native matrix")
    require({s["id"]: s["timeout_minutes"] for s in data["shards"]} == {
        "core-lifecycle": 60, "config-sync": 60, "files-storage-p2p": 60, "external-egress": 35,
    }, "invalid shard names or timeouts")
    ldap = [c for shard in data["shards"] for c in shard["cases"] if c["target"] == "ldap_trusted_ca_engine"]
    require(len(ldap) == 2 and all("platforms" not in c for c in ldap)
            and sorted(sorted(c.get("os", [])) for c in ldap) == [["linux"], ["macos", "windows"]],
            "invalid LDAP platform split")
    for platform in data["platforms"]:
        matches = [c for c in ldap if platform["os"] in c["os"]]
        require(len(matches) == 1 and matches[0].get("test_filter") == "offline_"
                and matches[0].get("expected_passed") == 2, "invalid offline LDAP coverage")
    rows = []
    for shard in data["shards"]:
        fields = {"id", "timeout_minutes", "preparation", "required_steps", "cleanup", "cases"}
        require(set(shard) <= fields | {"platform_timeout_minutes"}, "unknown shard field")
        overrides = shard.get("platform_timeout_minutes", {})
        if "platform_timeout_minutes" in shard:
            # Observed macos-15-intel precompilation variance (+387.5s) affects only
            # this job's wall clock. Case timeouts, retries and assertions stay fixed.
            package = "macos-amd64-standard"
            require(shard["id"] == "external-egress" and isinstance(overrides, dict)
                    and set(overrides) == {package} and type(overrides[package]) is int
                    and overrides[package] == 40
                    and any(p["package"] == package and p["runner"] == "macos-15-intel"
                            for p in data["platforms"]), "invalid platform timeout override")
        flags = set(shard["preparation"])
        require("baseline_engine" in flags <= PREPARATION and shard["cleanup"] == "check-cleanup"
                and shard["cases"] and shard["required_steps"], "invalid shard contract")
        if any(case["kind"] == "managed_repair" or case["target"] == "upgrade_engine"
               for case in shard["cases"]):
            require("upgrade_source" in flags and "Check previous engine cleanup" in shard["required_steps"],
                    "repair and upgrade cases require the previous engine and its cleanup")
        for case in shard["cases"]:
            validate_case(case, shard["id"], packages)
        for platform in data["platforms"]:
            require(platform["package"] == f"{platform['os']}-{platform['arch']}-standard",
                    "inconsistent platform tags")
            timeout = overrides.get(platform["package"], shard["timeout_minutes"])
            rows.append({**platform, "shard": shard["id"], "timeout_minutes": timeout,
                         **{key: key in flags for key in sorted(PREPARATION)}})
    return {"include": rows}


def split_matrices(data):
    rows = matrix(data)["include"]
    other = [row for row in rows if row["os"] != "macos"]
    macos = sorted((row for row in rows if row["os"] == "macos"),
                   key=lambda row: (row["arch"], row["shard"]))
    wave1 = [row for row in macos if row["shard"] in {"core-lifecycle", "files-storage-p2p"}]
    wave2 = [row for row in macos if row["shard"] in {"config-sync", "external-egress"}]
    require(len(other) == 16 and len(wave1) == len(wave2) == 4, "invalid macOS matrix split")
    return {"include": other}, {"include": wave1}, {"include": wave2}


def select(data, package, shard_id):
    rows = matrix(data)["include"]
    require(any(r["package"] == package and r["shard"] == shard_id for r in rows),
            "unknown platform or shard")
    platform = next(p for p in data["platforms"] if p["package"] == package)
    shard = next(s for s in data["shards"] if s["id"] == shard_id)
    cases = []
    prefix = "windows_" if platform["os"] == "windows" else "unix_"
    for case in shard["cases"]:
        if package not in case.get("platforms", [package]) or platform["os"] not in case.get("os", [platform["os"]]):
            continue
        resolved = dict(case)
        resolved["env"] = {**case.get("env", {}), **case.get(prefix + "env", {})}
        resolved["witnesses"] = case.get("witnesses", []) + case.get(prefix + "witnesses", [])
        resolved["allowed_ignored_helpers"] = (case.get("allowed_ignored_helpers", [])
                                               + case.get(prefix + "ignored_helpers", []))
        cases.append(resolved)
    require(cases, "empty platform shard")
    return platform, cases


def cargo_result(text, case):
    # One serial libtest invocation per log. A child may replay a complete
    # nested run. Neither its summary nor its witnesses belong to the parent.
    depth = 0
    summary = None
    outer = []
    children = []
    parent = None
    for line in text.splitlines():
        start = re.fullmatch(r"running (\d+) tests?", line)
        if start:
            # The staging contract deliberately kills its writer after the
            # child prints its header, before it can emit a result.
            if (depth == 1 and line == "running 1 test" and outer
                    and outer[-1].startswith("test download_staging_contracts::"
                                             "staging_reopens_after_the_actual_writer_process_exits ...")):
                continue
            require(summary is None, "multiple top-level runs")
            if depth == 0:
                count = int(start[1])
            else:
                require(depth == 1 and parent and start[1] == "1", "unexpected nested run")
                child = status = None
            depth += 1
            continue
        match = SUMMARY.fullmatch(line)
        if match:
            require(depth > 0, "summary outside libtest run")
            depth -= 1
            if depth == 0:
                summary = match
            else:
                require(match[1] == status == "ok" and child, "failed or missing nested test")
                children.append(dict(parent=parent, child=child, status=status,
                                     summary=list(map(int, match.groups()[1:]))))
        elif depth:
            test = re.match(r"^test (\S+) \.\.\.(.*)$", line)
            if depth == 1:
                if test:
                    parent = None if test[2].strip() in ("ok", "FAILED") else test[1]
                elif line in ("ok", "FAILED"):
                    parent = None
                outer.append(line)
            else:
                if test:
                    require(child is None, "multiple child cases")
                    child = test[1]
                outcome = test[2].strip() if test else line
                if outcome in ("ok", "FAILED"):
                    require(child and status is None, "unexpected child status")
                    status = outcome
    require(depth == 0 and summary is not None, "missing top-level Cargo summary")
    passed, failed, ignored, measured, filtered = map(int, summary.groups()[1:])
    require(summary[1] == "ok" and passed > 0 and failed == measured == 0
            and passed + ignored == count, "invalid top-level test result")
    require(passed == case.get("expected_passed", passed), "unexpected passed count")
    require(passed >= case.get("min_passed", 1), "too few passing tests")
    expected_children = []
    for entry in case.get("child_summaries", []):
        values = entry["summary"]
        require(len(values) == 5, "invalid child summary")
        if values[4] == "outer_minus_one":
            require(filtered == 0, "nested count requires an unfiltered outer run")
            entry = {**entry, "summary": [*values[:4], count - 1]}
        require(all(type(value) is int for value in entry["summary"]), "invalid child counts")
        expected_children.append(entry)
    require(children == expected_children, "nested cases differ from contract")
    if case.get("check_cleanup"):
        require(filtered == 0, "partial storage suite")
    output = "\n".join(outer)
    names = re.findall(r"^test (\S+) \.\.\. ignored(?:, .*|)$", output, re.M)
    require(len(names) == ignored and sorted(names) == sorted(case.get("allowed_ignored_helpers", [])),
            f"unexpected ignored tests: {names}")
    if "expect_tests" in case:
        # Serial --nocapture may place diagnostics between the name and status.
        records = list(re.finditer(r"^test (\S+) \.\.\.(.*?)(?=^test \S+ \.\.\.|\Z)", output, re.M | re.S))
        successes = []
        for entry in records:
            statuses = [line for line in entry[2].strip().splitlines() if line in ("ok", "FAILED")]
            require(not statuses or statuses == ["ok"], "conflicting or failed test status")
            if statuses:
                successes.append(entry[1])
        require(len(records) == count and len(set(successes)) == passed == len(successes),
                "test lines disagree with summary")
        require(set(case["expect_tests"]) <= set(successes), "expected test did not pass")
    for marker in case.get("witnesses", []):
        require(marker in output, f"missing witness: {marker}")
    return output


def check_probe_runs(text, count):
    # Permission and lifetime drivers each run several single-case binaries.
    runs = re.split(r"(?m)(?=^running [0-9]+ tests?$)", text)[1:]
    require(len(runs) == count, "missing or unexpected probe invocation")
    for run in runs:
        cargo_result(run, {"expected_passed": 1})


def windows_sleep(output):
    match = re.search(r"^test " + re.escape(SLEEP) + r" \.\.\. (.*?)(?=^test |\Z)", output, re.M | re.S)
    require(match and match[1].rstrip().endswith("ok"), "Windows sleep test did not pass")
    marker = "native idle-sleep policy evidence: "
    phases = [json.loads(line.split(marker, 1)[1]) for line in match[1].splitlines() if marker in line]
    require([p["enabled"] for p in phases] == [False, True, False], "missing sleep phase")
    for phase in phases:
        enabled = phase["enabled"]
        require(phase["actual_syncing_observed"] and phase["actual_file_bytes_transferred"]
                and phase["actual_system_idle_sleep_assertion_observed"] is enabled
                and phase["actual_owned_windows_private_image_system_request_observed"] is enabled
                and phase["windows_request_unique_pid_attribution_claimed"] is False, "invalid sleep request")
        released = phase["actual_assertion_and_owned_helper_released_after_transfer"]
        if phase["native_request_retained_past_original_150s_idle_window"]:
            require(enabled and not released and phase["actual_explicit_disable_normal_stop_cleared_request"]
                    and phase["actual_persisted_restart_after_explicit_stop"], "retained request not cleared")
        else:
            require(released, "sleep request not released")


def check_watch_limit(text):
    cargo_result(text, {
        "expected_passed": 1,
        "expect_tests": ["privileged_native_watch_limit_is_raised_then_independently_restored"],
        "witnesses": [
            "native_host_actual_kernel_raised_by_one=true",
            "exact_original_kernel_limit_restored=true",
        ],
    })


def consumer_dir(temp):
    return temp / "upgrade-package-consumer" / "consumer"


def precompile(cases, toolchain, system, temp):
    # Match each driver's Cargo invocation. A feature union changes the
    # executable even for targets that do not require the extra feature.
    groups = {}
    for case in cases:
        kind, target = case["kind"], case["target"]
        directory = ROOT
        features = "engine-tests"
        if kind in {"upgrade_recovery_consumer", "upgrade_blocked_cli"}:
            directory = consumer_dir(temp)
        if kind == "windows_managed_permissions":
            target, features = "lib", "download"
        elif kind == "managed_repair":
            target = "lib"
        elif kind == "lifetime_probe":
            target = "windows_lifetime_probes" if system == "windows" else "lifetime_probes"
        elif target in {"download_engine", "cache_engine", "file_transfer_engine",
                        "disk_full_engine", "resource_usage_engine", "maintenance_engine"}:
            features = "engine-tests,download"
        groups.setdefault((directory, features), set()).add(target)

    for (directory, features), targets in groups.items():
        command = ["cargo", "+" + toolchain, "test", "--no-run", "--locked", "--offline"]
        if features:
            command += ["--features", features]
        for target in sorted(targets):
            command += ["--lib"] if target == "lib" else ["--test", target]
        subprocess.run(command, cwd=directory, check=True)


def check_controlled_metadata(report):
    require(report["controlled_upgrade_metadata_enabled"] is True
            and report["loopback_only"] is True
            and report["external_forwarding_implemented"] is False
            and report["official_upgrade_metadata_connections"] == 0
            and report["controlled_upgrade_metadata_connections"] > 0
            and report["controlled_upgrade_metadata_served"] > 0,
            "controlled upgrade metadata witness missing or inconsistent")


def run_case(case, platform, toolchain, temp, evidence):
    kind, target = case["kind"], case["target"]
    env = os.environ.copy()
    for key in ("VERYSYNC_TEST_GUI_RESTORE_LOST_REPLY", "VERYSYNC_TEST_REQUIRE_DIRECT_REQUEST_CAPTURE",
                "VERYSYNC_TEST_LOCAL_ANNOUNCEMENT", "VERYSYNC_TEST_EXPLICIT_TUNNEL", "VERYSYNC_BANDWIDTH_PHASE"):
        env.pop(key, None)
    env.update(case["env"])
    consumer = consumer_dir(temp)
    trace = temp / "s29-native-trace"
    python = sys.executable
    if kind == "windows_managed_permissions":
        result = subprocess.run(["pwsh", "-File", ".github/scripts/run-windows-managed-permissions.ps1",
                                 "-Toolchain", toolchain], env=env, stdout=subprocess.PIPE,
                                text=True, encoding="utf-8", errors="replace")
        print(result.stdout, flush=True)
        result.check_returncode()
        check_probe_runs(result.stdout, case["runs"]["windows"])
        return
    script = "run-isolated-engine-tests.py"
    args = list(case.get("args", []))
    log = evidence / (target.replace("_", "-") + ".log")
    if kind == "bounded_disk_full":
        script = "run-bounded-disk-full-tests.py"
        args += ["--parent", str(temp)]
        log = evidence / "native" / log.name
    elif kind == "managed_repair":
        args += ["--managed-repair-regressions"]
    elif kind == "lifetime_probe":
        args += ["--mechanism", platform["os"]]
    else:
        args += ["--test-target", target]
        if "test_filter" in case:
            args += ["--test-filter", case["test_filter"]]
        if kind in {"upgrade_recovery_consumer", "upgrade_blocked_cli"}:
            args += ["--upgrade-consumer", str(consumer)]
        if kind == "upgrade_recovery_consumer":
            args += ["--upgrade-process-trace", str(trace)]
    subprocess.run([python, ".github/scripts/" + script, "--toolchain", toolchain, *args,
                    "--evidence-dir", str(evidence)], env=env, check=True)
    if "--serve-controlled-upgrade-metadata" in args:
        check_controlled_metadata(json.loads((evidence / "proxy-observations.json").read_text(encoding="utf-8")))
    if kind == "lifetime_probe":
        log = evidence / f"mechanism-{platform['os']}.log"
        check_probe_runs(log.read_text(encoding="utf-8"), case["runs"][platform["os"]])
        return
    if kind == "bounded_disk_full":
        receipt = json.loads((evidence / "bounded-filesystem-result.json").read_text())
        require(receipt["cleanup_verified"] is True, "bounded volume cleanup missing")
    if kind == "upgrade_recovery_consumer":
        subprocess.run([python, ".github/scripts/trace-upgrade-recovery.py", "--verify",
                        "--trace", str(trace / "intermediate.json"), "--log", str(log),
                        "--output", str(evidence / "independent-process-witness.json"),
                        "--scoped-trace", str(evidence / "owned-process-events.json")], check=True)
    output = cargo_result(log.read_text(encoding="utf-8", errors="replace"), case)
    if target == "configuration_engine" and platform["os"] == "windows":
        windows_sleep(output)
    if case.get("check_cleanup"):
        subprocess.run([python, ".github/scripts/verify-owned-processes.py", "check-cleanup"], check=True)


def run_shard(platform, cases, toolchain, temp):
    precompile(cases, toolchain, platform["os"], temp)
    for index, case in enumerate(cases):
        print(f"Running {case['target']} {case.get('test_filter', '')}", flush=True)
        run_case(case, platform, toolchain, temp, temp / f"vs-{index}-{case['target']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify-libtest-log", type=Path)
    parser.add_argument("--expect-runs", type=int, default=1)
    parser.add_argument("--expect-test", action="append", default=[])
    parser.add_argument("--expect-passed", type=int)
    parser.add_argument("--min-passed", type=int, default=1)
    parser.add_argument("--allow-ignored", action="append", default=[], metavar="TEST_NAME")
    mode.add_argument("--matrix", action="store_true")
    mode.add_argument("--watch-limit-log", type=Path)
    parser.add_argument("--platform")
    parser.add_argument("--shard")
    mode.add_argument("--verify-probe-log", nargs=2)
    args = parser.parse_args()
    if args.verify_libtest_log:
        case = dict(expect_tests=args.expect_test, min_passed=args.min_passed,
                    allowed_ignored_helpers=args.allow_ignored)
        if args.expect_passed is not None:
            case["expected_passed"] = args.expect_passed
        text = args.verify_libtest_log.read_text(encoding="utf-8")
        if args.expect_runs == 1:
            cargo_result(text, case)
            return
        # Only a summary can end a target. A killed staging subprocess
        # prints its own header, which cargo_result checks in parent context.
        runs = []
        lines = []
        for line in text.splitlines():
            lines.append(line)
            if SUMMARY.fullmatch(line):
                runs.append("\n".join(lines))
                lines = []
        require(args.expect_runs > 1 and len(runs) == args.expect_runs
                and not args.expect_test and not "".join(lines).strip(), "unexpected run count")
        remaining = args.allow_ignored.copy()
        for run in runs:
            allowed = [name for name in remaining if f"test {name} ... ignored" in run]
            cargo_result(run, dict(case, allowed_ignored_helpers=allowed))
            for name in allowed:
                remaining.remove(name)
        require(not remaining, "missing ignored helpers")
        return
    if args.watch_limit_log:
        check_watch_limit(args.watch_limit_log.read_text(encoding="utf-8"))
        return
    data = json.loads(MANIFEST.read_text())
    if args.verify_probe_log:
        kind, path = args.verify_probe_log
        upgrade = next(c for s in data["shards"] for c in s["cases"]
                       if c["target"] == "upgrade_engine" and c["kind"] == "isolated_cargo_test")
        probes = {
            "upgrade_metadata": dict(allowed_ignored_helpers=upgrade["allowed_ignored_helpers"],
                                     child_summaries=upgrade["child_summaries"],
                                     witnesses=["public native kernel upgrade evidence: "]),
            "wallpaper": dict(expected_passed=1, witnesses=["native_wallpaper_image_resource=true native_conditional_304=true"]),
            "official_tracker": dict(expected_passed=1, witnesses=["native tracker registration and controlled disconnect: "]),
            "ldap_public_ca": dict(expected_passed=2, witnesses=["native_ldap_trusted_ca_effects=12",
                "strict_chain_and_hostname=true", "system_trust_mutations=0",
                '"same_certificate_strict_ldaps_control_login":true', '"native_missing_server_name_refusal_preserved":true']),
        }
        cargo_result(Path(path).read_text(encoding="utf-8"), probes[kind])
        return
    if args.matrix:
        other, wave1, wave2 = split_matrices(data)
        print("matrix=" + json.dumps(other, separators=(",", ":")))
        print("macos_wave1_matrix=" + json.dumps(wave1, separators=(",", ":")))
        print("macos_wave2_matrix=" + json.dumps(wave2, separators=(",", ":")))
        return
    platform, cases = select(data, args.platform, args.shard)
    if args.shard == "core-lifecycle":
        for name in ("MANAGED", "RECOVERY", "OBSERVATION", "PREVIEW", "PREFLIGHT", "REOPEN_RECEIPT"):
            require(Path(os.environ[f"VERYSYNC_TEST_{name}_EXAMPLE"]).is_file(), "missing package example")
    run_shard(platform, cases, os.environ["TEST_TOOLCHAIN"], Path(os.environ["RUNNER_TEMP"]))


if __name__ == "__main__":
    main()
