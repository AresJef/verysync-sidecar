"""Verify libtest stdout against the selected targets and native driver contracts."""
import json
from pathlib import Path
import re

HEADER = re.compile(r"running (\d+) tests?")
TEST = re.compile(r"^test (.+?) \.\.\. (.*)$")
SUMMARY = re.compile(r"test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; "
                     r"(\d+) ignored; (\d+) measured; (\d+) filtered out;.*")
MANIFEST = Path(__file__).resolve().parents[1] / "native-shards.json"
STAGING = "download_staging_contracts::staging_reopens_after_the_actual_writer_process_exits"
REPAIR = "instance_regressions::deep_repair_"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def native_contract(target, system, test_filter=None, exact=(), data=None):
    """Use the same platform-specific helper and child policy for direct and shard runs."""
    if exact:
        return {"exact_tests": exact}
    if target == "managed-repair-regressions":
        return {"test_filter": REPAIR}
    if target == "resource_usage_engine":
        # The independent resource workflow has no native shard or nested helpers.
        return {"test_filter": test_filter}
    if data is None:
        data = json.loads(MANIFEST.read_bytes())
    matches = [case for shard in data["shards"] for case in shard["cases"]
               if case["target"] == target and case.get("test_filter") == test_filter
               and system in case.get("os", [system])]
    require(len(matches) <= 1, "ambiguous native contract")
    case = matches[0] if matches else {}
    prefix = "windows_" if system == "windows" else "unix_"
    contract = {key: case[key] for key in ("child_summaries", "expected_passed", "runs", "check_cleanup")
                if key in case}
    if test_filter is not None:
        contract["test_filter"] = test_filter
    contract["allowed_ignored_helpers"] = (case.get("allowed_ignored_helpers", [])
                                          + case.get(prefix + "ignored_helpers", []))
    return contract


class Run:
    def __init__(self, count):
        self.count = count
        self.lines = []
        self.pending = None
        self.results = {}
        self.children = []
        self.staging_header = False

    def record(self, line):
        self.lines.append(line)
        test = TEST.fullmatch(line)
        if test:
            name, line = test.groups()
            require(not self.pending and name not in self.results, "duplicate or unfinished test")
            self.pending = name
        if line in ("ok", "FAILED") or re.fullmatch(r"ignored(?:, .*)?", line):
            require(self.pending, "unexpected test status")
            self.results[self.pending] = line
            self.pending = None

    def finish(self, summary):
        passed, failed, ignored, measured, filtered = map(int, summary.groups()[1:])
        require(summary[1] == "ok" and passed > 0 and failed == measured == 0,
                "invalid test summary")
        self.successes = {name for name, status in self.results.items() if status == "ok"}
        self.ignored = {name for name, status in self.results.items() if status.startswith("ignored")}
        require(not self.pending and len(self.results) == self.count == passed + ignored
                and len(self.successes) == passed and len(self.ignored) == ignored,
                "test lines disagree with summary")
        if self.staging_header:
            require(STAGING in self.successes, "orphan staging header")
        self.filtered = filtered

    def verify(self, case):
        passed = len(self.successes)
        require(passed == case.get("expected_passed", passed), "unexpected passed count")
        require(passed >= case.get("min_passed", 1), "too few passing tests")
        require(set(case.get("expect_tests", [])) <= self.successes, "expected test did not pass")
        selector = case.get("test_filter")
        exact = case.get("exact_tests", ())
        if exact:
            require(not selector and all(name.strip() for name in exact)
                    and self.successes == set(exact), "wrong exact test selection")
        elif selector is not None:
            require(selector.strip() and all(selector in name for name in self.successes),
                    "test outside requested filter")
        else:
            require(not self.filtered, "unexpected filtered tests")
        if case.get("doc"):
            require(any(not name.endswith(" - compile") for name in self.successes),
                    "no executed doctest")
        if case.get("check_cleanup"):
            require(not self.filtered, "partial storage suite")
        expected = []
        for entry in case.get("child_summaries", []):
            values = entry["summary"]
            require(len(values) == 5, "invalid child summary")
            if values[4] == "outer_minus_one":
                require(not self.filtered and not selector and not exact, "filtered parent of nested run")
                entry = {**entry, "summary": [*values[:4], self.count - 1]}
            require(all(type(value) is int for value in entry["summary"]), "invalid child counts")
            expected.append(entry)
        require(self.children == expected, "nested cases differ from contract")
        output = "\n".join(self.lines)
        for marker in case.get("witnesses", []):
            require(marker in output, "missing witness")
        return output


def runs(text):
    stack = []
    for line in text.splitlines():
        start = HEADER.fullmatch(line)
        summary = SUMMARY.fullmatch(line)
        if start:
            if stack:
                parent = stack[-1]
                # The staging contract kills the writer after its header.
                if (len(stack) == 1 and line == "running 1 test" and not parent.staging_header
                        and parent.pending in (None, STAGING) and STAGING not in parent.results):
                    # Parallel libtest prints the parent name only on completion.
                    parent.staging_header = True
                    continue
                require(len(stack) == 1 and parent.pending and start[1] == "1", "unexpected nested run")
            stack.append(Run(int(start[1])))
        elif summary:
            require(stack, "summary outside libtest run")
            run = stack.pop()
            run.finish(summary)
            if stack:
                stack[-1].children.append(dict(parent=stack[-1].pending, child=next(iter(run.successes)),
                                               status="ok", summary=list(map(int, summary.groups()[1:]))))
            else:
                yield run
        elif stack:
            stack[-1].record(line)
        else:
            require(not TEST.fullmatch(line) and not line.startswith("test result:")
                    and line not in ("ok", "FAILED"), "result outside libtest run")
    require(not stack, "missing top-level Cargo summary")


def verify_runs(text, case, count):
    remaining = set(case.get("allowed_ignored_helpers", []))
    require(len(remaining) == len(case.get("allowed_ignored_helpers", [])), "duplicate ignored helper")
    outputs = []
    for run in runs(text):
        require(run.ignored <= remaining, "unexpected ignored tests")
        remaining -= run.ignored
        outputs.append(run.verify(case))
    require(count > 0 and len(outputs) == count, "unexpected run count")
    require(not remaining, "missing ignored helpers")
    return outputs


def cargo_result(text, case):
    return verify_runs(text, case, 1)[0]


def check_probe_runs(text, selectors):
    observed = list(runs(text))
    require(selectors and len(observed) == len(selectors), "missing or unexpected probe invocation")
    for run, name in zip(observed, selectors):
        require(not run.ignored, "ignored probe")
        run.verify({"expected_passed": 1, "exact_tests": [name]})


def probe_selectors(target, system, count):
    if target == "windows_managed_permissions":
        state = "managed::native::windows::tests::windows_private_directories_and_controls_reopen_for_the_actual_caller"
        names = [state, state, "managed::cache::windows_system_creates_and_reopens_the_real_cache_lease",
                 "managed::native::windows::tests::windows_rejects_the_foreign_owner_before_mutating_directory_or_file"]
        require(len(names) == count, "invalid permissions probe count")
        return names
    module = "windows" if system == "windows" else "unix"
    return [f"{module}::{system}_lifetime_case"] * count
