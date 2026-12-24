"""Exercise evidence boundaries with complete and truncated libtest streams."""
import unittest

from libtest_verify import cargo_result, native_contract, probe_selectors, verify_runs


def log(names, ignored=(), filtered=0):
    lines = [f"running {len(names) + len(ignored)} tests"]
    lines.extend(f"test {name} ... ok" for name in names)
    lines.extend(f"test {name} ... ignored, helper" for name in ignored)
    lines.append(f"test result: ok. {len(names)} passed; 0 failed; {len(ignored)} ignored; "
                 f"0 measured; {filtered} filtered out; finished in 0.01s")
    return "\n".join(lines) + "\n"


class LibtestEvidence(unittest.TestCase):
    def test_summary_requires_unique_complete_results_without_named_expectations(self):
        good = log(["a", "b"])
        cargo_result(good, {})
        for invalid in (log([]), log(["a", "a"]), good.replace("test a ... ok\n", ""),
                        good.replace("2 passed", "1 passed"), good.replace("0 measured", "1 measured"),
                        good.replace("0 failed", "1 failed"), good.replace("... ok", "... FAILED"),
                        good.replace("running 2", "running 1"), good + "test extra ... ok\n"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                cargo_result(invalid, {})

    def test_filtered_requires_the_selected_names(self):
        text = log(["module::a", "module::b"], filtered=3)
        cargo_result(text, {"test_filter": "module::"})
        cargo_result(text, {"exact_tests": ["module::a", "module::b"]})
        for case in ({}, {"test_filter": ""}, {"test_filter": "a"}, {"exact_tests": ["module::a"]},
                     {"exact_tests": ["module::a", "module::b", "missing"]}):
            with self.subTest(case=case), self.assertRaises(ValueError):
                cargo_result(text, case)

    def test_doc_requires_execution_with_spaces_and_lifetimes(self):
        compile_only = "src/../guide.rs - Item<'_>::new (line 45) - compile"
        real = "src/lib.rs - (line 12)"
        cargo_result(log([compile_only, real]), {"doc": True})
        with self.assertRaises(ValueError):
            cargo_result(log([compile_only]), {"doc": True})

    def test_ignored_names_are_consumed_once_across_targets(self):
        case = {"allowed_ignored_helpers": ["helper"]}
        first = log(["a"], ["helper"])
        second = log(["b"])
        verify_runs(first + second, case, 2)
        for text in (first + first, second + second, first.replace("test helper", "test wrong") + second):
            with self.assertRaises(ValueError):
                verify_runs(text, case, 2)

    def test_parallel_staging_header_requires_its_own_completed_parent(self):
        name = "download_staging_contracts::staging_reopens_after_the_actual_writer_process_exits"
        text = log([name]).replace("test download", "running 1 test\ntest download")
        cargo_result(text, {})
        for invalid in (text.replace(name, "other"), text.replace("running 1 test\n", "running 1 test\n" * 2)):
            with self.assertRaises(ValueError):
                cargo_result(invalid, {})

    def test_nested_summaries_are_not_targets(self):
        case = {"child_summaries": [dict(parent="parent", child="child", status="ok", summary=[1, 0, 0, 0, 0])]}
        parent = log(["parent"]).replace("... ok", "... \n" + log(["child"]) + "ok")
        verify_runs(parent * 2, case, 2)
        for text in (parent, parent.replace("\nok\n", "\n"), log(["parent"]) * 2):
            with self.assertRaises(ValueError):
                verify_runs(text, case, 2)

    def test_native_contracts_follow_platform_and_filter(self):
        linux = native_contract("ldap_trusted_ca_engine", "linux", "offline_")
        self.assertEqual(len(linux["child_summaries"]), 2)
        with self.assertRaises(ValueError):
            cargo_result(log(["offline_a", "offline_b"], filtered=2), linux)
        for system in ("macos", "windows"):
            cargo_result(log(["offline_a", "offline_b"], filtered=2),
                         native_contract("ldap_trusted_ca_engine", system, "offline_"))
        upgrade = native_contract("upgrade_engine", "linux")
        self.assertEqual(len(upgrade["child_summaries"]), 3)
        self.assertEqual(len(upgrade["allowed_ignored_helpers"]), 3)
        blocked = native_contract("upgrade_engine", "linux", "stopped_cli_blocked_check")
        cargo_result(log(["stopped_cli_blocked_check"], filtered=29), blocked)
        self.assertEqual(len(probe_selectors("windows_managed_permissions", "windows", 4)), 4)
        with self.assertRaises(ValueError):
            probe_selectors("windows_managed_permissions", "windows", 3)
