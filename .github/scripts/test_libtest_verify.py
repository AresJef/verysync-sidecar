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
        compile_fail = "src/lib.rs - (line 33) - compile fail"
        for names in ([compile_only], [compile_fail], [compile_only, compile_fail]):
            with self.subTest(names=names):
                with self.assertRaises(ValueError):
                    cargo_result(log(names), {"doc": True})
                cargo_result(log([*names, real]), {"doc": True})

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

    def test_filtered_parents_retain_child_identity_multiplicity_and_counts(self):
        upgrade = "upgrade_receipt_native::upgrade_process_contracts::"
        parent = upgrade + "native_upgrade_reopen_after_three_real_initiator_exits"
        child = upgrade + "upgrade_receipt_child"
        ldap = ["offline_private_ca_ldaps_verifies_chain_hostname_password_and_exact_cleanup",
                "offline_private_ca_starttls_refusal_with_same_certificate_ldaps_control"]
        for target, names, children, total, prefix in (
            ("upgrade_engine", [parent], [child] * 3, 29, "native_upgrade_reopen"),
            ("ldap_trusted_ca_engine", ldap, ldap, 4, "offline_private_ca_"),
            ("ldap_trusted_ca_engine", ldap[:1], ldap[:1], 4, "offline_private_ca_ldaps"),
        ):
            plain = log(names, filtered=total - len(names))
            nested = plain
            for name in names:
                replay = "".join(log([item], filtered=total - 1) for item in children
                                 if item == name or target == "upgrade_engine")
                nested = nested.replace(f"test {name} ... ok", f"test {name} ... \n{replay}ok")
            first = log(children[:1], filtered=total - 1)
            for selection in ({"test_filter": prefix}, {"exact": names}):
                case = native_contract(target, "linux", **selection)
                with self.subTest(target=target, selection=selection):
                    cargo_result(nested, case)
                    for bad in (plain, nested.replace(first, "", 1),
                                nested.replace(first, log(["wrong"], filtered=total - 1), 1),
                                nested.replace(first, log(children[:1], filtered=total - 2), 1)):
                        with self.assertRaises(ValueError):
                            cargo_result(bad, case)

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
