import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import re

SOURCE = Path(__file__).resolve().parent / "host-test-cargo.py"
SPEC = importlib.util.spec_from_file_location("host_cargo", SOURCE)
HELPER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPER)


WORKFLOW = SOURCE.parents[2] / ".github/workflows/engine-tests.yml"
ENV = {
    "TEST_TOOLCHAIN": str,
    "VERYSYNC_TEST_ALLOW_HOST_CONFIGURATION": str,
    "VERYSYNC_TEST_ALLOW_SLEEP_INHIBITOR": str,
}
JOB = {
    "name": str,
    "runs-on": str,
    "strategy": {"fail-fast": bool, "matrix": {"include": [{"runner": str, "package": str}]}},
    "timeout-minutes": str,
    "defaults": {"run": {"shell": str}},
    "env": ENV,
    "steps": [{
        "name": str, "uses": str, "if": str, "env": ENV, "run": str,
        "with": {"persist-credentials": bool, "python-version": str},
    }],
}


def privileged_job(workflow):
    """Read only the block grammar used by the privileged job."""
    lines = workflow.read_text().splitlines()
    header = "  linux-host-privileged:"
    if lines.count(header) != 1:
        raise ValueError("expected one privileged job")
    cursor = lines.index(header) + 1

    def peek():
        nonlocal cursor
        while cursor < len(lines):
            line = lines[cursor]
            if line.strip() and not line.lstrip(" ").startswith("#"):
                return line
            cursor += 1
        return ""

    def block(indent, style):
        nonlocal cursor
        parts = []
        while cursor < len(lines):
            line = lines[cursor]
            if line.strip() and not line.startswith(" " * indent):
                break
            part = line[indent:]
            if part.startswith(" ") and (not parts or style.startswith(">")):
                raise ValueError("unsupported block indentation")
            parts.append(part)
            cursor += 1
        while parts and not parts[-1]:
            parts.pop()
        if not parts or (style.startswith(">") and "" in parts):
            raise ValueError("empty or unsupported folded block")
        separator = " " if style.startswith(">") else "\n"
        return separator.join(parts) + ("" if style.endswith("-") else "\n")

    def mapping(schema, indent):
        nonlocal cursor
        result = {}
        while (line := peek()) and line.startswith(" " * indent):
            entry = re.fullmatch(r"([A-Za-z_][\w-]*):(?: (\S.*))?", line[indent:])
            if not entry or entry[1] not in schema or entry[1] in result:
                raise ValueError(f"unexpected or duplicate entry at line {cursor + 1}")
            key, value = entry.groups()
            kind = schema[key]
            cursor += 1
            if isinstance(kind, (dict, list)):
                if value is not None:
                    raise ValueError(f"expected block for {key}")
                if isinstance(kind, dict):
                    value = mapping(kind, indent + 2)
                else:
                    value = []
                    prefix = " " * (indent + 2) + "- "
                    while peek().startswith(prefix):
                        # Align the first entry with the rest of this list item.
                        first = lines[cursor][len(prefix):]
                        if not first or first.startswith((" ", "#")):
                            raise ValueError("expected first key after sequence marker")
                        lines[cursor] = " " * (indent + 4) + first
                        value.append(mapping(kind[0], indent + 4))
                    if not value:
                        raise ValueError(f"empty sequence for {key}")
            elif kind is bool:
                if value not in ("true", "false"):
                    raise ValueError(f"expected boolean for {key}")
                value = value == "true"
            elif key == "run" and value in ("|", ">", "|-", ">-"):
                value = block(indent + 2, value)
            elif key == "python-version" and value == "'3.13'":
                value = "3.13"
            else:
                value = (value or "").split(" #", 1)[0].rstrip()
                plain = re.sub(r"\$\{\{ matrix\.(runner|package) \}\}", "matrix", value)
                if not re.fullmatch(r"""[A-Za-z0-9][A-Za-z0-9_./@ $()='"-]*""", plain):
                    raise ValueError(f"unsupported scalar for {key}")
            result[key] = value
        if not result:
            raise ValueError("empty mapping")
        return result

    job = mapping(JOB, 4)
    if peek() and not re.fullmatch(r"  [\w-]+:", peek()):
        raise ValueError(f"unexpected job boundary at line {cursor + 1}")
    return job


class HostTestElevationContracts(unittest.TestCase):
    def test_packet_case_keeps_the_native_process_unelevated_and_requires_its_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            artifact, env, argv = self.fixture(Path(folder))
            receipt = Path(env["VERYSYNC_HOST_TEST_RECEIPT"])
            row = json.loads(receipt.read_text()); row["case"] = HELPER.PACKET_CASE
            receipt.write_text(json.dumps(row))
            argv = [HELPER.PACKET_CASE if x == HELPER.CASE else x for x in argv]
            with patch.object(HELPER.sys, "platform", "darwin"), self.assertRaises(ValueError):
                HELPER.packet_command(argv, env)
            env["VERYSYNC_TEST_ALLOW_PACKET_CAPTURE"] = "github-actions-owned-loopback-headers"
            for host in ["darwin", "linux"]:
                with patch.object(HELPER.sys, "platform", host):
                    command = HELPER.packet_command(argv, env)
                self.assertEqual(command, [str(artifact), HELPER.PACKET_CASE, "--exact", "--test-threads=1", "--nocapture"])
                self.assertNotIn("sudo", " ".join(command))
            with patch.object(HELPER.sys, "platform", "darwin"), self.assertRaises(ValueError):
                HELPER.packet_command(argv + ["--ignored"], env)
            artifact.write_bytes(b"changed synthetic artifact")
            with patch.object(HELPER.sys, "platform", "linux"), self.assertRaises(ValueError):
                HELPER.packet_command(argv, env)

    def test_ipv6_packet_case_is_exact_pinned_unelevated_and_not_a_host_mutation(self):
        with tempfile.TemporaryDirectory() as folder:
            artifact, env, argv=self.fixture(Path(folder))
            receipt=Path(env["VERYSYNC_HOST_TEST_RECEIPT"])
            row=json.loads(receipt.read_text());row["case"]=HELPER.PACKET_IPV6_CASE
            receipt.write_text(json.dumps(row))
            argv=[HELPER.PACKET_IPV6_CASE if x==HELPER.CASE else x for x in argv]
            env["VERYSYNC_TEST_ALLOW_PACKET_CAPTURE"]="github-actions-owned-loopback-headers"
            for host in ["darwin","linux"]:
                with patch.object(HELPER.sys,"platform",host):
                    self.assertEqual(HELPER.packet_command(argv,env),[str(artifact),HELPER.PACKET_IPV6_CASE,"--exact","--test-threads=1","--nocapture"])
                    with self.assertRaises(ValueError):
                        HELPER.packet_command([HELPER.PACKET_CASE if x==HELPER.PACKET_IPV6_CASE else x for x in argv],env)
            with patch.object(HELPER.sys,"platform","linux"),self.assertRaises(ValueError):
                HELPER.root_command(argv,env)

    def test_privileged_effect_uses_both_native_linux_architectures(self):
        self.check_privileged_job(WORKFLOW)

    def check_privileged_job(self, workflow):
        job = privileged_job(workflow)
        self.assertNotIn("systemctl start", "\n".join(step.get("run", "") for step in job["steps"]))
        self.assertEqual(job["runs-on"], "${{ matrix.runner }}")
        self.assertEqual(job["strategy"]["matrix"]["include"], [
            {"runner": "ubuntu-24.04", "package": "linux-amd64-standard"},
            {"runner": "ubuntu-24.04-arm", "package": "linux-arm64-standard"},
        ])
        self.assertFalse(job["strategy"]["fail-fast"])
        self.assertEqual(job["env"], {"TEST_TOOLCHAIN": "1.89.0"})
        steps = job["steps"]
        prepare = [i for i, step in enumerate(steps) if "host-test-cargo.py prepare" in step.get("run", "")]
        self.assertEqual(len(prepare), 2)
        for index, case in zip(prepare, (HELPER.CASE, HELPER.SLEEP_CASE)):
            self.assertIn("--case " + case + " ", steps[index]["run"])
            self.assertNotIn("env", steps[index])
            run = steps[index + 1]
            scope = {"VERYSYNC_TEST_ALLOW_HOST_CONFIGURATION": HELPER.SCOPE}
            if case == HELPER.SLEEP_CASE:
                scope["VERYSYNC_TEST_ALLOW_SLEEP_INHIBITOR"] = HELPER.SCOPE
            self.assertEqual(run["env"], scope)
            self.assertIn('--cargo "$VERYSYNC_HOST_TEST_CARGO_SHIM" --test-target host_control_engine '
                          '--test-filter ' + case + ' ', run["run"])
        self.assertEqual([s for s in steps if "env" in s], [steps[i + 1] for i in prepare])
        commands = "\n".join(step.get("run", "") for step in job["steps"])
        self.assertIn('--package "${{ matrix.package }}"', commands)
        self.assertIn("host-test-cargo.py prepare", commands)
        self.assertIn("--test-filter " + HELPER.CASE, commands)
        self.assertIn("verify-owned-processes.py check-cleanup", commands)

    def test_sleep_case_needs_its_own_scope_and_keeps_exact_artifact_elevation(self):
        case = "linux_sleep_inhibitor_cases::native::privileged_native_linux_sleep_inhibitor_tracks_transfer_and_releases"
        with tempfile.TemporaryDirectory() as folder:
            artifact, env, argv = self.fixture(Path(folder))
            receipt = Path(env["VERYSYNC_HOST_TEST_RECEIPT"])
            row = json.loads(receipt.read_text()); row["case"] = case
            receipt.write_text(json.dumps(row))
            argv = [case if arg == HELPER.CASE else arg for arg in argv]
            with patch.object(HELPER.sys, "platform", "linux"), self.assertRaises(ValueError):
                HELPER.root_command(argv, env)
            env["VERYSYNC_TEST_ALLOW_SLEEP_INHIBITOR"] = HELPER.SCOPE
            with patch.object(HELPER.sys, "platform", "linux"):
                command = HELPER.root_command(argv, env)
            self.assertEqual(command[0], "/usr/bin/sudo")
            self.assertIn(str(artifact), command)
            self.assertEqual(command[-4], case)
            self.assertIn("--exact", command)
            self.assertNotIn("GITHUB_TOKEN", " ".join(command))

    def test_linux_sleep_effect_gate_has_both_native_profiles_and_separate_scope(self):
        job = privileged_job(WORKFLOW)
        self.assertEqual(job["runs-on"], "$"+"{{ matrix.runner }}")
        self.assertEqual(job["strategy"]["matrix"]["include"], [
            {"runner": "ubuntu-24.04", "package": "linux-amd64-standard"},
            {"runner": "ubuntu-24.04-arm", "package": "linux-arm64-standard"},
        ])
        copy = [s for s in job["steps"] if "run-native-copy-range-test.py" in s.get("run", "")]
        self.assertEqual(len(copy), 1)
        self.assertEqual(copy[0]["if"], "matrix.package == 'linux-amd64-standard'")
        self.assertIn("strace", copy[0]["run"])
        commands = "\n".join(step.get("run", "") for step in job["steps"])
        self.assertIn("--case " + HELPER.SLEEP_CASE, commands)
        self.assertIn("--test-filter " + HELPER.SLEEP_CASE, commands)
        self.assertIn("verify-owned-processes.py check-cleanup", commands)
        self.assertNotIn("/requestsoverride", commands)

    def test_run_first_scalars(self):
        with tempfile.TemporaryDirectory() as folder:
            workflow = Path(folder) / "engine-tests.yml"
            for style in ("|", ">", "|-", ">-"):
                with self.subTest(style=style):
                    workflow.write_text(
                        f"  linux-host-privileged:\n    steps:\n      - run: {style}\n"
                        "          echo first\n          echo second\n        name: Example\n"
                        "      - run: echo last\n"
                    )
                    separator = " " if style.startswith(">") else "\n"
                    ending = "" if style.endswith("-") else "\n"
                    self.assertEqual(privileged_job(workflow)["steps"], [
                        {"run": f"echo first{separator}echo second{ending}", "name": "Example"},
                        {"run": "echo last"},
                    ])

    def test_permission_and_command_mutations(self):
        before, body = WORKFLOW.read_text().split("  linux-host-privileged:\n")
        prepare = "      - name: Compile and identify the exact host test as the normal runner\n"
        permission = "VERYSYNC_TEST_ALLOW_HOST_CONFIGURATION"
        mutations = [
            ("indent", prepare, "         env:\n"),
            ("duplicate", prepare, "        name: Duplicate\n"),
            ("unknown", prepare, "        permissions: write-all\n"),
            ("quoted", "      TEST_TOOLCHAIN: 1.89.0\n", f'      "{permission}": {HELPER.SCOPE}\n'),
            ("flow", prepare, f"        env: {{{permission}: {HELPER.SCOPE}}}\n"),
            ("block", prepare, f"        env:\n          {permission}: {HELPER.SCOPE}\n"),
            ("run", "    steps:\n", '      - run: echo "systemctl start"\n'),
        ]
        for label, anchor, addition in mutations:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as folder:
                self.assertIn(anchor, body)
                workflow = Path(folder) / "engine-tests.yml"
                workflow.write_text(before + "  linux-host-privileged:\n"
                                    + body.replace(anchor, anchor + addition, 1))
                with self.assertRaises((ValueError, AssertionError)):
                    self.check_privileged_job(workflow)

    def fixture(self, root):
        artifact = root / "owned test executable"
        artifact.write_bytes(b"synthetic artifact; never executed")
        envfile = root / "github-env"
        args = SimpleNamespace(cargo="explicit-cargo", toolchain="1.89.0",
                               parent=root, github_env=envfile)
        row = {"reason":"compiler-artifact","target":{"name":HELPER.TARGET,"kind":["test"]},
               "profile":{"test":True},"executable":str(artifact)}
        result = SimpleNamespace(returncode=0, stderr="", stdout=json.dumps(row))
        with patch.object(HELPER.subprocess, "run", return_value=result) as build:
            values = HELPER.prepare(args)
        self.assertEqual(build.call_args.args[0][0], "explicit-cargo")
        self.assertNotIn("sudo", build.call_args.args[0])
        env = {**values,"GITHUB_ACTIONS":"true","VERYSYNC_TEST_ALLOW_HOST_CONFIGURATION":HELPER.SCOPE}
        argv = ["+1.89.0","test","--features","engine-tests","--test",HELPER.TARGET,
                "--offline","--locked",HELPER.CASE,"--","--test-threads=1","--nocapture"]
        return artifact, env, argv

    def test_only_prebuilt_pinned_exact_case_is_elevated_and_secrets_are_not_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            artifact, env, argv = self.fixture(Path(folder))
            env["GITHUB_TOKEN"] = "synthetic-private-token"
            with patch.object(HELPER.sys, "platform", "linux"):
                command = HELPER.root_command(argv, env)
            self.assertEqual(command[0], "/usr/bin/sudo")
            self.assertIn(str(artifact), command)
            self.assertIn("--exact", command)
            self.assertNotIn("GITHUB_TOKEN", " ".join(command))
            self.assertNotIn("synthetic-private-token", " ".join(command))
            self.assertEqual(command[-4], HELPER.CASE)

    def test_missing_scope_or_wrong_filter_is_refused_without_invoking_sudo(self):
        with tempfile.TemporaryDirectory() as folder:
            _, env, argv = self.fixture(Path(folder))
            for replacement in [{**env,"GITHUB_ACTIONS":"false"},
                                {**env,"VERYSYNC_TEST_ALLOW_HOST_CONFIGURATION":"missing"}]:
                with patch.object(HELPER.sys,"platform","linux"), self.assertRaises(ValueError):
                    HELPER.root_command(argv,replacement)
            with patch.object(HELPER.sys,"platform","linux"), self.assertRaises(ValueError):
                HELPER.root_command(argv[:8]+["other-case"]+argv[9:],env)

    def test_changed_artifact_or_non_linux_host_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            artifact, env, argv = self.fixture(Path(folder))
            with patch.object(HELPER.sys,"platform","darwin"), self.assertRaises(ValueError):
                HELPER.root_command(argv,env)
            artifact.write_bytes(b"changed synthetic artifact")
            with patch.object(HELPER.sys,"platform","linux"), self.assertRaises(ValueError):
                HELPER.root_command(argv,env)
