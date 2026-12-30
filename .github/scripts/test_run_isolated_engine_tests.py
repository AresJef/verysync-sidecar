"""Real loopback safety/credential controls for the explicit test-only proxy."""
import hashlib
import http.client
import os
import re
from importlib import import_module
import importlib.util
import io
import json
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
from http.server import BaseHTTPRequestHandler

inventory = import_module("check-test-inventory")
SOURCE = Path(__file__).resolve().parent / "run-isolated-engine-tests.py"
SPEC = importlib.util.spec_from_file_location("isolated_engine_tests", SOURCE)
HELPER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPER)


RUST_TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|r(?P<hashes>#*)".*?"(?P=hashes)|"(?:\\.|[^"\\])*"', re.S)


def rust_string(token):
    if token.startswith("r"):
        return token[token.index('"') + 1:token.rindex('"')]

    def unescape(match):
        escape = match[1]
        if escape.startswith("u{"):
            return chr(int(escape[2:-1].replace("_", ""), 16))
        if escape.startswith("x"):
            return chr(int(escape[1:], 16))
        if escape.startswith("\n"):
            return ""
        return {"n": "\n", "r": "\r", "t": "\t", "0": "\0", '"': '"', "'": "'", "\\": "\\"}[escape]

    return re.sub(r"\\(u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|\n\s*|.)", unescape, token[1:-1])


def arguments(code):
    """Split a call after its opening parenthesis, with literals already masked."""
    depth = start = 0
    for index, char in enumerate(code):
        if depth == 0 and char in ",)":
            if code[start:index].strip():
                yield code[start:index].strip()
            if char == ")":
                return
            start = index + 1
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
    raise ValueError("unterminated call")


def unwrap_state(expression):
    expression = expression.lstrip("&").strip()
    wrapper = re.fullmatch(
        r"(?:verysync_sidecar::)?LocalAbsolutePath::(?:parse|new)\((.*?)\)(?:\?|\.unwrap\(\)|\.expect\(@\d+\))?",
        expression, re.S)
    if wrapper:
        argument, = arguments(wrapper[1] + ")")
        if wrapper[1].strip().removesuffix(",").strip() != argument:
            raise ValueError(expression)
        return argument.lstrip("&").strip()
    return expression


def latest_binding(name, before):
    """Reject unproven assignments and bindings whose block has ended."""
    local = rf"let\s+(?:(?:mut\s+)?{name}\b|\([^;=]*\b{name}\b[^;=]*\))"
    pattern = rf"\b(?:{local}|{name}\b)\s*(?::[^;=]+)?=(?!=|>)"
    bindings = list(re.finditer(pattern, before))
    if not bindings:
        raise ValueError(name)
    binding = bindings[-1]
    depth = 0
    for brace in re.findall(r"[{}]", before[binding.end():]):
        depth += 1 if brace == "{" else -1
        if depth < 0:
            raise ValueError(name)
    return binding


def state_path(expression, before, literals, settings=None):
    """Resolve a fixture state argument back through preceding local bindings."""
    expression = unwrap_state(expression)
    if reused := re.fullmatch(r"(\w+)\.state_directory\(\)", expression):
        binding = latest_binding(reused[1], before)
        key = (reused[1], binding.start())
        if not settings or key not in settings:
            raise ValueError(expression)
        return settings[key]
    base = re.match(r"(\w+)(?:\s*\.path\(\))?", expression)
    if not base:
        raise ValueError(expression)
    name = base[1]
    binding = latest_binding(name, before)
    if not re.match(r"let\s+(?:mut\s+)?\w+", binding[0]):
        raise ValueError(expression)
    value, separator, _ = before[binding.end():].partition(";")
    if not separator:
        raise ValueError(expression)
    value = value.strip()
    if re.search(r"\b(?:tempdir(?:_in|_with_prefix)?|TempDir::\w+)\s*\(", value):
        if re.search(r"\.\s*join\s*\(", value):
            raise ValueError(value)
        path = ""
    else:
        if ".restore_to(" in value:
            value = next(arguments(value.split(".restore_to(", 1)[1]))
        path = state_path(value, before[:binding.start()], literals, settings)

    rest = expression[base.end():].strip()
    while rest:
        join = re.match(r"\.\s*join\s*\(", rest)
        if not join:
            raise ValueError(expression)
        tail = rest[join.end():].lstrip()
        arg, = arguments(tail)
        if arg in literals:
            child = rust_string(literals[arg])
        elif formatted := re.fullmatch(r"format!\((@\d+)\)", arg):
            # These fixtures use bounded integer loop indices.
            template = rust_string(literals[formatted[1]])
            loop = re.search(r"for index in 0\.\.(\d+)\s*\{", before)
            if not loop or not template.endswith("{index}"):
                raise ValueError(arg)
            child = template.format(index=int(loop[1]) - 1)
        elif index := re.fullmatch(r"(\w+)\.to_string\(\)", arg):
            enumerated = re.search(
                rf"for \({index[1]}, \w+\) in \[(\d+(?:,\s*\d+)*)\]\.into_iter\(\)\.enumerate\(\)", before)
            if not enumerated:
                raise ValueError(arg)
            child = str(enumerated[1].count(","))
        else:
            raise ValueError(arg)
        path += "/" + child
        rest = tail[len(arg):].lstrip().removeprefix(")").strip()
    return path


def socket_suffixes(source, filename="<fixture>"):
    """Check literal tempfile prefixes against state paths in the same Rust function.

    Mask strings and comments before splitting calls so delimiters inside a
    literal never change the parsed arguments. Preserve lines for diagnostics.
    """
    literals = {}

    def mask(match):
        token = match[0]
        if token.startswith("/"):
            return "\n" * token.count("\n") + " "
        key = f"@{len(literals)}"
        literals[key] = token
        return key + "\n" * token.count("\n")

    code = RUST_TOKEN.sub(mask, source)
    starts = [0, *(m.start() for m in re.finditer(r"\bfn\s+\w+", code)), len(code)]
    for start, end in zip(starts, starts[1:]):
        body = code[start:end]
        if "tempdir" not in body and "TempDir::" not in body:
            continue
        prefixes = []
        children = set()
        settings = {}
        for call in re.finditer(
                r"(\.prefix|\bTempDir::(?:new_with_prefix|with_prefix)|\btempdir_with_prefix|"
                r"\boptions|\bManagedOptions::new|\bowned_old(?:_with_app_settings)?)\s*\(", body):
            before = body[:call.start()]
            if call[1] == ".prefix" and before.endswith("IndexBrowseOptions::default()"):
                continue
            try:
                args = list(arguments(body[call.end():]))
                if call[1] == "ManagedOptions::new" or (call[1] == "options" and args):
                    binding = re.search(r"\blet\s+(?:mut\s+)?(\w+)\s*=\s*(?:\w+::)*$", before)
                    # The new binding is not in scope inside its own initializer.
                    scope = before[:binding.start()] if binding else before
                    state = args[-1] if call[1] == "options" else args[1]
                    child = state_path(state, scope, literals, settings)
                    children.add(child)
                    if binding:
                        settings[binding[1], binding.start()] = child
                elif call[1].startswith("owned_old"):
                    # owned_old_with_app_settings passes root.join("c") to options.
                    child = state_path(args[0], before, literals, settings) + "/c"
                    children.add(child)
                    binding = re.search(r"let \([^,]+,\s*(\w+),[^)]+\)\s*=\s*$", before)
                    if binding:
                        settings[binding[1], binding.start()] = child
                elif call[1] != "options":
                    prefix = re.sub(r"if cfg!\(windows\)\s*\{[^}]*\}\s*else\s*\{\s*(@\d+)\s*\}",
                                    r"\1", args[0])
                    prefixes.append(rust_string(literals[prefix]))
            except (ValueError, KeyError, IndexError, StopIteration) as error:
                line = code.count("\n", 0, start + call.start()) + 1
                raise AssertionError(f"{filename}:{line}: unresolved socket path in {call[1]}: {error}") from error

        # Explicit Unix endpoints outside options (including EngineFixture).
        for endpoint in re.finditer(r'(\w+(?:\.path\(\))?)\.join\((@\d+)\)', body):
            if rust_string(literals[endpoint[2]]) == "gui.sock":
                try:
                    children.add(state_path(endpoint[1], body[:endpoint.start()], literals))
                except ValueError as error:
                    line = code.count("\n", 0, start + endpoint.start()) + 1
                    raise AssertionError(f"{filename}:{line}: unresolved Unix endpoint: {error}") from error
        if not prefixes and not children:
            continue
        # Unprefixed tempfile builders use ".tmp". Also check the prefix alone
        # for helpers that create the directory and return it to another caller.
        for prefix in prefixes or [".tmp"]:
            for child in children or {""}:
                yield f"/{prefix}XXXXXX{child}/gui.sock"


class SocketContracts(unittest.TestCase):
    def checked_suffixes(self, source, filename="<fixture>"):
        suffixes = set(socket_suffixes(source, filename))
        for suffix in suffixes:
            size = len(suffix.encode("utf-8"))
            self.assertLessEqual(size, HELPER.RESERVED_UNIX_SOCKET_SUFFIX_BYTES,
                                 f"{filename}: {size} bytes: {suffix}")
        return suffixes

    def test_tempfile_socket_budget(self):
        suffixes = set()
        root = SOURCE.parents[2]
        for path in inventory.source_files(root, root / "tests"):
            if path.suffix != ".rs":
                continue
            found = self.checked_suffixes(path.read_text(encoding="utf-8"), path)
            if path.name == "maintenance_engine.rs":
                expected = "/vpaths-XXXXXX/owned state \u4e8c/gui.sock"
                self.assertIn(expected, found)
                self.assertEqual(len(expected.encode()), 39)
            suffixes.update(found)
        self.assertIn("/vsx-XXXXXX/state/gui.sock", suffixes)
        self.assertIn("/vs-test-XXXXXX/gui.sock", suffixes)
        self.assertIn("/vs-receive-permissions-XXXXXX/receiver/gui.sock", suffixes)
        self.assertIn("/vsd \u4e2d\u6587 spaces-XXXXXX/private state/gui.sock", suffixes)
        self.assertEqual(HELPER.RESERVED_UNIX_SOCKET_SUFFIX_BYTES, 50)
        self.assertEqual(HELPER.MAX_UNIX_TMPDIR_BYTES, 53)
        fixture = 'tempfile::Builder::new().prefix("' + "x" * 40 + '").tempdir()?'
        with self.assertRaisesRegex(AssertionError, "56 bytes"):
            self.checked_suffixes(fixture)

    def test_socket_budget_rejects_linked_rust_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            (root / "tests").mkdir(parents=True)
            target = Path(directory) / "outside.rs"
            target.write_bytes(b"\xff")
            (root / "tests/linked.rs").symlink_to(target)
            with patch(__name__ + ".SOURCE", root / ".github/scripts/driver.py"):
                with self.assertRaisesRegex(ValueError, r"tests/linked.rs:1 \[link\]"):
                    self.test_tempfile_socket_budget()

    def test_bound_state_and_raw_prefix_budget(self):
        fixture = r'''
            let root = tempfile::Builder::new().prefix(PREFIX).tempdir()?.keep();
            let state_input = root.join("owned state \u{4e8c}");
            options(&state_input)?;
        '''
        for literal in ('"{}"', 'r"{}"', 'r#"{}"#'):
            with self.subTest(literal=literal):
                short = fixture.replace("PREFIX", literal.format("x" * 18))
                self.assertEqual(self.checked_suffixes(short), {"/" + "x" * 18 + "XXXXXX/owned state \u4e8c/gui.sock"})
                long = fixture.replace("PREFIX", literal.format("x" * 19))
                with self.assertRaisesRegex(AssertionError, "51 bytes: .*owned state \u4e8c/gui.sock"):
                    self.checked_suffixes(long)

    def test_managed_constructor_tracks_nested_paths_and_escapes(self):
        fixture = r'''
            let dir = tempfile::Builder::new().prefix(r#"ab"c"#).tempdir()?;
            let parent = dir.path().join("a\"b").join(r"sub");
            ManagedOptions::new(program, &parent.join("x\\y"), endpoint)?;
        '''
        self.assertEqual(self.checked_suffixes(fixture), {r'/ab"cXXXXXX/a"b/sub/x\y/gui.sock'})

    def test_typed_state_paths_preserve_known_suffixes_and_reject_unknowns(self):
        root = 'let root = tempfile::tempdir()?; let state = root.path().join("typed");'
        for argument in ("LocalAbsolutePath::new(state)?", "verysync_sidecar::LocalAbsolutePath::parse(&state).unwrap()"):
            call = root + f"let typed = {argument}; ManagedOptions::new(p, typed, endpoint)?;"
            self.assertEqual(self.checked_suffixes(call), {"/.tmpXXXXXX/typed/gui.sock"})
            with self.assertRaisesRegex(AssertionError, "unresolved socket path"):
                self.checked_suffixes(call.replace("state =", "other ="))

    def test_state_reuse_through_typed_bindings_and_restore(self):
        fixture = r'''
            let root = tempfile::tempdir()?;
            let restored = backup.restore_to(LocalAbsolutePath::parse(root.path().join("x"))?).await?;
            let base = options(&restored)?;
            let state = LocalAbsolutePath::parse(base.state_directory()).unwrap();
            ManagedOptions::new(p, state, endpoint)?;
        '''
        self.assertEqual(self.checked_suffixes(fixture), {"/.tmpXXXXXX/x/gui.sock"})
        for invalid in ("unknown.state_directory()", "root.path()).or_else(dynamic"):
            with self.assertRaisesRegex(AssertionError, "unresolved socket path"):
                self.checked_suffixes(fixture.replace("base.state_directory()", invalid))

    def test_rebound_settings_and_paths_cannot_reuse_a_short_suffix(self):
        fixture = """
            let root = tempfile::tempdir()?;
            let mut state = root.path().join("x");
            let mut base = options(&state)?;
            REBIND
            ManagedOptions::new(p, LocalAbsolutePath::parse(base.state_directory())?, endpoint)?;
        """
        self.assertEqual(self.checked_suffixes(fixture.replace("REBIND", "")), {"/.tmpXXXXXX/x/gui.sock"})
        for change in ("let base = choose_settings(base, fallback)?;", "base = fallback;",
                       "let base: Settings = fallback;", "{ let base = options(&state)?; }"):
            with self.subTest(change=change), self.assertRaisesRegex(AssertionError, "unresolved socket path"):
                self.checked_suffixes(fixture.replace("REBIND", change))
        with self.assertRaisesRegex(AssertionError, "unresolved socket path"):
            self.checked_suffixes(fixture.replace("let mut base", "state = fallback; let mut base"))

    def test_unknown_state_path_reports_source_location(self):
        root = 'let root = tempfile::Builder::new().prefix("a").tempdir()?;\n'
        for call in ("options(&root.join(dynamic))", "ManagedOptions::new(p, &unknown, endpoint)"):
            with self.assertRaisesRegex(AssertionError, r"example\.rs:2: unresolved socket path"):
                self.checked_suffixes(root + call, "example.rs")

    def test_tmpdir_uses_encoded_bytes_and_fallback(self):
        if os.name == "nt":
            HELPER.validate_unix_socket_tmpdir({"TMPDIR": "x" * 100})
            return
        short = "/a \u4e2d" + "x" * (53 - len(os.fsencode("/a \u4e2d")))
        env = {"TMPDIR": short + "///"}
        HELPER.validate_unix_socket_tmpdir(env)
        self.assertEqual(env["TMPDIR"], short + "///")
        with patch.object(tempfile, "gettempdir", return_value=short + "x"):
            for env in ({}, {"TMPDIR": ""}, {"TMPDIR": short + "x"}):
                with self.assertRaisesRegex(ValueError, "54 bytes.*53 bytes"):
                    HELPER.validate_unix_socket_tmpdir(env)

    def test_both_wrappers_refuse_long_raw_and_resolved_paths_before_side_effects(self):
        if os.name == "nt":
            return
        tracker_spec = importlib.util.spec_from_file_location(
            "tracker", SOURCE.with_name("run-official-tracker-test.py"))
        tracker = importlib.util.module_from_spec(tracker_spec)
        tracker_spec.loader.exec_module(tracker)
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            root = Path(directory).resolve()
            def child(size):
                return root / ("x" * (size - len(os.fsencode(root)) - 1))
            alias = child(48)
            child(56).mkdir()
            alias.symlink_to(child(56))
            evidence = root / "evidence"
            binary = root / "synthetic"
            binary.touch()
            for module, proxy, flags in (
                (HELPER, "BlockedProxy", ["--test-target", "engine_control"]),
                (tracker, "TrackerProxy", ["--allow-official-tracker"]),
            ):
                argv = [str(SOURCE), "--cargo", sys.executable, "--toolchain", "test",
                        "--evidence-dir", str(evidence), *flags]
                for path, size in ((child(54), 54), (alias, 56)):
                    env = {"TMPDIR": str(path), "VERYSYNC_TEST_BINARY": str(binary),
                           "VERYSYNC_TEST_BINARY_SHA256": hashlib.sha256(b"").hexdigest()}
                    with patch.dict(os.environ, env), patch.object(sys, "argv", argv), \
                            patch.object(module, proxy) as server, patch.object(HELPER.subprocess, "Popen") as run:
                        with self.assertRaisesRegex(ValueError, f"{size} bytes.*53 bytes"):
                            module.main()
                        server.assert_not_called()
                        run.assert_not_called()
                        self.assertFalse(evidence.exists())


class WindowsFixtureAcl(unittest.TestCase):
    user = bytes.fromhex("01020000000000051500000001000000")
    system = bytes.fromhex("010100000000000512000000")

    @staticmethod
    def acl(*entries):
        body = b"".join(entries)
        return struct.pack("<BBHHH", 2, 0, 8 + len(body), len(entries), 0) + body

    def test_only_two_full_control_grants_survive_readback(self):
        owner = HELPER.fixture_ace(self.user, 3)
        system = HELPER.fixture_ace(self.system, 3)
        HELPER.verify_fixture_dacl(self.acl(system, owner), True, True, self.user)
        for protected, entries in (
            (False, (owner, system)),
            (True, (owner, system, HELPER.fixture_ace(b"other", 3))),
            (True, (owner, owner)),
            (True, (owner, HELPER.fixture_ace(self.system, 0x13))),
            (True, (owner, HELPER.fixture_ace(self.system, 0x0b))),
            (True, (owner, b"\x01" + system[1:])),
            (True, (owner, system[:4] + bytes(4) + system[8:])),
        ):
            with self.subTest(protected=protected, count=len(entries)), self.assertRaises(ValueError):
                HELPER.verify_fixture_dacl(self.acl(*entries), protected, True, self.user)

    def test_marker_inherits_only_private_file_grants(self):
        grants = [HELPER.fixture_ace(sid, 0x10) for sid in (self.system, self.user)]
        HELPER.verify_fixture_dacl(self.acl(*grants), False, False, self.user)
        with self.assertRaises(ValueError):
            HELPER.verify_fixture_dacl(self.acl(*grants, grants[0]), False, False, self.user)
        with self.assertRaises(ValueError):
            HELPER.verify_fixture_dacl(self.acl(*grants), True, True, self.user)

    def test_native_initialization_reads_back_the_descriptor_before_success(self):
        import ctypes
        from contextlib import nullcontext

        security = MagicMock()
        kernel = MagicMock()
        sid = ctypes.create_string_buffer(self.user)
        acl = ctypes.create_string_buffer(256)

        def token_info(token, kind, buffer, capacity, size):
            ctypes.c_void_p.from_buffer(buffer).value = ctypes.addressof(sid)
            return 1

        def set_security(handle, kind, flags, owner, group, grants, sacl):
            acl.raw = grants.raw
            return 0

        def read_security(handle, kind, flags, owner, group, grants, sacl, descriptor):
            owner._obj.value = ctypes.addressof(sid)
            grants._obj.value = ctypes.addressof(acl)
            descriptor._obj.value = 1
            return 0

        def protected(descriptor, control, revision):
            control._obj.value = 0x1000
            return 1

        security.GetTokenInformation.side_effect = token_info
        security.GetLengthSid.return_value = len(self.user)
        security.SetSecurityInfo.side_effect = set_security
        security.GetSecurityInfo.side_effect = read_security
        security.GetSecurityDescriptorControl.side_effect = protected
        security.EqualSid.return_value = 1
        libraries = {"advapi32": security, "kernel32": kernel}
        with patch.object(ctypes, "WinDLL", side_effect=libraries.__getitem__, create=True), \
                patch.object(HELPER, "windows_fixture_handle", return_value=nullcontext(1)), \
                patch.object(Path, "iterdir", return_value=()), \
                patch.object(sys, "stdout", io.StringIO()):
            for initialize, expected in ((True, 0), (False, 0), (False, 1)):
                if expected:
                    acl[4] = 3
                request = json.dumps(["synthetic", [2, 3], True, initialize])
                with patch.dict(os.environ, FIXTURE_ACL_REQUEST=request):
                    self.assertEqual(HELPER.windows_acl_worker(), expected)
        self.assertEqual(security.SetSecurityInfo.call_count, 1)
        self.assertEqual(security.GetSecurityInfo.call_count, 3)
        self.assertEqual(kernel.LocalFree.call_count, 3)

    def test_deadline_reaps_worker_and_reports_only_last_unfinished_stage(self):
        for records, stage in ((b"", "startup"), (b"startup 1\n", "initialize"),
                               (b"startup 1\ninitialize 2\n", "readback")):
            with self.subTest(stage=stage), patch.object(subprocess, "Popen") as launch, \
                    patch.object(sys, "stderr", io.StringIO()) as log:
                worker = launch.return_value.__enter__.return_value
                worker.stdout = io.BytesIO(records)
                worker.returncode = None
                worker.wait.side_effect = [subprocess.TimeoutExpired("private-value", 15), 1]
                with self.assertRaises(ValueError) as caught:
                    HELPER.windows_fixture_acl("private-value", (2, 3), True, True)
                worker.kill.assert_called_once()
                self.assertEqual(worker.wait.call_count, 2)
                self.assertLessEqual(worker.wait.call_args_list[0].kwargs["timeout"], 15)
                self.assertIn(f"stage={stage} outcome=timeout", log.getvalue())
                self.assertNotIn("private-value", log.getvalue() + str(caught.exception))

    def test_wrong_type_reparse_and_missing_identity_fail_before_acl(self):
        import stat
        path = MagicMock()
        info = path.lstat.return_value
        info.st_mode = stat.S_IFDIR
        info.st_ino = 42
        info.st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT
        with self.assertRaises(ValueError):
            HELPER.fixture_entry(path, True)
        info.st_file_attributes = 0
        with self.assertRaises(ValueError):
            HELPER.fixture_entry(path, False)
        info.st_ino = 0
        with self.assertRaises(ValueError):
            HELPER.fixture_entry(path, True)

    def test_failed_initialization_removes_only_the_original_empty_root(self):
        real_identity = HELPER.fixture_identity
        for case in ("empty", "replaced", "occupied", "unknown"):
            with self.subTest(case=case), tempfile.TemporaryDirectory(dir=None if os.name == "nt" else "/tmp") as parent:
                root = Path(parent) / "run"
                root.mkdir(mode=0o700)

                def fail(path, **kwargs):
                    if not kwargs.get("initialize"):
                        return real_identity(path, **kwargs)
                    if case == "replaced":
                        path.rename(path.with_name("saved"))
                        path.mkdir(mode=0o700)
                    elif case == "occupied":
                        (path / "record").touch()
                    raise ValueError("initialization failed")

                env = {}
                with patch.object(tempfile, "mkdtemp", return_value=str(root)), \
                        patch.object(HELPER, "fixture_identity", side_effect=fail), \
                        patch.object(sys, "stderr", io.StringIO()), self.assertRaises(ValueError):
                    if case == "unknown":
                        with patch.object(HELPER, "fixture_entry", side_effect=ValueError):
                            HELPER.create_fixture_root(env, None)
                    else:
                        HELPER.create_fixture_root(env, None)
                self.assertNotIn(HELPER.FIXTURE_ROOT, env)
                self.assertEqual(root.exists(), case != "empty")
                if case == "replaced":
                    self.assertTrue(root.with_name("saved").is_dir())
                if case == "occupied":
                    self.assertTrue((root / "record").is_file())


class FixtureHandoff(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=None if os.name == "nt" else "/tmp")
        self.addCleanup(temporary.cleanup)
        self.short = Path(temporary.name)
        self.env = dict(os.environ, TMPDIR=str(self.short), VERYSYNC_SHORT_TMPDIR=str(self.short),
                        VERYSYNC_TEST_BINARY=str(self.short / "synthetic-image"))
        self.env.pop("VERYSYNC_TEST_EMULATOR_SHA256", None)
        self.root, self.original = HELPER.create_fixture_root(self.env, self.short / "evidence")
        self.addCleanup(self.remove_synthetic_root)
        self.assertFalse(self.root.resolve().is_relative_to(self.short.resolve()))

    def remove_synthetic_root(self):
        if self.root.exists():
            self.assertEqual(HELPER.fixture_identity(self.root), self.original)
            shutil.rmtree(self.root)

    def instance(self, leaf="vs-test-abc123", verdict="released"):
        home = self.root / leaf
        home.mkdir(mode=0o700)
        device, inode = HELPER.fixture_identity(home, initialize=True)
        (home / "key.pem").write_bytes(b"synthetic-secret")
        marker = home.with_suffix("." + verdict)
        with open(marker, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as record:
            record.write(f"{self.root.name} {leaf} {device} {inode}\n".encode("ascii"))
        return home, marker

    def finish(self, status=0):
        with patch.object(sys, "stderr", io.StringIO()) as log:
            result = HELPER.finish_fixtures(self.root, self.original, self.env, status)
        self.diagnostics = log.getvalue()
        for private in (str(self.root), self.root.name, str(self.short), "vs-test-abc123"):
            self.assertNotIn(private, self.diagnostics)
        self.assertNotIn("synthetic-secret", log.getvalue())
        return result

    def test_full_width_identity_requires_both_high_halves(self):
        home, marker = self.instance()
        device, inode = (1 << 63) + 12345, (1 << 127) + 67890
        real_identity = HELPER.fixture_identity

        def identity(path, **kwargs):
            observed = real_identity(path, **kwargs)
            return (device, inode) if path == home else observed

        with patch.object(HELPER, "fixture_identity", side_effect=identity):
            for volume, index in ((12345, inode), (device, 67890), (device, inode)):
                marker.write_bytes(f"{self.root.name} {home.name} {volume} {index}\n".encode("ascii"))
                if (volume, index) == (device, inode):
                    self.assertEqual(self.finish(), 0)
                    self.assertFalse(self.root.exists())
                    continue
                self.assertEqual(self.finish(), 1)
                self.assertTrue(home.is_dir() and marker.is_file())
                self.assertIn("stage=record_mismatch", self.diagnostics)
                self.assertIn(f"device_match={volume == device}", self.diagnostics)
                self.assertIn(f"inode_match={index == inode}", self.diagnostics)
                for value in (volume, index, device, inode):
                    self.assertNotIn(str(value), self.diagnostics)

    def test_replaced_marker_with_identical_contents_is_rejected(self):
        home, marker = self.instance()
        real_identity = HELPER.fixture_identity

        def replace_after_stat(path, **kwargs):
            observed = real_identity(path, **kwargs)
            if path == marker:
                saved = marker.rename(self.root / "saved")
                marker.write_bytes(saved.read_bytes())
                marker.chmod(0o600)
            return observed

        with patch.object(HELPER, "fixture_identity", side_effect=replace_after_stat):
            self.assertEqual(self.finish(), 1)
        self.assertIn("stage=marker_changed", self.diagnostics)
        self.assertTrue(home.is_dir() and marker.is_file())

    def test_linked_marker_and_changed_root_preserve_home(self):
        home, marker = self.instance()
        alias = self.root / "alias"
        os.link(marker, alias)
        self.assertEqual(self.finish(), 1)
        self.assertIn("stage=marker_identity", self.diagnostics)
        self.assertTrue(alias.is_file() and marker.is_file() and home.is_dir())
        alias.unlink()
        changed = (self.original[0], self.original[1] ^ 1)
        with patch.object(self, "original", changed):
            self.assertEqual(self.finish(), 1)
            self.assertIn("stage=root_identity", self.diagnostics)
            self.assertTrue(home.is_dir() and marker.is_file())

    def test_only_released_instance_is_removed_when_sibling_is_pending(self):
        first, marker = self.instance()
        second, pending = self.instance("vs-test-def456", "pending")
        self.assertNotEqual(self.finish(), 0)
        self.assertFalse(first.exists() or marker.exists())
        self.assertEqual((second / "key.pem").read_bytes(), b"synthetic-secret")
        self.assertTrue(pending.is_file())
        self.assertEqual(self.finish(7), 7)

    def test_missing_corrupt_conflicting_and_replaced_records_preserve_state(self):
        home, marker = self.instance()
        valid = marker.read_bytes()
        marker.unlink()
        self.assertNotEqual(self.finish(), 0)
        self.assertIn("stage=marker_set", self.diagnostics)
        marker.write_bytes(os.fsencode(self.short) + b" synthetic-secret")
        marker.chmod(0o600)
        self.assertNotEqual(self.finish(), 0)
        self.assertTrue(self.short.is_dir())
        marker.write_bytes(valid)
        conflict = home.with_suffix(".retained")
        conflict.touch()
        self.assertNotEqual(self.finish(), 0)
        self.assertIn("stage=marker_set", self.diagnostics)
        conflict.unlink()
        original = self.root / "saved"
        home.rename(original)
        home.mkdir(mode=0o700)
        HELPER.fixture_identity(home, initialize=True)
        self.assertNotEqual(self.finish(), 0)
        self.assertTrue(home.is_dir() and marker.exists())
        self.assertEqual((original / "key.pem").read_bytes(), b"synthetic-secret")

    def test_process_or_deletion_failure_preserves_release_and_original_exit(self):
        home, marker = self.instance()
        with patch.object(HELPER, "verify_fixture_processes", side_effect=subprocess.CalledProcessError(1, [])):
            self.assertEqual(self.finish(9), 9)
            self.assertNotEqual(self.finish(), 0)
        error = PermissionError(13, "synthetic-secret", str(home))
        error.winerror = 32
        with patch.object(HELPER.shutil, "rmtree", side_effect=error):
            self.assertNotEqual(self.finish(), 0)
        self.assertIn("stage=remove_home", self.diagnostics)
        self.assertIn("winerror=32", self.diagnostics)
        self.assertIn("errno=13", self.diagnostics)
        self.assertTrue(home.is_dir() and marker.is_file())
        self.assertEqual(self.finish(), 0)
        self.assertFalse(self.root.exists())

    def test_successful_child_requires_release_even_after_caught_panic(self):
        # Exercise main, the actual independent image verifier and the log gate.
        # Replace Cargo alone, so Windows ACL tools still run normally.
        launch = subprocess.Popen
        for verdict in ("pending", "released"):
            evidence = self.short / verdict
            argv = [str(SOURCE), "--cargo", sys.executable, "--toolchain", "synthetic",
                    "--test-target", "runtime_engine", "--test-filter", "synthetic::",
                    "--evidence-dir", str(evidence)]
            env = dict(self.env, VERYSYNC_FIXTURE_ROOT="inherited", VERYSYNC_TEST_BINARY_SHA256="0" * 64)

            def child(command, **kwargs):
                if command[1] != "+synthetic":
                    return launch(command, **kwargs)
                self.root = Path(kwargs["env"]["VERYSYNC_FIXTURE_ROOT"])
                self.assertNotEqual(str(self.root), "inherited")
                self.original = HELPER.fixture_identity(self.root)
                self.instance(verdict=verdict)
                process = MagicMock()
                process.__enter__.return_value = process
                process.stdout = iter(["running 1 test\n", "test synthetic::caught ... ok\n",
                                       "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
                                       "1 filtered out; finished in 0s\n"])
                process.wait.return_value = 0
                return process

            self.remove_synthetic_root()
            with patch.object(sys, "argv", argv), patch.dict(os.environ, env, clear=True), \
                    patch.object(subprocess, "Popen", side_effect=child), \
                    patch.object(sys, "stdout", io.StringIO()), patch.object(sys, "stderr", io.StringIO()):
                status = HELPER.main()
            self.assertEqual(status, int(verdict == "pending"))
            self.assertEqual(self.root.exists(), verdict == "pending")
            self.assertNotIn("synthetic-secret", (evidence / "proxy-observations.json").read_text())


class ProxyContracts(unittest.TestCase):
    def test_drain_waits_for_late_handler_failure_without_disclosing_input(self):
        release = threading.Event()

        def fail(*args):
            release.wait(5)
            raise RuntimeError("private request")

        with HELPER.BlockedProxy() as proxy, patch.object(proxy, "finish_request", fail):
            with socket.socket() as request:
                proxy.process_request(request, ("127.0.0.1", 1))
                try:
                    with self.assertRaises(TimeoutError):
                        proxy.drain(timeout=0)
                finally:
                    release.set()
                with self.assertRaisesRegex(RuntimeError, "^Isolated proxy handler failures: 1$"):
                    proxy.drain(timeout=5)
                self.assertEqual(proxy.active_handlers, 0)

    def test_controlled_metadata_requires_exclusive_pinned_mode(self):
        argv = [str(SOURCE), "--toolchain", "synthetic", "--test-target", "upgrade_engine",
                "--evidence-dir", "unused", "--serve-controlled-upgrade-metadata"]
        for flags in ([], ["--serve-pinned-upgrade-archive", "--allow-upgrade-metadata"],
                      ["--serve-pinned-upgrade-archive", "--blocked-upgrade-check"]):
            with self.subTest(flags=flags), patch.object(sys, "argv", argv + flags):
                with self.assertRaisesRegex(ValueError, "controlled metadata requires"):
                    HELPER.main()

    def test_tracker_override_counts_as_official_tunnel(self):
        class TrackerProxy(HELPER.BlockedProxy):
            def upgrade_metadata_target(self, method, target):
                if method == "CONNECT" and target == "control.verysync.cn:443":
                    return ("control.verysync.cn", 443)
                return None

        with TrackerProxy(upgrade_metadata=True) as proxy:
            client, request = socket.socketpair()
            upstream, peer = socket.socketpair()
            with client, request, upstream, peer:
                client.sendall(b"CONNECT control.verysync.cn:443 HTTP/1.1\r\n\r\n")
                client.shutdown(socket.SHUT_WR)
                with patch.object(socket, "create_connection", return_value=upstream) as connect:
                    HELPER.BlockRequest(request, ("127.0.0.1", 0), proxy)
                self.assertEqual(proxy.upgrade_connections, 1)
                self.assertEqual(proxy.controlled_upgrade_metadata_connections, 0)
                connect.assert_called_once_with(("control.verysync.cn", 443), timeout=10)

    def test_controlled_metadata_loopback_tls_and_cleanup(self):
        with HELPER.BlockedProxy() as proxy:
            worker = threading.Thread(target=proxy.serve_forever, args=(0.01,), daemon=True)
            worker.start()
            try:
                with HELPER.controlled_metadata(proxy) as cert:
                    if HELPER.os.name != "nt":
                        self.assertEqual(cert.parent.stat().st_mode & 0o777, 0o700)
                    target = ("127.0.0.1", proxy.controlled_upgrade_metadata_port)
                    self.assertEqual(
                        proxy.controlled_upgrade_metadata_target("CONNECT", "upgrades.verysync.cn:443"), target
                    )
                    self.assertIsNone(proxy.upgrade_metadata_target("CONNECT", "upgrades.verysync.cn:443"))
                    context = ssl.create_default_context(cafile=str(cert))
                    for method, path, status in (("GET", "/meta.json", 200), ("GET", "/other", 404),
                                                 ("POST", "/meta.json", 404)):
                        client = http.client.HTTPSConnection(*proxy.server_address, context=context, timeout=5)
                        client.set_tunnel("upgrades.verysync.cn", 443)
                        try:
                            client.request(method, path)
                            response = client.getresponse()
                            self.assertEqual(response.status, status)
                            body = response.read()
                            if status == 200:
                                self.assertEqual(response.getheader("Content-Type"), "application/json")
                                feed = json.loads(body)
                        finally:
                            client.close()
                    assets = []
                    for platform in ("linux-amd64", "linux-arm64", "macos-amd64", "macos-arm64", "windows-amd64"):
                        extension = "tar.gz" if platform.startswith("linux") else "zip"
                        name = f"verysync-{platform}-v2.33.2.{extension}"
                        url = f"http://dl-cn.verysync.com/releases/v2.33.2/{name}"
                        assets.append({"name": name, "url": url, "browser_download_url": url})
                    self.assertEqual(feed, [{"tag_name": "v2.33.2", "prerelease": False, "assets": assets}])
                    for host in ("cdn.jsdelivr.net", "raw.githubusercontent.com", "unexpected.invalid"):
                        with socket.create_connection(proxy.server_address, timeout=2) as client:
                            client.sendall(f"CONNECT {host}:443 HTTP/1.1\r\n\r\n".encode())
                            self.assertTrue(client.recv(4096).startswith(b"HTTP/1.1 501"))
                        self.assertEqual(proxy.observed["CONNECT", host], 1)
                    self.assertEqual(proxy.upgrade_connections, 0)
                    self.assertEqual(proxy.upgrade_tunnels, [])
                    self.assertEqual(proxy.forwarded, 0)
                    self.assertEqual(proxy.controlled_upgrade_metadata_connections, 3)
                    self.assertEqual(proxy.controlled_upgrade_metadata_served, 1)
                self.assertFalse(cert.parent.exists())
                with self.assertRaises(OSError):
                    socket.create_connection(target, timeout=1)
            finally:
                proxy.shutdown()
                worker.join()

    def test_unicode_output_survives_legacy_console_and_preserves_failed_exit(self):
        # Only the subprocess is synthetic. The real wrapper, UTF-8 log file,
        # console forwarding, private proxy and failure report all execute.
        output = "native synthetic filename: \u4e8c %\n"
        console_bytes = io.BytesIO()
        console = io.TextIOWrapper(console_bytes, encoding="cp1252", newline="\r\n")
        process = MagicMock()
        process.__enter__.return_value = process
        process.stdout = iter([output])
        process.wait.return_value = 7
        with tempfile.TemporaryDirectory(dir="/tmp" if os.name != "nt" else None) as root:
            evidence = Path(root) / "evidence"
            binary = Path(root) / "synthetic-core-not-executed"
            binary.write_bytes(b"synthetic helper input; never executed")
            argv = [str(SOURCE), "--toolchain", "synthetic", "--cargo",
                    str(Path(sys.executable).resolve()), "--test-target",
                    "engine_control", "--release", "--evidence-dir", str(evidence)]
            def prepare_opener(*args):
                directory = evidence / "owned-native-opener"
                (directory / "captured").mkdir(parents=True)
                (directory / "synthetic-executable").write_bytes(b"synthetic fixture, not executed")
                (directory / "captured" / "1.argv").write_bytes(b"private-argv-value\0")
                return {"fixture_only": True, "name": "synthetic-executable", "sha256": "f" * 64, "private_argv": "private-argv-value"}
            launch = subprocess.Popen
            cargo = MagicMock(return_value=process)

            def dispatch(command, **kwargs):
                if command[1] == "+synthetic":
                    return cargo(command, **kwargs)
                return launch(command, **kwargs)

            with patch.object(HELPER.sys, "argv", argv), \
                    patch.object(HELPER.sys, "stdout", console), \
                    patch.dict(HELPER.os.environ, {"TMPDIR": root, "VERYSYNC_TEST_BINARY": str(binary),
                                                   "VERYSYNC_TEST_BINARY_SHA256": "0" * 64}), \
                    patch.object(HELPER.subprocess, "Popen", side_effect=dispatch), \
                    patch.object(HELPER, "prepare_native_opener", side_effect=prepare_opener):
                self.assertEqual(HELPER.main(), 7)
                launched = cargo.call_args.args[0]
                self.assertIn("--release", launched)
                self.assertIn("engine_control", launched)
                console.flush()
                self.assertEqual(console_bytes.getvalue().decode("utf-8").splitlines()[0],
                                 output.rstrip("\n"))
                forwarded = console_bytes.getvalue().decode("utf-8")
                summary_line = next(line for line in forwarded.splitlines() if line.startswith("Isolated native opener observations: "))
                summary = json.loads(summary_line.split(": ", 1)[1])
                self.assertEqual(summary["captured_calls"], 1)
                self.assertTrue(summary["owned_capture_and_executable_removed"])
                self.assertNotIn("private-argv-value", forwarded)
                self.assertFalse((evidence / "owned-native-opener").exists())
            self.assertEqual((evidence / "engine-control.log").read_text(encoding="utf-8"), output)
            report = json.loads((evidence / "proxy-observations.json").read_text())
            self.assertEqual(report["test_exit_code"], 7)
            self.assertNotIn("log_verification_error", report)
            self.assertFalse(report["external_forwarding_implemented"])

    def test_pinned_archive_failures_are_counted_before_drain(self):
        package = {"filename": "fixture.zip", "bytes": 4, "sha256": hashlib.sha256(b"good").hexdigest()}
        request = b"GET http://dl.verysync.com/releases/v2.33.2/fixture.zip HTTP/1.1\r\n\r\n"
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / package["filename"]
            for payload in (b"good", b"evil", b"oversized", b"x", None):
                with self.subTest(payload=payload), HELPER.BlockedProxy(upgrade_archive=(archive, package)) as proxy:
                    if payload is None:
                        archive.unlink(missing_ok=True)
                    else:
                        archive.write_bytes(payload)
                    client, server = socket.socketpair()
                    with client, server:
                        client.sendall(request)
                        proxy.process_request(server, ("127.0.0.1", 1))
                        if payload == b"good":
                            proxy.drain(timeout=5)
                            self.assertEqual(proxy.upgrade_archives_served, 1)
                        else:
                            with self.assertRaisesRegex(RuntimeError, "^Isolated proxy handler failures: 1$"):
                                proxy.drain(timeout=5)
                            self.assertEqual(proxy.upgrade_archives_served, 0)

    def test_pinned_archive_peer_disconnect_does_not_count_as_delivery(self):
        archive = MagicMock()
        archive.open.return_value.__enter__.return_value = io.BytesIO(b"good")
        package = {"filename": "fixture.zip", "bytes": 4, "sha256": hashlib.sha256(b"good").hexdigest()}
        with HELPER.BlockedProxy(upgrade_archive=(archive, package)) as proxy:
            handler = MagicMock(server=proxy)
            handler.rfile = io.BytesIO(b"GET http://dl.verysync.com/releases/v2.33.2/fixture.zip HTTP/1.1\r\n\r\n")
            handler.wfile.write.side_effect = [None, BrokenPipeError()]
            HELPER.BlockRequest.handle(handler)
            self.assertEqual(handler.wfile.write.call_count, 2)
            self.assertEqual(proxy.upgrade_archives_served, 0)

    def test_upgrade_exceptions_require_exact_opt_in_hosts_ports_and_pinned_path(self):
        package = {"filename": "verysync-macos-arm64-v2.33.2.zip"}
        target = "upgrades.verysync.cn:443"
        archive_url = "http://dl.verysync.com/releases/v2.33.2/" + package["filename"]
        with HELPER.BlockedProxy() as blocked:
            self.assertIsNone(blocked.upgrade_metadata_target("CONNECT", target))
            self.assertIsNone(blocked.pinned_archive("GET", archive_url))
        with HELPER.BlockedProxy(upgrade_metadata=True, upgrade_archive=(Path("unused-test-input"), package)) as enabled:
            self.assertEqual(enabled.upgrade_metadata_target("CONNECT", target), ("upgrades.verysync.cn", 443))
            self.assertIsNotNone(enabled.pinned_archive("GET", archive_url))
            self.assertIsNone(enabled.upgrade_metadata_target("GET", target))
            self.assertIsNone(enabled.pinned_archive("POST", archive_url))
            for unsafe in ["upgrades.verysync.cn.attacker.invalid:443", "upgrades.verysync.cn:18886",
                           "user:secret@upgrades.verysync.cn:443", "upgrades.verysync.cn:443/path",
                           "upgrades.verysync.cn:443?secret=token", "upgrades.verysync.cn:443#fragment"]:
                self.assertIsNone(enabled.upgrade_metadata_target("CONNECT", unsafe))
            for unsafe in [archive_url + "?secret=token", archive_url + "#fragment",
                           archive_url.replace("dl.verysync.com", "dl.verysync.com.attacker.invalid"),
                           archive_url.replace("dl.verysync.com", "user:secret@dl.verysync.com"),
                           archive_url.replace("v2.33.2/", "v2.33.3/"),
                           archive_url.replace("dl.verysync.com", "dl.verysync.com:18886")]:
                self.assertIsNone(enabled.pinned_archive("GET", unsafe))

    def test_discovery_listener_does_not_call_reverse_dns(self):
        source = SOURCE.with_name("fixture-discovery-server.py")
        spec = importlib.util.spec_from_file_location("private_discovery_fixture", source)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with patch("socket.getfqdn", side_effect=AssertionError("reverse DNS must not run")):
            with module.LoopbackDiscoveryServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as server:
                self.assertEqual(server.server_address[0], "127.0.0.1")
                self.assertGreater(server.server_address[1], 0)
                self.assertEqual(server.server_name, "private-loopback")

    def test_private_discovery_requires_exact_host_port_and_nonce(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "target.json"
            with HELPER.BlockedProxy(path, "synthetic-nonce") as proxy:
                target = "discovery.verysync.cn:443"
                self.assertIsNone(proxy.private_discovery_port("CONNECT", target))
                for record in [{"port": 12345, "token": "wrong"},
                               {"port": 18886, "token": "synthetic-nonce"},
                               {"port": True, "token": "synthetic-nonce"},
                               {"port": 0, "token": "synthetic-nonce"}]:
                    path.write_text(json.dumps(record))
                    self.assertIsNone(proxy.private_discovery_port("CONNECT", target))
                path.write_text(json.dumps({"port": 12345, "token": "synthetic-nonce"}))
                for rejected in ["discovery.verysync.cn:80", "discovery.verysync.cn.attacker.invalid:443",
                                 "127.0.0.1:443", "discovery.verysync.cn:443/path",
                                 "user:secret@discovery.verysync.cn:443"]:
                    self.assertIsNone(proxy.private_discovery_port("CONNECT", rejected))
                self.assertIsNone(proxy.private_discovery_port("GET", target))
                self.assertEqual(proxy.private_discovery_port("CONNECT", target), 12345)

    def test_allowed_discovery_connect_tunnels_only_to_selected_loopback_listener(self):
        with tempfile.TemporaryDirectory() as root, socket.socket() as upstream:
            upstream.bind(("127.0.0.1", 0))
            upstream.listen()
            upstream.settimeout(2)
            path = Path(root) / "target.json"
            path.write_text(json.dumps({"port": upstream.getsockname()[1], "token": "synthetic-nonce"}))
            with HELPER.BlockedProxy(path, "synthetic-nonce") as proxy:
                server = threading.Thread(target=proxy.serve_forever,
                                          kwargs={"poll_interval": 0.01}, daemon=True)
                server.start()
                try:
                    with socket.create_connection(proxy.server_address, timeout=2) as client:
                        client.sendall(b"CONNECT discovery.verysync.cn:443 HTTP/1.1\r\n\r\n")
                        self.assertTrue(client.recv(4096).startswith(b"HTTP/1.1 200"))
                        peer, address = upstream.accept()
                        with peer:
                            self.assertEqual(address[0], "127.0.0.1")
                            peer.settimeout(2)
                            client.sendall(b"synthetic-client-bytes")
                            self.assertEqual(peer.recv(4096), b"synthetic-client-bytes")
                            peer.sendall(b"synthetic-server-bytes")
                            self.assertEqual(client.recv(4096), b"synthetic-server-bytes")
                    with proxy.guard:
                        self.assertEqual(proxy.forwarded, 1)
                        self.assertEqual(proxy.observed, {})
                        self.assertEqual(proxy.errors, 0)
                finally:
                    proxy.shutdown()
                    server.join(timeout=2)
                    self.assertFalse(server.is_alive())

    def test_official_metadata_tunnel_records_only_bounded_timing_and_byte_counts(self):
        real_connect = socket.create_connection
        with socket.socket() as upstream, HELPER.BlockedProxy(upgrade_metadata=True) as proxy:
            upstream.bind(("127.0.0.1", 0))
            upstream.listen()
            upstream.settimeout(2)
            def connect(target, **kwargs):
                self.assertEqual(target, ("upgrades.verysync.cn", 443))
                self.assertEqual(kwargs, {"timeout": 10})
                return real_connect(upstream.getsockname(), timeout=2)
            server = threading.Thread(target=proxy.serve_forever,
                                      kwargs={"poll_interval": 0.01}, daemon=True)
            server.start()
            try:
                with patch.object(HELPER.socket, "create_connection", side_effect=connect):
                    with real_connect(proxy.server_address, timeout=2) as client:
                        client.sendall(b"CONNECT upgrades.verysync.cn:443 HTTP/1.1\r\n\r\n")
                        self.assertTrue(client.recv(4096).startswith(b"HTTP/1.1 200"))
                        peer, _ = upstream.accept()
                        with peer:
                            peer.settimeout(2)
                            sent = b"synthetic-private-client-record"
                            received = b"synthetic-private-provider-record"
                            client.sendall(sent)
                            self.assertEqual(peer.recv(4096), sent)
                            peer.sendall(received)
                            self.assertEqual(client.recv(4096), received)
                            client.shutdown(socket.SHUT_WR)
                            deadline = time.monotonic() + 2
                            while time.monotonic() < deadline:
                                with proxy.guard:
                                    records = [dict(r) for r in proxy.upgrade_tunnels]
                                if records and records[0]["completed"]:
                                    break
                                time.sleep(0.005)
                            self.assertEqual(len(records), 1)
                            record = records[0]
                            self.assertTrue(record["completed"])
                            self.assertTrue(record["connected"])
                            self.assertEqual(record["outcome"], "client_eof")
                            self.assertEqual(record["client_bytes"], len(sent))
                            self.assertEqual(record["provider_bytes"], len(received))
                            self.assertGreaterEqual(record["elapsed_s"], record["connect_s"])
                            serialized = json.dumps(record)
                            self.assertNotIn(sent.decode(), serialized)
                            self.assertNotIn(received.decode(), serialized)
                            self.assertEqual(proxy.errors, 0)
            finally:
                proxy.shutdown()
                server.join(timeout=2)
                self.assertFalse(server.is_alive())

    def test_official_metadata_connect_timeout_is_visible_without_headers_or_payload(self):
        real_connect = socket.create_connection
        with HELPER.BlockedProxy(upgrade_metadata=True) as proxy:
            server = threading.Thread(target=proxy.serve_forever,
                                      kwargs={"poll_interval": 0.01}, daemon=True)
            server.start()
            try:
                with patch.object(HELPER.socket, "create_connection", side_effect=TimeoutError):
                    with real_connect(proxy.server_address, timeout=2) as client:
                        client.sendall(b"CONNECT upgrades.verysync.cn:443 HTTP/1.1\r\nProxy-Authorization: synthetic-private-header\r\n\r\n")
                        self.assertEqual(client.recv(4096), b"")
                with proxy.guard:
                    records = [dict(r) for r in proxy.upgrade_tunnels]
                self.assertEqual(len(records), 1)
                self.assertTrue(records[0]["completed"])
                self.assertFalse(records[0]["connected"])
                self.assertEqual(records[0]["outcome"], "socket_timeout")
                self.assertEqual(records[0]["client_bytes"], 0)
                self.assertEqual(records[0]["provider_bytes"], 0)
                self.assertNotIn("synthetic-private-header", json.dumps(records))
                self.assertEqual(proxy.errors, 0)
            finally:
                proxy.shutdown()
                server.join(timeout=2)
                self.assertFalse(server.is_alive())

    def test_http_and_connect_are_blocked_without_forwarding_or_recording_credentials(self):
        with socket.socket() as canary, HELPER.BlockedProxy() as proxy:
            canary.bind(("127.0.0.1", 0))
            canary.listen()
            canary.settimeout(0.2)
            port = canary.getsockname()[1]
            server = threading.Thread(target=proxy.serve_forever,
                                      kwargs={"poll_interval": 0.01}, daemon=True)
            server.start()
            try:
                targets = [f"GET http://synthetic-user:synthetic-pass@127.0.0.1:{port}/private?token=synthetic-secret HTTP/1.1",
                           f"CONNECT 127.0.0.1:{port} HTTP/1.1"]
                for target in targets:
                    with socket.create_connection(proxy.server_address, timeout=2) as client:
                        client.sendall((target + "\r\nProxy-Authorization: synthetic-authorization\r\n\r\n").encode())
                        self.assertTrue(client.recv(4096).startswith(b"HTTP/1.1 403"))
                with self.assertRaises(socket.timeout):
                    canary.accept()
                with proxy.guard:
                    self.assertEqual(proxy.observed, {("GET", "127.0.0.1"): 1, ("CONNECT", "127.0.0.1"): 1})
                    text = json.dumps(list(proxy.observed))
                for secret in ["synthetic-user", "synthetic-pass", "synthetic-secret", "synthetic-authorization", "private"]:
                    self.assertNotIn(secret, text)
            finally:
                proxy.shutdown()
                server.join(timeout=2)
                self.assertFalse(server.is_alive())





class NativeOpenerContracts(unittest.TestCase):
    def test_wow64_directory_query_requires_actual_populated_native_output(self):
        import ctypes
        value = str(Path("C:/Windows/SysWOW64"))
        calls = []
        def native(buffer, size):
            calls.append(size)
            # Reproduce a positive required length with no copied characters.
            if size == 32768 or size <= len(value):
                return len(value)+1
            buffer.value = value
            return len(value)
        library = MagicMock(); library.GetSystemWow64DirectoryW.side_effect = native
        with patch.object(ctypes, "WinDLL", return_value=library, create=True):
            self.assertEqual(HELPER.windows_wow64_directory(), Path(value))
            self.assertNotIn(32768, calls)

    def test_wow64_empty_output_is_not_a_current_directory_fallback(self):
        import ctypes
        library = MagicMock(); library.GetSystemWow64DirectoryW.return_value = 17
        with patch.object(ctypes, "WinDLL", return_value=library, create=True):
            with self.assertRaisesRegex(OSError, "output"):
                HELPER.windows_wow64_directory()

    def test_wow64_query_grows_once_and_counts_native_utf16_units(self):
        import ctypes
        value = "C:/"+"x"*260+"/\U0001f4c1/SysWOW64"
        units = len(value.encode("utf-16-le"))//2
        calls = []
        def native(buffer, size):
            calls.append(size)
            if size <= units:
                return units+1
            buffer.value = value
            return units
        library = MagicMock(); library.GetSystemWow64DirectoryW.side_effect = native
        with patch.object(ctypes, "WinDLL", return_value=library, create=True):
            self.assertEqual(HELPER.windows_wow64_directory(), Path(value))
            self.assertEqual(len(calls), 2)
            self.assertGreater(calls[1], units)


    @staticmethod
    def pe_fixture(path, machine):
        data = bytearray(134)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3c, 128)
        data[128:132] = b"PE\0\0"
        struct.pack_into("<H", data, 132, machine)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def test_x86_opener_selects_and_verifies_actual_32_bit_socket_provider(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "owned-x86.exe"
            self.pe_fixture(source, 0x014c)
            self.pe_fixture(root / "System32" / "mswsock.dll", 0x8664)
            wow64 = root / "queried-x86-system-directory"
            self.pe_fixture(wow64 / "mswsock.dll", 0x014c)
            with patch.dict(HELPER.os.environ, {"SYSTEMROOT": str(root)}), \
                 patch.object(HELPER, "windows_wow64_directory", return_value=wow64) as query:
                runtime, machine = HELPER.windows_socket_provider(source)
                self.assertEqual(runtime, wow64 / "mswsock.dll")
                self.assertEqual(machine, 0x014c)
                query.assert_called_once_with()
                self.pe_fixture(wow64 / "mswsock.dll", 0x8664)
                with self.assertRaises(ValueError):
                    HELPER.windows_socket_provider(source)

    def test_target_runtime_probe_executes_owned_artifact_and_requires_matching_receipt(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "rundll32.exe"
            self.pe_fixture(executable, 0x014c)
            env = {"SYSTEMROOT": "synthetic-owned-root"}
            valid = {"owned_opener_runtime_probe": True, "target_arch": "x86",
                     "pointer_bits": 32, "loopback_bind": True}
            with patch.object(HELPER.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout=json.dumps(valid).encode(), stderr=b"")) as probe:
                HELPER.probe_windows_opener_runtime(executable, env, 0x014c)
            self.assertEqual(probe.call_args.args[0], [str(executable), "--verysync-test-loopback-runtime"])
            self.assertEqual(probe.call_args.kwargs["env"]["VERYSYNC_TEST_OPENER_RUNTIME_PROBE"], "1")
            self.assertNotIn("VERYSYNC_TEST_OPENER_RUNTIME_PROBE", env)
            for receipt in [dict(valid, pointer_bits=64), dict(valid, target_arch="x86_64"),
                            dict(valid, loopback_bind=False)]:
                with patch.object(HELPER.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stdout=json.dumps(receipt).encode(), stderr=b"")):
                    with self.assertRaises(ValueError):
                        HELPER.probe_windows_opener_runtime(executable, env, 0x014c)

    def test_pe_reader_refuses_non_pe_and_unbounded_header_offsets(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "not-executed.exe"
            for content in [b"not a PE image", b"MZ" + bytes(58) + b"\xff\xff\xff\xff"]:
                path.write_bytes(content)
                with self.assertRaises(ValueError):
                    HELPER.windows_pe_machine(path)
    def test_linux_browser_plan_requires_owned_vm_and_excludes_credentials(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            evidence = root / "evidence"
            (evidence / "owned-native-opener").mkdir(parents=True)
            env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "Linux", "RUNNER_TEMP": str(root),
                   "PATH": "explicit-tools", "CARGO_REGISTRY_TOKEN": "must-not-copy", "AWS_SECRET_ACCESS_KEY": "must-not-copy"}
            with patch.object(HELPER.sys, "platform", "linux"), \
                 patch.object(HELPER.os, "getuid", return_value=1001, create=True), \
                 patch.object(HELPER.os, "getgid", return_value=1001, create=True), \
                 patch.object(HELPER.os, "getgroups", return_value=[1001], create=True), \
                 patch.object(HELPER, "mount_namespace_identity", return_value="mnt:[12345]"):
                command = HELPER.isolate_browser_command(["explicit-cargo", "test"], evidence, env)
            self.assertEqual(command[:7], ["sudo", "--non-interactive", "/usr/bin/unshare", "--mount", "--propagation", "private", "--fork"])
            plan_path = Path(command[-1])
            plan = json.loads(plan_path.read_text())
            self.assertEqual(plan["command"], ["explicit-cargo", "test"])
            self.assertEqual(plan["uid"], 1001)
            if HELPER.os.name != "nt":
                self.assertEqual(plan_path.stat().st_mode & 0o077, 0)
            self.assertNotIn("CARGO_REGISTRY_TOKEN", plan["env"])
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", plan["env"])
            self.assertEqual(plan["env"]["VERYSYNC_TEST_BROWSER_ISOLATION"], "linux-private-mount-fallback-v1")
            with patch.object(HELPER.sys, "platform", "linux"):
                with self.assertRaises(ValueError):
                    HELPER.isolate_browser_command(["must-not-run"], evidence, {})

    def test_browser_command_requires_verified_native_selector_isolation(self):
        with tempfile.TemporaryDirectory() as temporary:
            evidence = Path(temporary)
            env = {"PATH": "owned-fixture-first"}
            original = HELPER.os.environ.copy()
            with patch.object(HELPER.sys, "platform", "darwin"):
                command = HELPER.isolate_browser_command(["explicit-cargo", "test"], evidence, env)
            self.assertEqual(command[:2], ["/usr/bin/sandbox-exec", "-f"])
            self.assertEqual(command[3:], ["explicit-cargo", "test"])
            self.assertEqual(env["VERYSYNC_TEST_BROWSER_ISOLATION"], "macos-seatbelt-fallback-v1")
            policy = Path(command[2]).read_text()
            self.assertNotIn('(subpath "/Applications")', policy)
            for bundle in ["Google Chrome", "Google Chrome Canary", "Chromium", "Microsoft Edge"]:
                self.assertIn(f'(subpath "/Applications/{bundle}.app")', policy)
            for candidate in ["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"]:
                self.assertIn(f'(literal "/usr/bin/{candidate}")', policy)
            self.assertEqual(HELPER.os.environ.copy(), original)
            for platform in ["win32"]:
                with patch.object(HELPER.sys, "platform", platform):
                    with self.assertRaises(ValueError):
                        HELPER.isolate_browser_command(["must-not-run"], evidence, {})

    def test_browser_actor_exit_is_observed_before_owned_capture_cleanup(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            captured = directory / "captured"
            captured.mkdir()
            call = captured / "12345.argv"
            call.write_bytes(b"synthetic-owned-url\0")
            call.with_suffix(".owned").write_bytes(b"synthetic exact spawn PID journal")
            unpublished = captured / "67890.owned"
            unpublished.write_bytes(b"synthetic actor not yet publishing argv")
            with patch.object(HELPER.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="")) as observe:
                receipt = HELPER.finish_browser_actors(directory)
            self.assertEqual(sorted(c.args[0] for c in observe.call_args_list),
                             [["/bin/ps", "-p", "12345", "-o", "stat="],
                              ["/bin/ps", "-p", "67890", "-o", "stat="]])
            self.assertTrue(call.with_suffix(".stop").is_file())
            self.assertTrue(unpublished.with_suffix(".stop").is_file())
            self.assertTrue(call.is_file())
            self.assertTrue(receipt["every_actor_native_exit_observed"])
            self.assertEqual(receipt["captured_actor_count"], 1)
            self.assertEqual(receipt["journaled_actor_count"], 2)
            self.assertIsNone(receipt["cancellation_native_exit_before_outer_cleanup"])
            self.assertIsNone(receipt["cancellation_native_root_exit_before_outer_cleanup"])

    def test_detached_linux_cancellation_is_observed_before_explicit_fixture_cleanup(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            captured = directory / "captured"
            captured.mkdir()
            for name in ["12345.owned", "12345.argv", "12345.detached", "67890.native-root",
                         "23456.detached-opener"]:
                (captured / name).write_bytes(b"synthetic exact owned cancellation journal")
            observations = []
            def observe(command, **kwargs):
                pid = command[2]
                cleanup = (captured / "release-native-root").exists()
                observations.append((pid, cleanup))
                if pid == "67890" or cleanup:
                    return SimpleNamespace(returncode=1, stdout="")
                self.assertFalse((captured / "12345.stop").exists())
                return SimpleNamespace(returncode=0, stdout="S")
            with patch.object(HELPER.subprocess, "run", side_effect=observe):
                receipt = HELPER.finish_browser_actors(directory)
            self.assertTrue(receipt["cancellation_native_root_exit_before_outer_cleanup"])
            self.assertFalse(receipt["cancellation_native_exit_before_outer_cleanup"])
            self.assertTrue(receipt["cancellation_desktop_outlived_native_root"])
            self.assertEqual(receipt["cancellation_detached_actor_count"], 1)
            self.assertEqual(receipt["cancellation_detached_opener_count"], 1)
            self.assertEqual(observations[0], ("67890", False))
            self.assertIn(("12345", False), observations)
            self.assertIn(("23456", False), observations)
            self.assertTrue((captured / "12345.stop").exists())

    def test_cancelled_native_root_and_actor_must_exit_before_outer_cleanup(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            captured = directory / "captured"
            captured.mkdir()
            for name in ["12345.owned", "12345.argv", "12345.must-exit", "67890.native-root"]:
                (captured / name).write_bytes(b"synthetic owned cancellation journal")
            def ended(command, **kwargs):
                self.assertEqual(list(captured.glob("*.stop")), [])
                return SimpleNamespace(returncode=1, stdout="")
            with patch.object(HELPER.subprocess, "run", side_effect=ended):
                receipt = HELPER.finish_browser_actors(directory)
            self.assertTrue(receipt["cancellation_native_exit_before_outer_cleanup"])
            self.assertEqual(receipt["native_cancelled_root_count"], 1)
            self.assertEqual(receipt["cancellation_actor_count"], 1)
            self.assertEqual(list(captured.glob("*.stop")), [])

    def test_live_cancelled_actor_cannot_be_fixed_by_outer_stop_and_counted_passed(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            captured = directory / "captured"
            captured.mkdir()
            for name in ["12345.owned", "12345.argv", "12345.must-exit", "67890.native-root"]:
                (captured / name).write_bytes(b"synthetic live actor journal")
            with patch.object(HELPER.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="S")), \
                 patch.object(HELPER.time, "monotonic", side_effect=[0, 0, 4]), \
                 patch.object(HELPER.time, "sleep"):
                with self.assertRaises(RuntimeError):
                    HELPER.finish_browser_actors(directory)
            self.assertEqual(list(captured.glob("*.stop")), [])
            self.assertTrue((captured / "12345.argv").is_file())

    def test_exact_artifact_is_copied_into_owned_child_path_without_parent_environment_changes(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            source=root/"compiled opener fixture"
            self.pe_fixture(source, 0x8664)
            evidence=root/"evidence"
            evidence.mkdir()
            env={"PATH":"original-child-path","CARGO_TARGET_DIR":"explicit-target"}
            original=HELPER.os.environ.copy()
            messages={"reason":"compiler-artifact","target":{"kind":["example"],"name":"native_folder_opener"},"executable":str(source)}
            result=SimpleNamespace(returncode=0,stdout=json.dumps(messages),stderr="")
            def run(command, **kwargs):
                if command[:2] == ["explicit-cargo", "+1.89.0"]:
                    return result
                return SimpleNamespace(returncode=0, stdout=json.dumps({
                    "owned_opener_runtime_probe": True, "target_arch": "x86_64",
                    "pointer_bits": 64, "loopback_bind": True}).encode(), stderr=b"")
            with patch.object(HELPER.subprocess,"run",side_effect=run) as build:
                receipt=HELPER.prepare_native_opener("explicit-cargo","1.89.0",evidence,env)
            executable=Path(env["VERYSYNC_TEST_OPENER_EXECUTABLE"])
            self.assertEqual(executable.read_bytes(),source.read_bytes())
            owned=Path(env["VERYSYNC_TEST_OPENER_CAPTURE_DIR"]).parent
            self.assertTrue(executable.is_relative_to(owned))
            if HELPER.os.name == "nt":
                self.assertEqual(executable,Path(env["VERYSYNC_TEST_OPENER_SYSTEM_ROOT"])/"System32"/"rundll32.exe")
                self.assertNotIn("SYSTEMROOT",env)
            self.assertEqual(env["PATH"],str(executable.parent)+HELPER.os.pathsep+"original-child-path")
            self.assertEqual(HELPER.os.environ.copy(),original)
            self.assertTrue(receipt["fixture_only"])
            cargo_calls = [call for call in build.call_args_list
                           if call.args[0][:2] == ["explicit-cargo", "+1.89.0"]]
            self.assertEqual(len(cargo_calls), 1)
            self.assertIn("--manifest-path", cargo_calls[0].args[0])
            self.assertIn("--offline", cargo_calls[0].args[0])
            self.assertIs(cargo_calls[0].kwargs["env"], env)
            if HELPER.os.name == "nt":
                probes = [call for call in build.call_args_list
                          if call.args[0] == [str(executable), "--verysync-test-loopback-runtime"]]
                self.assertEqual(len(probes), 1)
                self.assertEqual(probes[0].kwargs["env"]["SYSTEMROOT"],
                                 env["VERYSYNC_TEST_OPENER_SYSTEM_ROOT"])
                self.assertNotIn("SYSTEMROOT", env)

    def test_missing_compiled_helper_is_refused_before_capture_or_environment_changes(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as temporary:
            evidence=Path(temporary)/"evidence"
            evidence.mkdir()
            env={"PATH":"kept"}
            result=SimpleNamespace(returncode=0,stdout="",stderr="")
            with patch.object(HELPER.subprocess,"run",return_value=result):
                with self.assertRaises(ValueError):
                    HELPER.prepare_native_opener("explicit-cargo","1.89.0",evidence,env)
            self.assertEqual(env,{"PATH":"kept"})
            self.assertEqual(list(evidence.iterdir()),[])



class DirectLogContracts(unittest.TestCase):
    def test_preflight_loads_without_sibling_imports(self):
        source = ("import runpy, sys; "
                  "assert callable(runpy.run_path(sys.argv[1])['validate_unix_socket_tmpdir'])")
        subprocess.run([sys.executable, "-I", "-B", "-S", "-c", source, str(SOURCE)], check=True, timeout=10)

    def test_repair_and_lifetime_drivers_require_their_own_cases(self):
        from types import SimpleNamespace
        from test_libtest_verify import log

        args = SimpleNamespace(test_target=None, test_filter=None, exact_case=[], mechanism=None)
        with tempfile.TemporaryDirectory() as directory, patch.object(sys, "platform", "darwin"):
            path = Path(directory) / "driver.log"
            path.write_text(log(["managed::instance::instance_regressions::deep_repair_case"], filtered=10))
            HELPER.verify_log(args, path)
            args.mechanism = "macos"
            with self.assertRaises(ValueError):
                HELPER.verify_log(args, path)
            run = log(["unix::macos_lifetime_case"], filtered=1)
            path.write_text(run * 8)
            HELPER.verify_log(args, path)
            for text in (run * 7, run * 9, (run * 8).replace("unix::", "other::", 1)):
                path.write_text(text)
                with self.assertRaises(ValueError):
                    HELPER.verify_log(args, path)

    def test_zero_exit_requires_verified_stdout_and_redacts_failures(self):
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0s\n"
        for name, valid in (("devices::real", True), ("private-synthetic-name", False)):
            process = MagicMock()
            process.__enter__.return_value = process
            process.stdout = iter(["running 1 test\n", f"test {name} ... ok\n", summary])
            process.wait.return_value = 0
            with tempfile.TemporaryDirectory(dir="/tmp" if os.name != "nt" else None) as directory:
                evidence = Path(directory) / "evidence"
                binary = Path(directory) / "not-executed"
                binary.write_bytes(b"synthetic")
                argv = [str(SOURCE), "--toolchain", "synthetic", "--cargo", sys.executable,
                        "--test-target", "peers_engine", "--test-filter", "devices::",
                        "--evidence-dir", str(evidence)]
                env = {"TMPDIR": directory, "VERYSYNC_TEST_BINARY": str(binary),
                       "VERYSYNC_TEST_BINARY_SHA256": "0" * 64}
                with patch.object(sys, "argv", argv), patch.dict(os.environ, env), \
                        patch.object(HELPER.subprocess, "Popen", return_value=process) as launch, \
                        patch.object(sys, "stdout", io.StringIO()):
                    self.assertEqual(HELPER.main(), 0 if valid else 1)
                    self.assertNotEqual(launch.call_args.kwargs.get("stderr"), subprocess.STDOUT)
                report = json.loads((evidence / "proxy-observations.json").read_text())
                self.assertEqual(report["test_exit_code"], 0)
                self.assertEqual("log_verification_error" in report, not valid)
                self.assertNotIn("private-synthetic-name", json.dumps(report))


class WallpaperSourceContracts(unittest.TestCase):
    def test_source_permission_is_refused_outside_the_explicit_wallpaper_suite(self):
        with tempfile.TemporaryDirectory() as temporary:
            evidence=Path(temporary)/"not-created"
            argv=[str(SOURCE),"--toolchain","synthetic","--cargo",str(Path(sys.executable).resolve()),"--test-target","engine_control","--allow-wallpaper-source","--evidence-dir",str(evidence)]
            with patch.object(HELPER.sys,"argv",argv):
                with self.assertRaises(ValueError):
                    HELPER.main()
            self.assertFalse(evidence.exists())

    def test_wallpaper_bypass_and_permission_flag_only_reach_the_owned_child(self):
        process=MagicMock()
        process.__enter__.return_value=process
        process.stdout=iter([])
        process.wait.return_value=7
        with tempfile.TemporaryDirectory(dir="/tmp" if os.name != "nt" else None) as temporary:
            root=Path(temporary)
            binary=root/"not-executed"
            binary.write_bytes(b"synthetic never-run core")
            evidence=root/"evidence"
            argv=[str(SOURCE),"--toolchain","synthetic","--cargo",str(Path(sys.executable).resolve()),"--test-target","wallpaper_engine","--allow-wallpaper-source","--evidence-dir",str(evidence)]
            with patch.object(HELPER.sys,"argv",argv), patch.dict(HELPER.os.environ,{"TMPDIR": temporary, "VERYSYNC_TEST_BINARY":str(binary),"VERYSYNC_TEST_BINARY_SHA256":"0"*64,"VERYSYNC_TEST_WALLPAPER_SOURCE_ALLOWED":"untrusted-parent"}), patch.object(HELPER.subprocess,"Popen",return_value=process) as run, patch.object(HELPER.sys,"stdout",io.StringIO()):
                self.assertEqual(HELPER.main(),7)
                child=run.call_args.kwargs["env"]
                self.assertEqual(child["NO_PROXY"],"127.0.0.1,localhost,::1,bing.com")
                self.assertEqual(child["VERYSYNC_TEST_WALLPAPER_SOURCE_ALLOWED"],"1")
                self.assertEqual(HELPER.os.environ["VERYSYNC_TEST_WALLPAPER_SOURCE_ALLOWED"],"untrusted-parent")
            report=json.loads((evidence/"proxy-observations.json").read_text())
            self.assertEqual(report["wallpaper_source_proxy_bypass_suffix"],"bing.com")
            self.assertFalse(report["external_forwarding_implemented"])
            self.assertEqual(report["test_exit_code"],7)


if __name__ == "__main__":
    unittest.main()
