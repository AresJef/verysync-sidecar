"""Exercise both source checkers without opening sockets."""
from importlib import import_module
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

guard = import_module("check-test-hygiene")


def check_linked_helpers(case, entry, helpers, *args):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "repo"
        scripts = root / ".github/scripts"
        scripts.mkdir(parents=True)
        for name in (entry, *helpers):
            shutil.copyfile(Path(__file__).with_name(name), scripts / name)
        for name in helpers:
            with case.subTest(helper=name):
                marker = Path(directory) / (name + ".imported")
                helper = scripts / name
                target = Path(directory) / name
                helper.rename(target)
                original = target.read_text("utf-8")
                target.write_text(f"from pathlib import Path\nPath({str(marker)!r}).touch()\n" + original, "utf-8")
                helper.symlink_to(target)
                result = subprocess.run([sys.executable, "-B", "-S", scripts / entry, *args],
                                        cwd=root, capture_output=True, text=True, timeout=15)
                helper.unlink()
                helper.write_text(original, "utf-8")
                case.assertEqual(result.returncode, 1, result.stderr)
                case.assertIn(f".github/scripts/{name}:1 [link]", result.stderr + result.stdout)
                case.assertFalse(marker.exists())


class TestHygiene(unittest.TestCase):
    def test_linked_helpers(self):
        check_linked_helpers(self, "check-test-hygiene.py",
                             ("check-test-inventory.py", "release_domains.py", "run-native-shard.py", "libtest_verify.py",
                              "check-control-candidate-compatibility.py", "consumer_harness.py"))


    def test_unsafe_code_scope(self):
        for path in ("src/managed/native/os.rs", "src/managed/native/sub/x.rs", "tests/x.rs"):
            self.assertEqual(guard.rust_findings(path, "#![allow(unsafe_code)] fn f() {}"), [])
        source = """
        // #[allow(unsafe_code)]
        /* #![warn(unsafe_code)] */
        const TEXT: &str = r#"#[expect(unsafe_code)]"#;
        #[deny(unsafe_code)]
        #[allow(dead_code, reason = "unused,unsafe_code,here")]
        fn f() {}
        """
        self.assertEqual(guard.rust_findings("src/client/x.rs", source), [])

    def test_unsafe_code_in_production_and_macros(self):
        for path in ("src/client/x.rs", "src/managed/native_extra.rs", "src/managed/native.rs",
                     "src/foo/managed/native/bar.rs", "src/managed/native_extra/x.rs"):
            for attr in ("#[allow(unsafe_code)]", "#![allow(rust::unsafe_code)]", "#[warn(unsafe_code)]",
                         "#[expect(unsafe_code)]", "#[allow(dead_code, unsafe_code)]",
                         "#[cfg_attr(any(a,b), allow(::rust::unsafe_code))]",
                         "#![cfg_attr(a, inline, cfg_attr(b, warn(/* lint */\nunsafe_code,)))]"):
                with self.subTest(path=path, attr=attr):
                    self.assertEqual(guard.rust_findings(path, attr + " fn f() {}"), [(path, 1, "unsafe_code")])
        source = "macro_rules! make { () => {\n#[allow(unsafe_code)] fn f() {} }; }"
        self.assertEqual(guard.rust_findings("src/lib.rs", source), [("src/lib.rs", 2, "unsafe_code")])

    def test_unsafe(self):
        for source in (
            'TcpListener::bind("127.0.0.1:0")',
            'TcpListener::bind(r"0.0.0.0:0")',
            'UdpSocket::bind(r#"[::1]:0"#)',
            'UdpSocket::bind("[::1]:0")',
            'tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))',
            'TcpListener::bind(&(Ipv4Addr::LOCALHOST, 0))',
            'TcpListener::bind(&("127.0.0.1", 0u16))',
            'UdpSocket::bind(&(Ipv4Addr::LOCALHOST, 0_u16))',
            'UdpSocket::bind(SocketAddr::from(([127,0,0,1], 0u16)))',
            'UdpSocket::bind((ip, 0_u16,))',
            'TcpListener::bind((ip, (0u16)))',
            'UdpSocket::bind(SocketAddr::from((ip, ((0_u16)),)))',
            'assert_ne!(address.port(), 18886)',
            'assert_ne![18_886u16, address.port()]',
            'assert_ne!(18886u16, port)',
            'assert_ne!(port, 18_886)',
            'TcpStream::connect("127.0.0.1:18886")',
            'ManagementEndpoint::http("http://127.0.0.1:18886")',
            'socket.connect(("localhost", 21_027u16))',
            'TcpListener::bind(("localhost", 18886))',
            'UdpSocket::bind("[::1]:21027")',
            'SocketAddrV4::new(ip, 0)',
            'SocketAddrV6::new(ip, 0, flow, scope)',
            'SocketAddr::new(ip, 21027)',
            'assert_ne!(address.port(), 21027)',
        ):
            with self.subTest(source=source):
                self.assertEqual(guard.rust_findings("tests/x.rs", source), [("tests/x.rs", 1, "port")])

    def test_channel_errors(self):
        for suffix in ("is_err()", "unwrap_err()", 'expect_err("empty")', "err().is_some()"):
            source = "/* a\nb */ rx.try_recv /* note */ ()\n." + suffix
            self.assertEqual(guard.rust_findings("tests/x.rs", source), [("tests/x.rs", 2, "channel")])

    def test_allocator_is_not_a_file_or_function_exemption(self):
        for path, functions in guard.ALLOCATORS.items():
            source = (guard.ROOT / path).read_text(encoding="utf-8")
            self.assertEqual(guard.rust_findings(path, source), [])
            for function in functions:
                start = source.index("fn " + function)
                index = source.index("if !matches!", start)
                for extra in ("TcpListener::bind(addr)?;", "return Ok(listener);"):
                    with self.subTest(path=path, function=function, extra=extra):
                        bad = source[:index] + extra + source[index:]
                        self.assertIn("allocator", [rule for _, _, rule in guard.rust_findings(path, bad)])
                for old, new in (("18886 | 21027", "18886"), ("0..16", "0..")):
                    bad = source[:start] + source[start:].replace(old, new, 1)
                    self.assertIn("allocator", [rule for _, _, rule in guard.rust_findings(path, bad)])
            extra = '\n#[test] fn x(){ TcpListener::bind((ip, 0)); }'
            self.assertEqual(guard.rust_findings(path, source + extra)[-1][2], "port")

    def test_test_context_and_external_helpers(self):
        source = """fn ordinary() { TcpListener::bind((ip, 0)); }
#[cfg(all(test, unix))] mod nested {
    fn helper() { rx.try_recv().is_err(); }
}
#[tokio::test] async fn empty() { /* nothing */ }
#[test] fn conditional() {
    let Some(_) = env::var_os("UNSET") else { return Ok(()); };
}
"""
        for path in ("src/x.rs", "examples/x.rs", ".github/diagnostics/x.rs"):
            expected = [(5, "empty"), (7, "environment")]
            expected.insert(0, (3, "channel") if path.startswith("src/") else (1, "port"))
            self.assertEqual(sorted(guard.rust_findings(path, source)), [(path, *e) for e in expected])
        files = {
            "src/lib.rs": '#[cfg(test)] #[path="extra.rs"] mod x; mod ordinary;',
            "src/extra.rs": "mod helper;",
            "src/helper.rs": "pub fn helper(rx: std::sync::mpsc::Receiver<()>) { assert!(rx.try_recv().is_err()); }",
            "src/extra/helper.rs": "pub fn helper() {}",
            "src/ordinary.rs": "fn ordinary() {}",
        }
        graph = {p: guard.inventory.parse(p, text) for p, text in files.items()}
        self.assertEqual(guard.external_tests(graph), {"src/extra.rs", "src/helper.rs"})
        path = "src/helper.rs"
        self.assertEqual(guard.rust_findings(path, files[path], True), [(path, 1, "channel")])

    def test_port_segments_and_local_values(self):
        path = "tests/example.rs"
        for name in ("port", "selected_port", "tcp_port", "port_number", "listener.port()"):
            for number in ("18886", "18_886u16", "21027", "21_027u16"):
                source = f"assert_ne!({name}, {number});"
                self.assertEqual(guard.rust_findings(path, source), [(path, 1, "port")])
        source = """fn check() {
    let mut selected: u16 = listener.local_addr()?.port();
    assert_ne!(selected, 18886);
    selected = bytes.len();
    assert_ne!(selected, 18886);
    assert_ne!(transport, 21027);
}"""
        self.assertEqual(guard.rust_findings(path, source), [(path, 3, "port")])

    def test_fixture_returns_and_reassignment(self):
        path = "tests/example.rs"
        source = """#[test] fn conditional() {
    let mut fixture: Option<std::ffi::OsString> = std::env::var_os("MISSING");
    if fixture.is_none() { return; }
    if fixture.is_some() { exercise(); } else { return Ok(()); }
    fixture = provide_fixture();
    if fixture.is_none() { return; }
}"""
        self.assertEqual(guard.rust_findings(path, source), [(path, 3, "environment"), (path, 4, "environment")])
        path = ".github/test_x.py"
        source = """def test_fixture():
    fixture = os.getenv("MISSING")
    if not fixture: return
    if fixture: exercise()
    else: return None
    fixture = provide_fixture()
    if not fixture: return
    if not os.getenv("ROLE"):
        exercise()
        return
"""
        self.assertEqual(list(guard.python_findings(path, source)),
                         [(path, 3, "environment"), (path, 5, "environment")])

    def test_fixture_notices_before_successful_returns(self):
        path = "tests/example.rs"
        source = """#[tokio::test]
async fn package_consumer_requires_approval_before_one_scoped_write() -> TestResult {
    let Some(executable) = std::env::var_os("VERYSYNC_TEST_PREVIEW_EXAMPLE") else {
        println!("Package consumer not requested. Set VERYSYNC_TEST_PREVIEW_EXAMPLE to its absolute path.");
        return Ok(());
    };
    exercise(executable)
}"""
        self.assertEqual(guard.rust_findings(path, source), [(path, 5, "environment")])
        plain = source.replace("#[tokio::test]\nasync fn", "#[test]\nfn").replace("println!", "eprintln!")
        self.assertEqual(guard.rust_findings(path, plain), [(path, 5, "environment")])
        repeated = plain.replace("return Ok(());", 'println!("{}", (1 + 2));\n        return Ok(());')
        self.assertEqual(guard.rust_findings(path, repeated), [(path, 6, "environment")])
        for body in ('exercise(); return;', 'println!("notice"); exercise(); return Ok(());',
                     'println!("notice"); return Err(missing());', 'assert!(ready()); return;'):
            case = '#[test] fn fixture() { if std::env::var_os("X").is_none() { ' + body + ' } }'
            self.assertEqual(guard.rust_findings(path, case), [], body)
        required = '#[test] fn fixture() { let path = std::env::var_os("X").ok_or("missing")?; exercise(path) }'
        self.assertEqual(guard.rust_findings(path, required), [])
        path = ".github/scripts/test_fixture.py"
        source = """def test_fixture():
    if not os.getenv("FIXTURE"):
        print("Skipping")
        return
"""
        self.assertEqual(list(guard.python_findings(path, source)), [(path, 4, "environment")])
        repeated = source.replace("return", 'print("Missing fixture")\n        return None')
        self.assertEqual(list(guard.python_findings(path, repeated)), [(path, 5, "environment")])
        for body in ("exercise(); return", "logger.print('notice'); return", "return result"):
            self.assertEqual(list(guard.python_findings(path, source.replace("return", body))), [])

    def test_python_ast(self):
        path = ".github/scripts/venv_tests/test_x.py"
        for line, rule, body in (
            (1, "skip", '@unittest.skipIf(True, "later")\ndef test_x(): verify()'),
            (1, "skip", '@unittest.skipUnless(False, "later")\ndef test_x(): verify()'),
            (2, "skip", 'def test_x():\n raise unittest.SkipTest("later")'),
            (2, "skip", 'def test_x():\n raise SkipTest("later")'),
            (3, "environment", 'def test_x():\n if os.getenv("X"): verify()\n else: return'),
            (1, "empty", "def test_x(): pass"),
            (1, "empty", "async def test_x(): ..."),
            (1, "empty", 'def test_x(): "documentation"'),
            (1, "skip", '@unittest.skip("later")\ndef test_x(): verify()'),
            (2, "skip", 'def test_x(self):\n self.skipTest("later")'),
            (3, "exception", "def test_x():\n try: run()\n except: pass"),
            (3, "exception", "def test_x():\n try: run()\n except Exception: pass"),
            (2, "environment", 'def test_x():\n if not os.getenv("FIXTURE"): return'),
            (2, "environment", 'def test_x():\n if "X" not in os.environ: return'),
        ):
            with self.subTest(body=body):
                self.assertEqual(list(guard.python_findings(path, body)), [(path, line, rule)])
        good = """
@unittest.skipUnless(sys.platform == "darwin", "requires Darwin reusable pages")
class Cases:
    def log_message(self): pass
    @unittest.skipIf(os.name == "nt", "symlink creation can require Windows privileges")
    def test_x(self):
        if not os.getenv("X"): raise RuntimeError()
        self.assertTrue(run())
"""
        self.assertEqual(list(guard.python_findings(path, good)), [])

    def test_linked_files_and_directories_are_rejected_before_reading(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            outside = Path(directory) / "outside"
            outside.mkdir()
            (outside / "test_bad.py").write_bytes(b"\xff")
            (outside / "bad.rs").write_bytes(b"\xff")
            (root / "src").mkdir(parents=True)
            (root / "src/lib.rs").write_text("", encoding="utf-8")
            (root / ".github/scripts").mkdir(parents=True)
            (root / "tests").mkdir()
            links = {"examples": outside, ".github/diagnostics": outside,
                     ".github/scripts/test_external.py": outside / "test_bad.py",
                     "tests/external.rs": outside / "bad.rs"}
            for path, target in links.items():
                (root / path).symlink_to(target, target_is_directory=target.is_dir())
            with patch.object(guard, "ROOT", root), patch("sys.stdout", new_callable=io.StringIO) as output:
                self.assertEqual(guard.main(), 1)
            self.assertEqual(output.getvalue().splitlines(),
                             [f"{path}:1 [link] {guard.RULES['link']}" for path in sorted(links)])

    def test_current_tree_sorted_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(guard, "ROOT", Path(directory)):
            for name, source in {
                "src/lib.rs": "#[test] fn x() {}",
                ".github/new/test_x.py": "def test_x(): pass",
                "tools/test_x.py": "def test_x(): pass",
            }.items():
                path = guard.ROOT / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(source, encoding="utf-8")
            with patch("sys.stdout", new_callable=io.StringIO) as output:
                self.assertEqual(guard.main(), 1)
            self.assertEqual(output.getvalue().splitlines(), [
                ".github/new/test_x.py:1 [empty] empty test -> exercise and verify the contract",
                "src/lib.rs:1 [empty] empty test -> exercise and verify the contract",
            ])

    def test_safe(self):
        findings = guard.rust_findings("tests/fixture.rs", '''
            // TcpListener::bind("127.0.0.1:0")
            /* rx.try_recv().is_err() */
            let text = r#"assert_ne!(port, 18886)"#;
            TcpListener::bind(address);
            TcpListener::bind(&(Ipv4Addr::LOCALHOST, port));
            UdpSocket::bind(&("127.0.0.1", port));
            UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0));
            TcpListener::bind((Ipv4Addr::new(127, 0, 1, 0), port));
            UdpSocket::bind(([127,0,0,1], port));
            assert_ne!(bytes.len(), 18886);
            ensure(port != 18886, "refuse the default management port")?;
            json!({"port":21027,"address":"127.0.0.1:18886"});
            #[test] fn parent() {
                let Some(_) = env::var_os("ROLE") else { exercise(); return; };
                if env::var("REQUIRED").is_err() { return Err(missing()); }
            }
            rx.try_recv().ok();
            rx.try_recv()?;
        ''')
        self.assertEqual(findings, [])
