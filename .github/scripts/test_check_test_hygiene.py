"""In-memory controls only. No sockets are opened."""
from importlib import import_module
import unittest

check = import_module("check-test-hygiene").check


class TestHygiene(unittest.TestCase):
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
            'rx.try_recv()\n.is_err()',
            'rx.try_recv /* note */ ().unwrap_err()',
            'rx.try_recv().expect_err("empty")',
        ):
            with self.subTest(source=source), self.assertRaises(ValueError):
                check("tests/fixture.rs", source)

    def test_allocator_is_not_a_file_or_function_exemption(self):
        body = """
        fn bind_loopback_excluding_default() {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            if listener.local_addr()?.port() != 18886 { return Ok(listener); }
        }
        """
        path = "tests/common/net.rs"
        check(path, body)
        extra = 'TcpListener::bind("127.0.0.1:0");'
        for source in (body + extra, body.rstrip()[:-1] + extra + "}", body.replace("!=", "==")):
            with self.assertRaises(ValueError):
                check(path, source)

    def test_safe(self):
        check("tests/fixture.rs", '''
            // TcpListener::bind("127.0.0.1:0")
            /* rx.try_recv().is_err() */
            let text = r#"assert_ne!(port, 18886)"#;
            TcpListener::bind(address);
            TcpListener::bind(&(Ipv4Addr::LOCALHOST, port));
            UdpSocket::bind(&("127.0.0.1", port));
            UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0));
            TcpListener::bind((Ipv4Addr::new(127, 0, 1, 0), port));
            UdpSocket::bind(([127,0,0,1], port));
            rx.try_recv().ok();
            rx.try_recv()?;
        ''')
