"""
File: tests/test_checker.py
Ngày cập nhật: 2026-11-25
Chức năng: Test kiểm tra proxy (proxy_tool.checker) bằng máy chủ proxy HTTP / SOCKS5 (TCP + UDP ASSOCIATE)
  và máy chủ STUN giả chạy trên 127.0.0.1.
"""
import base64
import ipaddress
import socket
import struct
import threading
import unittest

from proxy_tool import checker

EXPECTED = "2402:800:6f12:3400::a"


def _read_until(conn, marker=b"\r\n\r\n"):
    data = b""
    while marker not in data:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def _http_ok(body: str) -> bytes:
    return f"HTTP/1.0 200 OK\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode()


class FakeServer:
    """Máy chủ 1 kết nối, xử lý bằng hàm handler(conn) trong luồng riêng."""

    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.seen = {}
        self.thread = threading.Thread(target=self._run, args=(handler,), daemon=True)
        self.thread.start()

    def _run(self, handler):
        conn, _ = self.sock.accept()
        with conn:
            handler(conn, self.seen)
        self.sock.close()


def http_proxy_handler(status_line="HTTP/1.0 200 OK", body=EXPECTED):
    def handler(conn, seen):
        seen["request"] = _read_until(conn)
        payload = f"{status_line}\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode()
        conn.sendall(payload)

    return handler


def socks_handler(require_auth=False, user="u", password="p", body=EXPECTED):
    def handler(conn, seen):
        greeting = conn.recv(2)
        methods = conn.recv(greeting[1])
        if require_auth:
            if 2 not in methods:
                conn.sendall(b"\x05\xff")
                return
            conn.sendall(b"\x05\x02")
            ver_ulen = conn.recv(2)
            got_user = conn.recv(ver_ulen[1]).decode()
            got_pass = conn.recv(conn.recv(1)[0]).decode()
            ok = got_user == user and got_pass == password
            conn.sendall(b"\x01\x00" if ok else b"\x01\x01")
            if not ok:
                return
        else:
            conn.sendall(b"\x05\x00")
        head = conn.recv(5)  # VER CMD RSV ATYP LEN
        host = conn.recv(head[4]).decode()
        port = int.from_bytes(conn.recv(2), "big")
        seen["target"] = (host, port)
        conn.sendall(b"\x05\x00\x00\x01" + bytes([0, 0, 0, 0]) + b"\x00\x00")
        seen["request"] = _read_until(conn)
        conn.sendall(_http_ok(body))

    return handler


class ParseTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(checker.parse_http_response(_http_ok("1.2.3.4\n")), (200, "1.2.3.4"))
        with self.assertRaises(checker.ProxyCheckError):
            checker.parse_http_response(b"garbage")

    def test_same_ip(self):
        self.assertTrue(checker.same_ip("2402:800:6f12:3400:0::a", EXPECTED))
        self.assertFalse(checker.same_ip("<html>", EXPECTED))

    def test_build_request(self):
        request = checker.build_request("api64.ipify.org", 80, absolute=True, proxy_auth="abc").decode()
        self.assertTrue(request.startswith("GET http://api64.ipify.org/ HTTP/1.0\r\n"))
        self.assertIn("Proxy-Authorization: Basic abc\r\n", request)


class HttpProxyTest(unittest.TestCase):
    def test_ok_with_auth(self):
        server = FakeServer(http_proxy_handler())
        result = checker.check_proxy("http", "127.0.0.1", server.port, EXPECTED, "u", "p", target_host="example.test", target_port=80, timeout=5)
        server.thread.join(5)
        self.assertTrue(result.ok, result.error)
        token = base64.b64encode(b"u:p").decode()
        self.assertIn(f"Proxy-Authorization: Basic {token}".encode(), server.seen["request"])
        self.assertTrue(server.seen["request"].startswith(b"GET http://example.test/ HTTP/1.0"))

    def test_mismatch(self):
        server = FakeServer(http_proxy_handler(body="2402:800:6f12:3400::ff"))
        result = checker.check_proxy("http", "127.0.0.1", server.port, EXPECTED, timeout=5)
        server.thread.join(5)
        self.assertFalse(result.ok)
        self.assertIn("KHÔNG khớp", result.error)

    def test_407(self):
        server = FakeServer(http_proxy_handler(status_line="HTTP/1.0 407 Proxy Authentication Required", body=""))
        result = checker.check_proxy("http", "127.0.0.1", server.port, EXPECTED, timeout=5)
        server.thread.join(5)
        self.assertIn("407", result.error)

    def test_connection_refused(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        result = checker.check_proxy("http", "127.0.0.1", port, EXPECTED, timeout=2)
        self.assertFalse(result.ok)
        self.assertTrue(result.error)


class Socks5Test(unittest.TestCase):
    def test_no_auth(self):
        server = FakeServer(socks_handler())
        result = checker.check_proxy("socks5", "127.0.0.1", server.port, EXPECTED, target_host="example.test", target_port=80, timeout=5)
        server.thread.join(5)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(server.seen["target"], ("example.test", 80))
        self.assertTrue(server.seen["request"].startswith(b"GET / HTTP/1.0"))

    def test_auth_ok(self):
        server = FakeServer(socks_handler(require_auth=True))
        result = checker.check_proxy("socks5", "127.0.0.1", server.port, EXPECTED, "u", "p", timeout=5)
        server.thread.join(5)
        self.assertTrue(result.ok, result.error)

    def test_auth_wrong(self):
        server = FakeServer(socks_handler(require_auth=True))
        result = checker.check_proxy("socks5", "127.0.0.1", server.port, EXPECTED, "u", "wrong", timeout=5)
        server.thread.join(5)
        self.assertIn("sai user/pass", result.error)

    def test_auth_required_but_missing(self):
        server = FakeServer(socks_handler(require_auth=True))
        result = checker.check_proxy("socks5", "127.0.0.1", server.port, EXPECTED, timeout=5)
        server.thread.join(5)
        self.assertIn("từ chối", result.error)


def stun_response(transaction_id: bytes, ip: str, port: int = 40000) -> bytes:
    """Dựng STUN Binding Response có XOR-MAPPED-ADDRESS (giống máy chủ STUN thật)."""
    address = ipaddress.ip_address(ip)
    cookie = struct.pack("!I", checker.STUN_MAGIC_COOKIE)
    key = cookie + transaction_id
    xaddr = bytes(b ^ k for b, k in zip(address.packed, key))
    xport = port ^ (checker.STUN_MAGIC_COOKIE >> 16)
    family = 0x02 if address.version == 6 else 0x01
    value = bytes([0, family]) + struct.pack("!H", xport) + xaddr
    attr = struct.pack("!HH", 0x0020, len(value)) + value
    return struct.pack("!HHI", 0x0101, len(attr), checker.STUN_MAGIC_COOKIE) + transaction_id + attr


class StunTest(unittest.TestCase):
    def test_roundtrip_ipv6_and_ipv4(self):
        txid = bytes(range(12))
        request = checker.build_stun_request(txid)
        self.assertEqual(len(request), 20)
        self.assertEqual(checker.parse_stun_response(stun_response(txid, EXPECTED), txid), EXPECTED)
        self.assertEqual(checker.parse_stun_response(stun_response(txid, "203.0.113.9"), txid), "203.0.113.9")

    def test_wrong_transaction(self):
        with self.assertRaises(checker.ProxyCheckError):
            checker.parse_stun_response(stun_response(bytes(12), EXPECTED), bytes(range(12)))

    def test_datagram_roundtrip(self):
        datagram = checker.build_socks5_udp_datagram("2001:db8::1", 3478, b"payload")
        self.assertEqual(datagram[3], 0x04)
        self.assertEqual(checker.parse_socks5_udp_datagram(datagram), b"payload")
        datagram4 = checker.build_socks5_udp_datagram("203.0.113.9", 53, b"x")
        self.assertEqual(checker.parse_socks5_udp_datagram(datagram4), b"x")


def socks_udp_handler(reply_ip=EXPECTED, bind_any=False, respond=True):
    """SOCKS5 giả hỗ trợ UDP ASSOCIATE: mở relay UDP, trả lời STUN với IP `reply_ip`."""

    def handler(conn, seen):
        greeting = conn.recv(2)
        conn.recv(greeting[1])
        conn.sendall(b"\x05\x00")
        request = conn.recv(10)
        seen["command"] = request[1]
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(5)
        bound = b"\x00\x00\x00\x00" if bind_any else socket.inet_aton("127.0.0.1")
        conn.sendall(b"\x05\x00\x00\x01" + bound + udp.getsockname()[1].to_bytes(2, "big"))
        try:
            data, client = udp.recvfrom(2048)
            seen["dest"] = (str(ipaddress.IPv6Address(data[4:20])), int.from_bytes(data[20:22], "big"))
            txid = data[22 + 8:22 + 20]
            if respond:
                udp.sendto(data[:22] + stun_response(txid, reply_ip), client)
                conn.recv(1)  # giữ kết nối điều khiển tới khi client đóng
        except socket.timeout:
            pass
        finally:
            udp.close()

    return handler


class Socks5UdpTest(unittest.TestCase):
    STUN = (("2001:db8::1", 3478),)

    def test_udp_ok(self):
        server = FakeServer(socks_udp_handler())
        result = checker.check_proxy(
            "socks5-udp", "127.0.0.1", server.port, EXPECTED, udp_options={"stun_servers": self.STUN, "timeout": 5}
        )
        server.thread.join(5)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(server.seen["command"], 0x03)  # UDP ASSOCIATE
        self.assertEqual(server.seen["dest"], ("2001:db8::1", 3478))

    def test_relay_any_address_uses_proxy_host(self):
        server = FakeServer(socks_udp_handler(bind_any=True))
        result = checker.check_proxy(
            "socks5-udp", "127.0.0.1", server.port, EXPECTED, udp_options={"stun_servers": self.STUN, "timeout": 5}
        )
        server.thread.join(5)
        self.assertTrue(result.ok, result.error)

    def test_udp_wrong_ip(self):
        server = FakeServer(socks_udp_handler(reply_ip="2402:800:6f12:3400::ff"))
        result = checker.check_proxy(
            "socks5-udp", "127.0.0.1", server.port, EXPECTED, udp_options={"stun_servers": self.STUN, "timeout": 5}
        )
        server.thread.join(5)
        self.assertFalse(result.ok)
        self.assertIn("KHÔNG khớp", result.error)

    def test_udp_no_reply(self):
        server = FakeServer(socks_udp_handler(respond=False))
        result = checker.check_proxy(
            "socks5-udp", "127.0.0.1", server.port, EXPECTED,
            udp_options={"stun_servers": self.STUN, "timeout": 0.3, "attempts": 1},
        )
        server.thread.join(6)
        self.assertFalse(result.ok)
        self.assertIn("UDP", result.error)


class CheckAllTest(unittest.TestCase):
    STATE = {"lan_ip": "192.168.0.174", "entries": [
        {"index": 0, "ipv6": "2402:800::a", "http_port": None, "socks_port": 10001},
        {"index": 1, "ipv6": "2402:800::b", "http_port": None, "socks_port": 10002},
    ]}

    def test_failed_ports_retried_once(self):
        calls = []

        def fake_check(kind, host, port, expected, user, password):
            calls.append((kind, port))
            first_try = calls.count((kind, port)) == 1
            slow = kind == "socks5" and port == 10001 and first_try  # lượt đầu chậm, lượt thử lại OK
            return checker.CheckResult(kind, port, expected, "" if slow else expected, "Hết thời gian chờ." if slow else "")

        results = checker.check_all(self.STATE, check=fake_check)
        self.assertTrue(all(r.ok for r in results))
        self.assertEqual(len(calls), 5)  # 4 lượt + 1 lượt thử lại
        self.assertEqual([(r.kind, r.port) for r in results],
                         [("socks5", 10001), ("socks5", 10002), ("socks5-udp", 10001), ("socks5-udp", 10002)])

    def test_no_retry(self):
        def fake_check(kind, host, port, expected, user, password):
            return checker.CheckResult(kind, port, expected, "", "lỗi")

        results = checker.check_all(self.STATE, retries=0, check=fake_check)
        self.assertFalse(any(r.ok for r in results))


class DirectIpv6Test(unittest.TestCase):
    def test_any_target_ok(self):
        tried = []

        def connect(host, port, timeout):
            tried.append(host)
            if host == "a":
                raise OSError("unreachable")

        self.assertTrue(checker.has_direct_ipv6((("a", 80), ("b", 80)), connect=connect))
        self.assertEqual(tried, ["a", "b"])

    def test_all_fail(self):
        def connect(host, port, timeout):
            raise OSError("unreachable")

        self.assertFalse(checker.has_direct_ipv6((("a", 80),), connect=connect))


if __name__ == "__main__":
    unittest.main()
