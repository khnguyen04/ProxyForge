"""
File: tests/test_proxy_list.py
Ngày cập nhật: 2026-12-01
Chức năng: Test trang danh sách proxy (proxy_tool.proxy_list, proxy_list_page và đường dẫn trong status_page):
  mật khẩu, giới hạn nhập sai (kể cả nhiều yêu cầu cùng lúc), đọc danh sách, tình trạng sử dụng,
  không lộ dữ liệu khi sai mật khẩu, yêu cầu sai định dạng - qua HTTP thật trên 127.0.0.1.
"""
import http.client
import json
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from proxy_tool import paths, status_page, windows_net
from proxy_tool.proxy_list import LoginGuard, ProxyListService, build_items, read_proxy_lines
from proxy_tool.proxy_list_page import LIST_DATA_PATH, LIST_PATH
from proxy_tool.settings import load_list_password

NOW = datetime(2026, 12, 1, 3, 0, 0, tzinfo=timezone.utc)
LAN_IP = "192.168.0.174"
PASSWORD = "mật-khẩu-thử"
STATE = {"status": "running", "proxy_type": "socks5", "lan_ip": LAN_IP}
LINES = [f"{LAN_IP}:{port}:user_x:secret_x" for port in (10001, 10002, 10003)]


class FakeNet:
    def __init__(self, result):
        self.result = result

    def get_established_connections(self, ports):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeReader:
    def __init__(self, used=None, complete=True):
        self.used, self.complete, self.ignored = used or {}, complete, None

    def last_used(self, ignored_ips):
        self.ignored = ignored_ips
        return self.used, self.complete


class LoginGuardTest(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.guard = LoginGuard(max_failures=3, lock_seconds=300, clock=lambda: self.now)

    def test_locks_after_failures_even_with_correct_password(self):
        self.assertEqual(self.guard.check("a", "sai", PASSWORD), (False, 2, 0))
        self.guard.check("a", "sai", PASSWORD)
        self.assertEqual(self.guard.check("a", "sai", PASSWORD), (False, 0, 300))
        self.assertFalse(self.guard.check("a", PASSWORD, PASSWORD)[0])
        self.assertTrue(self.guard.check("b", PASSWORD, PASSWORD)[0])  # máy khác không bị khóa theo
        self.now += 301
        self.assertTrue(self.guard.check("a", PASSWORD, PASSWORD)[0])

    def test_success_resets_counter(self):
        self.guard.check("a", "sai", PASSWORD)
        self.guard.check("a", PASSWORD, PASSWORD)
        self.assertEqual(self.guard.check("a", "sai", PASSWORD), (False, 2, 0))

    def test_parallel_requests_cannot_exceed_limit(self):
        guard = LoginGuard(max_failures=5, lock_seconds=300)
        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(lambda _i: guard.check("a", "sai", PASSWORD), range(50)))
        self.assertEqual(sorted((r[1] for r in results if r[2] == 0), reverse=True), [4, 3, 2, 1])

    def test_odd_characters_do_not_crash(self):
        self.assertFalse(self.guard.check("a", "\ud800", PASSWORD)[0])


class ListPasswordTest(unittest.TestCase):
    def test_read_missing_and_bad_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            self.assertEqual(load_list_password(env), "")
            env.write_text("PROXY_USER=a\nPROXY_LIST_PASS= \"abc 123\" \n", encoding="utf-8-sig")
            self.assertEqual(load_list_password(env), "abc 123")
            env.write_text("PROXY_LIST_PASS=\n", encoding="utf-8")
            self.assertEqual(load_list_password(env), "")
            env.write_bytes(b"PROXY_LIST_PASS=\xff\xfe\n")
            self.assertEqual(load_list_password(env), "")


class ProxyListBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patcher = mock.patch.object(paths, "OUTPUT_DIR", Path(tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        paths.list_file("socks5").write_text("\n".join(LINES) + "\n", encoding="ascii")

    def service(self, net=None, reader=None, password=PASSWORD, state=STATE):
        return ProxyListService(net=net or FakeNet([]), log_reader=reader or FakeReader(),
                                get_password=lambda: password, get_state=lambda: state, now=lambda: NOW)


class ProxyListServiceTest(ProxyListBase):
    def test_lines_follow_state(self):
        self.assertEqual([port for _, port, _ in read_proxy_lines(STATE)], [10001, 10002, 10003])
        self.assertEqual(read_proxy_lines(None), [])
        self.assertEqual(read_proxy_lines(dict(STATE, status="adding_addresses")), [])
        paths.list_file("http").write_text(f"{LAN_IP}:9001\n", encoding="ascii")
        self.assertEqual([kind for kind, _, _ in read_proxy_lines(dict(STATE, proxy_type="both"))],
                         ["http", "socks5", "socks5", "socks5"])

    def test_items_with_usage(self):
        reader = FakeReader({10001: NOW, 10002: NOW - timedelta(minutes=25)})
        net = FakeNet([{"port": 10001, "local": LAN_IP, "remote": "192.168.0.50"},
                       {"port": 10003, "local": LAN_IP, "remote": LAN_IP}])
        code, data = self.service(net, reader).handle("192.168.0.60", PASSWORD)
        self.assertEqual(code, 200)
        self.assertEqual([i["line"] for i in data["items"]], LINES)
        self.assertEqual([(i["usage"], i["last_used"]) for i in data["items"]],
                         [("using", ""), ("idle", "25 phút trước"), ("none", "")])
        self.assertIn(LAN_IP, reader.ignored)
        self.assertNotIn("192.168.0.50", json.dumps(data))  # không đưa IP máy gọi lên trang

    def test_list_still_shown_when_usage_unavailable(self):
        for error in (windows_net.PowerShellError("x"), subprocess.TimeoutExpired("x", 1), OSError("x")):
            code, data = self.service(FakeNet(error)).handle("a", PASSWORD)
            self.assertEqual((code, {i["usage"] for i in data["items"]}), (200, {"unknown"}))
        items = build_items([("socks5", 10001, "x")], set(), {}, False, NOW)
        self.assertEqual(items[0]["usage"], "no_history")

    def test_errors_never_contain_list(self):
        cases = [
            (self.service(password=""), "", 403),
            (self.service(password=""), PASSWORD, 403),
            (self.service(), "", 401),
            (self.service(), "sai", 401),
        ]
        for service, password, expected in cases:
            code, data = service.handle("a", password)
            self.assertEqual((code, set(data)), (expected, {"error"}))

    def test_lock_message(self):
        service = self.service()
        codes = [service.handle("a", "sai")[0] for _ in range(5)]
        self.assertEqual(codes, [401, 401, 401, 401, 429])
        code, data = service.handle("a", PASSWORD)
        self.assertEqual(code, 429)
        self.assertIn("5 phút", data["error"])

    def test_stopped_and_missing_file(self):
        self.assertEqual(self.service(state=None).handle("a", PASSWORD), (200, {"items": []}))
        paths.list_file("socks5").unlink()
        code, data = self.service().handle("a", PASSWORD)
        self.assertEqual((code, set(data)), (500, {"error"}))


class HttpTest(ProxyListBase):
    def start(self, get_proxy_list, subnet=""):
        server = status_page.make_server("127.0.0.1", 0, lambda: {"overall": "ok"}, lambda: subnet, None, get_proxy_list)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def request(self, port, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            return response.status, response.read().decode("utf-8"), response.headers
        finally:
            conn.close()

    def post(self, port, password):
        return self.request(port, "POST", LIST_DATA_PATH, json.dumps({"password": password}),
                            {"Content-Type": "application/json"})

    def test_page_button_and_data(self):
        port = self.start(self.service().handle)
        self.assertIn(f'href="{LIST_PATH}"', self.request(port, "GET", "/")[1])
        code, page, _ = self.request(port, "GET", LIST_PATH)
        self.assertEqual(code, 200)
        for text in ("secret_x", PASSWORD, "__PAGE_STYLE__", "__DATA_PATH__", 'http-equiv="refresh"'):
            self.assertNotIn(text, page)
        self.assertIn(r'lines.join("\n")', page)

        code, body, _ = self.post(port, "sai")
        self.assertEqual(code, 401)
        self.assertNotIn("secret_x", body)
        code, body, headers = self.post(port, PASSWORD)
        self.assertEqual((code, headers["Cache-Control"]), (200, "no-store"))
        self.assertEqual([i["line"] for i in json.loads(body)["items"]], LINES)

    def test_data_needs_post_and_password_is_not_read_from_url(self):
        port = self.start(self.service().handle)
        self.assertEqual(self.request(port, "GET", LIST_DATA_PATH)[0], 404)
        self.assertEqual(self.request(port, "POST", f"{LIST_DATA_PATH}?password=x", "{}",
                                      {"Content-Type": "application/json"})[0], 404)

    def test_bad_requests_do_not_reach_service(self):
        handler = mock.Mock(return_value=(200, {"items": []}))
        port = self.start(handler)
        json_type = {"Content-Type": "application/json"}
        cases = [
            ('{"password":"x"}', {"Content-Type": "text/plain"}, 400),
            ("không phải json", json_type, 400),
            ("[]", json_type, 400),
            ('{"password":123}', json_type, 400),
            ("[" * 2000, json_type, 400),
            ('{"password":"x"}', dict(json_type, **{"Content-Length": "-1"}), 400),
        ]
        for body, headers, expected in cases:
            self.assertEqual(self.request(port, "POST", LIST_DATA_PATH, body.encode("utf-8"), headers)[0], expected, body[:30])
        self.assertEqual(self.request(port, "POST", LIST_DATA_PATH, None, dict(json_type, **{"Content-Length": "999999"}))[0], 413)
        handler.assert_not_called()

    def test_disabled_or_outside_lan(self):
        port = self.start(None)
        self.assertEqual(self.request(port, "GET", LIST_PATH)[0], 404)
        self.assertEqual(self.post(port, PASSWORD)[0], 404)
        port = self.start(self.service().handle)
        with mock.patch.object(status_page, "is_client_allowed", return_value=False):
            code, body, _ = self.post(port, PASSWORD)
        self.assertEqual(code, 403)
        self.assertNotIn("secret_x", body)


if __name__ == "__main__":
    unittest.main()
