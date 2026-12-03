"""
File: tests/test_proxy_list.py
Ngày cập nhật: 2026-12-03
Chức năng: Test trang danh sách proxy (proxy_tool.proxy_list, proxy_list_page và đường dẫn trong status_page):
  mật khẩu, giới hạn nhập sai (kể cả nhiều yêu cầu cùng lúc), đọc danh sách, tình trạng sử dụng,
  không lộ dữ liệu khi sai mật khẩu, yêu cầu sai định dạng - qua HTTP thật trên 127.0.0.1.
  Fallback IPv4 theo cổng + blacklist: cột fallback, lưu + áp dụng, áp dụng lỗi thì trả lại file cũ, khóa thao tác.
  Từ chối sớm (403 / 404) vẫn đọc hết thân yêu cầu (tránh WinError 10053 trên Windows).
"""
import contextlib
import email.message
import http.client
import io
import json
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from proxy_tool import control, fallback, paths, status_page, windows_net
from proxy_tool.fallback import FallbackChoice
from proxy_tool.proxy_list import LoginGuard, ProxyListService, build_items, parse_update, read_proxy_lines
from proxy_tool.proxy_list_page import LIST_DATA_PATH, LIST_PATH, LIST_UPDATE_PATH
from proxy_tool.settings import Settings, load_list_password

NOW = datetime(2026, 12, 1, 3, 0, 0, tzinfo=timezone.utc)
LAN_IP = "192.168.0.174"
PASSWORD = "mật-khẩu-thử"
STATE = {"status": "running", "proxy_type": "socks5", "lan_ip": LAN_IP}
LINES = [f"{LAN_IP}:{port}:user_x:secret_x" for port in (10001, 10002, 10003)]
SETTINGS = Settings(interface="Wi-Fi", lan_ip="", count=3, start_port=10001, proxy_type="socks5")


class LockedOut:
    """Khóa thao tác đang bị watchdog / setup giữ."""

    def __enter__(self):
        raise control.LockTimeout("bận")

    def __exit__(self, *exc):
        return False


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
        self.choice_file = Path(tmp.name) / "ipv4_fallback.json"
        self.applied = []
        self.events = []

    def apply_ok(self, settings, choice):
        self.applied.append(choice)
        return 4321

    def service(self, net=None, reader=None, password=PASSWORD, state=STATE, applier="ok", lock_factory=None):
        if applier == "ok":
            applier = self.apply_ok
        return ProxyListService(net=net or FakeNet([]), log_reader=reader or FakeReader(),
                                get_password=lambda: password, get_state=lambda: state, now=lambda: NOW,
                                get_settings=lambda: SETTINGS, applier=applier,
                                lock_factory=lock_factory or contextlib.nullcontext,
                                notify=lambda level, text: self.events.append((level, text)),
                                choice_file=self.choice_file)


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
        self.assertEqual(self.service(state=None).handle("a", PASSWORD),
                         (200, {"items": [], "blacklist": [], "can_edit": True}))
        self.assertFalse(self.service(state=None, applier=None).handle("a", PASSWORD)[1]["can_edit"])
        paths.list_file("socks5").unlink()
        code, data = self.service().handle("a", PASSWORD)
        self.assertEqual((code, set(data)), (500, {"error"}))


class FallbackUpdateTest(ProxyListBase):
    def update(self, service, **change):
        return service.update("192.168.0.60", dict(password=PASSWORD, **change))

    def test_items_show_port_and_fallback(self):
        fallback.save_choice(self.choice_file, FallbackChoice(frozenset({10002}), ("abc.com",)))
        code, data = self.service().handle("a", PASSWORD)
        self.assertEqual(code, 200)
        self.assertEqual([(i["port"], i["fallback"]) for i in data["items"]], [(10001, False), (10002, True), (10003, False)])
        self.assertEqual(data["blacklist"], ["abc.com"])

    def test_enable_saves_applies_and_returns_new_data(self):
        code, data = self.update(self.service(), enable=[10001, 10003])
        self.assertEqual(code, 200)
        self.assertEqual([i["fallback"] for i in data["items"]], [True, False, True])
        self.assertIn("bật fallback 2 proxy", data["message"])
        self.assertEqual(self.applied, [FallbackChoice(frozenset({10001, 10003}))])
        self.assertEqual(fallback.load_choice(self.choice_file, SETTINGS).ports, frozenset({10001, 10003}))
        self.assertEqual(self.events[-1][0], "repair")
        self.assertNotIn(PASSWORD, json.dumps(self.events, ensure_ascii=False))

    def test_blacklist_saved(self):
        code, data = self.update(self.service(), blacklist=["*.ABC.com", "xyz.vn"])
        self.assertEqual((code, data["blacklist"]), (200, ["abc.com", "xyz.vn"]))
        self.assertEqual(self.applied[-1].blacklist, ("abc.com", "xyz.vn"))

    def test_no_change_does_not_restart(self):
        code, data = self.update(self.service(), disable=[10001])
        self.assertEqual((code, data["message"], self.applied), (200, "Không có gì thay đổi.", []))

    def test_apply_failure_restores_old_file(self):
        def broken(settings, choice):
            raise RuntimeError("3proxy không chạy")
        old = FallbackChoice(frozenset({10002}), ("old.com",))
        fallback.save_choice(self.choice_file, old)
        code, data = self.update(self.service(applier=broken), enable=[10001], blacklist=[])
        self.assertEqual(code, 500)
        self.assertIn("giữ cấu hình cũ", data["error"])
        self.assertEqual(fallback.load_choice(self.choice_file, SETTINGS), old)
        self.assertEqual(self.events[-1][0], "error")
        # chưa có file trước đó -> lỗi thì xóa file vừa ghi
        self.choice_file.unlink()
        self.update(self.service(applier=broken), enable=[10001])
        self.assertFalse(self.choice_file.exists())

    def test_stopped_proxy_only_saves(self):
        code, data = self.update(self.service(state=None), enable=[10002])
        self.assertEqual(code, 200)
        self.assertIn("chưa áp dụng", data["message"])
        self.assertEqual(self.applied, [])
        self.assertEqual(fallback.load_choice(self.choice_file, SETTINGS).ports, frozenset({10002}))

    def test_rejected_requests_change_nothing(self):
        service = self.service()
        cases = [
            (dict(enable=[20001]), 400),       # cổng không có trong danh sách
            (dict(blacklist=["http://x"]), 400),
        ]
        for change, expected in cases:
            self.assertEqual(self.update(service, **change)[0], expected, change)
        self.assertEqual(service.update("a", {"password": "sai", "enable": [10001]})[0], 401)
        self.assertEqual(service.update("a", {"password": PASSWORD})[0], 400)
        self.assertEqual(self.update(self.service(applier=None), enable=[10001])[0], 403)
        self.assertEqual(self.update(self.service(lock_factory=LockedOut), enable=[10001])[0], 409)
        self.assertEqual(self.applied, [])
        self.assertFalse(self.choice_file.exists())

    def test_wrong_password_counts_towards_lock(self):
        service = self.service()
        for _ in range(5):
            service.update("a", {"password": "sai", "enable": [10001]})
        self.assertEqual(service.handle("a", PASSWORD)[0], 429)

    def test_parse_update(self):
        self.assertIsNotNone(parse_update({"password": "x", "enable": [1]}))
        for bad in (None, [], {"enable": [1]}, {"password": 1, "enable": [1]}, {"password": "x"},
                    {"password": "x", "enable": 1}, {"password": "x", "blacklist": "a.com"},
                    {"password": "x", "enable": [1], "khac": 1}):
            self.assertIsNone(parse_update(bad), bad)


class HttpTest(ProxyListBase):
    def start(self, get_proxy_list, subnet="", update=None):
        server = status_page.make_server("127.0.0.1", 0, lambda: {"overall": "ok"}, lambda: subnet, None, get_proxy_list, update)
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
        self.assertIn('id="refreshAll"', page)  # nút Làm mới: tải lại bằng mật khẩu đang giữ, không phải đăng nhập lại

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

    def test_update_route(self):
        service = self.service()
        port = self.start(service.handle, update=service.update)
        json_type = {"Content-Type": "application/json"}
        code, page, _ = self.request(port, "GET", LIST_PATH)
        self.assertIn(LIST_UPDATE_PATH, page)
        self.assertNotIn("__UPDATE_PATH__", page)
        body = json.dumps({"password": PASSWORD, "enable": [10002]})
        code, text, _ = self.request(port, "POST", LIST_UPDATE_PATH, body, json_type)
        self.assertEqual(code, 200)
        self.assertEqual([i["fallback"] for i in json.loads(text)["items"]], [False, True, False])
        # blacklist dài hơn giới hạn của trang xem danh sách vẫn gửi được
        domains = [f"site{i}.example.com" for i in range(200)]
        body = json.dumps({"password": PASSWORD, "blacklist": domains})
        self.assertGreater(len(body), status_page.MAX_POST_BYTES)
        self.assertEqual(self.request(port, "POST", LIST_UPDATE_PATH, body, json_type)[0], 200)
        self.assertEqual(self.request(port, "POST", LIST_UPDATE_PATH, "[]", json_type)[0], 400)
        self.assertEqual(self.request(port, "POST", LIST_UPDATE_PATH, None,
                                      dict(json_type, **{"Content-Length": "999999"}))[0], 413)

    def test_update_route_disabled(self):
        port = self.start(self.service().handle)
        body = json.dumps({"password": PASSWORD, "enable": [10002]})
        self.assertEqual(self.request(port, "POST", LIST_UPDATE_PATH, body, {"Content-Type": "application/json"})[0], 404)
        self.assertEqual(self.applied, [])

    def test_disabled_or_outside_lan(self):
        port = self.start(None)
        self.assertEqual(self.request(port, "GET", LIST_PATH)[0], 404)
        self.assertEqual(self.post(port, PASSWORD)[0], 404)
        port = self.start(self.service().handle)
        with mock.patch.object(status_page, "is_client_allowed", return_value=False):
            code, body, _ = self.post(port, PASSWORD)
        self.assertEqual(code, 403)
        self.assertNotIn("secret_x", body)

    def test_early_reject_reads_body_first(self):
        # Laptop Windows 2026-12-03: từ chối sớm mà không đọc thân yêu cầu -> đóng kết nối gửi RST -> WinError 10053.
        # Gọi thẳng handler để kiểm tra chắc chắn (lỗi thật chỉ thỉnh thoảng xảy ra qua mạng).
        server = status_page.make_server("127.0.0.1", 0, lambda: {"overall": "ok"}, lambda: "", None, None, None)
        self.addCleanup(server.server_close)
        handler_class = server.RequestHandlerClass

        def run_post(path, body, length=None, allowed=True):
            handler = handler_class.__new__(handler_class)
            handler.client_address, handler.path = ("127.0.0.1", 50000), path
            handler.request_version, handler.command, handler.requestline = "HTTP/1.0", "POST", f"POST {path} HTTP/1.0"
            handler.headers = email.message.Message()
            handler.headers["Content-Type"] = "application/json"
            handler.headers["Content-Length"] = str(len(body) if length is None else length)
            handler.rfile, handler.wfile = io.BytesIO(body), io.BytesIO()
            with mock.patch.object(status_page, "is_client_allowed", return_value=allowed):
                handler.do_POST()
            return handler.rfile.tell(), handler.wfile.getvalue().split(b"\r\n", 1)[0]

        body = json.dumps({"password": PASSWORD}).encode("utf-8")
        self.assertEqual(run_post(LIST_DATA_PATH, body), (len(body), b"HTTP/1.0 404 Not Found"))  # trang danh sách tắt
        self.assertEqual(run_post(LIST_DATA_PATH, body, allowed=False), (len(body), b"HTTP/1.0 403 Forbidden"))
        self.assertEqual(run_post("/khac", body), (len(body), b"HTTP/1.0 404 Not Found"))
        read, status = run_post(LIST_DATA_PATH, body, length=999999, allowed=False)  # quá lớn -> không cố đọc
        self.assertEqual((read, status), (0, b"HTTP/1.0 403 Forbidden"))


if __name__ == "__main__":
    unittest.main()
