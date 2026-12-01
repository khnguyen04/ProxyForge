"""
File: tests/test_status_page.py
Ngày cập nhật: 2026-11-25
Chức năng: Test trang trạng thái (proxy_tool.status_page): dựng HTML, chống chèn mã, cảnh báo trạng thái cũ,
  chỉ cho máy trong LAN, trang /log (đọc đuôi file log), "Việc cần làm" + trang /huong-dan cho người vận hành,
  server giữ cổng độc quyền và trả đúng trang
  qua HTTP thật trên 127.0.0.1.
"""
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from proxy_tool import operator_guide, status_page

STATUS = {
    "overall": "ok",
    "message": "Tất cả 20 lượt kiểm tra OK.",
    "updated_at": "2026-11-25T10:00:00",
    "last_check_at": "2026-11-25T10:00:00",
    "interval_seconds": 300,
    "lan_ip": "192.168.0.174",
    "prefix": "2402:800:6375:20cd::/64",
    "ports": [
        {"port": 10001, "ipv6": "2402:800:6375:20cd::a", "checks": {
            "socks5": {"ok": True, "error": ""}, "socks5-udp": {"ok": False, "error": "Hết thời gian chờ."}}},
    ],
    "history": [{"time": "2026-11-25T09:00:00", "level": "repair", "text": "3proxy không chạy -> chạy lại"}],
}


class RenderTest(unittest.TestCase):
    def test_contains_status_ports_history(self):
        page = status_page.render_html(STATUS, now=datetime(2026, 11, 25, 10, 1, 0))
        self.assertIn("OK", page)
        self.assertIn("10001", page)
        self.assertIn("2402:800:6375:20cd::a", page)
        self.assertIn("Hết thời gian chờ.", page)
        self.assertIn("3proxy không chạy", page)
        self.assertIn("1 phút trước", page)
        self.assertNotIn("bị treo", page)

    def test_escapes_html(self):
        page = status_page.render_html(dict(STATUS, message="<script>alert(1)</script>"))
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_stale_warning(self):
        page = status_page.render_html(STATUS, now=datetime(2026, 11, 25, 11, 0, 0))
        self.assertIn("bị treo", page)

    def test_empty_status(self):
        page = status_page.render_html({})
        self.assertIn("Đang khởi động", page)
        self.assertIn("Chưa có kết quả", page)


class ClientAllowedTest(unittest.TestCase):
    def test_rules(self):
        self.assertTrue(status_page.is_client_allowed("127.0.0.1", "192.168.0.0/22"))
        self.assertTrue(status_page.is_client_allowed("192.168.3.20", "192.168.0.0/22"))
        self.assertFalse(status_page.is_client_allowed("192.168.4.1", "192.168.0.0/22"))
        self.assertFalse(status_page.is_client_allowed("8.8.8.8", ""))
        self.assertTrue(status_page.is_client_allowed("10.0.0.5", ""))
        self.assertFalse(status_page.is_client_allowed("không-phải-ip", ""))


class OperatorGuideTest(unittest.TestCase):
    def test_every_status_has_hint_on_main_page(self):
        for code in status_page.STATUS_LABELS:
            self.assertIn(code, operator_guide.OPERATOR_HINTS)
        page = status_page.render_html(dict(STATUS, overall="error"))
        self.assertIn("Việc cần làm:", page)
        self.assertIn("CẦN NGƯỜI XỬ LÝ", page)
        self.assertIn('href="/huong-dan"', page)

    def test_guide_page_uses_lan_ip_and_covers_cases(self):
        page = operator_guide.render_guide_html(status_page.BASE_STYLE, "192.168.0.174")
        self.assertIn("192.168.0.174", page)
        self.assertNotIn("__LAN_IP__", page)
        for phrase in ("Hệ thống tự sửa", "cần người phụ trách", "Ngoài khả năng", "không cần đăng nhập Windows",
                       "Launcher KHÔNG phải sửa", r"C:\test-proxy", r".venv\Scripts\python"):
            self.assertIn(phrase, page)

    def test_guide_without_lan_ip(self):
        self.assertIn("IP LAN của laptop phát proxy", operator_guide.render_guide_html(status_page.BASE_STYLE, ""))


class LogPageTest(unittest.TestCase):
    def test_read_tail_limits_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "watchdog.log"
            path.write_text("".join(f"dòng {i}\n" for i in range(500)), encoding="utf-8")
            lines = status_page.read_log_tail(path, max_lines=300)
            self.assertEqual(len(lines), 300)
            self.assertEqual(lines[-1], "dòng 499")

    def test_read_tail_drops_cut_first_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "watchdog.log"
            path.write_text("".join(f"dòng số {i}\n" for i in range(100)), encoding="utf-8")
            lines = status_page.read_log_tail(path, max_lines=1000, max_bytes=50)
            self.assertTrue(all(line.startswith("dòng số ") for line in lines))
            self.assertEqual(lines[-1], "dòng số 99")

    def test_missing_file(self):
        self.assertEqual(status_page.read_log_tail(Path("không-có-file.log")), [])

    def test_render_newest_first_and_escaped(self):
        page = status_page.render_log_html(["cũ <b>", "mới"])
        self.assertLess(page.index("mới"), page.index("cũ"))
        self.assertIn("&lt;b&gt;", page)
        self.assertIn("Chưa có log.", status_page.render_log_html([]))


class ServerTest(unittest.TestCase):
    def test_log_page_only_when_enabled(self):
        def fetch_log(server):
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/log", timeout=5) as resp:
                    return resp.status, resp.read().decode("utf-8")
            except urllib.error.HTTPError as exc:
                return exc.code, ""
            finally:
                server.shutdown()
                server.server_close()

        status, body = fetch_log(status_page.make_server("127.0.0.1", 0, lambda: STATUS, lambda: "", lambda: ["SỬA: chạy lại 3proxy"]))
        self.assertEqual(status, 200)
        self.assertIn("SỬA: chạy lại 3proxy", body)
        status, _ = fetch_log(status_page.make_server("127.0.0.1", 0, lambda: STATUS, lambda: ""))
        self.assertEqual(status, 404)

    def test_serves_pages_and_port_is_exclusive(self):
        server = status_page.make_server("127.0.0.1", 0, lambda: STATUS, lambda: "192.168.0.0/22")
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                self.assertIn("10001", resp.read().decode("utf-8"))
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/status.json", timeout=5) as resp:
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["overall"], "ok")
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/huong-dan", timeout=5) as resp:
                self.assertIn("Hướng dẫn cho người vận hành", resp.read().decode("utf-8"))
            with self.assertRaises(OSError):
                status_page.make_server("127.0.0.1", port, lambda: STATUS, lambda: "")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
