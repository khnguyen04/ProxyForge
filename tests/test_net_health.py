"""
File: tests/test_net_health.py
Ngày cập nhật: 2026-12-03
Chức năng: Test tab "Sức khỏe mạng" (proxy_tool/net_health.py + phần nối vào proxy_list / status_page / checker):
  tóm tắt độ trễ từng lượt, gộp 1 giờ qua / 24 giờ trước đó, biểu đồ theo giờ, lưu / đọc lại file, đo tốc độ
  (socket GIẢ, đồng hồ GIẢ - KHÔNG gửi gì ra mạng), khóa 1 lần đo, thời gian chờ giữa 2 lần đo, mật khẩu, đường dẫn HTTP.
"""
import contextlib
import http.client
import json
import tempfile
import threading
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from proxy_tool import checker, net_health, paths, status_page
from proxy_tool.checker import CheckResult
from proxy_tool.net_health import (
    NetworkHealth, SpeedTestError, build_hours, build_latency, build_speed, combine, measure_download,
    measure_upload, open_tunnel, run_speed_test, summarize_round,
)
from proxy_tool.proxy_list import ProxyListService, split_line
from proxy_tool.proxy_list_page import LIST_DATA_PATH, LIST_PATH, LIST_SPEED_PATH
from proxy_tool.settings import Settings

IP = "2402:800:6f12:3400::a"
NOW = datetime(2026, 12, 3, 10, 30, 0).timestamp()  # giờ địa phương
LAN_IP = "192.168.2.15"
PASSWORD = "mật-khẩu-thử"
LINES = [f"{LAN_IP}:{port}:user_x:se:cret" for port in (10001, 10002)]
STATE = {"status": "running", "proxy_type": "socks5", "lan_ip": LAN_IP}
SETTINGS = Settings(interface="Wi-Fi", lan_ip="", count=2, start_port=10001, proxy_type="socks5")


def result(kind="socks5", ok=True, ms=100.0):
    return CheckResult(kind=kind, port=10001, expected_ip=IP, actual_ip=IP if ok else "",
                       error="" if ok else "Hết thời gian chờ.", elapsed_ms=ms)


def rnd(t, n=1, total=100.0, sumsq=10000.0, failed=0):
    return {"t": t, "n": n, "sum": total, "sumsq": sumsq, "failed": failed}


class FakeClock:
    def __init__(self, value=0.0, step=0.0):
        self.value, self.step = value, step

    def __call__(self):
        self.value += self.step
        return self.value


class FakeSock:
    """Socket giả: recv trả lần lượt các mảnh trong `incoming`, sendall ghi lại dữ liệu gửi."""

    def __init__(self, incoming=()):
        self.incoming = list(incoming)
        self.sent = bytearray()
        self.closed = False

    def recv(self, size):
        return self.incoming.pop(0) if self.incoming else b""

    def sendall(self, data):
        self.sent += data

    def settimeout(self, value):
        pass

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class LatencyTest(unittest.TestCase):
    def test_summarize_round_uses_only_tcp_and_ok(self):
        results = [result(ms=100), result(ms=300), result(kind="http", ms=200), result(kind="socks5-udp", ms=5),
                   result(ok=False, ms=15000), result(kind="socks5-udp", ok=False)]
        self.assertEqual(summarize_round(results), {"n": 3, "sum": 600.0, "sumsq": 140000.0, "failed": 1})
        self.assertIsNone(summarize_round([result(kind="socks5-udp")]))
        self.assertEqual(summarize_round([result(ms=None)]), None)

    def test_combine_average_and_spread(self):
        self.assertIsNone(combine([]))
        merged = combine([rnd(0, n=2, total=200, sumsq=2 * 100 ** 2), rnd(1, n=2, total=600, sumsq=2 * 300 ** 2, failed=1)])
        self.assertEqual(merged, {"avg_ms": 200, "spread_ms": 100, "checks": 5, "failed": 1})
        self.assertEqual(combine([rnd(0, n=0, total=0, sumsq=0, failed=3)]),
                         {"avg_ms": None, "spread_ms": None, "checks": 3, "failed": 3})

    def test_recent_and_before_windows(self):
        rounds = [rnd(NOW - 600, total=80, sumsq=6400), rnd(NOW - 3000, total=90, sumsq=8100)]
        rounds += [rnd(NOW - 3600 - h * 3600, total=150, sumsq=22500) for h in range(1, 25)]
        rounds.append(rnd(NOW - 30 * 3600, total=999, sumsq=999 ** 2))  # quá 25 giờ -> không tính
        data = build_latency(rounds, NOW)
        self.assertEqual((data["recent"]["avg_ms"], data["recent"]["checks"], data["recent"]["label"]), (85, 2, "1 giờ qua"))
        self.assertEqual((data["before"]["avg_ms"], data["before"]["checks"]), (150, 24))
        self.assertEqual(data["before"]["label"], "24 giờ trước đó")

    def test_before_label_when_little_history(self):
        data = build_latency([rnd(NOW - 2 * 3600)], NOW)
        self.assertIsNone(data["recent"])
        self.assertEqual(data["before"]["label"], "Trước đó (1 giờ có số liệu)")

    def test_hours_chart(self):
        hours = build_hours([rnd(NOW - 60, total=80, sumsq=6400), rnd(NOW - 5 * 3600)], NOW)
        self.assertEqual(len(hours), 24)
        self.assertEqual((hours[-1]["label"], hours[-1]["avg_ms"]), ("10:00", 80))
        self.assertEqual((hours[-6]["label"], hours[-6]["avg_ms"]), ("05:00", 100))
        self.assertEqual(hours[0]["label"], "11:00")
        self.assertEqual((hours[-2]["avg_ms"], hours[-2]["checks"]), (None, 0))


class SpeedMeasureTest(unittest.TestCase):
    def test_build_speed(self):
        tests = [{"t": NOW - 120, "port": 10001, "down_mbps": 62.4, "up_mbps": 38.9, "error": ""}]
        data = build_speed(tests, NOW, can_run=True, running=False)
        self.assertEqual(data["tests"][0]["at"], "03/12 10:28")
        self.assertEqual(data["tests"][0]["at_text"], "2 phút trước")
        self.assertEqual((data["can_run"], data["running"], data["cost_mb"]), (True, False, 25))

    def test_download_speed(self):
        body = [b"x" * 500_000] * 3
        sock = FakeSock([b"HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n" + b"x" * 500_000, *body])
        clock = FakeClock(step=0.1)
        mbps = measure_download(sock, size=2_000_000, clock=clock)
        self.assertEqual(mbps, round(2_000_000 * 8 / 0.4 / 1e6, 1))
        self.assertIn(b"GET /__down?bytes=2000000 HTTP/1.1", bytes(sock.sent))

    def test_download_stops_at_time_limit(self):
        sock = FakeSock([b"HTTP/1.1 200 OK\r\n\r\n"] + [b"x" * 1_000_000] * 100)
        clock = FakeClock(step=1.0)
        measure_download(sock, size=10_000_000, max_seconds=3, clock=clock)
        self.assertGreater(len(sock.incoming), 90)  # dừng sớm, không đọc hết

    def test_head_and_body_in_one_piece(self):
        sock = FakeSock([b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 100_000])
        self.assertGreater(measure_download(sock, size=100_000, clock=FakeClock(step=0.1)), 0)
        with self.assertRaisesRegex(SpeedTestError, "không hợp lệ"):
            measure_download(FakeSock([b"x" * 70_000]), size=1000)

    def test_download_errors(self):
        with self.assertRaisesRegex(SpeedTestError, "mã 403"):
            measure_download(FakeSock([b"HTTP/1.1 403 Forbidden\r\n\r\n"]), size=1000)
        with self.assertRaisesRegex(SpeedTestError, "quá ít"):
            measure_download(FakeSock([b"HTTP/1.1 200 OK\r\n\r\nxx"]), size=1_000_000)
        with self.assertRaisesRegex(SpeedTestError, "đóng kết nối"):
            measure_download(FakeSock([b"HTTP/1.1 200"]), size=1000)

    def test_upload_waits_for_answer(self):
        sock = FakeSock([b"HTTP/1.1 200 OK\r\n\r\n"])
        clock = FakeClock(step=0.05)
        mbps = measure_upload(sock, size=200_000, clock=clock)
        head, _, sent_body = bytes(sock.sent).partition(b"\r\n\r\n")
        self.assertIn(b"Content-Length: 200000", head)
        self.assertEqual(len(sent_body), 200_000)
        self.assertGreater(mbps, 0)
        with self.assertRaisesRegex(SpeedTestError, "mã 500"):
            measure_upload(FakeSock([b"HTTP/1.1 500 Err\r\n\r\n"]), size=1000)

    def test_http_connect_tunnel_rejected(self):
        sock = FakeSock([b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"])
        with mock.patch.object(net_health.socket, "create_connection", return_value=sock):
            with self.assertRaisesRegex(SpeedTestError, "407"):
                open_tunnel("http", LAN_IP, 10001, "u", "p")
        self.assertIn(b"CONNECT speed.cloudflare.com:443 HTTP/1.1", bytes(sock.sent))
        self.assertIn(b"Proxy-Authorization: Basic ", bytes(sock.sent))
        self.assertTrue(sock.closed)

    def test_run_tries_next_proxy_then_reports(self):
        calls = []

        def opener(kind, host, port, user, password):
            calls.append((kind, host, port, user, password))
            if port == 10001:
                raise ConnectionRefusedError(10061, "refused")
            return FakeSock()

        out = run_speed_test([("socks5", 10001), ("socks5", 10002)], LAN_IP, "u", "p",
                             opener=opener, download=lambda s: 150.0, upload=lambda s: 80.0)
        self.assertEqual(out, {"port": 10002, "down_mbps": 150.0, "up_mbps": 80.0})
        self.assertEqual([c[2] for c in calls], [10001, 10002, 10002])

    def test_run_errors(self):
        with self.assertRaisesRegex(SpeedTestError, "Không có proxy"):
            run_speed_test([], LAN_IP, "", "")

        def broken_upload(sock):
            raise TimeoutError("timed out")

        with self.assertRaisesRegex(SpeedTestError, "tải lên lỗi"):
            run_speed_test([("socks5", 10001)], LAN_IP, "", "", opener=lambda *a: FakeSock(),
                           download=lambda s: 10.0, upload=broken_upload)
        ports = [("socks5", p) for p in range(10001, 10010)]
        opened = []

        def refuse(kind, host, port, user, password):
            opened.append(port)
            raise OSError("down")

        with self.assertRaisesRegex(SpeedTestError, "Không đo được"):
            run_speed_test(ports, LAN_IP, "", "", opener=refuse)
        self.assertEqual(len(opened), net_health.SPEED_MAX_PORTS)


class NetworkHealthStoreTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "state" / "network_health.json"
        self.clock = FakeClock(NOW)

    def test_record_save_reload_and_prune(self):
        health = NetworkHealth(self.file, clock=self.clock)
        health.record_checks([result(ms=120)])
        health.record_checks([result(kind="socks5-udp")])  # không có TCP -> bỏ qua
        self.clock.value += net_health.KEEP_SECONDS + 10
        health.record_checks([result(ms=80)])
        reloaded = NetworkHealth(self.file, clock=self.clock)
        self.assertEqual([r["sum"] for r in reloaded.rounds], [80.0])
        self.assertEqual(reloaded.page_data(can_run=True)["latency"]["recent"]["avg_ms"], 80)

    def test_broken_file_starts_empty(self):
        self.file.parent.mkdir(parents=True)
        self.file.write_text("{hỏng", encoding="utf-8")
        health = NetworkHealth(self.file, clock=self.clock)
        self.assertEqual((health.rounds, health.tests), ([], []))
        health.record_checks([result()])
        self.assertEqual(len(json.loads(self.file.read_text(encoding="utf-8"))["rounds"]), 1)

    def test_speed_records_cooldown_and_errors(self):
        outcomes = [{"port": 10001, "down_mbps": 100.0, "up_mbps": 50.0}, SpeedTestError("Hết thời gian chờ.")]

        def runner(endpoints, host, user, password):
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        health = NetworkHealth(self.file, clock=self.clock, speed_runner=runner)
        done, message = health.run_speed([("socks5", 10001)], LAN_IP, "", "")
        self.assertTrue(done)
        self.assertIn("100.0 Mbps", message)
        self.clock.value += 10
        self.assertEqual(health.run_speed([("socks5", 10001)], LAN_IP, "", ""), (False, "Vừa đo xong. Chờ 50 giây rồi đo lại."))
        self.clock.value += 60
        done, message = health.run_speed([("socks5", 10001)], LAN_IP, "", "")
        self.assertTrue(done)
        self.assertIn("Hết thời gian chờ", message)
        tests = NetworkHealth(self.file, clock=self.clock).page_data(can_run=True)["speed"]["tests"]
        self.assertEqual([t["error"] for t in tests], ["Hết thời gian chờ.", ""])
        self.assertEqual(tests[1]["down_mbps"], 100.0)

    def test_only_one_speed_test_at_a_time(self):
        started, release = threading.Event(), threading.Event()

        def slow(endpoints, host, user, password):
            started.set()
            release.wait(5)
            return {"port": 10001, "down_mbps": 1.0, "up_mbps": 1.0}

        health = NetworkHealth(None, clock=self.clock, speed_runner=slow)
        worker = threading.Thread(target=health.run_speed, args=([("socks5", 10001)], LAN_IP, "", ""))
        worker.start()
        started.wait(5)
        self.assertTrue(health.page_data(can_run=True)["speed"]["running"])
        self.assertFalse(health.run_speed([("socks5", 10001)], LAN_IP, "", "")[0])
        release.set()
        worker.join(5)
        self.assertFalse(health.running)
        self.assertEqual(len(health.tests), 1)


class CheckerElapsedTest(unittest.TestCase):
    def test_check_records_elapsed(self):
        with mock.patch.object(checker, "fetch_ip_via_socks5", return_value=IP):
            res = checker.check_proxy("socks5", LAN_IP, 10001, IP, clock=FakeClock(step=0.25))
        self.assertTrue(res.ok)
        self.assertEqual(res.elapsed_ms, 250.0)
        with mock.patch.object(checker, "fetch_ip_via_socks5", side_effect=TimeoutError()):
            res = checker.check_proxy("socks5", LAN_IP, 10001, IP, clock=FakeClock(step=15))
        self.assertFalse(res.ok)
        self.assertEqual(res.elapsed_ms, 15000.0)


class ServiceSpeedTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        patcher = mock.patch.object(paths, "OUTPUT_DIR", Path(tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        paths.list_file("socks5").write_text("\n".join(LINES) + "\n", encoding="ascii")
        self.calls, self.events = [], []
        self.health = NetworkHealth(None, clock=FakeClock(NOW), speed_runner=self.runner)
        self.choice_file = Path(tmp.name) / "ipv4_fallback.json"

    def runner(self, endpoints, host, user, password):
        self.calls.append((endpoints, host, user, password))
        return {"port": endpoints[0][1], "down_mbps": 90.0, "up_mbps": 40.0}

    def service(self, state=STATE, health="default"):
        return ProxyListService(net=mock.Mock(get_established_connections=lambda ports: []),
                                log_reader=mock.Mock(last_used=lambda ips: ({}, True)),
                                get_password=lambda: PASSWORD, get_state=lambda: state,
                                get_settings=lambda: SETTINGS, applier=None, lock_factory=contextlib.nullcontext,
                                notify=lambda level, text: self.events.append((level, text)),
                                choice_file=self.choice_file, health=self.health if health == "default" else health)

    def test_split_line(self):
        self.assertEqual(split_line(LINES[0]), (LAN_IP, "user_x", "se:cret"))
        self.assertEqual(split_line(f"{LAN_IP}:10001"), (LAN_IP, "", ""))

    def test_page_data_has_health(self):
        code, data = self.service().handle("1.2.3.4", PASSWORD)
        self.assertEqual(code, 200)
        self.assertTrue(data["health"]["speed"]["can_run"])
        self.assertEqual(len(data["health"]["latency"]["hours"]), 24)
        self.assertNotIn("health", self.service(health=None).handle("1.2.3.4", PASSWORD)[1])
        stopped = self.service(state={"status": "stopped"}).handle("1.2.3.4", PASSWORD)[1]
        self.assertFalse(stopped["health"]["speed"]["can_run"])

    def test_speed_uses_list_credentials(self):
        code, data = self.service().speed_test("1.2.3.4", {"password": PASSWORD})
        self.assertEqual(code, 200)
        self.assertEqual(self.calls, [([("socks5", 10001), ("socks5", 10002)], LAN_IP, "user_x", "se:cret")])
        self.assertEqual(data["health"]["speed"]["tests"][0]["down_mbps"], 90.0)
        self.assertEqual(self.events[0][0], "info")
        self.assertNotIn("se:cret", json.dumps(data, ensure_ascii=False) + self.events[0][1])

    def test_speed_rejections(self):
        service = self.service()
        self.assertEqual(service.speed_test("1.2.3.4", {"password": "sai"})[0], 401)
        self.assertEqual(service.speed_test("1.2.3.4", {"password": PASSWORD, "x": 1})[0], 400)
        self.assertEqual(service.speed_test("1.2.3.4", [])[0], 400)
        self.assertEqual(self.service(health=None).speed_test("1.2.3.4", {"password": PASSWORD})[0], 403)
        self.assertEqual(self.service(state={"status": "stopped"}).speed_test("1.2.3.4", {"password": PASSWORD})[0], 409)
        self.assertEqual(self.calls, [])

    def test_http_route(self):
        service = self.service()
        server = status_page.make_server("127.0.0.1", 0, lambda: {"overall": "ok"}, lambda: "", None,
                                         service.handle, None, service.speed_test)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]

        def request(method, path, body=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request(method, path, body.encode("utf-8") if body else None, {"Content-Type": "application/json"})
                response = conn.getresponse()
                return response.status, response.read().decode("utf-8")
            finally:
                conn.close()

        code, page = request("GET", LIST_PATH)
        self.assertIn(LIST_SPEED_PATH, page)
        self.assertNotIn("__SPEED_PATH__", page)
        self.assertEqual(request("POST", LIST_SPEED_PATH, "không phải json")[0], 400)
        code, text = request("POST", LIST_SPEED_PATH, json.dumps({"password": PASSWORD}))
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(text)["health"]["speed"]["tests"][0]["up_mbps"], 40.0)
        self.assertEqual(request("POST", LIST_DATA_PATH, json.dumps({"password": PASSWORD}))[0], 200)

    def test_route_disabled_without_handler(self):
        server = status_page.make_server("127.0.0.1", 0, lambda: {"overall": "ok"}, lambda: "")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        conn.request("POST", LIST_SPEED_PATH, json.dumps({"password": PASSWORD}), {"Content-Type": "application/json"})
        self.assertEqual(conn.getresponse().status, 404)
        conn.close()


if __name__ == "__main__":
    unittest.main()
