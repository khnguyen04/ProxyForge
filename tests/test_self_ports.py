"""
File: tests/test_self_ports.py
Ngày cập nhật: 2026-12-04
Chức năng: Test dải cổng nguồn của lượt kiểm tra (proxy_tool.self_ports): kết nối mở từ cổng trong dải, cổng bận thì thử
  cổng khác, hết lượt thì dùng cổng tạm thời, lỗi kết nối thật được ném ra; checker / đo tốc độ đi qua self_ports.
"""
import random
import socket
import threading
import unittest
from unittest import mock

from proxy_tool import checker, net_health, self_ports
from proxy_tool.self_ports import SELF_PORT_FIRST, SELF_PORT_LAST, connect, is_self_port


class Listener:
    """Máy chủ TCP trên 127.0.0.1: nhận kết nối, ghi lại cổng nguồn của máy gọi."""

    def __init__(self):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(5)
        self.port = self.server.getsockname()[1]
        self.peers = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while True:
            try:
                conn, peer = self.server.accept()
            except OSError:
                return
            self.peers.append(peer[1])
            conn.close()

    def close(self):
        self.server.close()


class IsSelfPortTest(unittest.TestCase):
    def test_bounds_and_bad_values(self):
        self.assertEqual([is_self_port(p) for p in (SELF_PORT_FIRST - 1, SELF_PORT_FIRST, SELF_PORT_LAST, SELF_PORT_LAST + 1)],
                         [False, True, True, False])
        for value in (None, "", "abc", "40001"):
            self.assertEqual(is_self_port(value), value == "40001")

    def test_range_is_outside_windows_dynamic_ports_and_proxy_ports(self):
        self.assertLess(SELF_PORT_LAST, 49152)
        self.assertGreater(SELF_PORT_FIRST, 10999)


class ConnectTest(unittest.TestCase):
    def setUp(self):
        self.listener = Listener()
        self.addCleanup(self.listener.close)

    def test_source_port_in_range(self):
        with connect("127.0.0.1", self.listener.port, timeout=5) as sock:
            self.assertTrue(is_self_port(sock.getsockname()[1]))

    def test_busy_port_is_skipped(self):
        busy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(busy.close)
        try:
            busy.bind(("0.0.0.0", 40500))
        except OSError:
            self.skipTest("cổng 40500 đang bận trên máy chạy test")
        rng = mock.Mock(randint=mock.Mock(side_effect=[40500, 40501, 40502]))
        try:
            sock = connect("127.0.0.1", self.listener.port, timeout=5, rng=rng)
        except OSError:
            self.skipTest("cổng 40501 / 40502 cũng bận")
        with sock:
            self.assertIn(sock.getsockname()[1], (40501, 40502))

    def test_falls_back_to_ephemeral_port_when_range_unusable(self):
        real_socket = socket.socket

        class NoBind(real_socket):
            def bind(self, address):
                raise OSError(10013, "bị Windows giữ riêng")

        with mock.patch.object(self_ports.socket, "socket", NoBind):
            sock = connect("127.0.0.1", self.listener.port, timeout=5, rng=random.Random(1), attempts=3)
        with sock:
            self.assertFalse(is_self_port(sock.getsockname()[1]))

    def test_real_connection_error_is_raised(self):
        self.listener.close()
        with self.assertRaises(OSError):
            connect("127.0.0.1", self.listener.port, timeout=2, attempts=2)


class CallersUseSelfPortsTest(unittest.TestCase):
    def test_checker_and_speed_test_connect_through_self_ports(self):
        class Stop(Exception):
            pass

        with mock.patch.object(self_ports, "connect", side_effect=Stop) as fake:
            for call in (lambda: checker.fetch_ip_via_http_proxy("192.168.0.174", 10001),
                         lambda: checker.fetch_ip_via_socks5("192.168.0.174", 10002),
                         lambda: checker.fetch_ip_via_socks5_udp("192.168.0.174", 10003),
                         lambda: net_health.open_tunnel("socks5", "192.168.0.174", 10004, "u", "p")):
                with self.assertRaises(Stop):
                    call()
        self.assertEqual([c.args[:2] for c in fake.call_args_list],
                         [("192.168.0.174", p) for p in (10001, 10002, 10003, 10004)])


if __name__ == "__main__":
    unittest.main()
