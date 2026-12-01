"""
File: tests/test_check_proxy.py
Ngày cập nhật: 2026-11-23
Chức năng: Test tạo danh sách việc kiểm tra của check_proxy.py (SOCKS5 kiểm tra cả TCP và UDP).
"""
import unittest

import check_proxy


class BuildJobsTest(unittest.TestCase):
    def test_socks_has_tcp_and_udp(self):
        state = {"entries": [{"index": 0, "ipv6": "2402:800::a", "http_port": None, "socks_port": 10001}]}
        self.assertEqual(
            check_proxy.build_jobs(state),
            [("socks5", 10001, "2402:800::a"), ("socks5-udp", 10001, "2402:800::a")],
        )

    def test_http_only(self):
        state = {"entries": [{"index": 0, "ipv6": "2402:800::a", "http_port": 10001, "socks_port": None}]}
        self.assertEqual(check_proxy.build_jobs(state), [("http", 10001, "2402:800::a")])


if __name__ == "__main__":
    unittest.main()
