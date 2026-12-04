"""
File: tests/test_proxy_usage.py
Ngày cập nhật: 2026-12-04
Chức năng: Test xác định tình trạng sử dụng proxy (proxy_tool.proxy_usage): đọc dòng log 3proxy, giờ UTC,
  bỏ lượt của chính máy phát proxy, chỉ đọc phần log mới, dòng ghi dở, giới hạn dung lượng, lọc kết nối đang mở;
  giả lập chạy chung máy (NAT) vẫn tính là dùng, chỉ bỏ lượt kiểm tra (cổng nguồn trong dải self_ports) + log cũ trước mốc.
"""
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from proxy_tool import proxy_usage
from proxy_tool.proxy_usage import UsageLogReader, find_connected_ports, parse_log_line, relative_text

LAN_IP = "192.168.0.174"
PHONE = "192.168.0.50"


CHECK_PORT = 40123   # cổng nguồn trong dải kiểm tra (self_ports)
APP_PORT = 50123     # cổng tạm thời của Windows (giả lập / máy khác)


def log_line(time_text: str, port: int, client: str = PHONE, code: str = "00000", user: str = "u",
             client_port: int = APP_PORT) -> bytes:
    return f"{time_text}.123 {port} {code} {user} {client}:{client_port} [2001:db8::1]:443 10 20 0 CONNECT\n".encode("ascii")


class ParseTest(unittest.TestCase):
    def test_valid_line(self):
        self.assertEqual(parse_log_line(log_line("261123081546", 10004)), ("261123081546", 10004, PHONE, APP_PORT))
        self.assertEqual(parse_log_line(b"261123081546.1 10004 00000 u [2001:db8::5]:40001 [2001:db8::1]:443 1 2 0 C\n"),
                         ("261123081546", 10004, "2001:db8::5", 40001))
        self.assertIsNotNone(parse_log_line(log_line("261123081546", 10004, user="-")))

    def test_rejected_clients_are_not_usage(self):
        for code in ("00001", "00005", "00009"):
            self.assertIsNone(parse_log_line(log_line("261123081546", 10004, code=code)))
        self.assertIsNotNone(parse_log_line(log_line("261123081546", 10004, code="00100")))  # đã vào proxy, đích lỗi

    def test_garbage(self):
        for line in (b"", b"\n", b"abc def\n", b"\xff\xfe\x00\n", b"261123081546.1 10004\n"):
            self.assertIsNone(parse_log_line(line))

    def test_relative_text(self):
        self.assertEqual([relative_text(s) for s in (-5, 59, 60, 7200, 200000)],
                         ["0 giây trước", "59 giây trước", "1 phút trước", "2 giờ trước", "2 ngày trước"])


class UsageLogReaderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.log = self.dir / "3proxy.log.2026.11.23"

    def test_latest_per_port_in_utc_and_ignores_own_checks(self):
        self.log.write_bytes(
            log_line("261123080000", 10001) + log_line("261123070000", 10001)
            + log_line("261123090000", 10001, client=LAN_IP) + log_line("261123090000", 10002, client=LAN_IP)
        )
        used, complete = UsageLogReader(self.dir).last_used({LAN_IP})
        self.assertTrue(complete)
        self.assertEqual(used, {10001: datetime(2026, 11, 23, 8, 0, 0, tzinfo=timezone.utc)})

    def test_same_machine_app_counts_but_project_checks_do_not(self):
        self.log.write_bytes(
            log_line("261204090000", 10001, client=LAN_IP, client_port=CHECK_PORT)      # mốc: lượt kiểm tra đầu tiên
            + log_line("261204080000", 10002, client=LAN_IP)                            # log cũ, trước mốc -> bỏ
            + log_line("261204090000", 10003, client=LAN_IP)                            # cùng giờ mốc -> bỏ (không chắc)
            + log_line("261204091000", 10004, client=LAN_IP)                            # giả lập sau mốc -> tính
            + log_line("261204092000", 10004, client=LAN_IP, client_port=CHECK_PORT)    # kiểm tra sau đó -> không đè
            + log_line("261204093000", 10005, client=PHONE, client_port=CHECK_PORT)     # máy khác trùng dải -> vẫn tính
            + log_line("261204094000", 10006, client="127.0.0.1")                       # không có mốc -> bỏ như cũ
        )
        used, _ = UsageLogReader(self.dir).last_used({LAN_IP, "127.0.0.1"})
        self.assertEqual(used, {
            10004: datetime(2026, 12, 4, 9, 10, 0, tzinfo=timezone.utc),
            10005: datetime(2026, 12, 4, 9, 30, 0, tzinfo=timezone.utc),
        })

    def test_marker_found_in_later_read(self):
        reader = UsageLogReader(self.dir)
        self.log.write_bytes(log_line("261204091000", 10004, client=LAN_IP))
        self.assertEqual(reader.last_used({LAN_IP})[0], {})  # chưa có mốc -> chưa tính
        with open(self.log, "ab") as handle:
            handle.write(log_line("261204090000", 10001, client=LAN_IP, client_port=CHECK_PORT))
        self.assertEqual(set(reader.last_used({LAN_IP})[0]), {10004})

    def test_reads_only_new_lines_and_waits_for_partial_line(self):
        reader = UsageLogReader(self.dir)
        second = log_line("261123100000", 10002)
        self.log.write_bytes(log_line("261123080000", 10001) + second[:30])
        self.assertEqual(set(reader.last_used(set())[0]), {10001})
        with open(self.log, "ab") as handle:
            handle.write(second[30:])
        with mock.patch.object(proxy_usage, "parse_log_line", wraps=parse_log_line) as parse:
            self.assertEqual(set(reader.last_used(set())[0]), {10001, 10002})
            self.assertEqual(parse.call_count, 1)

    def test_truncated_file_is_read_again(self):
        reader = UsageLogReader(self.dir)
        self.log.write_bytes(log_line("261123080000", 10001) * 3)
        reader.last_used(set())
        with open(self.log, "r+b") as handle:
            handle.truncate(0)
            handle.write(log_line("261123110000", 10003))
        self.assertIn(10003, reader.last_used(set())[0])

    def test_size_limit_keeps_newest_lines(self):
        lines = [log_line("261123080000", port) for port in (10001, 10002, 10003)]
        self.log.write_bytes(b"".join(lines))
        size = len(lines[0])
        # Giới hạn đúng ranh giới dòng: giữ đủ 2 dòng cuối; lệch 1 byte: chỉ giữ dòng nguyên vẹn
        self.assertEqual(set(UsageLogReader(self.dir, max_bytes=size * 2).last_used(set())[0]), {10002, 10003})
        self.assertEqual(set(UsageLogReader(self.dir, max_bytes=size * 2 - 1).last_used(set())[0]), {10003})
        self.assertEqual(UsageLogReader(self.dir, max_bytes=0).last_used(set())[0], {})

    def test_other_logs_missing_folder_and_bad_time(self):
        (self.dir / "watchdog.log").write_bytes(log_line("261123080000", 10009))
        self.log.write_bytes(log_line("269923080000", 10001))
        self.assertEqual(UsageLogReader(self.dir).last_used(set()), ({}, True))
        self.assertEqual(UsageLogReader(self.dir / "khong-co").last_used(set()), ({}, True))

    def test_unreadable_log_is_reported_and_keeps_known_data(self):
        reader = UsageLogReader(self.dir)
        self.log.write_bytes(log_line("261123080000", 10001))
        reader.last_used(set())
        with mock.patch("builtins.open", side_effect=PermissionError("bị khóa")):
            used, complete = reader.last_used(set())
        self.assertFalse(complete)
        self.assertIn(10001, used)


class ConnectedPortsTest(unittest.TestCase):
    def test_only_other_machines_on_lan_ip(self):
        connections = [
            {"port": 10001, "local": LAN_IP, "remote": PHONE},
            {"port": 10002, "local": LAN_IP, "remote": LAN_IP},  # thiếu cổng nguồn -> bỏ như cũ
            {"port": 10003, "local": "127.0.0.1", "remote": "127.0.0.1"},
            {"port": 10004, "local": "10.8.0.2", "remote": PHONE},
            {"port": 10005, "local": "lỗi", "remote": ""},
        ]
        self.assertEqual(find_connected_ports(connections, LAN_IP), {10001})

    def test_same_machine_app_counts_but_project_checks_do_not(self):
        connections = [
            {"port": 10001, "local": LAN_IP, "remote": LAN_IP, "remote_port": APP_PORT},    # giả lập NAT
            {"port": 10002, "local": LAN_IP, "remote": LAN_IP, "remote_port": CHECK_PORT},  # watchdog / check_proxy
            {"port": 10003, "local": LAN_IP, "remote": LAN_IP, "remote_port": 40000},
            {"port": 10004, "local": LAN_IP, "remote": LAN_IP, "remote_port": 40999},
            {"port": 10005, "local": LAN_IP, "remote": LAN_IP, "remote_port": 41000},
            {"port": 10006, "local": LAN_IP, "remote": PHONE, "remote_port": CHECK_PORT},   # máy khác trùng dải
            {"port": 10007, "local": "127.0.0.1", "remote": "127.0.0.1", "remote_port": APP_PORT},
        ]
        self.assertEqual(find_connected_ports(connections, LAN_IP), {10001, 10005, 10006})


if __name__ == "__main__":
    unittest.main()
