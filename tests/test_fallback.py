"""
File: tests/test_fallback.py
Ngày cập nhật: 2026-12-02
Chức năng: Test lựa chọn fallback IPv4 theo cổng + blacklist (proxy_tool.fallback): mặc định theo config.py,
  đọc / ghi file, file hỏng, áp thay đổi từ trang (cổng lạ, tên miền sai, bỏ trùng).
"""
import json
import tempfile
import unittest
from pathlib import Path

from proxy_tool import fallback
from proxy_tool.fallback import FallbackChoice
from proxy_tool.settings import Settings


def make(**overrides) -> Settings:
    values = dict(interface="Wi-Fi", lan_ip="", count=3, start_port=10001, proxy_type="socks5")
    values.update(overrides)
    return Settings(**values)


class DefaultTest(unittest.TestCase):
    def test_default_from_config(self):
        self.assertEqual(fallback.default_choice(make()), FallbackChoice())
        choice = fallback.default_choice(make(ipv4_fallback=True, ipv4_fallback_blacklist=("ABC.com", "abc.com")))
        self.assertEqual(choice.ports, frozenset({10001, 10002, 10003}))
        self.assertEqual(choice.blacklist, ("abc.com",))
        self.assertTrue(choice.is_on(10002))
        self.assertFalse(choice.is_on(None))

    def test_non_bool_config_value_is_not_treated_as_on(self):
        self.assertEqual(fallback.default_choice(make(ipv4_fallback="yes")).ports, frozenset())


class FileTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "state" / "ipv4_fallback.json"

    def test_missing_file_uses_default(self):
        settings = make(ipv4_fallback=True)
        self.assertEqual(fallback.load_choice(self.path, settings), fallback.default_choice(settings))

    def test_roundtrip(self):
        choice = FallbackChoice(ports=frozenset({10003, 10001}), blacklist=("abc.com", "xyz.vn"))
        fallback.save_choice(self.path, choice)
        data = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(data["fallback_ports"], [10001, 10003])
        self.assertIn("_meta", data)
        # file đã lưu được ưu tiên hơn config.py
        self.assertEqual(fallback.load_choice(self.path, make(ipv4_fallback=True)), choice)
        self.assertFalse(self.path.with_suffix(".json.tmp").exists())

    def test_broken_file_uses_default(self):
        self.path.parent.mkdir(parents=True)
        for content in ("không phải json", "[]", '{"fallback_ports": 5, "blacklist": []}', '{"blacklist": []}'):
            self.path.write_text(content, encoding="utf-8")
            self.assertEqual(fallback.load_choice(self.path, make()), FallbackChoice(), content)

    def test_bad_items_in_file_are_dropped(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps({"fallback_ports": [10001, "x", True, 10002.5],
                                         "blacklist": ["abc.com", "1.2.3.4", 7]}), encoding="utf-8")
        self.assertEqual(fallback.load_choice(self.path, make()), FallbackChoice(frozenset({10001}), ("abc.com",)))


class ChangeTest(unittest.TestCase):
    PORTS = {10001, 10002, 10003}

    def test_enable_disable(self):
        start = FallbackChoice(ports=frozenset({10001}))
        new, errors = fallback.change_choice(start, self.PORTS, enable=[10002, 10003])
        self.assertEqual((new.ports, errors), (frozenset(self.PORTS), []))
        new, errors = fallback.change_choice(new, self.PORTS, disable=[10001])
        self.assertEqual(new.ports, frozenset({10002, 10003}))

    def test_blacklist_replaced_and_normalized(self):
        start = FallbackChoice(blacklist=("old.com",))
        new, errors = fallback.change_choice(start, self.PORTS, blacklist=["*.ABC.com", "abc.com", " xyz.vn. "])
        self.assertEqual((new.blacklist, errors), (("abc.com", "xyz.vn"), []))
        new, _ = fallback.change_choice(start, self.PORTS, blacklist=[])
        self.assertEqual(new.blacklist, ())
        new, _ = fallback.change_choice(start, self.PORTS, enable=[10001])
        self.assertEqual(new.blacklist, ("old.com",))  # không gửi blacklist -> giữ nguyên

    def test_errors_change_nothing(self):
        start = FallbackChoice()
        cases = [
            dict(enable=[20000]),
            dict(enable=["10001"]),
            dict(enable=[True]),
            dict(disable="10001"),
            dict(blacklist=["abc.com", "http://x"]),
            dict(blacklist="abc.com"),
            dict(blacklist=[f"site{i}.com" for i in range(fallback.MAX_BLACKLIST + 1)]),
        ]
        for case in cases:
            new, errors = fallback.change_choice(start, self.PORTS, **case)
            self.assertIsNone(new, case)
            self.assertTrue(errors, case)


if __name__ == "__main__":
    unittest.main()
