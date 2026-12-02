"""
File: tests/test_settings.py
Ngày cập nhật: 2026-12-02
Chức năng: Test đọc .env, tải cấu hình, tính cổng, fallback IPv4 / blacklist và kiểm tra hợp lệ (proxy_tool.settings).
"""
import tempfile
import types
import unittest
from pathlib import Path

from proxy_tool.settings import Settings, load_settings, normalize_domain, parse_dotenv, validate_settings


def make(**overrides) -> Settings:
    values = dict(interface="Wi-Fi", lan_ip="", count=10, start_port=10001)
    values.update(overrides)
    return Settings(**values)


class ParseDotenvTest(unittest.TestCase):
    def test_parse_basic_quotes_comments(self):
        text = "# comment\nPROXY_USER=boxphone\nPROXY_PASS=\"abc123\"\n\nBROKEN_LINE\nX = ' y '\n"
        self.assertEqual(parse_dotenv(text), {"PROXY_USER": "boxphone", "PROXY_PASS": "abc123", "X": " y "})


class LoadSettingsTest(unittest.TestCase):
    def test_load_from_module_and_env(self):
        module = types.SimpleNamespace(
            CARD_MANG=" Wi-Fi ", IP_LAN_LAPTOP="", SO_LUONG_PROXY=5, PORT_BAT_DAU=20001,
            MODE="TEST", PROXY_TYPE="Socks5",
        )
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text("PROXY_USER=u1\nPROXY_PASS=p1\n", encoding="utf-8")
            settings = load_settings(module, env)
        self.assertEqual(settings.interface, "Wi-Fi")
        self.assertEqual(settings.mode, "test")
        self.assertEqual(settings.proxy_type, "socks5")
        self.assertEqual(settings.socks_port_offset, 1000)  # mặc định khi config không có
        self.assertTrue(settings.use_auth)

    def test_missing_env_file_means_no_auth(self):
        module = types.SimpleNamespace(CARD_MANG="Wi-Fi", SO_LUONG_PROXY=1, PORT_BAT_DAU=10001)
        settings = load_settings(module, Path("khong_ton_tai.env"))
        self.assertFalse(settings.use_auth)


class PortTest(unittest.TestCase):
    def test_both(self):
        s = make(proxy_type="both", count=3)
        self.assertEqual(s.http_port(0), 10001)
        self.assertEqual(s.socks_port(2), 11003)
        self.assertEqual(s.port_range("http"), (10001, 10003))
        self.assertEqual(s.port_range("socks5"), (11001, 11003))
        self.assertEqual(s.all_ports(), [10001, 10002, 10003, 11001, 11002, 11003])

    def test_http_only(self):
        s = make(proxy_type="http", count=2)
        self.assertIsNone(s.socks_port(0))
        self.assertIsNone(s.port_range("socks5"))

    def test_socks_only_uses_start_port(self):
        s = make(proxy_type="socks5", count=2)
        self.assertIsNone(s.http_port(0))
        self.assertEqual(s.socks_port(0), 10001)

    def test_store_by_mode(self):
        self.assertEqual(make(mode="test").address_store, "active")
        self.assertEqual(make(mode="production").address_store, "persistent")


class ValidateTest(unittest.TestCase):
    def test_valid_default(self):
        self.assertEqual(validate_settings(make()), [])

    def test_bad_values(self):
        errors = validate_settings(make(interface="", count=0, mode="x", proxy_type="y"))
        self.assertEqual(len(errors), 4)

    def test_bool_is_not_count(self):
        self.assertTrue(validate_settings(make(count=True)))

    def test_overlap_ports(self):
        errors = validate_settings(make(count=50, socks_port_offset=10))
        self.assertTrue(any("SOCKS_PORT_OFFSET" in e for e in errors))

    def test_port_overflow(self):
        errors = validate_settings(make(start_port=65000, count=10))
        self.assertTrue(any("65535" in e for e in errors))

    def test_bad_ip_and_subnet(self):
        errors = validate_settings(make(lan_ip="192.168.1.300", lan_subnet="abc"))
        self.assertEqual(len(errors), 2)

    def test_auth_requires_both(self):
        self.assertTrue(validate_settings(make(proxy_user="u")))

    def test_auth_bad_chars_does_not_leak_password(self):
        errors = validate_settings(make(proxy_user="u", proxy_pass="bad pass:1"))
        self.assertEqual(len(errors), 1)
        self.assertNotIn("bad pass:1", errors[0])

    def test_auth_ok(self):
        self.assertEqual(validate_settings(make(proxy_user="box.01", proxy_pass="Abc@123!")), [])


class WatchdogSettingsTest(unittest.TestCase):
    def test_defaults_when_config_has_no_watchdog_vars(self):
        module = types.SimpleNamespace(CARD_MANG="Wi-Fi", SO_LUONG_PROXY=10, PORT_BAT_DAU=10001)
        settings = load_settings(module, None)
        self.assertEqual((settings.watchdog_port, settings.watchdog_interval), (9999, 300))

    def test_read_from_config(self):
        module = types.SimpleNamespace(CARD_MANG="Wi-Fi", SO_LUONG_PROXY=10, PORT_BAT_DAU=10001,
                                       WATCHDOG_PORT=8888, WATCHDOG_INTERVAL=120)
        settings = load_settings(module, None)
        self.assertEqual((settings.watchdog_port, settings.watchdog_interval), (8888, 120))

    def test_invalid_values(self):
        self.assertTrue(validate_settings(make(watchdog_port=80)))
        self.assertTrue(validate_settings(make(watchdog_interval=10)))
        errors = validate_settings(make(proxy_type="socks5", watchdog_port=10005))
        self.assertTrue(any("trùng" in error for error in errors))


class FallbackSettingsTest(unittest.TestCase):
    def test_defaults_when_config_has_no_fallback_vars(self):
        module = types.SimpleNamespace(CARD_MANG="Wi-Fi", SO_LUONG_PROXY=10, PORT_BAT_DAU=10001)
        settings = load_settings(module, None)
        self.assertFalse(settings.ipv4_fallback)
        self.assertEqual(settings.ipv4_fallback_blacklist, ())
        self.assertEqual(validate_settings(settings), [])

    def test_read_from_config(self):
        module = types.SimpleNamespace(CARD_MANG="Wi-Fi", SO_LUONG_PROXY=10, PORT_BAT_DAU=10001,
                                       IPV4_FALLBACK=True, IPV4_FALLBACK_BLACKLIST=["ABC.com", "*.xyz.vn", "abc.com"])
        settings = load_settings(module, None)
        self.assertTrue(settings.ipv4_fallback)
        self.assertEqual(settings.fallback_blacklist_domains, ["abc.com", "xyz.vn"])
        self.assertEqual(validate_settings(settings), [])

    def test_normalize_domain(self):
        self.assertEqual(normalize_domain(" *.Sub.ABC.com. "), "sub.abc.com")
        self.assertEqual(normalize_domain(".abc.com"), "abc.com")
        for bad in ("abc", "http://abc.com", "abc.com/path", "a_b.com", "192.168.0.1", "*abc.com", "", 5, None):
            self.assertEqual(normalize_domain(bad), "", bad)

    def test_invalid_values(self):
        self.assertTrue(any("IPV4_FALLBACK phải" in e for e in validate_settings(make(ipv4_fallback="yes"))))
        self.assertTrue(any("danh sách" in e for e in validate_settings(make(ipv4_fallback_blacklist="abc.com"))))
        errors = validate_settings(make(ipv4_fallback=True, ipv4_fallback_blacklist=("abc.com", "1.2.3.4")))
        self.assertEqual(len(errors), 1)
        self.assertIn("1.2.3.4", errors[0])

    def test_string_in_config_is_reported_not_split(self):
        module = types.SimpleNamespace(CARD_MANG="Wi-Fi", SO_LUONG_PROXY=10, PORT_BAT_DAU=10001,
                                       IPV4_FALLBACK_BLACKLIST="abc.com")
        self.assertTrue(validate_settings(load_settings(module, None)))


if __name__ == "__main__":
    unittest.main()
