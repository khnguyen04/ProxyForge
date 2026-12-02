"""
File: tests/test_proxy_config.py
Ngày cập nhật: 2026-12-02
Chức năng: Test sinh 3proxy.cfg (kèm fallback IPv4 theo cổng + blacklist), danh sách proxy, luật tường lửa (proxy_tool.proxy_config).
"""
import unittest

from proxy_tool import proxy_config
from proxy_tool.fallback import FallbackChoice
from proxy_tool.proxy_config import ProxyEntry
from proxy_tool.settings import Settings

IPS = ["2402:800:6f12:3400::a", "2402:800:6f12:3400::b"]


def make(**overrides) -> Settings:
    values = dict(interface="Wi-Fi", lan_ip="", count=2, start_port=10001)
    values.update(overrides)
    return Settings(**values)


def cfg(settings: Settings, choice=None) -> str:
    entries = proxy_config.build_entries(settings, IPS)
    return proxy_config.build_3proxy_config(settings, entries, "192.168.2.15", "192.168.0.0/22", "2026-11-23T10:00:00", choice)


class ConfigTest(unittest.TestCase):
    def test_iponly_both(self):
        text = cfg(make(proxy_type="both"))
        lines = text.splitlines()
        self.assertIn("auth iponly", lines)
        self.assertIn("allow * 192.168.0.0/22", lines)
        self.assertIn("deny *", lines)
        self.assertNotIn("auth none", text)
        self.assertIn("proxy -6 -n -a -p10001 -i192.168.2.15 -e2402:800:6f12:3400::a", lines)
        self.assertIn("socks -6 -p11002 -i192.168.2.15 -e2402:800:6f12:3400::b", lines)
        # allow/deny phải nằm trước các dịch vụ
        self.assertLess(lines.index("deny *"), lines.index("proxy -6 -n -a -p10001 -i192.168.2.15 -e2402:800:6f12:3400::a"))
        text.encode("ascii")  # chỉ ASCII

    def test_strong_auth(self):
        lines = cfg(make(proxy_user="box", proxy_pass="Pw123")).splitlines()
        self.assertIn("auth strong", lines)
        self.assertIn("users box:CL:Pw123", lines)
        self.assertIn("allow box 192.168.0.0/22", lines)

    def test_http_only_and_socks_only(self):
        http_text = cfg(make(proxy_type="http"))
        self.assertNotIn("socks ", http_text)
        socks_text = cfg(make(proxy_type="socks5"))
        self.assertNotIn("proxy -6", socks_text)
        self.assertIn("socks -6 -p10001 ", socks_text)


class FallbackTest(unittest.TestCase):
    def test_off_by_default_keeps_ipv6_only(self):
        text = cfg(make(proxy_type="both"))
        services = [line for line in text.splitlines() if line.startswith(("proxy ", "socks "))]
        self.assertEqual(len(services), 4)
        self.assertTrue(all(" -6 " in line and "-e192.168.2.15" not in line for line in services))
        self.assertIn("# IPv4 fallback: 0/4 ports (-64), others IPv6 only (-6) | blacklist: 0 domains", text.splitlines())

    def test_config_default_all_ports_on(self):
        lines = cfg(make(proxy_type="both", ipv4_fallback=True)).splitlines()
        self.assertIn("proxy -64 -n -a -p10001 -i192.168.2.15 -e192.168.2.15 -e2402:800:6f12:3400::a", lines)
        self.assertIn("socks -64 -p11002 -i192.168.2.15 -e192.168.2.15 -e2402:800:6f12:3400::b", lines)
        self.assertFalse(any(" -6 " in line for line in lines))
        start = lines.index("auth iponly")
        self.assertEqual(lines[start + 1:start + 3], ["allow * 192.168.0.0/22", "deny *"])  # không blacklist -> ACL như cũ

    def test_per_port_choice(self):
        choice = FallbackChoice(ports=frozenset({10002, 11001, 99999}), blacklist=("abc.com",))
        lines = cfg(make(proxy_type="both"), choice).splitlines()
        self.assertIn("proxy -6 -n -a -p10001 -i192.168.2.15 -e2402:800:6f12:3400::a", lines)
        self.assertIn("proxy -64 -n -a -p10002 -i192.168.2.15 -e192.168.2.15 -e2402:800:6f12:3400::b", lines)
        self.assertIn("socks -64 -p11001 -i192.168.2.15 -e192.168.2.15 -e2402:800:6f12:3400::a", lines)
        self.assertIn("socks -6 -p11002 -i192.168.2.15 -e2402:800:6f12:3400::b", lines)
        self.assertIn("# IPv4 fallback: 2/4 ports (-64), others IPv6 only (-6) | blacklist: 1 domains", lines)
        self.assertIn("deny * * abc.com,*.abc.com", lines)

    def test_blacklist_unused_when_no_port_on(self):
        lines = cfg(make(), FallbackChoice(ports=frozenset(), blacklist=("abc.com",))).splitlines()
        self.assertFalse(any(line.startswith("deny * * ") for line in lines))
        self.assertNotIn("allow * 192.168.0.0/22 ::/0", lines)

    def test_blacklist_acl_order_iponly(self):
        settings = make(ipv4_fallback=True, ipv4_fallback_blacklist=("abc.com", "*.XYZ.vn.", "abc.com"))
        text = cfg(settings)
        lines = text.splitlines()
        start = lines.index("auth iponly")
        self.assertEqual(lines[start + 1:start + 5], [
            "allow * 192.168.0.0/22 ::/0",                 # đích IPv6: luôn đi được
            "deny * * abc.com,*.abc.com,xyz.vn,*.xyz.vn",  # còn lại là đích IPv4 -> chặn tên miền blacklist
            "allow * 192.168.0.0/22",
            "deny *",
        ])
        first_service = next(i for i, line in enumerate(lines) if line.startswith(("proxy ", "socks ")))
        self.assertLess(lines.index("deny *"), first_service)  # ACL phải nằm trước dịch vụ
        text.encode("ascii")

    def test_blacklist_acl_strong_auth(self):
        settings = make(proxy_user="box", proxy_pass="Pw123", ipv4_fallback=True, ipv4_fallback_blacklist=("abc.com",))
        lines = cfg(settings).splitlines()
        start = lines.index("users box:CL:Pw123")
        self.assertEqual(lines[start + 1:start + 5], [
            "allow box 192.168.0.0/22 ::/0", "deny * * abc.com,*.abc.com", "allow box 192.168.0.0/22", "deny *",
        ])

    def test_blacklist_split_into_chunks(self):
        domains = [f"site{i}.com" for i in range(45)]
        acl = proxy_config.build_acl_lines(make(), "192.168.0.0/22", domains)
        deny_lines = [line for line in acl if line.startswith("deny * * ")]
        self.assertEqual(len(deny_lines), 3)  # 20 + 20 + 5
        self.assertEqual(sum(line.count(",*.") for line in deny_lines), 45)
        self.assertIn("site44.com,*.site44.com", deny_lines[-1])


class ListTest(unittest.TestCase):
    def test_lists(self):
        entries = proxy_config.build_entries(make(proxy_type="both"), IPS)
        self.assertEqual(proxy_config.build_proxy_list(entries, "192.168.2.15", "http"), "192.168.2.15:10001\n192.168.2.15:10002\n")
        self.assertEqual(
            proxy_config.build_proxy_list(entries, "192.168.2.15", "socks5", "u", "p"),
            "192.168.2.15:11001:u:p\n192.168.2.15:11002:u:p\n",
        )

    def test_empty_list(self):
        entries = proxy_config.build_entries(make(proxy_type="http"), IPS)
        self.assertEqual(proxy_config.build_proxy_list(entries, "192.168.2.15", "socks5"), "")

    def test_entry_roundtrip(self):
        entry = ProxyEntry(index=1, ipv6=IPS[1], http_port=10002, socks_port=None)
        self.assertEqual(ProxyEntry.from_dict(entry.to_dict()), entry)


class FirewallRulesTest(unittest.TestCase):
    def test_rules_both(self):
        rules = proxy_config.build_firewall_rules(make(proxy_type="both", count=10))
        self.assertEqual(
            [(r["protocol"], r["ports"]) for r in rules],
            [("TCP", "10001-10010"), ("TCP", "11001-11010"), ("UDP", "Any")],
        )

    def test_http_only_has_no_udp(self):
        single = proxy_config.build_firewall_rules(make(proxy_type="http", count=1))
        self.assertEqual([(r["protocol"], r["ports"]) for r in single], [("TCP", "10001")])

    def test_socks_only_has_udp(self):
        rules = proxy_config.build_firewall_rules(make(proxy_type="socks5", count=10))
        self.assertEqual([(r["protocol"], r["ports"]) for r in rules], [("TCP", "10001-10010"), ("UDP", "Any")])
        self.assertEqual(len({r["name"] for r in rules}), len(rules))  # tên luật không trùng


if __name__ == "__main__":
    unittest.main()
