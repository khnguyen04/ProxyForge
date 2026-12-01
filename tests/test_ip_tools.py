"""
File: tests/test_ip_tools.py
Ngày cập nhật: 2026-11-23
Chức năng: Test xử lý địa chỉ IP (proxy_tool.ip_tools), gồm lỗi cắt dải /64 của script gốc.
"""
import ipaddress
import random
import unittest

from proxy_tool import ip_tools

PREFIX = ipaddress.IPv6Network("2402:800:6f12:3400::/64")


def rec(ip, origin="RouterAdvertisement", state="Preferred", length=64, suffix="Random"):
    return {"IPAddress": ip, "PrefixLength": length, "PrefixOrigin": origin, "SuffixOrigin": suffix, "AddressState": state}


class PickPrefixTest(unittest.TestCase):
    def test_compressed_address_bug_of_original_script(self):
        # Script gốc: "2402:800:6f::1a2b".split(":")[:4] -> "2402:800:6f:" (sai)
        network = ip_tools.pick_global_ipv6_prefix([rec("2402:800:6f::1a2b")])
        self.assertEqual(str(network), "2402:800:6f::/64")

    def test_skip_link_local_ula_manual_and_tentative(self):
        records = [
            rec("fe80::1%12", origin="WellKnown"),
            rec("fd00::5"),
            rec("2402:800:6f12:3400::99", origin="Manual"),
            rec("2402:800:aaaa:bbbb::1", state="Tentative"),
        ]
        self.assertIsNone(ip_tools.pick_global_ipv6_prefix(records))

    def test_prefers_preferred_state(self):
        records = [rec("2402:800:1:1::1", state="Deprecated"), rec("2402:800:6f12:3400:1:2:3:4")]
        self.assertEqual(ip_tools.pick_global_ipv6_prefix(records), PREFIX)

    def test_skip_dhcp_128(self):
        self.assertIsNone(ip_tools.pick_global_ipv6_prefix([rec("2402:800:1:1::7", origin="Dhcp", length=128)]))


class PickLanTest(unittest.TestCase):
    def test_auto_skips_apipa(self):
        records = [
            {"IPAddress": "169.254.3.4", "PrefixLength": 16, "PrefixOrigin": "WellKnown"},
            {"IPAddress": "192.168.2.15", "PrefixLength": 22, "PrefixOrigin": "Dhcp"},
        ]
        self.assertEqual(ip_tools.pick_lan_ipv4(records), ("192.168.2.15", 22))

    def test_wanted(self):
        records = [{"IPAddress": "192.168.2.15", "PrefixLength": 22, "PrefixOrigin": "Dhcp"}]
        self.assertEqual(ip_tools.pick_lan_ipv4(records, "192.168.2.15"), ("192.168.2.15", 22))
        self.assertIsNone(ip_tools.pick_lan_ipv4(records, "192.168.1.10"))


class GenerateTest(unittest.TestCase):
    def test_unique_in_prefix_and_excluded(self):
        existing = ["2402:800:6f12:3400::1"]
        result = ip_tools.generate_ipv6_addresses(PREFIX, 200, exclude=existing, rng=random.Random(1))
        self.assertEqual(len(result), 200)
        self.assertEqual(len(set(result)), 200)
        for ip in result:
            address = ipaddress.IPv6Address(ip)
            self.assertIn(address, PREFIX)
            self.assertNotEqual(address, PREFIX.network_address)
        self.assertNotIn("2402:800:6f12:3400::1", result)

    def test_skips_zero_reserved_and_duplicate(self):
        class FakeRng:
            def __init__(self):
                self.values = iter([0, 0xFDFF_FFFF_FFFF_FFFF, 5, 5, 6])

            def getrandbits(self, _bits):
                return next(self.values)

        result = ip_tools.generate_ipv6_addresses(PREFIX, 2, rng=FakeRng())
        self.assertEqual(result, ["2402:800:6f12:3400::5", "2402:800:6f12:3400::6"])

    def test_only_64(self):
        with self.assertRaises(ValueError):
            ip_tools.generate_ipv6_addresses(ipaddress.IPv6Network("2402:800::/56"), 1)


class StatesTest(unittest.TestCase):
    def test_pending_and_duplicate(self):
        records = [
            rec("2402:800:6f12:3400::5", origin="Manual", state="Preferred"),
            rec("2402:800:6f12:3400::6", origin="Manual", state="Tentative"),
            rec("2402:800:6f12:3400::7", origin="Manual", state="Duplicate"),
        ]
        targets = ["2402:800:6f12:3400::5", "2402:800:6f12:3400::6", "2402:800:6f12:3400::7", "2402:800:6f12:3400::8"]
        pending, duplicate = ip_tools.summarize_address_states(targets, records)
        self.assertEqual(pending, ["2402:800:6f12:3400::6", "2402:800:6f12:3400::8"])
        self.assertEqual(duplicate, ["2402:800:6f12:3400::7"])

    def test_extra_manual(self):
        records = [
            rec("2402:800:6f12:3400:0:0:0:1", origin="Manual"),
            rec("2402:800:6f12:3400::2", origin="Manual"),
            rec("2402:800:6f12:3400::3"),
        ]
        self.assertEqual(ip_tools.manual_addresses(records), ["2402:800:6f12:3400::1", "2402:800:6f12:3400::2"])
        self.assertEqual(
            ip_tools.find_extra_manual_addresses(["2402:800:6f12:3400::1"], records), ["2402:800:6f12:3400::2"]
        )


if __name__ == "__main__":
    unittest.main()
