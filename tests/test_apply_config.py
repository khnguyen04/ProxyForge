"""
File: tests/test_apply_config.py
Ngày cập nhật: 2026-12-02
Chức năng: Test phần thuần của apply_config.py: đối chiếu cấu hình với lần setup đang chạy (giữ IPv6, cổng).
"""
import unittest

import apply_config
from proxy_tool import proxy_config
from proxy_tool.settings import Settings

IPS = ["2402:800:6f12:3400::a", "2402:800:6f12:3400::b"]


def make(**overrides) -> Settings:
    values = dict(interface="Wi-Fi", lan_ip="", count=2, start_port=10001, proxy_type="socks5", mode="production")
    values.update(overrides)
    return Settings(**values)


def state_for(settings: Settings, **overrides) -> dict:
    entries = proxy_config.build_entries(settings, IPS[:settings.count])
    state = {
        "mode": settings.mode, "proxy_type": settings.proxy_type, "lan_ip": "192.168.0.174",
        "lan_subnet": "192.168.0.0/22", "status": "running", "entries": [e.to_dict() for e in entries],
    }
    state.update(overrides)
    return state


class CompatibleTest(unittest.TestCase):
    def test_same_config_with_fallback_is_ok(self):
        state = state_for(make())
        changed = make(ipv4_fallback=True, ipv4_fallback_blacklist=("abc.com",))
        self.assertEqual(apply_config.check_state_compatible(changed, state), [])
        self.assertEqual([e.ipv6 for e in apply_config.entries_from_state(state)], IPS)

    def test_count_change_needs_setup(self):
        state = state_for(make())
        errors = apply_config.check_state_compatible(make(count=3), state)
        self.assertEqual(len(errors), 1)
        self.assertIn("setup_proxy.py", errors[0])

    def test_port_change_needs_setup(self):
        state = state_for(make())
        self.assertTrue(apply_config.check_state_compatible(make(start_port=20001), state))

    def test_type_change_needs_setup(self):
        state = state_for(make())
        self.assertTrue(apply_config.check_state_compatible(make(proxy_type="both"), state))

    def test_lan_ip_change_needs_setup(self):
        state = state_for(make())
        self.assertEqual(apply_config.check_state_compatible(make(lan_ip="192.168.0.174"), state), [])
        self.assertTrue(apply_config.check_state_compatible(make(lan_ip="192.168.0.50"), state))

    def test_missing_lan_in_state(self):
        state = state_for(make(), lan_subnet="")
        self.assertTrue(apply_config.check_state_compatible(make(), state))

    def test_mode_change_is_only_warning(self):
        state = state_for(make(mode="test"))
        self.assertEqual(apply_config.check_state_compatible(make(mode="production"), state), [])
        self.assertEqual(len(apply_config.state_warnings(make(mode="production"), state)), 1)
        self.assertEqual(apply_config.state_warnings(make(mode="test"), state), [])


if __name__ == "__main__":
    unittest.main()
