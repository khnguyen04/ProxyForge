"""
File: tests/test_watchdog_logic.py
Ngày cập nhật: 2026-12-03
Chức năng: Test logic quyết định của watchdog (proxy_tool.watchdog_logic): chọn mức sửa nhẹ nhất,
  giữ IPv6 cũ khi được, chỉ sửa lỗi qua mạng / đổi dải khi lặp lại 2 lượt, không sửa khi đã tắt chủ động.
"""
import unittest

from proxy_tool.checker import CheckResult
from proxy_tool.watchdog_logic import (
    CHECK_RESTART_COOLDOWN, Action, Memory, Observation, Status, classify_addresses, decide_checks, decide_local,
)

PREFIX = "2402:800:6375:20cd::/64"
ADDRS = ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b"]
LAN = "192.168.0.174"


def record(ip, origin="Manual", state="Preferred"):
    return {"IPAddress": ip, "PrefixLength": 64, "PrefixOrigin": origin, "AddressState": state}


def base_records(prefix_ip="2402:800:6375:20cd:1::1", extra=None):
    records = [record(prefix_ip, origin="RouterAdvertisement")]
    records += extra if extra is not None else [record(ip) for ip in ADDRS]
    return records


def make_state(**overrides):
    state = {"status": "running", "lan_ip": LAN, "prefix": PREFIX, "addresses": list(ADDRS), "interface": "Wi-Fi",
             "process_pid": 42}
    state.update(overrides)
    return state


def make_obs(**overrides):
    values = dict(
        desired="running", state=make_state(), state_age_seconds=5000, lan_ipv4=[LAN], ipv6_records=base_records(),
        process_alive=True, firewall_rules=2, cfg_exists=True, uptime_seconds=100000,
    )
    values.update(overrides)
    return Observation(**values)


def result(ok=True, port=10001, kind="socks5"):
    expected = ADDRS[0]
    return CheckResult(kind=kind, port=port, expected_ip=expected, actual_ip=expected if ok else "", error="" if ok else "Hết thời gian chờ.")


class ClassifyAddressesTest(unittest.TestCase):
    def test_absent_not_ready_duplicate(self):
        records = [record(ADDRS[0], state="Tentative"), record("2402:800:6375:20cd::c", state="Duplicate")]
        absent, not_ready, duplicate = classify_addresses(ADDRS + ["2402:800:6375:20cd::c"], records)
        self.assertEqual(absent, [ADDRS[1]])
        self.assertEqual(not_ready, [ADDRS[0]])
        self.assertEqual(duplicate, ["2402:800:6375:20cd::c"])


class DecideLocalTest(unittest.TestCase):
    def test_all_good_returns_none(self):
        self.assertIsNone(decide_local(make_obs(), Memory()))

    def test_stopped_does_nothing(self):
        decision = decide_local(make_obs(desired="stopped", process_alive=False), Memory())
        self.assertEqual((decision.action, decision.status), (Action.NONE, Status.STOPPED))

    def test_no_state_waits_for_network_then_full_setup(self):
        waiting = decide_local(make_obs(state=None, lan_ipv4=[]), Memory())
        self.assertEqual((waiting.action, waiting.status), (Action.NONE, Status.WAITING_NETWORK))
        setup = decide_local(make_obs(state=None), Memory())
        self.assertEqual(setup.action, Action.FULL_SETUP)

    def test_setup_in_progress_is_busy_then_stale_means_full_setup(self):
        busy = decide_local(make_obs(state=make_state(status="adding_addresses"), state_age_seconds=30), Memory())
        self.assertEqual((busy.action, busy.status), (Action.NONE, Status.BUSY))
        stale = decide_local(make_obs(state=make_state(status="adding_addresses"), state_age_seconds=5000), Memory())
        self.assertEqual(stale.action, Action.FULL_SETUP)

    def test_wifi_not_connected_waits(self):
        decision = decide_local(make_obs(lan_ipv4=[], process_alive=False), Memory())
        self.assertEqual((decision.action, decision.status), (Action.NONE, Status.WAITING_NETWORK))

    def test_lan_ip_changed_is_error_without_action(self):
        decision = decide_local(make_obs(lan_ipv4=["192.168.0.55"]), Memory())
        self.assertEqual((decision.action, decision.status), (Action.NONE, Status.ERROR))
        self.assertIn("192.168.0.55", decision.reason)

    def test_no_ipv6_from_modem_waits(self):
        decision = decide_local(make_obs(ipv6_records=[record(ip) for ip in ADDRS]), Memory())
        self.assertEqual(decision.status, Status.WAITING_NETWORK)

    def test_prefix_change_needs_two_rounds(self):
        memory = Memory()
        new_records = base_records(prefix_ip="2402:800:aaaa:bbbb::1", extra=[])
        first = decide_local(make_obs(ipv6_records=new_records), memory)
        self.assertEqual((first.action, first.status), (Action.NONE, Status.WARNING))
        second = decide_local(make_obs(ipv6_records=new_records), memory)
        self.assertEqual(second.action, Action.FULL_SETUP)
        self.assertIn("2402:800:aaaa:bbbb::/64", second.reason)

    def test_prefix_flap_resets_streak(self):
        memory = Memory()
        decide_local(make_obs(ipv6_records=base_records(prefix_ip="2402:800:aaaa:bbbb::1", extra=[])), memory)
        self.assertIsNone(decide_local(make_obs(), memory))  # dải cũ quay lại -> xóa bộ đếm
        again = decide_local(make_obs(ipv6_records=base_records(prefix_ip="2402:800:aaaa:bbbb::1", extra=[])), memory)
        self.assertEqual(again.action, Action.NONE)

    def test_missing_addresses_readd_same_ips(self):
        decision = decide_local(make_obs(ipv6_records=base_records(extra=[record(ADDRS[0])]), uptime_seconds=60), Memory())
        self.assertEqual(decision.action, Action.READD)
        self.assertEqual(decision.addresses, [ADDRS[1]])
        self.assertIn("máy vừa khởi động lại", decision.reason)

    def test_tentative_addresses_wait(self):
        records = base_records(extra=[record(ADDRS[0]), record(ADDRS[1], state="Tentative")])
        decision = decide_local(make_obs(ipv6_records=records), Memory())
        self.assertEqual((decision.action, decision.status), (Action.NONE, Status.BUSY))

    def test_duplicate_address_reported_without_changing_ips(self):
        # Giữ IP cố định (2026-12-03): trùng IP thường do máy phát proxy cũ còn giữ -> chỉ báo lỗi, không tự đổi IP
        records = base_records(extra=[record(ADDRS[0]), record(ADDRS[1], state="Duplicate")])
        decision = decide_local(make_obs(ipv6_records=records), Memory())
        self.assertEqual((decision.action, decision.status), (Action.NONE, Status.ERROR))
        self.assertIn(ADDRS[1], decision.reason)
        self.assertIn("cleanup_proxy.py", decision.reason)

    def test_missing_cfg_full_setup(self):
        self.assertEqual(decide_local(make_obs(cfg_exists=False), Memory()).action, Action.FULL_SETUP)

    def test_dead_3proxy_restart_keeps_ips(self):
        decision = decide_local(make_obs(process_alive=False), Memory())
        self.assertEqual(decision.action, Action.RESTART)
        self.assertFalse(decision.needs_firewall)

    def test_missing_firewall_restart_with_firewall(self):
        decision = decide_local(make_obs(firewall_rules=0), Memory())
        self.assertEqual(decision.action, Action.RESTART)
        self.assertTrue(decision.needs_firewall)


class DecideChecksTest(unittest.TestCase):
    def test_network_down_waits(self):
        decision = decide_checks(False, [], Memory(), now=0)
        self.assertEqual((decision.action, decision.status), (Action.NONE, Status.WAITING_NETWORK))

    def test_all_ok_resets_streak(self):
        memory = Memory(check_fail_streak=1)
        decision = decide_checks(True, [result(), result(kind="socks5-udp")], memory, now=0)
        self.assertEqual(decision.status, Status.OK)
        self.assertEqual(memory.check_fail_streak, 0)

    def test_failures_need_two_rounds_then_restart(self):
        memory = Memory()
        first = decide_checks(True, [result(ok=False)], memory, now=0)
        self.assertEqual((first.action, first.status), (Action.NONE, Status.WARNING))
        second = decide_checks(True, [result(ok=False)], memory, now=300)
        self.assertEqual(second.action, Action.RESTART)
        self.assertIn("10001", second.reason)

    def test_failures_after_recent_restart_only_alert(self):
        memory = Memory(check_fail_streak=1, last_check_restart_at=1000)
        decision = decide_checks(True, [result(ok=False)], memory, now=1000 + 600)
        self.assertEqual((decision.action, decision.status), (Action.NONE, Status.ERROR))
        later = Memory(check_fail_streak=1, last_check_restart_at=1000)
        self.assertEqual(decide_checks(True, [result(ok=False)], later, now=1000 + CHECK_RESTART_COOLDOWN + 1).action, Action.RESTART)


if __name__ == "__main__":
    unittest.main()
