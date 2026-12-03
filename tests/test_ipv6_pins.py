"""
File: tests/test_ipv6_pins.py
Ngày cập nhật: 2026-12-03
Chức năng: Test giữ IPv6 cố định cho từng proxy (proxy_tool.ipv6_pins) và cách setup_proxy.py / cleanup_proxy.py dùng bản lưu:
  setup lại giữ đúng IP, máy mới dùng bản lưu chép sang, modem đổi dải -> IP mới + cảnh báo + lưu đè, --ip-moi,
  IP bị máy cũ giữ (DAD trùng) -> báo cách xử lý và không đụng bản lưu, cleanup lưu IP trước khi gỡ.
  Mọi thao tác hệ thống (gắn IP, tường lửa, 3proxy) đều GIẢ, chạy trong thư mục tạm.
"""
import ipaddress
import json
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import cleanup_proxy
import setup_proxy
from proxy_tool import ipv6_pins, paths, process_tools, windows_net
from proxy_tool import state as state_store
from proxy_tool.settings import Settings
from proxy_tool.teardown import TeardownReport

P1 = ipaddress.IPv6Network("2402:800:6375:20cd::/64")
P2 = ipaddress.IPv6Network("2402:800:aaaa:bbbb::/64")
LAN = "192.168.0.174"


def entries_for(addresses, start_port=10001):
    return [{"index": i, "ipv6": ip, "http_port": None, "socks_port": start_port + i} for i, ip in enumerate(addresses)]


def make_pins(prefix, addresses):
    return ipv6_pins.Pins(prefix=str(prefix), entries={e["index"]: e for e in entries_for(addresses)})


class PlanTest(unittest.TestCase):
    def test_no_backup_generates_all(self):
        plan = ipv6_pins.plan_addresses(P1, 5, None, rng=random.Random(1))
        self.assertEqual((plan.kept, plan.fresh, len(set(plan.addresses))), (0, 5, 5))
        self.assertTrue(all(ipaddress.IPv6Address(ip) in P1 for ip in plan.addresses))

    def test_same_prefix_keeps_ip_of_each_proxy(self):
        old = ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b", "2402:800:6375:20cd::c"]
        plan = ipv6_pins.plan_addresses(P1, 3, make_pins(P1, old))
        self.assertEqual(plan.addresses, old)
        self.assertEqual((plan.kept, plan.fresh, plan.prefix_changed), (3, 0, False))

    def test_more_proxies_than_backup_adds_new_without_collision(self):
        old = ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b"]
        plan = ipv6_pins.plan_addresses(P1, 4, make_pins(P1, old), rng=random.Random(2))
        self.assertEqual(plan.addresses[:2], old)
        self.assertEqual((plan.kept, plan.fresh), (2, 2))
        self.assertEqual(len(set(plan.addresses)), 4)

    def test_prefix_changed_generates_all_new(self):
        plan = ipv6_pins.plan_addresses(P2, 2, make_pins(P1, ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b"]))
        self.assertTrue(plan.prefix_changed)
        self.assertEqual(plan.old_prefix, str(P1))
        self.assertEqual(plan.fresh, 2)
        self.assertTrue(all(ipaddress.IPv6Address(ip) in P2 for ip in plan.addresses))

    def test_use_pins_false_ignores_backup(self):
        old = ["2402:800:6375:20cd::a"]
        plan = ipv6_pins.plan_addresses(P1, 1, make_pins(P1, old), use_pins=False, rng=random.Random(3))
        self.assertNotEqual(plan.addresses, old)
        self.assertEqual(plan.fresh, 1)

    def test_unusable_backup_entries_replaced(self):
        pins = make_pins(P1, ["2402:800:6375:20cd::a", "2402:800:6375:20cd::"])  # ::0 = anycast của dải, không dùng được
        plan = ipv6_pins.plan_addresses(P1, 2, pins, exclude=["2402:800:6375:20cd::A%12"], rng=random.Random(4))
        self.assertEqual(sorted(plan.unusable), ["2402:800:6375:20cd::", "2402:800:6375:20cd::a"])
        self.assertEqual((plan.kept, plan.fresh), (0, 2))
        self.assertNotIn("2402:800:6375:20cd::a", plan.addresses)


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "ipv6-backup" / "ipv6_pinned.json"

    def test_save_load_roundtrip_and_unchanged_not_rewritten(self):
        addresses = ["2402:800:6375:20cd::A", "2402:800:6375:20cd::b"]
        self.assertTrue(ipv6_pins.save_pins(self.path, str(P1), entries_for(addresses), "setup"))
        pins = ipv6_pins.load_pins(self.path)
        self.assertEqual(pins.prefix, str(P1))
        self.assertEqual([pins.entries[i]["ipv6"] for i in (0, 1)], ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b"])
        self.assertEqual(pins.entries[1]["socks_port"], 10002)
        self.assertFalse(ipv6_pins.save_pins(self.path, str(P1), entries_for(addresses), "watchdog"))
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8"))["reason"], "setup")

    def test_fewer_proxies_keeps_extra_entries_same_prefix(self):
        ipv6_pins.save_pins(self.path, str(P1), entries_for(["2402:800:6375:20cd::a", "2402:800:6375:20cd::b"]), "setup")
        ipv6_pins.save_pins(self.path, str(P1), entries_for(["2402:800:6375:20cd::a"]), "setup")
        self.assertEqual(sorted(ipv6_pins.load_pins(self.path).entries), [0, 1])

    def test_prefix_change_overwrites_everything(self):
        ipv6_pins.save_pins(self.path, str(P1), entries_for(["2402:800:6375:20cd::a", "2402:800:6375:20cd::b"]), "setup")
        ipv6_pins.save_pins(self.path, str(P2), entries_for(["2402:800:aaaa:bbbb::1"]), "setup")
        pins = ipv6_pins.load_pins(self.path)
        self.assertEqual((pins.prefix, sorted(pins.entries)), (str(P2), [0]))

    def test_corrupt_file_is_kept_aside(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("{hỏng", encoding="utf-8")
        self.assertIsNone(ipv6_pins.load_pins(self.path))
        self.assertFalse(self.path.exists())
        self.assertEqual(len(list(self.path.parent.glob("ipv6_pinned.json.loi-*"))), 1)

    def test_save_from_incomplete_state_does_nothing(self):
        self.assertFalse(ipv6_pins.save_from_state(self.path, None, "x"))
        self.assertFalse(ipv6_pins.save_from_state(self.path, {"prefix": str(P1)}, "x"))
        self.assertFalse(self.path.exists())


class SetupWithPinsTest(unittest.TestCase):
    """run_setup thật, mọi thao tác hệ thống giả."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.prefix = P1
        self.duplicate = False
        self.messages = []
        self.settings = Settings(interface="Wi-Fi", lan_ip=LAN, count=3, start_port=10001, mode="production",
                                 proxy_type="socks5")
        patches = [
            (paths, "ROOT", root), (paths, "STATE_FILE", root / "state" / "proxy_state.json"),
            (paths, "PINS_FILE", root / "state" / "ipv6-backup" / "ipv6_pinned.json"),
            (paths, "DESIRED_FILE", root / "state" / "desired.json"), (paths, "OUTPUT_DIR", root / "output"),
            (setup_proxy, "load_settings", lambda **_kw: self.settings),
            (setup_proxy, "validate_settings", lambda _s: []),
            (setup_proxy, "ensure_environment", lambda _s: Path("3proxy.exe")),
            (setup_proxy, "detect_network", lambda _s: (LAN, "192.168.0.0/24", self.prefix, [])),
            (setup_proxy, "check_ports", lambda _s: None),
            (setup_proxy, "teardown", lambda *_a, **_kw: TeardownReport()),
            (setup_proxy, "remove_generated_files", lambda *_a: []),
            (setup_proxy, "write_outputs", lambda *_a, **_kw: []),
            (windows_net, "add_ipv6_addresses", lambda _i, addrs, _s: [{"ip": a, "ok": True} for a in addrs]),
            (windows_net, "wait_until_ready", self.fake_wait),
            (windows_net, "add_firewall_rules", lambda *_a: 1),
            (process_tools, "start_3proxy_detailed", lambda *_a, **_kw: process_tools.StartResult(5, True, False)),
        ]
        for target, name, value in patches:
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        setup_proxy.set_log_sink(self.messages.append)
        self.addCleanup(setup_proxy.set_log_sink, None)

    def fake_wait(self, _interface, addresses):
        if self.duplicate:
            raise RuntimeError(f"1 IPv6 bị trùng với thiết bị khác trong mạng (DAD): {addresses[0]}")

    def addresses(self):
        return state_store.load_state(paths.STATE_FILE)["addresses"]

    def pinned(self):
        pins = ipv6_pins.load_pins(paths.PINS_FILE)
        return pins.prefix, [pins.entries[i]["ipv6"] for i in sorted(pins.entries)]

    def test_rerun_setup_keeps_same_ips(self):
        self.assertEqual(setup_proxy.run_setup(background=True), 0)
        first = self.addresses()
        self.assertEqual(self.pinned(), (str(P1), first))
        self.assertEqual(setup_proxy.run_setup(background=True), 0)  # có lần chạy trước -> gỡ rồi setup lại
        self.assertEqual(self.addresses(), first)
        self.assertTrue(any("Giữ nguyên 3/3 IPv6" in m for m in self.messages))

    def test_new_machine_uses_copied_backup(self):
        old = ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b", "2402:800:6375:20cd::c"]
        ipv6_pins.save_pins(paths.PINS_FILE, str(P1), entries_for(old), "cleanup_proxy")  # như chép từ máy cũ sang
        self.assertEqual(setup_proxy.run_setup(background=False), 0)
        self.assertEqual(self.addresses(), old)

    def test_prefix_change_new_ips_warning_and_overwrite(self):
        ipv6_pins.save_pins(paths.PINS_FILE, str(P1), entries_for(["2402:800:6375:20cd::a"] * 1), "setup")
        self.prefix = P2
        self.assertEqual(setup_proxy.run_setup(background=True), 0)
        self.assertTrue(all(ipaddress.IPv6Address(ip) in P2 for ip in self.addresses()))
        warnings = [m for m in self.messages if m.startswith(setup_proxy.WARNING_TAG)]
        self.assertEqual(len(warnings), 1)
        self.assertIn("Dải IPv6 đổi", warnings[0])
        self.assertEqual(self.pinned(), (str(P2), self.addresses()))

    def test_ip_moi_replaces_backup(self):
        setup_proxy.run_setup(background=False)
        first = self.addresses()
        self.assertEqual(setup_proxy.run_setup(background=False, new_ips=True), 0)
        self.assertTrue(set(first).isdisjoint(self.addresses()))
        self.assertEqual(self.pinned()[1], self.addresses())

    def test_ips_held_by_old_machine_explains_and_keeps_backup(self):
        old = ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b", "2402:800:6375:20cd::c"]
        ipv6_pins.save_pins(paths.PINS_FILE, str(P1), entries_for(old), "cleanup_proxy")
        self.duplicate = True
        self.assertEqual(setup_proxy.run_setup(background=False), 1)
        self.assertTrue(any("cleanup_proxy.py ở máy cũ" in m for m in self.messages))
        self.assertEqual(self.pinned(), (str(P1), old))
        self.assertIsNone(state_store.load_state(paths.STATE_FILE))  # đã hoàn tác

    def test_confirm_new_ips(self):
        self.assertTrue(setup_proxy.confirm_new_ips(read=lambda _p: " doi "))
        self.assertFalse(setup_proxy.confirm_new_ips(read=lambda _p: ""))

        def eof(_prompt):
            raise EOFError

        self.assertFalse(setup_proxy.confirm_new_ips(read=eof))

    def test_main_ip_moi_cancelled_changes_nothing(self):
        with mock.patch.object(setup_proxy, "confirm_new_ips", return_value=False), \
                mock.patch.object(setup_proxy, "run_setup") as run:
            self.assertEqual(setup_proxy.main(["--ip-moi"]), 1)
        run.assert_not_called()


class CleanupSavesPinsTest(unittest.TestCase):
    def test_cleanup_saves_ips_before_removing(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        old = ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b"]
        patches = [
            (paths, "ROOT", root), (paths, "STATE_FILE", root / "state" / "proxy_state.json"),
            (paths, "PINS_FILE", root / "state" / "ipv6-backup" / "ipv6_pinned.json"),
            (cleanup_proxy, "teardown", lambda _state: TeardownReport()),
            (cleanup_proxy, "remove_generated_files", lambda *_a: []),
            (windows_net, "get_interface_ipv6", lambda _i: []),
        ]
        for target, name, value in patches:
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        state_store.save_state(paths.STATE_FILE, {
            "status": "running", "interface": "Wi-Fi", "prefix": str(P1), "addresses": old,
            "entries": entries_for(old), "baseline_manual_addresses": [],
        })
        with mock.patch("builtins.print"):
            self.assertEqual(cleanup_proxy.run_cleanup(), 0)
        self.assertIsNone(state_store.load_state(paths.STATE_FILE))
        pins = ipv6_pins.load_pins(paths.PINS_FILE)
        self.assertEqual([pins.entries[i]["ipv6"] for i in (0, 1)], old)


if __name__ == "__main__":
    unittest.main()
