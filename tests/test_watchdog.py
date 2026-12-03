"""
File: tests/test_watchdog.py
Ngày cập nhật: 2026-12-03
Chức năng: Test watchdog_proxy.py (một lượt kiểm tra / sửa, xác nhận "Đã ổn", lỗi khi sửa, tắt chủ động)
  ghi độ trễ cho tab "Sức khỏe mạng", đồng bộ bản lưu IPv6 cố định, cảnh báo của setup lên trang và các hàm phụ của install_watchdog.py. Dùng mạng / tiến trình / kiểm tra cổng GIẢ và thư mục tạm,
  không đụng hệ thống.
"""
import logging
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import install_watchdog
import watchdog_proxy
from proxy_tool import control, ipv6_pins, paths
from proxy_tool import state as state_store
from proxy_tool.checker import CheckResult
from proxy_tool.process_tools import StartResult
from proxy_tool.settings import Settings

PREFIX = "2402:800:6375:20cd::/64"
ADDRS = ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b"]
LAN = "192.168.0.174"
SETTINGS = Settings(interface="Wi-Fi", lan_ip=LAN, count=2, start_port=10001, mode="production", proxy_type="socks5")


def make_state():
    return {
        "status": "running", "mode": "production", "interface": "Wi-Fi", "prefix": PREFIX, "lan_ip": LAN,
        "lan_subnet": "192.168.0.0/22", "use_auth": False, "addresses": list(ADDRS), "process_pid": 42,
        "entries": [{"index": i, "ipv6": ip, "http_port": None, "socks_port": 10001 + i} for i, ip in enumerate(ADDRS)],
    }


class FakeNet:
    def __init__(self, addresses_present=True):
        self.addresses_present = addresses_present
        self.calls = []

    def system_uptime_seconds(self):
        return 100000

    def get_interface_ipv4(self, interface):
        return [{"IPAddress": LAN, "PrefixLength": 22, "PrefixOrigin": "Dhcp"}]

    def get_interface_ipv6(self, interface):
        records = [{"IPAddress": "2402:800:6375:20cd:1::1", "PrefixLength": 64, "PrefixOrigin": "RouterAdvertisement",
                    "AddressState": "Preferred"}]
        if self.addresses_present:
            records += [{"IPAddress": ip, "PrefixLength": 64, "PrefixOrigin": "Manual", "AddressState": "Preferred"} for ip in ADDRS]
        return records

    def count_firewall_rules(self, group):
        return 2

    def get_listening_ports(self, ports):
        return []

    def remove_ipv6_addresses(self, interface, addresses):
        self.calls.append(("remove", list(addresses)))
        return [{"ip": ip, "ok": True} for ip in addresses]

    def add_ipv6_addresses(self, interface, addresses, store):
        self.calls.append(("add", list(addresses), store))
        self.addresses_present = True
        return [{"ip": ip, "ok": True} for ip in addresses]

    def wait_until_ready(self, interface, addresses):
        self.calls.append(("wait", list(addresses)))


class FakeProc:
    def __init__(self, alive=True):
        self.alive = alive
        self.started = []
        self.stopped = []

    def is_3proxy_running(self, pid):
        return self.alive

    def stop_process(self, pid):
        self.stopped.append(pid)
        self.alive = False
        return True

    def start_3proxy_detailed(self, exe, cfg, cwd, background=False):
        self.started.append(background)
        self.alive = True
        return StartResult(pid=99, background=background, detached_from_job=True)


class FakeChecker:
    def __init__(self, ok=True, network=True):
        self.ok = ok
        self.network = network
        self.calls = 0

    def has_direct_ipv6(self):
        return self.network

    def check_all(self, state, user="", password=""):
        self.calls += 1
        return [
            CheckResult(kind=kind, port=10001, expected_ip=ADDRS[0], actual_ip=ADDRS[0] if self.ok else "",
                        error="" if self.ok else "Hết thời gian chờ.")
            for kind in ("socks5", "socks5-udp")
        ]


class WatchdogCycleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        patches = {
            "ROOT": root, "STATE_FILE": root / "state" / "proxy_state.json", "DESIRED_FILE": root / "state" / "desired.json",
            "CFG_FILE": root / "output" / "3proxy.cfg", "OPS_LOCK_FILE": root / "state" / "ops.lock",
            "PINS_FILE": root / "state" / "ipv6-backup" / "ipv6_pinned.json",
        }
        for name, value in patches.items():
            patcher = mock.patch.object(paths, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        env_patch = mock.patch.object(watchdog_proxy.setup_proxy, "ensure_environment", lambda settings: Path("3proxy.exe"))
        env_patch.start()
        self.addCleanup(env_patch.stop)
        (root / "output").mkdir()
        paths.CFG_FILE.write_text("cfg", encoding="ascii")
        state_store.save_state(paths.STATE_FILE, make_state())
        self.logger = logging.getLogger("test-watchdog")
        self.logger.addHandler(logging.NullHandler())
        self.logger.propagate = False

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, net=None, proc=None, chk=None, setup_runner=None, health=None):
        self.store = watchdog_proxy.StatusStore(None)
        return watchdog_proxy.Watchdog(
            self.logger, self.store, net=net or FakeNet(), proc=proc or FakeProc(), chk=chk or FakeChecker(),
            sleep=lambda _s: None, settings_loader=lambda: SETTINGS, setup_runner=setup_runner, health=health,
        )

    def test_check_results_recorded_for_health(self):
        health = mock.Mock()
        self.assertEqual(self.make(health=health).run_cycle_locked(), "ok")
        recorded = health.record_checks.call_args.args[0]
        self.assertEqual([r.kind for r in recorded], ["socks5", "socks5-udp"])
        broken = mock.Mock()
        broken.record_checks.side_effect = ValueError("hỏng")
        self.assertEqual(self.make(health=broken).run_cycle_locked(), "ok")  # lỗi số liệu không làm hỏng lượt kiểm tra

    def test_healthy_does_nothing(self):
        proc = FakeProc()
        status = self.make(proc=proc).run_cycle_locked()
        self.assertEqual(status, "ok")
        self.assertEqual(proc.started, [])
        snapshot = self.store.snapshot()
        self.assertEqual(snapshot["ports"][0]["port"], 10001)
        self.assertEqual(snapshot["history"][-1]["level"], "ok")

    def test_dead_3proxy_restarted_in_background_and_verified(self):
        proc = FakeProc(alive=False)
        status = self.make(proc=proc).run_cycle_locked()
        self.assertEqual(status, "ok")
        self.assertEqual(proc.started, [True])
        saved = state_store.load_state(paths.STATE_FILE)
        self.assertEqual(saved["process_pid"], 99)
        self.assertEqual(saved["addresses"], ADDRS)  # giữ nguyên IPv6
        levels = [event["level"] for event in self.store.snapshot()["history"]]
        self.assertEqual(levels[-2:], ["repair", "ok"])
        self.assertIn("Đã ổn", self.store.snapshot()["message"])

    def test_missing_addresses_readded_same_ips(self):
        net = FakeNet(addresses_present=False)
        status = self.make(net=net).run_cycle_locked()
        self.assertEqual(status, "ok")
        self.assertIn(("add", ADDRS, "persistent"), net.calls)

    def test_stopped_by_user_does_not_repair(self):
        control.set_desired(paths.DESIRED_FILE, control.STOPPED, by="cleanup_proxy")
        proc = FakeProc(alive=False)
        self.assertEqual(self.make(proc=proc).run_cycle_locked(), "stopped")
        self.assertEqual(proc.started, [])

    def test_network_down_waits_without_checks(self):
        chk = FakeChecker(network=False)
        self.assertEqual(self.make(chk=chk).run_cycle_locked(), "waiting_network")
        self.assertEqual(chk.calls, 0)

    def test_check_failures_restart_only_after_two_rounds(self):
        proc = FakeProc()
        watchdog = self.make(proc=proc, chk=FakeChecker(ok=False))
        self.assertEqual(watchdog.run_cycle_locked(), "warning")
        self.assertEqual(proc.started, [])
        self.assertEqual(watchdog.run_cycle_locked(), "warning")  # đã chạy lại 3proxy nhưng vẫn lỗi
        self.assertEqual(proc.started, [True])
        watchdog.run_cycle_locked()
        self.assertEqual(watchdog.run_cycle_locked(), "error")  # không chạy lại liên tục, chỉ báo
        self.assertEqual(proc.started, [True])

    def test_full_setup_failure_reported(self):
        control.set_desired(paths.DESIRED_FILE, control.RUNNING, by="setup_proxy")
        paths.STATE_FILE.unlink()  # ý định chạy nhưng mất trạng thái -> setup lại đầy đủ
        status = self.make(setup_runner=lambda: 1).run_cycle_locked()
        self.assertEqual(status, "error")
        self.assertIn("Sửa thất bại", self.store.snapshot()["message"])

    def test_running_proxy_synced_to_ipv6_backup(self):
        self.make().run_cycle_locked()
        pins = ipv6_pins.load_pins(paths.PINS_FILE)
        self.assertEqual(pins.prefix, PREFIX)
        self.assertEqual([pins.entries[i]["ipv6"] for i in sorted(pins.entries)], ADDRS)

    def test_setup_warning_goes_to_page_history(self):
        def runner():
            watchdog_proxy.setup_proxy.log(f"{watchdog_proxy.setup_proxy.WARNING_TAG} Dải IPv6 đổi từ A sang B.")
            watchdog_proxy.setup_proxy.log("[*] dòng thường")
            return 0

        self.make(setup_runner=runner).full_setup()
        events = self.store.snapshot()["history"]
        self.assertEqual([(e["level"], e["text"]) for e in events], [("warn", "Dải IPv6 đổi từ A sang B.")])

    def test_lock_busy(self):
        with control.OperationLock(paths.OPS_LOCK_FILE, timeout=0):
            with mock.patch.object(watchdog_proxy, "LOCK_TIMEOUT", 0):
                self.assertEqual(self.make().run_cycle_locked(), "busy")


class HelpersTest(unittest.TestCase):
    def test_describe_process(self):
        state = {"process_pid": 7, "process_background": True, "process_detached": False}
        self.assertIn("KHÔNG tách", watchdog_proxy.describe_process(state, True))
        self.assertIn("Không chạy", watchdog_proxy.describe_process(state, False))
        self.assertEqual(watchdog_proxy.describe_process(None, False), "Chưa chạy")

    def test_summarize_results(self):
        results = [CheckResult("socks5", 1, "::1", "::1"), CheckResult("socks5-udp", 1, "::1", "", "x")]
        self.assertEqual(watchdog_proxy.summarize_results(results), "TCP 1/1, UDP 0/1")

    def test_status_store_keeps_history_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = watchdog_proxy.StatusStore(Path(tmp) / "s.json")
            for i in range(watchdog_proxy.HISTORY_LIMIT + 5):
                store.add_event("info", f"e{i}")
            reloaded = watchdog_proxy.StatusStore(Path(tmp) / "s.json")
            history = reloaded.snapshot()["history"]
            self.assertEqual(len(history), watchdog_proxy.HISTORY_LIMIT)
            self.assertEqual(history[-1]["text"], f"e{watchdog_proxy.HISTORY_LIMIT + 4}")


class InstallHelpersTest(unittest.TestCase):
    def test_build_task_command(self):
        root = Path(r"C:\test-proxy")
        execute, arguments, workdir = install_watchdog.build_task_command(root, install_watchdog.venv_python(root))
        self.assertTrue(execute.endswith(r".venv\Scripts\python.exe") or execute.endswith(".venv/Scripts/python.exe"))
        self.assertIn("-X utf8", arguments)
        self.assertIn("watchdog_proxy.py", arguments)
        self.assertEqual(workdir, str(root))

    def test_resolve_lan_prefers_state(self):
        self.assertEqual(
            install_watchdog.resolve_lan(SETTINGS, {"lan_ip": LAN, "lan_subnet": "192.168.0.0/22"}, []),
            (LAN, "192.168.0.0/22"),
        )

    def test_resolve_lan_from_card(self):
        records = [{"IPAddress": LAN, "PrefixLength": 22, "PrefixOrigin": "Dhcp"}]
        self.assertEqual(install_watchdog.resolve_lan(SETTINGS, None, records), (LAN, "192.168.0.0/22"))
        with self.assertRaises(install_watchdog.InstallError):
            install_watchdog.resolve_lan(SETTINGS, None, [])


if __name__ == "__main__":
    unittest.main()
