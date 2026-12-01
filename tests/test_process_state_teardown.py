"""
File: tests/test_process_state_teardown.py
Ngày cập nhật: 2026-11-25
Chức năng: Test chạy / dừng 3proxy (process_tools), file trạng thái (state) và gỡ toàn bộ (teardown)
  bằng đối tượng giả - không đụng hệ thống.
"""
import tempfile
import types
import unittest
from pathlib import Path

from proxy_tool import process_tools, state, teardown


class TasklistTest(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(process_tools.parse_tasklist_csv('"3proxy.exe","1234","Console","1","5,000 K"\r\n'), "3proxy.exe")
        self.assertIsNone(process_tools.parse_tasklist_csv("INFO: No tasks are running which match the specified criteria.\r\n"))

    def test_is_3proxy_running_checks_name(self):
        def runner(output):
            return lambda command, capture_output, timeout: types.SimpleNamespace(stdout=output.encode(), returncode=0)

        self.assertTrue(process_tools.is_3proxy_running(1234, runner=runner('"3proxy.exe","1234","Console","1","5 K"')))
        self.assertFalse(process_tools.is_3proxy_running(1234, runner=runner('"chrome.exe","1234","Console","1","5 K"')))


class Start3proxyTest(unittest.TestCase):
    def test_running(self):
        popen = lambda *a, **k: types.SimpleNamespace(pid=42, poll=lambda: None)  # noqa: E731
        self.assertEqual(process_tools.start_3proxy(Path("x.exe"), Path("c.cfg"), Path("."), popen=popen, sleep=lambda _s: None), 42)

    def test_exit_immediately(self):
        popen = lambda *a, **k: types.SimpleNamespace(pid=42, poll=lambda: 1)  # noqa: E731
        with self.assertRaises(process_tools.ProcessError):
            process_tools.start_3proxy(Path("x.exe"), Path("c.cfg"), Path("."), popen=popen, sleep=lambda _s: None)

    def test_window_mode_uses_new_console(self):
        seen = {}

        def popen(command, **kwargs):
            seen.update(kwargs)
            return types.SimpleNamespace(pid=1, poll=lambda: None)

        result = process_tools.start_3proxy_detailed(Path("x.exe"), Path("c.cfg"), Path("."), popen=popen, sleep=lambda _s: None)
        self.assertEqual(seen["creationflags"], process_tools.CREATE_NEW_CONSOLE)
        self.assertFalse(result.background)

    def test_background_breaks_away_from_job(self):
        flags = []

        def popen(command, **kwargs):
            flags.append(kwargs["creationflags"])
            return types.SimpleNamespace(pid=7, poll=lambda: None)

        result = process_tools.start_3proxy_detailed(
            Path("x.exe"), Path("c.cfg"), Path("."), background=True, popen=popen, sleep=lambda _s: None,
        )
        self.assertTrue(flags[0] & process_tools.CREATE_BREAKAWAY_FROM_JOB)
        self.assertTrue(flags[0] & process_tools.CREATE_NO_WINDOW)
        self.assertTrue(result.detached_from_job)

    def test_background_falls_back_when_breakaway_denied(self):
        flags = []

        def popen(command, **kwargs):
            flags.append(kwargs["creationflags"])
            if kwargs["creationflags"] & process_tools.CREATE_BREAKAWAY_FROM_JOB:
                error = PermissionError(13, "Access is denied")
                error.winerror = 5
                raise error
            return types.SimpleNamespace(pid=8, poll=lambda: None)

        result = process_tools.start_3proxy_detailed(
            Path("x.exe"), Path("c.cfg"), Path("."), background=True, popen=popen, sleep=lambda _s: None,
        )
        self.assertEqual(len(flags), 2)
        self.assertFalse(flags[1] & process_tools.CREATE_BREAKAWAY_FROM_JOB)
        self.assertEqual(result.pid, 8)
        self.assertFalse(result.detached_from_job)

    def test_background_other_errors_raise(self):
        def popen(command, **kwargs):
            raise FileNotFoundError(2, "not found")

        with self.assertRaises(FileNotFoundError):
            process_tools.start_3proxy_detailed(
                Path("x.exe"), Path("c.cfg"), Path("."), background=True, popen=popen, sleep=lambda _s: None,
            )


class StateTest(unittest.TestCase):
    def test_roundtrip_and_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state" / "s.json"
            self.assertIsNone(state.load_state(path))
            state.save_state(path, {"addresses": ["2402:800::1"], "mode": "test"})
            loaded = state.load_state(path)
            self.assertEqual(loaded["addresses"], ["2402:800::1"])
            self.assertIn("_meta", loaded)
            state.delete_state(path)
            self.assertFalse(path.exists())


class FakeNet:
    def __init__(self, fail_ip=None, remaining_rules=0):
        self.fail_ip = fail_ip
        self.remaining_rules = remaining_rules
        self.removed = None

    def remove_ipv6_addresses(self, interface, addresses):
        self.removed = (interface, list(addresses))
        return [{"ip": ip, "ok": ip != self.fail_ip, "error": ""} for ip in addresses]

    def remove_firewall_rules(self, group):
        return 2

    def count_firewall_rules(self, group):
        return self.remaining_rules


class FakeProc:
    def __init__(self, running=True):
        self.running = running
        self.stopped = []

    def is_3proxy_running(self, pid):
        return self.running

    def stop_process(self, pid):
        self.stopped.append(pid)
        return True


STATE = {"interface": "Wi-Fi", "addresses": ["2402:800::1", "2402:800::2"], "firewall_group": "g", "process_pid": 99}


class TeardownTest(unittest.TestCase):
    def test_clean(self):
        net, proc = FakeNet(), FakeProc()
        report = teardown.teardown(STATE, net=net, proc=proc, log=lambda _m: None)
        self.assertTrue(report.ok)
        self.assertEqual(proc.stopped, [99])
        self.assertEqual(net.removed, ("Wi-Fi", ["2402:800::1", "2402:800::2"]))
        self.assertEqual(report.removed_addresses, 2)

    def test_not_running_pid_is_not_killed(self):
        proc = FakeProc(running=False)
        teardown.teardown(STATE, net=FakeNet(), proc=proc, log=lambda _m: None)
        self.assertEqual(proc.stopped, [])

    def test_failures_make_not_ok(self):
        report = teardown.teardown(STATE, net=FakeNet(fail_ip="2402:800::2"), proc=FakeProc(), log=lambda _m: None)
        self.assertFalse(report.ok)
        report = teardown.teardown(STATE, net=FakeNet(remaining_rules=1), proc=FakeProc(), log=lambda _m: None)
        self.assertFalse(report.ok)

    def test_remove_generated_files_stays_in_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "project"
            (root / "output").mkdir(parents=True)
            (root / "output" / "3proxy.cfg").write_text("x")
            outside = Path(tmp) / "outside.txt"
            outside.write_text("keep")
            removed = teardown.remove_generated_files(
                {"generated_files": ["output/3proxy.cfg", "../outside.txt", "output/missing.txt"]}, root
            )
            self.assertEqual(removed, ["output/3proxy.cfg"])
            self.assertTrue(outside.exists())


if __name__ == "__main__":
    unittest.main()
