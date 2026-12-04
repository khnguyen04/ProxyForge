"""
File: tests/test_windows_net.py
Ngày cập nhật: 2026-12-04
Chức năng: Test phần gọi PowerShell / netsh (proxy_tool.windows_net) bằng runner giả - không đụng hệ thống.
"""
import base64
import json
import os
import types
import unittest
from unittest import mock

from proxy_tool import windows_net


class FakeRunner:
    """Giả subprocess.run: ghi lại lệnh + dữ liệu truyền vào, trả về stdout định sẵn."""

    def __init__(self, stdout: str, returncode: int = 0):
        self.stdout = stdout
        self.returncode = returncode
        self.calls = []

    def __call__(self, command, capture_output, env, timeout):
        with open(env[windows_net.DATA_FILE_ENV], encoding="utf-8") as handle:
            data = json.load(handle)
        self.calls.append({"command": command, "data": data, "timeout": timeout})
        return types.SimpleNamespace(stdout=self.stdout.encode("utf-8"), stderr=b"", returncode=self.returncode)


class RunPowerShellTest(unittest.TestCase):
    def test_success_and_data_file_removed(self):
        runner = FakeRunner('WARNING: something\n{"ok":true,"result":[1,2]}\n')
        result = windows_net.run_powershell("$result = 1", {"a": "b"}, runner=runner)
        self.assertEqual(result, [1, 2])
        call = runner.calls[0]
        self.assertEqual(call["data"], {"a": "b"})
        self.assertIn("-EncodedCommand", call["command"])
        script = base64.b64decode(call["command"][-1]).decode("utf-16-le")
        self.assertIn("$result = 1", script)
        self.assertIn("ConvertTo-Json", script)

    def test_data_file_deleted(self):
        captured = {}

        def runner(command, capture_output, env, timeout):
            captured["path"] = env[windows_net.DATA_FILE_ENV]
            return types.SimpleNamespace(stdout=b'{"ok":true,"result":null}', stderr=b"", returncode=0)

        windows_net.run_powershell("", {}, runner=runner)
        self.assertFalse(os.path.exists(captured["path"]))

    def test_error_payload(self):
        runner = FakeRunner('{"ok":false,"error":"Access is denied."}', returncode=1)
        with self.assertRaises(windows_net.PowerShellError) as ctx:
            windows_net.run_powershell("", runner=runner)
        self.assertIn("Access is denied", str(ctx.exception))

    def test_no_json(self):
        with self.assertRaises(windows_net.PowerShellError):
            windows_net.run_powershell("", runner=FakeRunner("garbage"))


class WrappersTest(unittest.TestCase):
    def test_add_passes_store_and_wraps_single_result(self):
        with mock.patch.object(windows_net, "run_powershell", return_value={"ip": "x", "ok": True}) as run:
            result = windows_net.add_ipv6_addresses("Wi-Fi", ["2402:800::1"], "active")
        self.assertEqual(result, [{"ip": "x", "ok": True}])
        data = run.call_args.args[1]
        self.assertEqual(data["store"], "active")
        self.assertEqual(data["prefix_length"], 64)
        self.assertIn("SkipAsSource = $true", run.call_args.args[0])

    def test_add_rejects_bad_store(self):
        with self.assertRaises(ValueError):
            windows_net.add_ipv6_addresses("Wi-Fi", [], "forever")

    def test_remove_empty_does_nothing(self):
        with mock.patch.object(windows_net, "run_powershell") as run:
            self.assertEqual(windows_net.remove_ipv6_addresses("Wi-Fi", []), [])
        run.assert_not_called()

    def test_remove_checks_both_stores(self):
        self.assertIn("'ActiveStore', 'PersistentStore'", windows_net._BODY_REMOVE_IPV6)


class WaitUntilReadyTest(unittest.TestCase):
    def test_ready_after_tentative(self):
        states = iter(["Tentative", "Preferred"])
        fetch = lambda _iface: [{"IPAddress": "2402:800::1", "AddressState": next(states)}]  # noqa: E731
        sleeps = []
        windows_net.wait_until_ready("Wi-Fi", ["2402:800::1"], fetch=fetch, sleep=sleeps.append, clock=lambda: 0)
        self.assertEqual(len(sleeps), 1)

    def test_duplicate_raises(self):
        fetch = lambda _iface: [{"IPAddress": "2402:800::1", "AddressState": "Duplicate"}]  # noqa: E731
        with self.assertRaises(RuntimeError):
            windows_net.wait_until_ready("Wi-Fi", ["2402:800::1"], fetch=fetch, sleep=lambda _s: None)

    def test_timeout(self):
        times = iter([0, 5, 25])
        fetch = lambda _iface: []  # noqa: E731
        with self.assertRaises(RuntimeError):
            windows_net.wait_until_ready("Wi-Fi", ["2402:800::1"], timeout=20, fetch=fetch, sleep=lambda _s: None, clock=lambda: next(times))


class EstablishedConnectionsTest(unittest.TestCase):
    def test_single_result_becomes_list(self):
        row = {"port": 10001, "local": "192.168.0.174", "remote": "192.168.0.50", "remote_port": 50123}
        with mock.patch.object(windows_net, "run_powershell", return_value=row) as run:
            self.assertEqual(windows_net.get_established_connections([10001]), [row])
        self.assertEqual(run.call_args.args[1], {"ports": [10001]})
        with mock.patch.object(windows_net, "run_powershell", return_value=None):
            self.assertEqual(windows_net.get_established_connections([10001]), [])


class PortRangeTest(unittest.TestCase):
    SAMPLE = """
Protocol tcp Port Exclusion Ranges

Start Port    End Port
----------    --------
     50000       50059     *
     57875       57974

* - Administered port exclusions.
"""

    def test_parse(self):
        self.assertEqual(windows_net.parse_excluded_port_ranges(self.SAMPLE), [(50000, 50059), (57875, 57974)])

    def test_get_merges_ipv4_ipv6(self):
        def runner(command, capture_output, timeout):
            return types.SimpleNamespace(stdout=self.SAMPLE.encode("ascii"), stderr=b"", returncode=0)

        self.assertEqual(windows_net.get_excluded_port_ranges(runner=runner), [(50000, 50059), (57875, 57974)])


if __name__ == "__main__":
    unittest.main()
