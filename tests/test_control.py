"""
File: tests/test_control.py
Ngày cập nhật: 2026-11-25
Chức năng: Test ý định chạy / tắt proxy và khóa thao tác giữa setup / cleanup / watchdog (proxy_tool.control).
"""
import tempfile
import unittest
from pathlib import Path

from proxy_tool import control


class DesiredTest(unittest.TestCase):
    def test_default_follows_state_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state" / "desired.json"
            self.assertEqual(control.get_desired(path, has_state=True), control.RUNNING)
            self.assertEqual(control.get_desired(path, has_state=False), control.STOPPED)

    def test_set_and_get(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state" / "desired.json"
            control.set_desired(path, control.STOPPED, by="cleanup_proxy")
            self.assertEqual(control.get_desired(path, has_state=True), control.STOPPED)
            control.set_desired(path, control.RUNNING, by="setup_proxy")
            self.assertEqual(control.get_desired(path, has_state=False), control.RUNNING)

    def test_broken_file_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "desired.json"
            path.write_text("{hỏng", encoding="utf-8")
            self.assertEqual(control.get_desired(path, has_state=True), control.RUNNING)

    def test_invalid_value_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                control.set_desired(Path(tmp) / "d.json", "maybe", by="test")


class OperationLockTest(unittest.TestCase):
    def test_second_holder_times_out_until_released(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state" / "ops.lock"
            with control.OperationLock(path, timeout=0):
                other = control.OperationLock(path, timeout=0, sleep=lambda _s: None)
                with self.assertRaises(control.LockTimeout):
                    other.acquire()
            with control.OperationLock(path, timeout=0):
                pass  # đã nhả khóa -> lấy lại được


if __name__ == "__main__":
    unittest.main()
