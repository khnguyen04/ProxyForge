"""
File: tests/test_migrate_machine.py
Ngày cập nhật: 2026-12-03
Chức năng: Test chuyển máy (migrate_machine.py): đóng gói ở máy cũ (làm mới bản lưu IPv6 từ proxy đang chạy, đủ file, zip,
  không lấy proxy_state.json), giải nén cạnh thư mục clone rồi khôi phục bằng khoi_phuc.py (tự tìm thư mục clone, kể cả bị lồng
  1 cấp khi giải nén kiểu Windows; file khác đang có -> đổi tên; file hỏng -> dừng; skip-worktree; CARD_MANG không có -> cảnh báo;
  tự tạo .venv + chạy test, test lỗi -> mã 1 và không hướng dẫn setup).
  Chỉ dùng thư mục tạm, git / card mạng GIẢ.
"""
import json
import tempfile
import unittest
import zipfile
from datetime import datetime
from pathlib import Path
from unittest import mock

import migrate_machine
from proxy_tool import ipv6_pins

PREFIX = "2402:800:6375:20cd::/64"
ADDRS = ["2402:800:6375:20cd::a", "2402:800:6375:20cd::b"]
CLOCK = lambda: datetime(2026, 12, 3, 15, 0, 0)  # noqa: E731


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def make_project(folder: Path, config: str) -> Path:
    write(folder / "setup_proxy.py", "# setup")
    (folder / "proxy_tool").mkdir(parents=True, exist_ok=True)
    write(folder / "config.py", config)
    return folder


class MigrateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.messages = []
        old = make_project(self.base / "old" / "ProxyForge", 'CARD_MANG = "Wi-Fi"\nIP_LAN_LAPTOP = "192.168.0.174"\nSO_LUONG_PROXY = 2\n')
        write(old / ".env", "PROXY_USER=u\nPROXY_PASS=p\n")
        write(old / "bin" / "3proxy.exe", "exe")
        write(old / "state" / "ipv4_fallback.json", "{}")
        entries = [{"index": i, "ipv6": ip, "http_port": None, "socks_port": 10001 + i} for i, ip in enumerate(ADDRS)]
        write(old / "state" / "proxy_state.json",
              json.dumps({"status": "running", "prefix": PREFIX, "addresses": ADDRS, "entries": entries}))
        write(old / "state" / "network_health.json", "{}")
        self.old = old

    def pack(self):
        return migrate_machine.pack(self.old, clock=CLOCK, log=self.messages.append)

    def unzip_next_to_clone(self, zip_path: Path, nested: bool = False) -> Path:
        parent = self.base / "new"
        clone = make_project(parent / "ProxyForge", 'CARD_MANG = "Wi-Fi"\nSO_LUONG_PROXY = 10\n')  # config bản trên git
        dest = parent / "ProxyForge-chuyen-may" if nested else parent  # Extract All của Windows lồng thêm 1 cấp
        with zipfile.ZipFile(zip_path) as archive:
            archive.extractall(dest)
        package = dest / "ProxyForge-chuyen-may"
        self.assertTrue((package / migrate_machine.RESTORE_SCRIPT).is_file())
        return clone, package

    def restore(self, package, target=None, adapters=("Wi-Fi",), tests_ok=True):
        self.git_calls = []
        self.venv_made = []

        def fake_venv(folder):
            self.venv_made.append(Path(folder))
            python = migrate_machine._venv_python(Path(folder))
            write(python, "")
            return True, ""

        def fake_git(folder, args):
            self.git_calls.append((Path(folder), args))
            return True, ""

        return migrate_machine.restore(package, target, run_git=fake_git, list_adapters=lambda: list(adapters),
                                       log=self.messages.append, clock=CLOCK, make_venv=fake_venv,
                                       run_tests=lambda _f: (tests_ok, "Ran 265 tests - " + ("OK" if tests_ok else "FAILED")))

    def test_pack_contents(self):
        package, zip_path = self.pack()
        manifest = json.loads((package / migrate_machine.MANIFEST).read_text(encoding="utf-8"))
        paths = [entry["path"] for entry in manifest["files"]]
        self.assertEqual(sorted(paths), sorted(["config.py", ".env", "bin/3proxy.exe", migrate_machine.PINS_REL,
                                                "state/ipv4_fallback.json"]))
        self.assertEqual((manifest["ipv6_prefix"], manifest["ipv6_count"]), (PREFIX, 2))
        pins = ipv6_pins.load_pins(self.old / migrate_machine.PINS_REL)  # làm mới bản lưu từ proxy đang chạy
        self.assertEqual([pins.entries[i]["ipv6"] for i in (0, 1)], ADDRS)
        with zipfile.ZipFile(zip_path) as archive:
            names = archive.namelist()
        self.assertIn("ProxyForge-chuyen-may/khoi_phuc.py", names)
        self.assertFalse(any("proxy_state.json" in n or "network_health" in n for n in names))
        self.assertEqual(zip_path.parent, self.old / "output")

    def test_pack_again_replaces_old_package_but_not_foreign_folder(self):
        self.pack()
        self.pack()  # gói cũ có manifest -> được thay
        foreign = self.old / "output" / "ProxyForge-chuyen-may"
        (foreign / migrate_machine.MANIFEST).unlink()
        with self.assertRaises(migrate_machine.MigrateError):
            self.pack()

    def test_pack_without_backup_or_state_fails(self):
        (self.old / "state" / "proxy_state.json").unlink()
        with self.assertRaises(migrate_machine.MigrateError):
            self.pack()

    def test_restore_places_files_and_keeps_clone_config(self):
        _, zip_path = self.pack()
        clone, package = self.unzip_next_to_clone(zip_path)
        self.assertEqual(self.restore(package), 0)
        self.assertEqual((clone / "config.py").read_text(encoding="utf-8"), (self.old / "config.py").read_text(encoding="utf-8"))
        self.assertIn("SO_LUONG_PROXY = 10", (clone / "config.py.truoc-chuyen-may").read_text(encoding="utf-8"))
        for rel in (".env", "bin/3proxy.exe", migrate_machine.PINS_REL, "state/ipv4_fallback.json"):
            self.assertTrue((clone / rel).is_file(), rel)
        self.assertFalse((clone / "state" / "proxy_state.json").exists())
        self.assertEqual(self.git_calls, [(clone.resolve(), ["update-index", "--skip-worktree", "config.py"])])
        self.assertTrue(any("Giữ nguyên 2/2 IPv6" in m for m in self.messages))
        self.assertEqual(self.venv_made, [clone.resolve()])
        self.assertTrue(any("[OK] Test: Ran 265 tests - OK" in m for m in self.messages))
        self.assertFalse(any("python -m venv" in m for m in self.messages))

        self.messages.clear()
        self.assertEqual(self.restore(package), 0)  # chạy lại: file đã giống -> bỏ qua, không tạo thêm bản đổi tên
        self.assertTrue(any("đã giống" in m for m in self.messages))
        self.assertEqual(self.venv_made, [])  # đã có .venv -> không tạo lại
        self.assertEqual(len(list(clone.glob("config.py.truoc-chuyen-may*"))), 1)

    def test_restore_from_nested_windows_extract(self):
        _, zip_path = self.pack()
        clone, package = self.unzip_next_to_clone(zip_path, nested=True)
        self.assertEqual(migrate_machine.find_target(package), clone.resolve())

    def test_restore_stops_on_damaged_file(self):
        _, zip_path = self.pack()
        clone, package = self.unzip_next_to_clone(zip_path)
        write(package / "files" / ".env", "hỏng")
        with self.assertRaises(migrate_machine.MigrateError):
            self.restore(package)
        self.assertFalse((clone / ".env").exists())

    def test_two_clones_need_explicit_target(self):
        _, zip_path = self.pack()
        clone, package = self.unzip_next_to_clone(zip_path)
        make_project(self.base / "new" / "ProxyForge-2", "")
        with self.assertRaises(migrate_machine.MigrateError):
            migrate_machine.find_target(package)
        self.assertEqual(self.restore(package, target=clone), 0)

    def test_missing_network_card_warns(self):
        _, zip_path = self.pack()
        _, package = self.unzip_next_to_clone(zip_path)
        self.restore(package, adapters=("Ethernet",))
        self.assertTrue(any('CARD_MANG = "Wi-Fi" KHÔNG có' in m and "Ethernet" in m for m in self.messages))

    def test_failed_tests_stop_before_setup(self):
        _, zip_path = self.pack()
        _, package = self.unzip_next_to_clone(zip_path)
        self.assertEqual(self.restore(package, tests_ok=False), 1)
        self.assertTrue(any("KHÔNG chạy setup" in m for m in self.messages))
        self.assertFalse(any("setup_proxy.py" in m and "Giữ nguyên" in m for m in self.messages))

    def test_main_in_package_restores_without_arguments(self):
        _, zip_path = self.pack()
        clone, package = self.unzip_next_to_clone(zip_path)
        script = package / migrate_machine.RESTORE_SCRIPT
        with mock.patch.object(migrate_machine, "_run_git", return_value=(True, "")), \
                mock.patch.object(migrate_machine, "_list_adapters", return_value=None), \
                mock.patch.object(migrate_machine, "_make_venv", return_value=(True, "")), \
                mock.patch.object(migrate_machine, "_run_tests", return_value=(True, "Ran 1 test - OK")), \
                mock.patch("builtins.print"):
            self.assertEqual(migrate_machine.main([], script_path=script), 0)
        self.assertTrue((clone / ".env").is_file())


if __name__ == "__main__":
    unittest.main()
