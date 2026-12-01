"""
File: install_watchdog.py
Ngày cập nhật: 2026-11-25
Chức năng: Cài / gỡ / xem tình trạng watchdog (xem WATCHDOG.md).
  install  : tạo task "test-proxy-watchdog" trong Task Scheduler (tài khoản SYSTEM, không cần đăng nhập;
             chạy khi khởi động máy + lặp lại mỗi 5 phút để bật lại nếu watchdog bị tắt),
             mở tường lửa cổng trang trạng thái (mặc định 9999) chỉ cho dải LAN, rồi chạy task ngay.
             KHÔNG đụng proxy đang chạy: lượt đầu thấy proxy ổn thì watchdog không làm gì.
             Cài lại khi watchdog đang chạy (vd cập nhật code): dừng bản cũ rồi chạy bản mới.
  uninstall: dừng + xóa task, xóa luật tường lửa cổng trang. KHÔNG gỡ proxy (gỡ proxy: cleanup_proxy.py).
  status   : xem task + tình trạng watchdog ghi gần nhất.
Các hàm chính:
  - venv_python(root): đường dẫn python.exe trong .venv
  - build_task_command(root, python): (chương trình, tham số, thư mục làm việc) cho task
  - resolve_lan(settings, state, ipv4_records): (IP LAN, dải LAN) để mở tường lửa trang trạng thái
  - install(), uninstall(), show_status(), main(argv)
Cách chạy (PowerShell / cmd "Run as administrator", tại thư mục dự án):
  .venv\\Scripts\\python -X utf8 install_watchdog.py install | uninstall | status
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
import time
from pathlib import Path

from proxy_tool import ip_tools, paths, windows_net
from proxy_tool import state as state_store
from proxy_tool.settings import load_settings, validate_settings

REPEAT_MINUTES = 5
RESTART_WAIT_SECONDS = 3
TASK_DESCRIPTION = "test-proxy: watchdog tự kiểm tra / tự sửa IPv6 proxy + trang trạng thái LAN (xem WATCHDOG.md)."


class InstallError(RuntimeError):
    """Lỗi khi cài / gỡ (thông báo tiếng Việt)."""


def venv_python(root: Path) -> Path:
    return Path(root) / ".venv" / "Scripts" / "python.exe"


def build_task_command(root: Path, python: Path) -> tuple[str, str, str]:
    script = Path(root) / "watchdog_proxy.py"
    return str(python), f'-X utf8 "{script}"', str(root)


def resolve_lan(settings, state: dict | None, ipv4_records: list[dict]) -> tuple[str, str]:
    """Ưu tiên lấy từ file trạng thái của proxy đang chạy; chưa có thì đọc từ card mạng."""
    if state and state.get("lan_ip") and state.get("lan_subnet"):
        return state["lan_ip"], state["lan_subnet"]
    lan = ip_tools.pick_lan_ipv4(ipv4_records, settings.lan_ip)
    if lan is None:
        raise InstallError(f'Card "{settings.interface}" chưa có IP LAN {settings.lan_ip or "IPv4"}.')
    lan_ip, prefix_length = lan
    subnet = settings.lan_subnet or f"{lan_ip}/{prefix_length}"
    return lan_ip, str(ipaddress.IPv4Network(subnet, strict=False))


def _require_admin() -> None:
    if sys.platform != "win32":
        raise InstallError("Script chỉ chạy trên Windows.")
    if not windows_net.is_admin():
        raise InstallError("Cần chạy bằng quyền Administrator (mở cmd / PowerShell bằng 'Run as administrator').")


def install() -> int:
    _require_admin()
    settings = load_settings(env_file=paths.ENV_FILE)
    errors = validate_settings(settings)
    if errors:
        raise InstallError("Cấu hình chưa hợp lệ: " + " ".join(errors))
    python = venv_python(paths.ROOT)
    if not python.is_file():
        raise InstallError(f"Không thấy {python}. Tạo venv trước: python -m venv .venv")

    state = state_store.load_state(paths.STATE_FILE)
    interface = (state or {}).get("interface") or settings.interface
    lan_ip, lan_subnet = resolve_lan(settings, state, windows_net.get_interface_ipv4(interface))

    execute, arguments, workdir = build_task_command(paths.ROOT, python)
    print(f"[*] Tạo task '{paths.WATCHDOG_TASK_NAME}' (SYSTEM, khi khởi động máy + mỗi {REPEAT_MINUTES} phút)...")
    windows_net.register_watchdog_task(paths.WATCHDOG_TASK_NAME, execute, arguments, workdir, REPEAT_MINUTES, TASK_DESCRIPTION)

    port = settings.watchdog_port
    print(f"[*] Mở tường lửa cổng {port} (trang trạng thái) cho dải {lan_subnet}...")
    windows_net.remove_firewall_rules(paths.WATCHDOG_FIREWALL_GROUP)
    windows_net.add_port_firewall_rule(
        paths.WATCHDOG_FIREWALL_GROUP, f"test-proxy watchdog status TCP {port}", port, lan_subnet,
    )

    print("[*] Chạy watchdog ngay (bản cũ nếu có đã được dừng -> chạy code mới)...")
    time.sleep(RESTART_WAIT_SECONDS)  # chờ bản cũ nhả cổng trang trạng thái
    windows_net.start_task(paths.WATCHDOG_TASK_NAME)

    print("")
    print("[OK] Đã cài watchdog.")
    print(f"     Trang trạng thái: http://{lan_ip}:{port}  (mở từ máy trong LAN, vd laptop boxphone)")
    print(f"     Log: {paths.WATCHDOG_LOG_FILE}")
    if not state:
        print("     Lưu ý: chưa có proxy (chưa chạy setup_proxy.py). Watchdog sẽ tự setup khi mạng sẵn sàng")
        print("            nếu ý định là chạy; nếu đã chạy cleanup_proxy.py trước đó thì chạy setup_proxy.py để bật lại.")
    print("     Gỡ watchdog: .venv\\Scripts\\python -X utf8 install_watchdog.py uninstall")
    return 0


def uninstall() -> int:
    _require_admin()
    removed = windows_net.unregister_task(paths.WATCHDOG_TASK_NAME)
    print(f"[-] Task '{paths.WATCHDOG_TASK_NAME}': {'đã dừng và xóa' if removed else 'không có'}.")
    rules = windows_net.remove_firewall_rules(paths.WATCHDOG_FIREWALL_GROUP)
    print(f"[-] Xóa luật tường lửa trang trạng thái: {rules} luật.")
    print("")
    print("[OK] Đã gỡ watchdog. Proxy KHÔNG bị gỡ.")
    print("     Nếu 3proxy do watchdog chạy mà không tách được khỏi task thì nó dừng theo task.")
    print("     Kiểm tra: .venv\\Scripts\\python -X utf8 check_proxy.py  (lỗi thì chạy lại setup_proxy.py)")
    return 0


def show_status() -> int:
    info = windows_net.get_task_info(paths.WATCHDOG_TASK_NAME)
    if info is None:
        print(f"[*] Chưa cài task '{paths.WATCHDOG_TASK_NAME}'.")
    else:
        print(f"[*] Task: {info.get('state')} | lần chạy gần nhất: {info.get('last_run')} "
              f"| mã kết quả: {info.get('last_result')} | lần chạy tới: {info.get('next_run')}")
    if paths.WATCHDOG_STATUS_FILE.is_file():
        try:
            data = json.loads(paths.WATCHDOG_STATUS_FILE.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        print(f"[*] Watchdog: {data.get('overall')} - {data.get('message')} (cập nhật {data.get('updated_at')})")
    else:
        print("[*] Watchdog chưa ghi trạng thái lần nào.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Cài / gỡ / xem watchdog của proxy.")
    parser.add_argument("action", choices=("install", "uninstall", "status"))
    args = parser.parse_args(argv)
    print(f"=== WATCHDOG: {args.action.upper()} ===")
    try:
        if args.action == "install":
            return install()
        if args.action == "uninstall":
            return uninstall()
        return show_status()
    except (InstallError, windows_net.PowerShellError, OSError) as exc:
        print(f"[LỖI] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
