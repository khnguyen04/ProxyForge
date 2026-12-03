"""
File: cleanup_proxy.py
Ngày cập nhật: 2026-12-03
Chức năng: Gỡ toàn bộ những gì setup_proxy.py đã tạo và đối chiếu với trạng thái ban đầu:
  dừng 3proxy, gỡ IPv6 (cả tạm và vĩnh viễn), xóa nhóm luật tường lửa, xóa file đã sinh
  (3proxy.cfg có thể chứa mật khẩu). Chỉ gỡ đúng những gì có trong file trạng thái.
  Ghi ý định "stopped" -> watchdog (nếu đã cài) KHÔNG tự dựng lại proxy. Không gỡ watchdog.
  Trước khi gỡ: lưu IPv6 đang dùng vào state\\ipv6-backup\\ipv6_pinned.json (KHÔNG xóa file này) -> setup lại
  (trên máy này hoặc máy mới cùng modem, chép cả thư mục state\\ipv6-backup) dùng lại đúng các IPv6 đó.
Các hàm chính:
  - main(): ghi ý định tắt, giữ khóa thao tác, gỡ
  - run_cleanup(): gỡ + đối chiếu + báo "ĐÃ SẠCH" hoặc liệt kê phần còn sót
Cách chạy (PowerShell "Run as administrator"): .venv\\Scripts\\python -X utf8 cleanup_proxy.py
"""
from __future__ import annotations

import sys

from proxy_tool import control, ip_tools, ipv6_pins, paths, windows_net
from proxy_tool import state as state_store
from proxy_tool.teardown import remove_generated_files, teardown


def main() -> int:
    print("=== GỠ IPv6 PROXY ===")
    if sys.platform != "win32":
        print("[LỖI] Script chỉ chạy trên Windows.")
        return 1
    if not windows_net.is_admin():
        print("[LỖI] Cần chạy bằng quyền Administrator.")
        return 1

    # Ghi ý định TRƯỚC khi gỡ: watchdog thấy "stopped" sẽ không dựng lại giữa chừng
    control.set_desired(paths.DESIRED_FILE, control.STOPPED, by="cleanup_proxy")
    print("[*] Đã ghi ý định TẮT: watchdog (nếu có) sẽ không tự dựng lại proxy. Chạy setup_proxy.py để bật lại.")
    try:
        with control.OperationLock(paths.OPS_LOCK_FILE, timeout=300):
            return run_cleanup()
    except control.LockTimeout as exc:
        print(f"[LỖI] {exc}")
        return 1


def run_cleanup() -> int:
    state = state_store.load_state(paths.STATE_FILE)
    if not state:
        print("[*] Không có file trạng thái -> không có IPv6 nào do script gắn cần gỡ.")
        remaining = windows_net.count_firewall_rules(paths.FIREWALL_GROUP)
        if remaining:
            removed = windows_net.remove_firewall_rules(paths.FIREWALL_GROUP)
            print(f"[-] Đã xóa {removed} luật tường lửa còn sót trong nhóm '{paths.FIREWALL_GROUP}'.")
        print("[OK] Không còn gì để gỡ.")
        return 0

    try:
        if ipv6_pins.save_from_state(paths.PINS_FILE, state, reason="cleanup_proxy"):
            print(f"[*] Đã lưu {len(state.get('entries') or [])} IPv6 vào {paths.PINS_FILE.relative_to(paths.ROOT)} "
                  "(setup lại sẽ dùng lại đúng các IPv6 này).")
    except OSError as exc:
        print(f"[!] Không ghi được bản lưu IPv6: {exc}")
    try:
        report = teardown(state)
        current = windows_net.get_interface_ipv6(state["interface"])
    except (windows_net.PowerShellError, RuntimeError, OSError) as exc:
        print(f"[LỖI] {exc}")
        print("[!] Giữ nguyên file trạng thái để chạy lại sau.")
        return 1

    extra = ip_tools.find_extra_manual_addresses(state.get("baseline_manual_addresses") or [], current)
    if report.ok and not extra:
        removed_files = remove_generated_files(state, paths.ROOT)
        state_store.delete_state(paths.STATE_FILE)
        if removed_files:
            print(f"[-] Đã xóa file: {', '.join(removed_files)}")
        print("[OK] ĐÃ SẠCH - card mạng và tường lửa trở về như trước khi chạy setup.")
        return 0

    print("[!] CHƯA SẠCH:")
    if report.failed_addresses:
        print(f"    - {len(report.failed_addresses)} IPv6 chưa gỡ được.")
    if report.remaining_firewall_rules:
        print(f"    - Còn {report.remaining_firewall_rules} luật tường lửa nhóm '{paths.FIREWALL_GROUP}'.")
    if extra:
        print(f"    - Còn {len(extra)} IP gắn tay không có lúc ban đầu, vd: {', '.join(extra[:3])}")
    print("    Giữ file trạng thái. Chạy lại cleanup_proxy.py, hoặc khởi động lại máy (chế độ test).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
