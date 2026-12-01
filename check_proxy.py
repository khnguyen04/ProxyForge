"""
File: check_proxy.py
Ngày cập nhật: 2026-11-25
Chức năng: Kiểm tra từng proxy đã tạo (theo file trạng thái) có ra Internet bằng đúng IPv6 riêng không.
  HTTP: TCP. SOCKS5: kiểm tra cả TCP và UDP (STUN). Cổng lỗi được thử lại 1 lần (lượt đầu hay chậm).
  Không cần quyền Administrator. Không in mật khẩu.
Các hàm chính:
  - main(): đọc trạng thái, kiểm tra song song các cổng, in bảng kết quả
  - build_jobs(state): danh sách (loại "http" / "socks5" / "socks5-udp", cổng, IPv6 mong đợi) - dùng chung từ checker
  - load_credentials(state): user/pass từ .env nếu proxy được tạo có xác thực
Cách chạy: .venv\\Scripts\\python -X utf8 check_proxy.py
"""
from __future__ import annotations

import sys

from proxy_tool import checker, paths
from proxy_tool import state as state_store
from proxy_tool.settings import load_settings

build_jobs = checker.build_jobs


class CredentialError(RuntimeError):
    """Proxy có xác thực nhưng .env thiếu user/pass."""


def load_credentials(state: dict) -> tuple[str, str]:
    if not state.get("use_auth"):
        return "", ""
    settings = load_settings(env_file=paths.ENV_FILE)
    if not settings.use_auth:
        raise CredentialError("Proxy được tạo có user/pass nhưng .env hiện không có PROXY_USER / PROXY_PASS.")
    return settings.proxy_user, settings.proxy_pass


def main() -> int:
    state = state_store.load_state(paths.STATE_FILE)
    if not state:
        print("[!] Chưa có proxy nào (không thấy file trạng thái). Chạy setup_proxy.py trước.")
        return 1

    try:
        user, password = load_credentials(state)
    except CredentialError as exc:
        print(f"[!] {exc}")
        return 1

    lan_ip = state["lan_ip"]
    jobs = build_jobs(state)
    print(f"=== KIỂM TRA {len(jobs)} CỔNG PROXY tại {lan_ip} (đích: {checker.TARGET_HOST}) ===")

    results = checker.check_all(state, user, password)
    for result in results:
        status = "OK  " if result.ok else "LỖI"
        actual = result.actual_ip[:45] if result.actual_ip else "-"
        note = f"  <- {result.error}" if result.error else ""
        print(f"  [{status}] {result.kind:<10} :{result.port}  mong đợi {result.expected_ip:<40} thực tế {actual}{note}")

    print("")
    for kind, label in (("http", "HTTP (TCP)"), ("socks5", "SOCKS5 TCP"), ("socks5-udp", "SOCKS5 UDP")):
        group = [r for r in results if r.kind == kind]
        if group:
            print(f"Kết quả {label}: {sum(1 for r in group if r.ok)}/{len(group)} cổng ra đúng IPv6.")
    if any(r.kind == "socks5-udp" for r in results):
        print("Lưu ý: kiểm tra UDP chạy trên chính máy này nên không đi qua tường lửa;")
        print("       máy khác (boxphone) dùng được UDP còn cần luật tường lửa UDP do setup_proxy.py tạo.")
    ok_count = sum(1 for r in results if r.ok)
    return 0 if ok_count == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
