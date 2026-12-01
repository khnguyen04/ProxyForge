"""
File: proxy_tool/teardown.py
Ngày cập nhật: 2026-11-23
Chức năng: Gỡ toàn bộ những gì setup_proxy.py đã tạo, dựa trên file trạng thái:
  dừng 3proxy -> gỡ IPv6 (cả tạm và vĩnh viễn) -> xóa nhóm luật tường lửa.
  Dùng chung cho cleanup_proxy.py, cho bước hoàn tác khi setup lỗi và khi chạy lại setup.
Các hàm / class chính:
  - TeardownReport: kết quả gỡ (ok = sạch)
  - teardown(state, net, proc, log): thực hiện gỡ
  - remove_generated_files(state, root): xóa file đã sinh (3proxy.cfg chứa mật khẩu, danh sách proxy)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import process_tools, windows_net


@dataclass
class TeardownReport:
    stopped_pid: int | None = None
    removed_addresses: int = 0
    failed_addresses: list[dict] = field(default_factory=list)
    removed_firewall_rules: int = 0
    remaining_firewall_rules: int = 0

    @property
    def ok(self) -> bool:
        return not self.failed_addresses and self.remaining_firewall_rules == 0


def teardown(state: dict, net=windows_net, proc=process_tools, log=print) -> TeardownReport:
    report = TeardownReport()

    pid = state.get("process_pid")
    if pid:
        if proc.is_3proxy_running(pid):
            if proc.stop_process(pid):
                report.stopped_pid = pid
                log(f"[-] Đã dừng 3proxy (PID {pid}).")
            else:
                log(f"[!] Không dừng được 3proxy (PID {pid}). Hãy tự đóng cửa sổ 3proxy.")
        else:
            log("[-] 3proxy không còn chạy.")

    addresses = state.get("addresses") or []
    if addresses:
        results = net.remove_ipv6_addresses(state["interface"], addresses)
        report.failed_addresses = [r for r in results if not r.get("ok")]
        report.removed_addresses = len(results) - len(report.failed_addresses)
        log(f"[-] Gỡ IPv6: {report.removed_addresses}/{len(addresses)} đã gỡ / không còn trên card.")
        for item in report.failed_addresses[:5]:
            log(f"    [!] {item.get('ip')}: {item.get('error') or 'vẫn còn trên card'}")

    group = state.get("firewall_group")
    if group:
        report.removed_firewall_rules = net.remove_firewall_rules(group)
        report.remaining_firewall_rules = net.count_firewall_rules(group)
        log(f"[-] Xóa luật tường lửa nhóm '{group}': {report.removed_firewall_rules} luật, còn lại {report.remaining_firewall_rules}.")

    return report


def remove_generated_files(state: dict, root: Path) -> list[str]:
    """Xóa các file đã sinh (chỉ trong thư mục dự án). Trả về danh sách file đã xóa."""
    removed = []
    root = Path(root).resolve()
    for relative in state.get("generated_files") or []:
        target = (root / relative).resolve()
        if root not in target.parents:
            continue  # bảo vệ: không xóa gì ngoài thư mục dự án
        if target.is_file():
            target.unlink()
            removed.append(relative)
    return removed
