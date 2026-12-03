"""
File: proxy_tool/watchdog_logic.py
Ngày cập nhật: 2026-12-03
Chức năng: Logic quyết định của watchdog (thuần Python, không gọi hệ thống -> test được).
  Từ những gì quan sát được trên máy, chọn MỨC SỬA nhẹ nhất, giữ IPv6 cũ của từng cổng khi còn giữ được
  (xem WATCHDOG.md mục 4):
    chờ mạng < chạy lại 3proxy (giữ IP) < gắn lại đúng IPv6 cũ (giữ IP) < setup lại đầy đủ
    (từ 2026-12-03 setup cũng giữ IP theo bản lưu state\\ipv6-backup; chỉ đổi IP khi modem đổi dải /64).
  IPv6 bị trùng với máy khác -> KHÔNG tự đổi IP (thường do máy phát proxy cũ còn giữ), chỉ báo lỗi để xử lý tay.
  Lỗi cục bộ chắc chắn (3proxy chết, IPv6 mất khỏi card) -> sửa ngay.
  Lỗi qua mạng (kiểm tra cổng thất bại) / dải IPv6 đổi -> chỉ sửa khi lặp lại 2 lượt liên tiếp.
Các hàm / class chính:
  - Action, Status: hằng số hành động / tình trạng chung
  - Observation: những gì quan sát được (cục bộ, không cần mạng)
  - Memory: bộ đếm giữa các lượt (lỗi liên tiếp, dải mới chờ xác nhận, lần chạy lại gần nhất)
  - Decision: hành động + tình trạng + lý do (tiếng Việt)
  - classify_addresses(addresses, records): IPv6 mất hẳn / chưa sẵn sàng / bị trùng
  - decide_local(obs, memory): quyết định từ quan sát cục bộ (None = cục bộ ổn, cần kiểm tra qua mạng)
  - decide_checks(network_ok, results, memory, now): quyết định từ kết quả kiểm tra các cổng
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import ip_tools


class Action:
    NONE = "none"                # không làm gì
    RESTART = "restart_3proxy"   # chạy lại 3proxy với 3proxy.cfg hiện có (giữ IP)
    READD = "readd_addresses"    # gắn lại đúng IPv6 cũ rồi chạy lại 3proxy (giữ IP)
    FULL_SETUP = "full_setup"    # setup lại đầy đủ (giữ IPv6 theo bản lưu nếu cùng dải, khác dải thì IPv6 mới)


class Status:
    STARTING = "starting"
    OK = "ok"
    WARNING = "warning"
    WAITING_NETWORK = "waiting_network"
    BUSY = "busy"
    REPAIRING = "repairing"
    ERROR = "error"
    STOPPED = "stopped"


CONFIRM_ROUNDS = 2              # lỗi qua mạng / dải đổi: phải thấy liên tiếp bao nhiêu lượt mới sửa
BUSY_GRACE_SECONDS = 600        # setup đang chạy dở (status != running) trong khoảng này -> coi là đang setup
RECENT_BOOT_SECONDS = 900       # máy chạy chưa tới 15 phút -> ghi lý do "máy vừa khởi động lại"
CHECK_RESTART_COOLDOWN = 3600   # đã chạy lại 3proxy vì cổng lỗi trong 1 giờ qua -> không chạy lại nữa, chỉ báo


@dataclass
class Observation:
    desired: str
    state: dict | None
    state_age_seconds: float | None = None
    lan_ipv4: list[str] = field(default_factory=list)
    ipv6_records: list[dict] = field(default_factory=list)
    process_alive: bool = False
    firewall_rules: int = 0
    cfg_exists: bool = False
    uptime_seconds: float | None = None


@dataclass
class Memory:
    check_fail_streak: int = 0
    pending_prefix: str = ""
    prefix_change_streak: int = 0
    last_check_restart_at: float | None = None


@dataclass
class Decision:
    action: str
    status: str
    reason: str
    addresses: list[str] = field(default_factory=list)  # READD: các IPv6 cần gắn lại
    needs_firewall: bool = False                        # RESTART: tạo lại luật tường lửa trước


def classify_addresses(addresses: list[str], records: list[dict]) -> tuple[list[str], list[str], list[str]]:
    """(mất hẳn khỏi card, có nhưng chưa sẵn sàng, bị trùng với máy khác)."""
    states: dict[str, str] = {}
    for record in records:
        try:
            states[ip_tools.normalize_ip(record.get("IPAddress", ""))] = str(record.get("AddressState", ""))
        except ValueError:
            continue
    absent, not_ready, duplicate = [], [], []
    for address in addresses:
        state = states.get(ip_tools.normalize_ip(address))
        if state is None:
            absent.append(address)
        elif state == "Duplicate":
            duplicate.append(address)
        elif state != "Preferred":
            not_ready.append(address)
    return absent, not_ready, duplicate


def _boot_note(obs: Observation) -> str:
    if obs.uptime_seconds is not None and obs.uptime_seconds < RECENT_BOOT_SECONDS:
        return " (máy vừa khởi động lại)"
    return ""


def decide_local(obs: Observation, memory: Memory) -> Decision | None:
    if obs.desired == "stopped":
        return Decision(Action.NONE, Status.STOPPED, "Proxy đã được tắt chủ động (cleanup_proxy.py). Chạy setup_proxy.py để bật lại.")

    current_prefix = ip_tools.pick_global_ipv6_prefix(obs.ipv6_records)
    state = obs.state

    if not state:
        if not obs.lan_ipv4 or current_prefix is None:
            return Decision(Action.NONE, Status.WAITING_NETWORK, "Chưa có proxy và mạng chưa sẵn sàng (chưa có IP LAN / IPv6). Chờ mạng.")
        return Decision(Action.FULL_SETUP, Status.REPAIRING, "Không có file trạng thái proxy -> setup lại.")

    if state.get("status") != "running":
        if obs.state_age_seconds is not None and obs.state_age_seconds < BUSY_GRACE_SECONDS:
            return Decision(Action.NONE, Status.BUSY, "Đang có lần setup chạy dở, chờ setup xong.")
        if not obs.lan_ipv4 or current_prefix is None:
            return Decision(Action.NONE, Status.WAITING_NETWORK, "Lần setup trước dừng giữa chừng; chờ mạng rồi setup lại.")
        return Decision(Action.FULL_SETUP, Status.REPAIRING, "Lần setup trước dừng giữa chừng -> setup lại.")

    lan_ip = state.get("lan_ip", "")
    if lan_ip not in obs.lan_ipv4:
        if not obs.lan_ipv4:
            return Decision(Action.NONE, Status.WAITING_NETWORK, "Wi-Fi chưa có IP LAN (chưa kết nối). Chờ mạng.")
        return Decision(
            Action.NONE, Status.ERROR,
            f"IP LAN của máy là {', '.join(obs.lan_ipv4)}, không phải {lan_ip}. "
            "Kiểm tra đặt IP cố định trên router (Static IP Addresses) rồi kết nối lại Wi-Fi.",
        )

    if current_prefix is None:
        return Decision(Action.NONE, Status.WAITING_NETWORK, "Card chưa nhận IPv6 từ modem. Chờ mạng.")

    if str(current_prefix) != state.get("prefix"):
        if memory.pending_prefix == str(current_prefix):
            memory.prefix_change_streak += 1
        else:
            memory.pending_prefix = str(current_prefix)
            memory.prefix_change_streak = 1
        if memory.prefix_change_streak >= CONFIRM_ROUNDS:
            return Decision(
                Action.FULL_SETUP, Status.REPAIRING,
                f"Modem đổi dải IPv6 từ {state.get('prefix')} sang {current_prefix} -> setup lại: IPv6 các cổng sẽ đổi, "
                "bản lưu IPv6 được ghi đè bằng bộ mới.",
            )
        return Decision(
            Action.NONE, Status.WARNING,
            f"Thấy dải IPv6 mới {current_prefix} (đang dùng {state.get('prefix')}). Chờ xác nhận ở lượt sau.",
        )
    memory.pending_prefix = ""
    memory.prefix_change_streak = 0

    absent, not_ready, duplicate = classify_addresses(state.get("addresses") or [], obs.ipv6_records)
    if duplicate:
        return Decision(
            Action.NONE, Status.ERROR,
            f"{len(duplicate)} IPv6 bị trùng với thiết bị khác trong mạng (vd {duplicate[0]}), các cổng đó không ra mạng được. "
            "Thường do máy phát proxy cũ vẫn giữ các IP này: chạy cleanup_proxy.py ở máy đó. "
            "Không tự đổi IP để giữ IP cố định; muốn lấy IP mới: setup_proxy.py --ip-moi.",
        )
    if absent:
        return Decision(
            Action.READD, Status.REPAIRING,
            f"{len(absent)}/{len(state.get('addresses') or [])} IPv6 không còn trên card{_boot_note(obs)} -> gắn lại đúng IPv6 cũ.",
            addresses=absent,
        )
    if not_ready:
        return Decision(Action.NONE, Status.BUSY, f"{len(not_ready)} IPv6 đang khởi tạo (DAD). Chờ lượt sau.")

    if not obs.cfg_exists:
        return Decision(Action.FULL_SETUP, Status.REPAIRING, "Mất file 3proxy.cfg -> setup lại.")

    needs_firewall = obs.firewall_rules == 0
    if not obs.process_alive:
        return Decision(
            Action.RESTART, Status.REPAIRING,
            f"3proxy không chạy{_boot_note(obs)} -> chạy lại 3proxy (giữ nguyên IPv6).",
            needs_firewall=needs_firewall,
        )
    if needs_firewall:
        return Decision(
            Action.RESTART, Status.REPAIRING,
            "Mất luật tường lửa của proxy -> tạo lại luật và chạy lại 3proxy (giữ nguyên IPv6).",
            needs_firewall=True,
        )
    return None


def _summarize_failures(results: list) -> str:
    failed = [r for r in results if not r.ok]
    ports = sorted({r.port for r in failed})
    shown = ", ".join(str(p) for p in ports[:5]) + ("..." if len(ports) > 5 else "")
    return f"{len(failed)}/{len(results)} lượt kiểm tra lỗi (cổng {shown})"


def decide_checks(network_ok: bool, results: list, memory: Memory, now: float) -> Decision:
    if not network_ok:
        return Decision(Action.NONE, Status.WAITING_NETWORK, "Máy không tự ra được Internet IPv6 (mạng / modem đang lỗi). Chờ mạng.")

    if all(r.ok for r in results):
        memory.check_fail_streak = 0
        return Decision(Action.NONE, Status.OK, f"Tất cả {len(results)} lượt kiểm tra OK.")

    memory.check_fail_streak += 1
    summary = _summarize_failures(results)
    if memory.check_fail_streak < CONFIRM_ROUNDS:
        return Decision(Action.NONE, Status.WARNING, f"{summary}. Chờ xác nhận ở lượt sau.")

    recently_restarted = (
        memory.last_check_restart_at is not None and now - memory.last_check_restart_at < CHECK_RESTART_COOLDOWN
    )
    if recently_restarted:
        return Decision(
            Action.NONE, Status.ERROR,
            f"{summary} sau khi đã chạy lại 3proxy. Không đổi IPv6 - cần xử lý tay (xem logs\\3proxy*.log).",
        )
    return Decision(Action.RESTART, Status.REPAIRING, f"{summary} {memory.check_fail_streak} lượt liên tiếp -> chạy lại 3proxy (giữ nguyên IPv6).")
