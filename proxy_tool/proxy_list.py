"""
File: proxy_tool/proxy_list.py
Ngày cập nhật: 2026-12-01
Chức năng: Dữ liệu cho trang danh sách proxy (/danh-sach): kiểm tra mật khẩu PROXY_LIST_PASS (.env) ở phía máy chủ,
  giới hạn số lần nhập sai, đọc danh sách proxy kèm tình trạng sử dụng.
  - Danh sách lấy từ output\\danh_sach_launcher_*.txt (setup ghi cùng lúc với 3proxy.cfg -> luôn khớp user / pass đang chạy).
  - Không có PROXY_LIST_PASS -> trang bị khóa. Đổi mật khẩu trong .env có hiệu lực ngay, không cần chạy lại watchdog.
  - Không ghi log mật khẩu và danh sách.
Các hàm / class chính:
  - LoginGuard: nhập sai MAX_FAILURES lần -> khóa máy đó LOCK_SECONDS giây; check(client_ip, password, expected)
  - read_proxy_lines(state): [(loại, cổng, dòng ip:port[:user:pass])]
  - build_items(lines, connected, last_used, history_ok, now): ghép danh sách với tình trạng sử dụng
  - ProxyListService.handle(client_ip, password): (mã HTTP, dữ liệu trả về)
"""
from __future__ import annotations

import hmac
import subprocess
import threading
import time
from datetime import datetime, timezone

from . import paths, windows_net
from . import state as state_store
from .proxy_usage import UsageLogReader, find_connected_ports, relative_text
from .settings import load_list_password

MAX_FAILURES = 5
LOCK_SECONDS = 300
PROXY_KINDS = {"http": ("http",), "socks5": ("socks5",), "both": ("http", "socks5")}


class LoginGuard:
    """Đếm số lần nhập sai theo từng máy. Đang bị khóa thì nhập đúng cũng không vào được."""

    def __init__(self, max_failures: int = MAX_FAILURES, lock_seconds: int = LOCK_SECONDS, clock=time.monotonic):
        self.max_failures = max_failures
        self.lock_seconds = lock_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._failures: dict[str, tuple[int, float]] = {}  # máy -> (số lần sai, thời điểm sai gần nhất)

    def check(self, client_ip: str, password: str, expected: str) -> tuple[bool, int, int]:
        """(đúng mật khẩu, số lần còn được thử, số giây còn bị khóa)."""
        # Kiểm tra và đếm trong cùng một khóa: gửi nhiều yêu cầu cùng lúc cũng không vượt được giới hạn
        with self._lock:
            now = self.clock()
            self._failures = {ip: item for ip, item in self._failures.items() if now - item[1] < self.lock_seconds}
            count, failed_at = self._failures.get(client_ip, (0, now))
            if count >= self.max_failures:
                return False, 0, max(1, int(self.lock_seconds - (now - failed_at)))
            if hmac.compare_digest(password.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass")):
                self._failures.pop(client_ip, None)
                return True, self.max_failures, 0
            count += 1
            self._failures[client_ip] = (count, now)
            locked = self.lock_seconds if count >= self.max_failures else 0
            return False, self.max_failures - count, locked


def read_proxy_lines(state: dict | None) -> list[tuple[str, int, str]]:
    """Đọc file danh sách do setup ghi. Chưa có proxy -> []. Có proxy nhưng mất file -> OSError."""
    if not state or state.get("status") != "running":
        return []
    result = []
    for kind in PROXY_KINDS.get(str(state.get("proxy_type")), ()):
        for line in paths.list_file(kind).read_text(encoding="ascii").splitlines():
            parts = line.split(":")
            if len(parts) >= 2 and parts[1].isdigit():
                result.append((kind, int(parts[1]), line))
    return result


def build_items(lines, connected: set[int] | None, last_used: dict[int, datetime], history_ok: bool,
                now: datetime) -> list[dict]:
    """usage: using | idle (có last_used) | none | no_history (không đọc được log) | unknown (không đọc được kết nối)."""
    items = []
    for kind, port, line in lines:
        item = {"kind": kind, "line": line, "usage": "none", "last_used": ""}
        if connected is None:
            item["usage"] = "unknown"
        elif port in connected:
            item["usage"] = "using"
        elif port in last_used:
            item["usage"] = "idle"
            item["last_used"] = relative_text((now - last_used[port]).total_seconds())
        elif not history_ok:
            item["usage"] = "no_history"
        items.append(item)
    return items


class ProxyListService:
    def __init__(self, net=windows_net, log_reader: UsageLogReader | None = None, guard: LoginGuard | None = None,
                 get_password=None, get_state=None, now=lambda: datetime.now(timezone.utc)):
        self.net = net
        self.log_reader = log_reader or UsageLogReader(paths.LOG_DIR)
        self.guard = guard or LoginGuard()
        self.get_password = get_password or (lambda: load_list_password(paths.ENV_FILE))
        self.get_state = get_state or (lambda: state_store.load_state(paths.STATE_FILE))
        self.now = now

    def handle(self, client_ip: str, password: str) -> tuple[int, dict]:
        expected = self.get_password()
        if not expected:
            return 403, {"error": "Chưa đặt mật khẩu xem danh sách. Báo người phụ trách thêm PROXY_LIST_PASS vào file .env."}
        ok, remaining, locked_seconds = self.guard.check(client_ip, password, expected)
        if locked_seconds:
            minutes = (locked_seconds + 59) // 60
            return 429, {"error": f"Nhập sai quá nhiều lần. Thử lại sau {minutes} phút."}
        if not ok:
            return 401, {"error": f"Sai mật khẩu. Còn {remaining} lần thử."}
        try:
            return 200, {"items": self.collect_items()}
        except (OSError, ValueError):
            return 500, {"error": "Không đọc được danh sách proxy. Báo người phụ trách laptop phát proxy."}

    def collect_items(self) -> list[dict]:
        state = self.get_state()
        lines = read_proxy_lines(state)
        if not lines:
            return []
        lan_ip = str(state.get("lan_ip") or "")
        try:
            connections = self.net.get_established_connections([port for _, port, _ in lines])
            connected = find_connected_ports(connections, lan_ip)
        except (windows_net.PowerShellError, subprocess.TimeoutExpired, OSError):
            connected = None  # vẫn trả danh sách, chỉ không biết tình trạng
        last_used, history_ok = self.log_reader.last_used({lan_ip, "127.0.0.1"})
        return build_items(lines, connected, last_used, history_ok, self.now())
