"""
File: proxy_tool/proxy_list.py
Ngày cập nhật: 2026-12-03
Chức năng: Dữ liệu cho trang danh sách proxy (/danh-sach): kiểm tra mật khẩu PROXY_LIST_PASS (.env) ở phía máy chủ,
  giới hạn số lần nhập sai, đọc danh sách proxy kèm tình trạng sử dụng.
  - Danh sách lấy từ output\\danh_sach_launcher_*.txt (setup ghi cùng lúc với 3proxy.cfg -> luôn khớp user / pass đang chạy).
  - Không có PROXY_LIST_PASS -> trang bị khóa. Đổi mật khẩu trong .env có hiệu lực ngay, không cần chạy lại watchdog.
  - Không ghi log mật khẩu và danh sách.
  - Fallback IPv4 theo từng cổng + blacklist (proxy_tool/fallback.py): trả kèm danh sách; ProxyListService.update()
    lưu thay đổi vào state, giữ khóa thao tác (không chồng với watchdog / setup) rồi gọi applier để chạy lại 3proxy.
    Áp dụng lỗi -> trả lại file lựa chọn cũ. Proxy đang tắt -> chỉ lưu, setup lần sau tự dùng.
  - Sức khỏe mạng (proxy_tool/net_health.py): dữ liệu trả kèm "health"; ProxyListService.speed_test() đo tốc độ khi bấm nút
    (phải đúng mật khẩu, đo qua proxy trong danh sách, dùng user / pass của chính dòng đó).
Các hàm / class chính:
  - LoginGuard: nhập sai MAX_FAILURES lần -> khóa máy đó LOCK_SECONDS giây; check(client_ip, password, expected)
  - read_proxy_lines(state): [(loại, cổng, dòng ip:port[:user:pass])]
  - build_items(lines, connected, last_used, history_ok, now, choice): ghép danh sách với tình trạng sử dụng + fallback
  - parse_update(data): kiểm tra định dạng yêu cầu cập nhật từ trang
  - describe_change(old, new): mô tả ngắn thay đổi (hiện trên trang, ghi lịch sử)
  - ProxyListService.handle(client_ip, password): (mã HTTP, dữ liệu trả về)
  - ProxyListService.update(client_ip, data): lưu + áp dụng fallback / blacklist -> (mã HTTP, dữ liệu trả về)
  - split_line(line): (IP, user, pass) của 1 dòng ip:port[:user:pass]
  - ProxyListService.speed_test(client_ip, data): đo tốc độ đường mạng -> (mã HTTP, {"health", "message"})
"""
from __future__ import annotations

import hmac
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from . import control, paths, windows_net
from . import fallback as fallback_store
from . import state as state_store
from .proxy_usage import UsageLogReader, find_connected_ports, relative_text
from .settings import load_list_password, load_settings

MAX_FAILURES = 5
LOCK_SECONDS = 300
PROXY_KINDS = {"http": ("http",), "socks5": ("socks5",), "both": ("http", "socks5")}
UPDATE_LOCK_TIMEOUT = 90  # giây chờ watchdog / setup đang chạy xong (1 lượt kiểm tra 100 proxy có thể mất ~1 phút)
UPDATE_KEYS = {"password", "enable", "disable", "blacklist"}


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


def split_line(line: str) -> tuple[str, str, str]:
    """(IP, user, pass) của dòng ip:port[:user:pass]. Mật khẩu có dấu ":" vẫn giữ nguyên."""
    parts = line.split(":", 3)
    if len(parts) == 4:
        return parts[0], parts[2], parts[3]
    return parts[0], "", ""


def build_items(lines, connected: set[int] | None, last_used: dict[int, datetime], history_ok: bool,
                now: datetime, choice: fallback_store.FallbackChoice | None = None) -> list[dict]:
    """usage: using | idle (có last_used) | none | no_history (không đọc được log) | unknown (không đọc được kết nối).
    fallback: cổng này có bật fallback IPv4 không."""
    choice = choice or fallback_store.FallbackChoice()
    items = []
    for kind, port, line in lines:
        item = {"kind": kind, "port": port, "line": line, "usage": "none", "last_used": "", "fallback": choice.is_on(port)}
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


def parse_update(data) -> dict | None:
    """Yêu cầu cập nhật: {"password": str, "enable"?: [cổng], "disable"?: [cổng], "blacklist"?: [tên miền]}.
    Sai định dạng -> None (kiểm tra chi tiết cổng / tên miền ở fallback.change_choice)."""
    if not isinstance(data, dict) or not isinstance(data.get("password"), str) or not set(data) <= UPDATE_KEYS:
        return None
    if not any(key in data for key in ("enable", "disable", "blacklist")):
        return None
    if any(key in data and not isinstance(data[key], list) for key in ("enable", "disable", "blacklist")):
        return None
    return data


def describe_change(old: fallback_store.FallbackChoice, new: fallback_store.FallbackChoice) -> str:
    """Mô tả ngắn thay đổi để hiện trên trang và ghi lịch sử (không có mật khẩu)."""
    parts = []
    turned_on, turned_off = len(new.ports - old.ports), len(old.ports - new.ports)
    if turned_on:
        parts.append(f"bật fallback {turned_on} proxy")
    if turned_off:
        parts.append(f"tắt fallback {turned_off} proxy")
    if new.blacklist != old.blacklist:
        parts.append(f"blacklist {len(new.blacklist)} tên miền")
    return ", ".join(parts) or "thay đổi"


class ProxyListService:
    def __init__(self, net=windows_net, log_reader: UsageLogReader | None = None, guard: LoginGuard | None = None,
                 get_password=None, get_state=None, now=lambda: datetime.now(timezone.utc),
                 get_settings=None, applier=None, lock_factory=None, notify=None, choice_file=None, health=None):
        """applier(settings, choice) -> PID: dựng lại cfg + chạy lại 3proxy (apply_config.apply_to_running), lỗi thì raise.
        None = trang không cho sửa fallback. notify(level, text): ghi lịch sử / log của watchdog.
        health: net_health.NetworkHealth (None = trang không có số liệu sức khỏe mạng)."""
        self.net = net
        self.log_reader = log_reader or UsageLogReader(paths.LOG_DIR)
        self.guard = guard or LoginGuard()
        self.get_password = get_password or (lambda: load_list_password(paths.ENV_FILE))
        self.get_state = get_state or (lambda: state_store.load_state(paths.STATE_FILE))
        self.now = now
        self.get_settings = get_settings or (lambda: load_settings(env_file=paths.ENV_FILE))
        self.applier = applier
        self.lock_factory = lock_factory or (lambda: control.OperationLock(paths.OPS_LOCK_FILE, timeout=UPDATE_LOCK_TIMEOUT))
        self.notify = notify or (lambda level, text: None)
        self.choice_file = Path(choice_file) if choice_file else paths.FALLBACK_FILE
        self.health = health

    def _check_password(self, client_ip: str, password: str) -> tuple[int, dict] | None:
        """None = đúng mật khẩu; ngược lại (mã HTTP, lỗi)."""
        expected = self.get_password()
        if not expected:
            return 403, {"error": "Chưa đặt mật khẩu xem danh sách. Báo người phụ trách thêm PROXY_LIST_PASS vào file .env."}
        ok, remaining, locked_seconds = self.guard.check(client_ip, password, expected)
        if locked_seconds:
            minutes = (locked_seconds + 59) // 60
            return 429, {"error": f"Nhập sai quá nhiều lần. Thử lại sau {minutes} phút."}
        if not ok:
            return 401, {"error": f"Sai mật khẩu. Còn {remaining} lần thử."}
        return None

    def handle(self, client_ip: str, password: str) -> tuple[int, dict]:
        denied = self._check_password(client_ip, password)
        if denied:
            return denied
        try:
            return 200, self.page_data()
        except (OSError, ValueError):
            return 500, {"error": "Không đọc được danh sách proxy. Báo người phụ trách laptop phát proxy."}

    def page_data(self, message: str = "") -> dict:
        choice = self._load_choice()
        items = self.collect_items(choice)
        data = {"items": items, "blacklist": list(choice.blacklist), "can_edit": self.applier is not None}
        if self.health is not None:
            data["health"] = self.health.page_data(can_run=bool(items))
        if message:
            data["message"] = message
        return data

    def _load_choice(self) -> fallback_store.FallbackChoice:
        try:
            settings = self.get_settings()
        except Exception:  # noqa: BLE001 - config.py hỏng vẫn phải xem được danh sách
            return fallback_store.FallbackChoice()
        return fallback_store.load_choice(self.choice_file, settings)

    def update(self, client_ip: str, data) -> tuple[int, dict]:
        request = parse_update(data)
        if request is None:
            return 400, {"error": "Yêu cầu không hợp lệ."}
        denied = self._check_password(client_ip, request["password"])
        if denied:
            return denied
        if self.applier is None:
            return 403, {"error": "Máy này không cho sửa fallback qua trang."}
        try:
            with self.lock_factory():
                return self._update_locked(request)
        except control.LockTimeout:
            return 409, {"error": "Watchdog / setup đang chạy. Chờ khoảng 1 phút rồi bấm lại."}

    def _update_locked(self, request: dict) -> tuple[int, dict]:
        try:
            settings = self.get_settings()
        except Exception:  # noqa: BLE001 - config.py hỏng: báo lỗi, không sửa gì
            return 500, {"error": "Không đọc được config.py trên laptop phát proxy. Báo người phụ trách."}
        try:
            lines = read_proxy_lines(self.get_state())
        except (OSError, ValueError):
            lines = []
        running = bool(lines)
        valid_ports = {port for _, port, _ in lines} if running else set(settings.all_ports())
        current = fallback_store.load_choice(self.choice_file, settings)
        new, errors = fallback_store.change_choice(
            current, valid_ports, request.get("enable"), request.get("disable"), request.get("blacklist"),
        )
        if errors:
            return 400, {"error": " ".join(errors)}
        if new == current:
            return 200, self.page_data("Không có gì thay đổi.")

        old_bytes = self.choice_file.read_bytes() if self.choice_file.is_file() else None
        fallback_store.save_choice(self.choice_file, new)
        summary = describe_change(current, new)
        if not running:
            self.notify("info", f"Trang danh sách: đã lưu {summary}. Proxy đang tắt, setup lần sau sẽ dùng.")
            return 200, self.page_data(f"Đã lưu {summary}. Proxy đang tắt nên chưa áp dụng; lần setup sau sẽ dùng.")
        try:
            pid = self.applier(settings, new)
        except Exception as exc:  # noqa: BLE001 - mọi lỗi áp dụng đều phải trả lại file cũ
            if old_bytes is None:
                self.choice_file.unlink(missing_ok=True)
            else:
                self.choice_file.write_bytes(old_bytes)
            self.notify("error", f"Trang danh sách: áp dụng {summary} thất bại: {exc}")
            return 500, {"error": f"Chưa áp dụng được, vẫn giữ cấu hình cũ. Chi tiết: {exc}"}
        self.notify("repair", f"Trang danh sách: đã áp dụng {summary}, chạy lại 3proxy (PID {pid}), IPv6 giữ nguyên.")
        return 200, self.page_data(f"Đã áp dụng {summary}. 3proxy đã chạy lại, IPv6 giữ nguyên.")

    def speed_test(self, client_ip: str, data) -> tuple[int, dict]:
        """Đo tốc độ đường mạng qua 1 proxy đang chạy (mất khoảng 20-40 giây). Chỉ nhận {"password": "..."}."""
        if not isinstance(data, dict) or set(data) != {"password"} or not isinstance(data["password"], str):
            return 400, {"error": "Yêu cầu không hợp lệ."}
        denied = self._check_password(client_ip, data["password"])
        if denied:
            return denied
        if self.health is None:
            return 403, {"error": "Máy này không đo tốc độ qua trang."}
        try:
            lines = read_proxy_lines(self.get_state())
        except (OSError, ValueError):
            lines = []
        if not lines:
            return 409, {"error": "Proxy đang tắt, chưa đo được."}
        host, user, password = split_line(lines[0][2])
        endpoints = [(kind, port) for kind, port, _ in lines]
        done, message = self.health.run_speed(endpoints, host, user, password)
        if not done:
            return 409, {"error": message}
        self.notify("info", f"Trang danh sách: đo tốc độ đường mạng. {message}")
        return 200, {"health": self.health.page_data(can_run=True), "message": message}

    def collect_items(self, choice: fallback_store.FallbackChoice | None = None) -> list[dict]:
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
        return build_items(lines, connected, last_used, history_ok, self.now(), choice)
