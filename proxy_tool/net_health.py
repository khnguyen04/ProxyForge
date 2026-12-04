"""
File: proxy_tool/net_health.py
Ngày cập nhật: 2026-12-04
Chức năng: Số liệu cho tab "Sức khỏe mạng" của trang /danh-sach. Mọi proxy dùng chung 1 đường mạng nên chỉ số là chung.
  - Độ trễ: lấy từ lượt kiểm tra 5 phút sẵn có của watchdog (CheckResult.elapsed_ms, chỉ TCP, chỉ lượt OK),
    KHÔNG gửi thêm gói nào. Mỗi lượt lưu gọn (số lượt, tổng, tổng bình phương, số lỗi), giữ KEEP_SECONDS.
    "1 giờ qua" so với "24 giờ trước đó"; biểu đồ 24 giờ theo giờ địa phương.
  - Tốc độ đường mạng: CHỈ đo khi người dùng bấm nút. Qua 1 proxy đang chạy, HTTPS tới SPEED_HOST:
    tải xuống DOWNLOAD_BYTES (tối đa DOWNLOAD_MAX_SECONDS), tải lên UPLOAD_BYTES (tối đa UPLOAD_MAX_SECONDS).
    Chỉ 1 lần đo cùng lúc, cách nhau tối thiểu SPEED_COOLDOWN giây, giữ SPEED_KEEP lần gần nhất.
  - File state\\network_health.json (paths.HEALTH_FILE): setup / cleanup không xóa. Hỏng / thiếu -> bắt đầu lại từ trống.
Các hàm / class chính:
  - summarize_round(results): tóm tắt 1 lượt kiểm tra (None = không có kết quả TCP)
  - combine(rounds): gộp nhiều lượt -> {avg_ms, spread_ms (độ lệch chuẩn), checks, failed}
  - build_latency(rounds, now) / build_hours(rounds, now) / build_speed(tests, now, can_run, running): dữ liệu cho trang
  - open_tunnel(...), measure_download(...), measure_upload(...), run_speed_test(...): đo tốc độ qua proxy
  - NetworkHealth: record_checks(results), page_data(can_run), run_speed(endpoints, proxy_host, user, password)
"""
from __future__ import annotations

import json
import math
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

from . import checker, self_ports
from .proxy_usage import relative_text

FILE_VERSION = 1
TCP_KINDS = ("http", "socks5")
RECENT_SECONDS = 3600            # "1 giờ qua"
BEFORE_SECONDS = 24 * 3600       # "24 giờ trước đó" (ngay trước 1 giờ qua)
KEEP_SECONDS = RECENT_SECONDS + BEFORE_SECONDS + 3600
CHART_HOURS = 24

SPEED_HOST = "speed.cloudflare.com"   # có IPv6, có sẵn đường dẫn tải xuống / tải lên để đo
SPEED_PORT = 443
DOWNLOAD_BYTES = 20_000_000
UPLOAD_BYTES = 5_000_000
DOWNLOAD_MAX_SECONDS = 25.0
UPLOAD_MAX_SECONDS = 15.0
SPEED_TIMEOUT = 15.0
SPEED_COOLDOWN = 60
SPEED_KEEP = 10
SPEED_MAX_PORTS = 3                   # proxy đầu tiên không kết nối được thì thử proxy kế tiếp
COST_MB = (DOWNLOAD_BYTES + UPLOAD_BYTES) // 1_000_000
CHUNK = 65536


class SpeedTestError(Exception):
    """Đo tốc độ lỗi (thông báo tiếng Việt)."""


# ---------- độ trễ ----------
def summarize_round(results) -> dict | None:
    samples = [r.elapsed_ms for r in results
               if r.kind in TCP_KINDS and r.ok and getattr(r, "elapsed_ms", None) is not None]
    failed = sum(1 for r in results if r.kind in TCP_KINDS and not r.ok)
    if not samples and not failed:
        return None
    return {"n": len(samples), "sum": round(sum(samples), 1),
            "sumsq": round(sum(x * x for x in samples), 1), "failed": failed}


def combine(rounds: list[dict]) -> dict | None:
    """None = không có lượt nào. avg_ms = None khi mọi lượt kiểm tra đều lỗi."""
    if not rounds:
        return None
    n = sum(r.get("n", 0) for r in rounds)
    failed = sum(r.get("failed", 0) for r in rounds)
    result = {"avg_ms": None, "spread_ms": None, "checks": n + failed, "failed": failed}
    if n:
        avg = sum(r.get("sum", 0) for r in rounds) / n
        variance = max(0.0, sum(r.get("sumsq", 0) for r in rounds) / n - avg * avg)
        result.update(avg_ms=round(avg), spread_ms=round(math.sqrt(variance)))
    return result


def _hour_start(ts: float) -> datetime:
    return datetime.fromtimestamp(ts).replace(minute=0, second=0, microsecond=0)


def build_latency(rounds: list[dict], now: float) -> dict:
    recent_rounds = [r for r in rounds if 0 <= now - r["t"] <= RECENT_SECONDS]
    before_rounds = [r for r in rounds if RECENT_SECONDS < now - r["t"] <= RECENT_SECONDS + BEFORE_SECONDS]
    recent = combine(recent_rounds)
    if recent:
        recent["label"] = "1 giờ qua"
    before = combine(before_rounds)
    if before:
        hours = len({_hour_start(r["t"]) for r in before_rounds})
        before["label"] = "24 giờ trước đó" if hours >= 24 else f"Trước đó ({hours} giờ có số liệu)"
    return {"recent": recent, "before": before, "hours": build_hours(rounds, now)}


def build_hours(rounds: list[dict], now: float) -> list[dict]:
    """CHART_HOURS cột theo giờ địa phương, cũ -> mới, cột cuối = giờ hiện tại."""
    current = _hour_start(now)
    starts = [current - timedelta(hours=k) for k in range(CHART_HOURS - 1, -1, -1)]
    groups: dict[datetime, list[dict]] = {start: [] for start in starts}
    for r in rounds:
        key = _hour_start(r["t"])
        if key in groups:
            groups[key].append(r)
    hours = []
    for start in starts:
        summary = combine(groups[start]) or {"avg_ms": None, "spread_ms": None, "checks": 0, "failed": 0}
        hours.append({"label": f"{start:%H}:00", **summary})
    return hours


# ---------- tốc độ ----------
def build_speed(tests: list[dict], now: float, can_run: bool, running: bool) -> dict:
    items = []
    for test in tests:
        when = datetime.fromtimestamp(test["t"])
        items.append({
            "at": f"{when:%d/%m %H:%M}", "at_text": relative_text(now - test["t"]),
            "down_mbps": test.get("down_mbps") or 0, "up_mbps": test.get("up_mbps") or 0,
            "port": test.get("port"), "error": test.get("error") or "",
        })
    return {"can_run": can_run, "running": running, "cost_mb": COST_MB, "tests": items}


def _mbps(byte_count: int, seconds: float) -> float:
    return round(byte_count * 8 / max(seconds, 0.001) / 1_000_000, 1)


def _read_head(sock) -> tuple[int, bytes]:
    """Đọc tới hết phần đầu HTTP. Trả (mã trạng thái, phần thân đã lỡ đọc kèm)."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise SpeedTestError("Máy chủ đo đóng kết nối trước khi trả lời.")
        data += chunk
        if b"\r\n\r\n" not in data and len(data) > 65536:
            raise SpeedTestError("Phản hồi của máy chủ đo không hợp lệ.")
    head, _, rest = data.partition(b"\r\n\r\n")
    parts = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        raise SpeedTestError("Phản hồi của máy chủ đo không hợp lệ.")
    return int(parts[1]), rest


def open_tunnel(kind: str, proxy_host: str, proxy_port: int, user: str, password: str,
                host: str = SPEED_HOST, port: int = SPEED_PORT, timeout: float = SPEED_TIMEOUT):
    """Mở kết nối HTTPS tới host:port đi qua proxy (SOCKS5 CONNECT hoặc HTTP CONNECT)."""
    sock = self_ports.connect(proxy_host, proxy_port, timeout=timeout)  # cổng nguồn kiểm tra -> không tính là đang dùng
    try:
        sock.settimeout(timeout)
        if kind == "socks5":
            checker.socks5_handshake(sock, host, port, user, password)
        else:
            lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
            if user:
                lines.append(f"Proxy-Authorization: Basic {checker._basic_token(user, password)}")  # noqa: SLF001
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
            status, _ = _read_head(sock)
            if status != 200:
                raise SpeedTestError(f"Proxy không mở được kết nối tới máy chủ đo (mã {status}).")
        return ssl.create_default_context().wrap_socket(sock, server_hostname=host)
    except BaseException:
        sock.close()
        raise


def measure_download(sock, size: int = DOWNLOAD_BYTES, max_seconds: float = DOWNLOAD_MAX_SECONDS,
                     host: str = SPEED_HOST, clock=time.monotonic) -> float:
    request = (f"GET /__down?bytes={size} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {checker.USER_AGENT}\r\n"
               "Connection: close\r\n\r\n")
    sock.sendall(request.encode("ascii"))
    status, body = _read_head(sock)
    if status != 200:
        raise SpeedTestError(f"Máy chủ đo trả mã {status} khi tải xuống.")
    started = clock()
    received = len(body)
    while received < size and clock() - started < max_seconds:
        chunk = sock.recv(CHUNK)
        if not chunk:
            break
        received += len(chunk)
    elapsed = clock() - started
    if received < size // 20:
        raise SpeedTestError("Tải xuống được quá ít dữ liệu để tính tốc độ.")
    return _mbps(received, elapsed)


def measure_upload(sock, size: int = UPLOAD_BYTES, max_seconds: float = UPLOAD_MAX_SECONDS,
                   host: str = SPEED_HOST, clock=time.monotonic) -> float:
    request = (f"POST /__up HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {checker.USER_AGENT}\r\n"
               f"Content-Type: application/octet-stream\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
    sock.sendall(request.encode("ascii"))
    block = bytes(CHUNK)
    started = clock()
    sent = 0
    while sent < size and clock() - started < max_seconds:
        piece = block[:min(CHUNK, size - sent)]
        sock.sendall(piece)
        sent += len(piece)
    if sent >= size:
        status, _ = _read_head(sock)  # máy chủ trả lời sau khi nhận đủ -> tính cả thời gian dữ liệu thật sự tới nơi
        if status != 200:
            raise SpeedTestError(f"Máy chủ đo trả mã {status} khi tải lên.")
    elapsed = clock() - started
    if sent < size // 20:
        raise SpeedTestError("Tải lên được quá ít dữ liệu để tính tốc độ.")
    return _mbps(sent, elapsed)


def _error_text(exc: BaseException) -> str:
    if isinstance(exc, (SpeedTestError, checker.ProxyCheckError)):
        return str(exc)
    if isinstance(exc, socket.timeout):
        return "Hết thời gian chờ."
    if isinstance(exc, ssl.SSLError):
        return f"Lỗi HTTPS: {exc.reason or exc}"
    if isinstance(exc, OSError):
        return f"Lỗi kết nối: {exc.strerror or exc}"
    return str(exc)


def run_speed_test(endpoints: list[tuple[str, int]], proxy_host: str, user: str, password: str,
                   opener=open_tunnel, download=measure_download, upload=measure_upload) -> dict:
    """endpoints: [(loại "http" / "socks5", cổng)]. Proxy nào không mở được kết nối thì thử proxy kế tiếp (tối đa
    SPEED_MAX_PORTS). Trả {"port", "down_mbps", "up_mbps"}; lỗi -> SpeedTestError."""
    if not endpoints:
        raise SpeedTestError("Không có proxy nào đang chạy để đo.")
    last_error = ""
    for kind, port in endpoints[:SPEED_MAX_PORTS]:
        try:
            with opener(kind, proxy_host, port, user, password) as sock:
                down = download(sock)
        except (OSError, SpeedTestError, checker.ProxyCheckError) as exc:
            last_error = f"proxy {port}: {_error_text(exc)}"
            continue
        try:
            with opener(kind, proxy_host, port, user, password) as sock:
                up = upload(sock)
        except (OSError, SpeedTestError, checker.ProxyCheckError) as exc:
            raise SpeedTestError(f"Tải xuống {down} Mbps nhưng tải lên lỗi (proxy {port}): {_error_text(exc)}") from None
        return {"port": port, "down_mbps": down, "up_mbps": up}
    raise SpeedTestError(f"Không đo được. Lỗi gần nhất: {last_error}")


# ---------- lưu trữ ----------
class NetworkHealth:
    """Dùng chung giữa vòng kiểm tra của watchdog và trang web (an toàn đa luồng, lưu file sau mỗi thay đổi)."""

    def __init__(self, path: Path | None, clock=time.time, speed_runner=run_speed_test):
        self.path = Path(path) if path else None
        self.clock = clock
        self.speed_runner = speed_runner
        self._lock = threading.Lock()
        self._speed_lock = threading.Lock()
        self.rounds: list[dict] = []
        self.tests: list[dict] = []
        self._load()

    def _load(self) -> None:
        if not (self.path and self.path.is_file()):
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            rounds = [r for r in data.get("rounds") or [] if isinstance(r, dict) and isinstance(r.get("t"), (int, float))]
            tests = [t for t in data.get("speed_tests") or [] if isinstance(t, dict) and isinstance(t.get("t"), (int, float))]
        except (OSError, ValueError, AttributeError):
            return  # file hỏng -> bắt đầu lại từ trống, lần ghi sau sẽ thay file
        self.rounds, self.tests = rounds, tests[:SPEED_KEEP]

    def _save_locked(self) -> None:
        if not self.path:
            return
        data = {
            "_meta": {
                "file": "network_health.json", "version": FILE_VERSION,
                "updated_at": datetime.now().isoformat(timespec="seconds"),
                "description": "Độ trễ từng lượt kiểm tra (watchdog) + các lần đo tốc độ (trang /danh-sach). Xóa được.",
            },
            "rounds": self.rounds, "speed_tests": self.tests,
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temp = self.path.with_suffix(self.path.suffix + ".tmp")
            temp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            temp.replace(self.path)
        except OSError:
            pass  # không lưu được file không được làm dừng watchdog / trang

    def record_checks(self, results) -> None:
        summary = summarize_round(results or [])
        if summary is None:
            return
        now = self.clock()
        with self._lock:
            self.rounds.append({"t": round(now, 1), **summary})
            self.rounds = [r for r in self.rounds if now - r["t"] <= KEEP_SECONDS]
            self._save_locked()

    @property
    def running(self) -> bool:
        return self._speed_lock.locked()

    def page_data(self, can_run: bool) -> dict:
        now = self.clock()
        with self._lock:
            rounds, tests = list(self.rounds), list(self.tests)
        return {"latency": build_latency(rounds, now), "speed": build_speed(tests, now, can_run, self.running)}

    def run_speed(self, endpoints: list[tuple[str, int]], proxy_host: str, user: str, password: str) -> tuple[bool, str]:
        """(đã đo xong?, thông báo). Đang có lần đo khác / vừa đo xong -> (False, lý do), không đo."""
        if not self._speed_lock.acquire(blocking=False):
            return False, "Đang có lần đo khác. Chờ khoảng 1 phút rồi mở lại tab này."
        try:
            with self._lock:
                last = self.tests[0]["t"] if self.tests else None
            wait = SPEED_COOLDOWN - (self.clock() - last) if last is not None else 0
            if wait > 0:
                return False, f"Vừa đo xong. Chờ {math.ceil(wait)} giây rồi đo lại."
            record = {"t": round(self.clock(), 1), "port": endpoints[0][1] if endpoints else None,
                      "down_mbps": 0, "up_mbps": 0, "error": ""}
            try:
                record.update(self.speed_runner(endpoints, proxy_host, user, password))
                message = f"Tải xuống {record['down_mbps']} Mbps, tải lên {record['up_mbps']} Mbps (proxy {record['port']})."
            except SpeedTestError as exc:
                record["error"] = str(exc)
                message = f"Đo lỗi: {exc}"
            with self._lock:
                self.tests = [record, *self.tests][:SPEED_KEEP]
                self._save_locked()
            return True, message
        finally:
            self._speed_lock.release()
