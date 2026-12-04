"""
File: proxy_tool/proxy_usage.py
Ngày cập nhật: 2026-12-04
Chức năng: Xác định cổng proxy nào đang dùng / đã từng dùng (cho trang danh sách proxy).
  - Bỏ lượt KIỂM TRA của dự án (watchdog, check_proxy, đo tốc độ): kết nối từ chính máy phát proxy VÀ cổng nguồn thuộc dải
    self_ports (40000-40999). Kết nối khác từ chính máy (giả lập điện thoại chạy chung máy, mạng NAT) vẫn tính là dùng.
  - Đang dùng: có kết nối TCP đang mở vào cổng (trừ lượt kiểm tra).
  - Dùng lần cuối: đọc log 3proxy. Log ghi giờ UTC, dạng:
      YYMMDDHHMMSS.mmm <cổng> <mã lỗi> <user> <máy gọi>:<cổng nguồn> <đích> ...
    Mã lỗi 1-9 = bị từ chối (sai user / pass, ngoài dải LAN) -> không tính là đã dùng.
    Log cũ (trước bản 2026-12-04) không phân biệt được lượt kiểm tra -> với chính máy phát proxy, chỉ tính các dòng SAU dòng
    kiểm tra đầu tiên có cổng nguồn trong dải (mốc chuyển); trước mốc đó bỏ hết như cũ.
  IP / cổng máy gọi chỉ giữ trong bộ nhớ để lọc, không đưa lên trang; không đọc đích truy cập.
Các hàm / class chính:
  - parse_log_line(line): (giờ UTC, cổng, IP máy gọi, cổng nguồn) hoặc None
  - UsageLogReader: đọc log 3proxy, lần sau chỉ đọc phần mới; last_used(self_ips)
  - find_connected_ports(connections, lan_ip): các cổng đang có kết nối (trừ lượt kiểm tra)
  - relative_text(seconds): "5 phút trước"
"""
from __future__ import annotations

import ipaddress
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

from .self_ports import is_self_port

LOG_PATTERN = "3proxy.log*"
MAX_SCAN_BYTES = 200_000_000  # mỗi lần đọc tối đa 200 MB log, ưu tiên file mới nhất
MAX_AUTH_ERROR_CODE = 9

_LOG_LINE = re.compile(rb"(\d{12})(?:\.\d+)?\s+(\d{1,5})\s+(\d+)\s+\S+\s+\[?([0-9A-Fa-f:.]+?)\]?:(\d{1,5})\s")


def relative_text(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} giây trước"
    if seconds < 3600:
        return f"{seconds // 60} phút trước"
    if seconds < 86400:
        return f"{seconds // 3600} giờ trước"
    return f"{seconds // 86400} ngày trước"


def parse_log_line(line: bytes) -> tuple[str, int, str, int] | None:
    match = _LOG_LINE.match(line)
    if match is None or 1 <= int(match.group(3)) <= MAX_AUTH_ERROR_CODE:
        return None
    return match.group(1).decode("ascii"), int(match.group(2)), match.group(4).decode("ascii"), int(match.group(5))


def _parse_utc(text: str) -> datetime | None:
    try:
        return datetime.strptime(text, "%y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class UsageLogReader:
    """Nhớ vị trí đã đọc của từng file log và lần dùng cuối theo (cổng, máy gọi, lượt kiểm tra?). An toàn đa luồng."""

    def __init__(self, log_dir: Path, max_bytes: int = MAX_SCAN_BYTES):
        self.log_dir = Path(log_dir)
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._offsets: dict[tuple[str, int], int] = {}
        self._latest: dict[tuple[int, str, bool], str] = {}
        self._checks_since: dict[str, str] = {}  # máy gọi -> giờ dòng kiểm tra (cổng nguồn trong dải) sớm nhất đã đọc

    def last_used(self, self_ips: set[str]) -> tuple[dict[int, datetime], bool]:
        """({cổng: lần dùng cuối}, đọc log có trọn vẹn không).
        self_ips = IP của chính máy phát proxy: bỏ lượt kiểm tra của dự án, và mọi dòng trước mốc chuyển (log cũ)."""
        with self._lock:
            complete = self._refresh()
            result: dict[int, datetime] = {}
            for (port, client_ip, is_check), text in self._latest.items():
                if client_ip in self_ips:
                    since = self._checks_since.get(client_ip)
                    if is_check or since is None or text <= since:
                        continue
                moment = _parse_utc(text)
                if moment is not None and (port not in result or moment > result[port]):
                    result[port] = moment
            return result, complete

    def _refresh(self) -> bool:
        complete = True
        found = []
        try:
            for path in self.log_dir.glob(LOG_PATTERN):
                try:
                    found.append((path.stat().st_mtime, path))
                except FileNotFoundError:
                    continue  # 3proxy vừa xóa file log cũ
        except OSError:
            return False

        budget = self.max_bytes
        seen = set()
        for _, path in sorted(found, reverse=True):
            try:
                with open(path, "rb") as handle:
                    info = os.fstat(handle.fileno())
                    key = (path.name, info.st_ino)
                    seen.add(key)
                    budget -= self._read_new_lines(handle, key, info.st_size, budget)
            except FileNotFoundError:
                continue
            except OSError:
                complete = False
                seen.update(key for key in self._offsets if key[0] == path.name)
        self._offsets = {key: offset for key, offset in self._offsets.items() if key in seen}
        return complete

    def _read_new_lines(self, handle, key: tuple[str, int], size: int, budget: int) -> int:
        """Đọc phần chưa đọc (tối đa budget byte cuối). Trả về số byte đã đọc."""
        offset = self._offsets.get(key, 0)
        if size < offset:
            offset = 0  # file bị ghi lại từ đầu
        start = max(offset, size - max(0, budget))
        position = start
        if start > offset:
            # Đọc từ giữa file: lùi 1 byte rồi bỏ phần còn lại của dòng đang dở
            handle.seek(start - 1)
            position = start - 1 + len(handle.readline())
        else:
            handle.seek(start)
        while position < size:
            line = handle.readline()
            if not line.endswith(b"\n"):
                break  # dòng đang ghi dở -> lần sau đọc lại
            position += len(line)
            self._remember(line)
        self._offsets[key] = position
        return max(0, position - start)

    def _remember(self, line: bytes) -> None:
        parsed = parse_log_line(line)
        if parsed is None:
            return
        text, port, client_ip, client_port = parsed
        is_check = is_self_port(client_port)
        key = (port, client_ip, is_check)
        if text > self._latest.get(key, ""):
            self._latest[key] = text
        if is_check and text < self._checks_since.get(client_ip, "999999999999"):
            self._checks_since[client_ip] = text


def find_connected_ports(connections: list[dict], lan_ip: str) -> set[int]:
    """Cổng có kết nối tới lan_ip, trừ lượt kiểm tra của dự án (từ chính máy, cổng nguồn trong dải self_ports).
    Thiếu remote_port (dữ liệu cũ) -> kết nối từ chính máy bị bỏ như trước."""
    ports = set()
    for connection in connections:
        try:
            local = ipaddress.ip_address(str(connection.get("local", "")))
            remote = ipaddress.ip_address(str(connection.get("remote", "")))
        except ValueError:
            continue
        if str(local) != lan_ip or remote.is_loopback:
            continue
        if str(remote) == lan_ip:
            remote_port = connection.get("remote_port")
            if remote_port is None or is_self_port(remote_port):
                continue
        ports.add(int(connection["port"]))
    return ports
