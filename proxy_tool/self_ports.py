"""
File: proxy_tool/self_ports.py
Ngày cập nhật: 2026-12-04
Chức năng: Dải cổng nguồn riêng cho các kết nối KIỂM TRA của dự án (watchdog, check_proxy, đo tốc độ) vào proxy.
  Lý do: khi giả lập điện thoại chạy chung máy với proxy (mạng NAT), kết nối của giả lập cũng đến từ chính IP LAN của máy
  -> không thể lọc theo IP. Mọi kết nối kiểm tra mở từ cổng nguồn trong [SELF_PORT_FIRST, SELF_PORT_LAST] (ngoài dải cổng
  tạm thời mặc định của Windows 49152-65535, nên chương trình khác không tự lấy trùng) -> trang danh sách proxy bỏ đúng
  các kết nối / dòng log đó, còn kết nối của giả lập vẫn tính là "đang dùng".
  Cổng trong dải đang bận / bị Windows giữ -> thử cổng khác; thử hết lượt -> mở bằng cổng tạm thời như cũ (vẫn kiểm tra được,
  chỉ là lượt đó bị tính nhầm là đã dùng).
Các hàm chính:
  - is_self_port(port): cổng nguồn có thuộc dải kiểm tra không
  - connect(host, port, timeout): mở kết nối TCP từ 1 cổng nguồn trong dải (thay cho socket.create_connection)
"""
from __future__ import annotations

import errno
import random
import socket

SELF_PORT_FIRST = 40000
SELF_PORT_LAST = 40999
ATTEMPTS = 40
_ADDR_IN_USE = {errno.EADDRINUSE, 10048}  # 10048 = WSAEADDRINUSE (Windows)


def is_self_port(port) -> bool:
    try:
        return SELF_PORT_FIRST <= int(port) <= SELF_PORT_LAST
    except (TypeError, ValueError):
        return False


def connect(host: str, port: int, timeout: float | None = None, rng: random.Random | None = None,
            attempts: int = ATTEMPTS) -> socket.socket:
    """Kết nối TCP tới host:port từ 1 cổng nguồn ngẫu nhiên trong dải kiểm tra.
    Lỗi kết nối thật (proxy tắt, hết thời gian chờ...) được ném ra như socket.create_connection."""
    rng = rng or random.SystemRandom()
    family, kind, proto, _, address = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0]
    wildcard = "::" if family == socket.AF_INET6 else "0.0.0.0"
    for _ in range(max(0, attempts)):
        source_port = rng.randint(SELF_PORT_FIRST, SELF_PORT_LAST)
        sock = socket.socket(family, kind, proto)
        try:
            sock.bind((wildcard, source_port))
        except OSError:
            sock.close()  # cổng đang bận / bị Windows giữ riêng -> thử cổng khác
            continue
        sock.settimeout(timeout)
        try:
            sock.connect(address)
            return sock
        except OSError as exc:
            sock.close()
            if exc.errno in _ADDR_IN_USE or getattr(exc, "winerror", None) in _ADDR_IN_USE:
                continue  # trùng với kết nối cũ đang TIME_WAIT -> thử cổng khác
            raise
    return socket.create_connection((host, port), timeout=timeout)
