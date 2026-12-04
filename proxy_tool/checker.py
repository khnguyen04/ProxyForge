"""
File: proxy_tool/checker.py
Ngày cập nhật: 2026-12-04
Chức năng: Kiểm tra từng proxy HTTP / SOCKS5 có ra Internet bằng đúng IPv6 đã gán hay không.
  TCP: gửi request HTTP (không TLS, tránh lỗi chứng chỉ) tới dịch vụ trả về IP người gọi (api64.ipify.org).
  UDP (SOCKS5): UDP ASSOCIATE rồi gửi STUN Binding Request tới máy chủ STUN IPv6 -> nhận lại IP đi ra.
  Kết nối vào proxy mở từ dải cổng nguồn kiểm tra (self_ports) để trang danh sách không tính là "đang dùng".
  Chỉ dùng thư viện chuẩn: tự cài đặt SOCKS5 (RFC 1928), user/pass (RFC 1929), STUN (RFC 5389).
Các hàm / class chính:
  - build_jobs(state): danh sách (loại, cổng, IPv6 mong đợi) cần kiểm tra theo file trạng thái
  - check_all(state, user, password, retries): kiểm tra song song mọi cổng, cổng lỗi được thử lại
  - has_direct_ipv6(targets): máy tự ra Internet IPv6 được không (không qua proxy) - phân biệt mạng chết / proxy chết
  - CheckResult: kết quả kiểm tra 1 cổng (elapsed_ms = thời gian phản hồi của lượt kiểm tra, cho trang Sức khỏe mạng)
  - parse_http_response(raw): tách mã trạng thái + nội dung
  - socks5_handshake(sock, host, port, user, password): SOCKS5 CONNECT
  - socks5_udp_associate(sock, user, password): SOCKS5 UDP ASSOCIATE
  - build_socks5_udp_datagram / parse_socks5_udp_datagram: đóng / mở gói UDP qua relay
  - build_stun_request / parse_stun_response: STUN Binding
  - fetch_ip_via_http_proxy, fetch_ip_via_socks5, fetch_ip_via_socks5_udp: lấy IP đi ra qua proxy
  - check_proxy(kind, proxy_host, port, expected_ip, user, password, ...): kiểm tra và so sánh IP
"""
from __future__ import annotations

import base64
import ipaddress
import os
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import self_ports
from .proxy_config import ProxyEntry

TARGET_HOST = "api64.ipify.org"
TARGET_PORT = 80
USER_AGENT = "test-proxy-check/1.0"
MAX_RESPONSE = 65536
# Máy chủ STUN công khai có IPv6 - dùng để kiểm tra UDP: trả về IP:cổng mà nó nhìn thấy
STUN_SERVERS = (("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478))
STUN_MAGIC_COOKIE = 0x2112A442
# Đích để kiểm tra máy tự ra Internet IPv6 (chỉ cần kết nối TCP được tới 1 trong các đích)
DIRECT_TARGETS = ((TARGET_HOST, TARGET_PORT), ("www.google.com", 80), ("one.one.one.one", 80))
MAX_WORKERS = 10


class ProxyCheckError(Exception):
    """Lỗi khi kiểm tra proxy (thông báo tiếng Việt)."""


@dataclass
class CheckResult:
    kind: str
    port: int
    expected_ip: str
    actual_ip: str = ""
    error: str = ""
    elapsed_ms: float | None = None  # thời gian từ lúc mở kết nối tới proxy đến khi nhận đủ phản hồi

    @property
    def ok(self) -> bool:
        return not self.error and same_ip(self.expected_ip, self.actual_ip)


def same_ip(left: str, right: str) -> bool:
    try:
        return ipaddress.ip_address(left.strip()) == ipaddress.ip_address(right.strip())
    except ValueError:
        return False


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ProxyCheckError("Proxy đóng kết nối giữa chừng.")
        data += chunk
    return data


def _recv_all(sock: socket.socket, limit: int = MAX_RESPONSE) -> bytes:
    data = b""
    while len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def build_request(host: str, port: int, absolute: bool, proxy_auth: str = "") -> bytes:
    """Request HTTP/1.0 (không chunked). absolute=True khi gửi qua proxy HTTP."""
    host_header = host if port == 80 else f"{host}:{port}"
    target = f"http://{host_header}/" if absolute else "/"
    lines = [f"GET {target} HTTP/1.0", f"Host: {host_header}", f"User-Agent: {USER_AGENT}"]
    if proxy_auth:
        lines.append(f"Proxy-Authorization: Basic {proxy_auth}")
    lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def parse_http_response(raw: bytes) -> tuple[int, str]:
    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        raise ProxyCheckError("Phản hồi HTTP không hợp lệ.")
    return int(parts[1]), body.decode("utf-8", errors="replace").strip()


def _status_error(status: int) -> ProxyCheckError:
    if status == 407:
        return ProxyCheckError("Proxy yêu cầu xác thực (407) - kiểm tra PROXY_USER / PROXY_PASS.")
    if status == 403:
        return ProxyCheckError("Proxy từ chối (403) - máy này có nằm trong LAN_SUBNET không?")
    return ProxyCheckError(f"Mã trạng thái HTTP {status}.")


def _basic_token(user: str, password: str) -> str:
    return base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")


def fetch_ip_via_http_proxy(
    proxy_host: str, proxy_port: int, user: str = "", password: str = "",
    target_host: str = TARGET_HOST, target_port: int = TARGET_PORT, timeout: float = 15.0,
) -> str:
    auth = _basic_token(user, password) if user else ""
    with self_ports.connect(proxy_host, proxy_port, timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(build_request(target_host, target_port, absolute=True, proxy_auth=auth))
        status, body = parse_http_response(_recv_all(sock))
    if status != 200:
        raise _status_error(status)
    return body


def _socks5_auth(sock: socket.socket, user: str = "", password: str = "") -> None:
    """Chào hỏi SOCKS5 + xác thực user/pass (RFC 1929) nếu proxy yêu cầu."""
    methods = b"\x00\x02" if user else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    version, method = _recv_exact(sock, 2)
    if version != 5:
        raise ProxyCheckError("Không phải máy chủ SOCKS5.")
    if method == 0xFF:
        raise ProxyCheckError("SOCKS5 từ chối phương thức xác thực (cần / sai user pass, hoặc máy không trong LAN_SUBNET).")
    if method == 0x02:
        if not user:
            raise ProxyCheckError("SOCKS5 yêu cầu user/pass nhưng .env chưa có.")
        user_bytes, pass_bytes = user.encode("utf-8"), password.encode("utf-8")
        sock.sendall(b"\x01" + bytes([len(user_bytes)]) + user_bytes + bytes([len(pass_bytes)]) + pass_bytes)
        if _recv_exact(sock, 2)[1] != 0:
            raise ProxyCheckError("SOCKS5 báo sai user/pass.")
    elif method != 0x00:
        raise ProxyCheckError(f"SOCKS5 chọn phương thức không hỗ trợ ({method}).")


def _read_socks5_reply(sock: socket.socket, action: str) -> tuple[str, int]:
    """Đọc phản hồi lệnh SOCKS5, trả về (BND.ADDR, BND.PORT)."""
    _, reply, _, address_type = _recv_exact(sock, 4)
    if reply != 0:
        raise ProxyCheckError(f"SOCKS5 từ chối {action} (mã {reply}).")
    if address_type == 0x01:
        address = str(ipaddress.IPv4Address(_recv_exact(sock, 4)))
    elif address_type == 0x04:
        address = str(ipaddress.IPv6Address(_recv_exact(sock, 16)))
    elif address_type == 0x03:
        address = _recv_exact(sock, _recv_exact(sock, 1)[0]).decode("idna")
    else:
        raise ProxyCheckError("SOCKS5 trả về kiểu địa chỉ không hợp lệ.")
    return address, int.from_bytes(_recv_exact(sock, 2), "big")


def socks5_handshake(sock: socket.socket, host: str, port: int, user: str = "", password: str = "") -> None:
    """SOCKS5 CONNECT tới host:port (gửi tên miền, để proxy tự phân giải)."""
    _socks5_auth(sock, user, password)
    host_bytes = host.encode("idna")
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + port.to_bytes(2, "big"))
    _read_socks5_reply(sock, "kết nối tới đích")


def socks5_udp_associate(sock: socket.socket, user: str = "", password: str = "") -> tuple[str, int]:
    """SOCKS5 UDP ASSOCIATE (RFC 1928 mục 7). Trả về địa chỉ relay UDP mà proxy mở cho phiên này."""
    _socks5_auth(sock, user, password)
    sock.sendall(b"\x05\x03\x00\x01" + b"\x00" * 4 + b"\x00\x00")
    return _read_socks5_reply(sock, "UDP ASSOCIATE")


def build_socks5_udp_datagram(dest_ip: str, dest_port: int, payload: bytes) -> bytes:
    """Gói UDP gửi qua relay: RSV(2) FRAG(1) ATYP + DST.ADDR + DST.PORT + dữ liệu."""
    address = ipaddress.ip_address(dest_ip)
    atyp = b"\x04" if address.version == 6 else b"\x01"
    return b"\x00\x00\x00" + atyp + address.packed + dest_port.to_bytes(2, "big") + payload


def parse_socks5_udp_datagram(data: bytes) -> bytes:
    """Bỏ phần đầu SOCKS5 của gói UDP nhận về, trả về dữ liệu."""
    if len(data) < 4 or data[2] != 0:
        raise ProxyCheckError("Gói UDP từ relay không hợp lệ.")
    header = {0x01: 4 + 4 + 2, 0x04: 4 + 16 + 2}.get(data[3])
    if header is None:
        if data[3] != 0x03 or len(data) < 5:
            raise ProxyCheckError("Gói UDP từ relay không hợp lệ.")
        header = 5 + data[4] + 2
    return data[header:]


def build_stun_request(transaction_id: bytes) -> bytes:
    """STUN Binding Request (RFC 5389): hỏi máy chủ "IP:cổng của tôi là gì"."""
    return struct.pack("!HHI", 0x0001, 0, STUN_MAGIC_COOKIE) + transaction_id


def parse_stun_response(data: bytes, transaction_id: bytes) -> str:
    """Lấy IP từ XOR-MAPPED-ADDRESS (hoặc MAPPED-ADDRESS) trong STUN Binding Response."""
    if len(data) < 20:
        raise ProxyCheckError("Phản hồi STUN quá ngắn.")
    message_type, length, cookie = struct.unpack("!HHI", data[:8])
    if message_type != 0x0101 or cookie != STUN_MAGIC_COOKIE or data[8:20] != transaction_id:
        raise ProxyCheckError("Phản hồi STUN không hợp lệ.")
    cookie_bytes = struct.pack("!I", STUN_MAGIC_COOKIE)
    position, end = 20, min(20 + length, len(data))
    while position + 4 <= end:
        attr_type, attr_length = struct.unpack("!HH", data[position:position + 4])
        value = data[position + 4:position + 4 + attr_length]
        if attr_type in (0x0020, 0x0001) and len(value) >= 8:
            family, raw = value[1], value[4:]
            if attr_type == 0x0020:  # XOR-MAPPED-ADDRESS: XOR với magic cookie (+ transaction id cho IPv6)
                raw = bytes(b ^ k for b, k in zip(raw, cookie_bytes + transaction_id))
            if family == 0x01:
                return str(ipaddress.IPv4Address(raw[:4]))
            if family == 0x02 and len(raw) >= 16:
                return str(ipaddress.IPv6Address(raw[:16]))
        position += 4 + attr_length + (-attr_length % 4)
    raise ProxyCheckError("Phản hồi STUN không có địa chỉ.")


def resolve_ipv6(host: str, port: int) -> str:
    try:
        return socket.getaddrinfo(host, port, socket.AF_INET6, socket.SOCK_DGRAM)[0][4][0]
    except (socket.gaierror, IndexError):
        raise ProxyCheckError(f"Không phân giải được IPv6 của {host}.") from None


def fetch_ip_via_socks5_udp(
    proxy_host: str, proxy_port: int, user: str = "", password: str = "",
    stun_servers: tuple[tuple[str, int], ...] = STUN_SERVERS, timeout: float = 5.0, attempts: int = 3,
) -> str:
    """Gửi STUN qua SOCKS5 UDP, trả về IP đi ra mà máy chủ STUN nhìn thấy."""
    with self_ports.connect(proxy_host, proxy_port, timeout=timeout) as control:
        control.settimeout(timeout)
        relay_host, relay_port = socks5_udp_associate(control, user, password)
        if relay_host in ("0.0.0.0", "::"):
            relay_host = proxy_host  # proxy trả "mọi địa chỉ" -> gửi về chính IP proxy
        family = socket.AF_INET6 if ipaddress.ip_address(relay_host).version == 6 else socket.AF_INET
        last_error = "Không nhận được phản hồi UDP qua proxy (hết thời gian chờ)."
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.settimeout(timeout)
            for stun_host, stun_port in stun_servers:
                try:
                    stun_ip = resolve_ipv6(stun_host, stun_port)
                except ProxyCheckError as exc:
                    last_error = str(exc)
                    continue
                transaction_id = os.urandom(12)
                datagram = build_socks5_udp_datagram(stun_ip, stun_port, build_stun_request(transaction_id))
                for _ in range(attempts):
                    udp.sendto(datagram, (relay_host, relay_port))
                    try:
                        data, _ = udp.recvfrom(2048)
                    except socket.timeout:
                        continue
                    return parse_stun_response(parse_socks5_udp_datagram(data), transaction_id)
        raise ProxyCheckError(last_error)


def fetch_ip_via_socks5(
    proxy_host: str, proxy_port: int, user: str = "", password: str = "",
    target_host: str = TARGET_HOST, target_port: int = TARGET_PORT, timeout: float = 15.0,
) -> str:
    with self_ports.connect(proxy_host, proxy_port, timeout=timeout) as sock:
        sock.settimeout(timeout)
        socks5_handshake(sock, target_host, target_port, user, password)
        sock.sendall(build_request(target_host, target_port, absolute=False))
        status, body = parse_http_response(_recv_all(sock))
    if status != 200:
        raise _status_error(status)
    return body


def check_proxy(
    kind: str, proxy_host: str, port: int, expected_ip: str, user: str = "", password: str = "",
    target_host: str = TARGET_HOST, target_port: int = TARGET_PORT, timeout: float = 15.0,
    udp_options: dict | None = None, clock=time.monotonic,
) -> CheckResult:
    """kind: "http" | "socks5" (TCP) | "socks5-udp" (UDP qua STUN)."""
    result = CheckResult(kind=kind, port=port, expected_ip=expected_ip)
    started = clock()
    try:
        if kind == "socks5-udp":
            result.actual_ip = fetch_ip_via_socks5_udp(proxy_host, port, user, password, **(udp_options or {}))
        else:
            fetch = fetch_ip_via_http_proxy if kind == "http" else fetch_ip_via_socks5
            result.actual_ip = fetch(proxy_host, port, user, password, target_host, target_port, timeout)
        if not same_ip(expected_ip, result.actual_ip):
            result.error = "IP đi ra KHÔNG khớp IPv6 đã gán."
    except ProxyCheckError as exc:
        result.error = str(exc)
    except socket.timeout:
        result.error = "Hết thời gian chờ."
    except OSError as exc:
        result.error = f"Lỗi kết nối: {exc.strerror or exc}"
    result.elapsed_ms = round((clock() - started) * 1000, 1)
    return result


def build_jobs(state: dict) -> list[tuple[str, int, str]]:
    """(loại, cổng, IPv6 mong đợi). SOCKS5 kiểm tra cả TCP ("socks5") và UDP ("socks5-udp")."""
    jobs = []
    for raw in state.get("entries") or []:
        entry = ProxyEntry.from_dict(raw)
        if entry.http_port is not None:
            jobs.append(("http", entry.http_port, entry.ipv6))
        if entry.socks_port is not None:
            jobs.append(("socks5", entry.socks_port, entry.ipv6))
            jobs.append(("socks5-udp", entry.socks_port, entry.ipv6))
    return jobs


def check_all(
    state: dict, user: str = "", password: str = "", retries: int = 1,
    check=check_proxy, max_workers: int = MAX_WORKERS,
) -> list[CheckResult]:
    """Kiểm tra mọi cổng trong trạng thái. Cổng lỗi được thử lại `retries` lần (lượt đầu hay chậm)."""
    lan_ip = state["lan_ip"]
    jobs = build_jobs(state)

    def run(job):
        return check(job[0], lan_ip, job[1], job[2], user, password)

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        results = list(pool.map(run, jobs))
        for _ in range(max(0, retries)):
            failed = [i for i, result in enumerate(results) if not result.ok]
            if not failed:
                break
            for i, result in zip(failed, pool.map(run, [jobs[i] for i in failed])):
                results[i] = result
    return sorted(results, key=lambda r: (r.kind, r.port))


def has_direct_ipv6(targets: tuple[tuple[str, int], ...] = DIRECT_TARGETS, timeout: float = 8.0, connect=None) -> bool:
    """Máy tự kết nối TCP qua IPv6 tới ít nhất 1 đích (không qua proxy) -> mạng IPv6 đang sống."""
    connect = connect or _connect_ipv6
    for host, port in targets:
        try:
            connect(host, port, timeout)
            return True
        except (OSError, ProxyCheckError):
            continue
    return False


def _connect_ipv6(host: str, port: int, timeout: float) -> None:
    infos = socket.getaddrinfo(host, port, socket.AF_INET6, socket.SOCK_STREAM)
    if not infos:
        raise ProxyCheckError(f"Không phân giải được IPv6 của {host}.")
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(infos[0][4])
