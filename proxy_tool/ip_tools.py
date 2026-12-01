"""
File: proxy_tool/ip_tools.py
Ngày cập nhật: 2026-11-23
Chức năng: Xử lý địa chỉ IP thuần Python (không gọi hệ thống) để dễ kiểm thử.
  Bản ghi địa chỉ (record) là dict lấy từ PowerShell Get-NetIPAddress:
  IPAddress, PrefixLength, PrefixOrigin, SuffixOrigin, AddressState, SkipAsSource.
Các hàm chính:
  - normalize_ip(text): chuẩn hóa chuỗi IP (bỏ %zone, dạng rút gọn)
  - pick_global_ipv6_prefix(records): lấy dải /64 toàn cầu do modem cấp
  - pick_lan_ipv4(records, wanted): lấy IP LAN IPv4 (và độ dài prefix) của card
  - generate_ipv6_addresses(network, count, exclude, rng): sinh IPv6 ngẫu nhiên không trùng
  - summarize_address_states(targets, records): địa chỉ còn chờ / bị trùng (DAD)
  - manual_addresses(records), find_extra_manual_addresses(baseline, records): đối chiếu trạng thái
"""
from __future__ import annotations

import ipaddress
import random
from typing import Iterable

# Nguồn địa chỉ do modem cấp (SLAAC qua Router Advertisement hoặc DHCPv6)
AUTO_ORIGINS = ("RouterAdvertisement", "Dhcp")
# Interface ID dành riêng cho anycast (RFC 2526): fdff:ffff:ffff:ff80 - fdff:ffff:ffff:ffff
_RESERVED_ANYCAST_START = 0xFDFF_FFFF_FFFF_FF80


def normalize_ip(text: str) -> str:
    """Chuẩn hóa IP: bỏ phần %zone, viết dạng rút gọn chữ thường."""
    return ipaddress.ip_address(str(text).split("%", 1)[0].strip()).compressed


def pick_global_ipv6_prefix(records: Iterable[dict]) -> ipaddress.IPv6Network | None:
    """Tìm địa chỉ IPv6 toàn cầu do modem cấp và trả về dải /64 chứa nó.

    Dùng thư viện ipaddress nên xử lý đúng cả địa chỉ viết tắt có "::"
    (lỗi của script gốc khi cắt 4 cụm đầu bằng split(":")).
    """
    candidates = []
    for record in records:
        if record.get("PrefixOrigin") not in AUTO_ORIGINS:
            continue
        if record.get("AddressState") not in ("Preferred", "Deprecated"):
            continue
        try:
            address = ipaddress.IPv6Address(str(record.get("IPAddress", "")).split("%", 1)[0])
            prefix_length = int(record.get("PrefixLength", 0))
        except ValueError:
            continue
        if not address.is_global or prefix_length > 64 or prefix_length < 1:
            continue
        # Ưu tiên: Preferred trước Deprecated, RouterAdvertisement trước Dhcp
        rank = (record.get("AddressState") != "Preferred", record.get("PrefixOrigin") != "RouterAdvertisement")
        candidates.append((rank, address))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return ipaddress.IPv6Network(f"{candidates[0][1]}/64", strict=False)


def pick_lan_ipv4(records: Iterable[dict], wanted: str = "") -> tuple[str, int] | None:
    """Lấy (IP, độ dài prefix) IPv4 của card. Có `wanted` thì chỉ nhận đúng IP đó."""
    for record in records:
        try:
            address = ipaddress.IPv4Address(str(record.get("IPAddress", "")))
            prefix_length = int(record.get("PrefixLength", 0))
        except ValueError:
            continue
        if wanted:
            if str(address) == wanted:
                return str(address), prefix_length
            continue
        if address.is_link_local or address.is_loopback:
            continue
        if record.get("PrefixOrigin") in ("Dhcp", "Manual"):
            return str(address), prefix_length
    return None


def generate_ipv6_addresses(
    network: ipaddress.IPv6Network,
    count: int,
    exclude: Iterable[str] = (),
    rng: random.Random | None = None,
) -> list[str]:
    """Sinh `count` IPv6 ngẫu nhiên, không trùng nhau, không trùng `exclude`, nằm trong dải /64."""
    if network.prefixlen != 64:
        raise ValueError("Chỉ hỗ trợ dải /64.")
    rng = rng or random.SystemRandom()
    used = {normalize_ip(ip) for ip in exclude}
    base = int(network.network_address)
    result: list[str] = []
    attempts = 0
    while len(result) < count:
        attempts += 1
        if attempts > count * 100 + 1000:
            raise RuntimeError("Không sinh đủ địa chỉ IPv6 không trùng.")
        suffix = rng.getrandbits(64)
        if suffix == 0 or suffix >= _RESERVED_ANYCAST_START:
            continue  # bỏ địa chỉ Subnet-Router anycast và dải anycast dành riêng
        candidate = ipaddress.IPv6Address(base | suffix).compressed
        if candidate in used:
            continue
        used.add(candidate)
        result.append(candidate)
    return result


def summarize_address_states(targets: Iterable[str], records: Iterable[dict]) -> tuple[list[str], list[str]]:
    """Trả về (địa chỉ chưa sẵn sàng, địa chỉ bị trùng trong mạng).

    Sau khi gắn, IPv6 ở trạng thái "Tentative" vài giây (kiểm tra trùng - DAD) rồi mới "Preferred".
    """
    states: dict[str, str] = {}
    for record in records:
        try:
            states[normalize_ip(record.get("IPAddress", ""))] = str(record.get("AddressState", ""))
        except ValueError:
            continue
    pending, duplicate = [], []
    for target in targets:
        state = states.get(normalize_ip(target), "")
        if state == "Duplicate":
            duplicate.append(target)
        elif state != "Preferred":
            pending.append(target)
    return pending, duplicate


def manual_addresses(records: Iterable[dict]) -> list[str]:
    """Danh sách IP gắn tay (PrefixOrigin = Manual) trên card, đã chuẩn hóa."""
    result = set()
    for record in records:
        if record.get("PrefixOrigin") != "Manual":
            continue
        try:
            result.add(normalize_ip(record.get("IPAddress", "")))
        except ValueError:
            continue
    return sorted(result)


def find_extra_manual_addresses(baseline: Iterable[str], records: Iterable[dict]) -> list[str]:
    """IP gắn tay hiện có mà lúc ban đầu chưa có (= còn sót lại sau khi gỡ)."""
    before = {normalize_ip(ip) for ip in baseline}
    return [ip for ip in manual_addresses(records) if ip not in before]
