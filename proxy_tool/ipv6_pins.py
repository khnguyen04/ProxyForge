"""
File: proxy_tool/ipv6_pins.py
Ngày cập nhật: 2026-12-03
Chức năng: Giữ IPv6 CỐ ĐỊNH cho từng proxy qua các lần setup lại, cả khi chuyển sang máy khác cùng modem.
  Bản lưu: state\\ipv6-backup\\ipv6_pinned.json = dải /64 + danh sách (thứ tự proxy, IPv6, cổng).
  - setup_proxy.py: cùng dải /64 -> dùng lại đúng IPv6 cũ của từng proxy; proxy chưa có trong bản lưu -> sinh mới.
    Modem đổi dải -> không giữ được -> sinh mới toàn bộ, CẢNH BÁO và lưu đè bản lưu (người dùng chốt 2026-12-03).
  - cleanup_proxy.py / setup (gỡ lần chạy trước) / watchdog: lưu danh sách đang chạy vào bản lưu trước khi gỡ.
  - Bản lưu KHÔNG bị xóa khi cleanup / setup lại. Muốn bỏ hẳn bộ IP cũ: setup_proxy.py --ip-moi.
  - Lưu theo THỨ TỰ proxy (proxy thứ i giữ IPv6 thứ i); proxy ngoài SO_LUONG_PROXY hiện tại vẫn được giữ trong bản lưu.
  File bị hỏng (sửa tay sai) -> đổi tên thành ...loi-<giờ> để không ghi đè mất, coi như chưa có bản lưu.
Các hàm / class chính:
  - load_pins(path): đọc bản lưu -> Pins (None nếu chưa có / hỏng)
  - plan_addresses(prefix, count, pins, exclude, use_pins, rng): chọn IPv6 cho từng proxy -> PinPlan
  - save_pins(path, prefix, entries, reason): ghi bản lưu (gộp proxy ngoài số lượng hiện tại); không đổi gì thì không ghi
  - save_from_state(path, state, reason): lưu từ file trạng thái proxy_state.json
"""
from __future__ import annotations

import ipaddress
import json
import os
import random
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from . import ip_tools

PINS_VERSION = 1
_RESERVED_ANYCAST_START = 0xFDFF_FFFF_FFFF_FF80


@dataclass
class Pins:
    prefix: str
    entries: dict[int, dict]      # thứ tự proxy -> {"index", "ipv6", "http_port", "socks_port"}
    saved_at: str = ""


@dataclass
class PinPlan:
    addresses: list[str]
    kept: int = 0                 # số proxy giữ đúng IPv6 cũ
    fresh: int = 0                # số proxy được IPv6 mới
    prefix_changed: bool = False  # có bản lưu nhưng khác dải /64 hiện tại
    old_prefix: str = ""
    unusable: list[str] = field(default_factory=list)  # IPv6 trong bản lưu không dùng được (sai dải / trùng / đã có trên card)


def load_pins(path: Path) -> Pins | None:
    path = Path(path)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        prefix = str(ipaddress.IPv6Network(str(data["prefix"]), strict=True))
        entries: dict[int, dict] = {}
        for item in data["entries"]:
            index = int(item["index"])
            entries[index] = {
                "index": index,
                "ipv6": ip_tools.normalize_ip(item["ipv6"]),
                "http_port": item.get("http_port"),
                "socks_port": item.get("socks_port"),
            }
        return Pins(prefix=prefix, entries=entries, saved_at=str(data.get("saved_at", "")))
    except (OSError, ValueError, KeyError, TypeError):
        _quarantine(path)
        return None


def _quarantine(path: Path) -> None:
    """File hỏng -> đổi tên giữ lại (không xóa), để lần lưu sau không ghi đè mất."""
    target = path.with_name(f"{path.name}.loi-{datetime.now():%Y%m%d-%H%M%S}")
    try:
        os.replace(path, target)
    except OSError:
        pass


def _usable(address: str, network: ipaddress.IPv6Network) -> bool:
    try:
        ip = ipaddress.IPv6Address(address)
    except ValueError:
        return False
    if ip not in network:
        return False
    suffix = int(ip) - int(network.network_address)
    return suffix != 0 and suffix < _RESERVED_ANYCAST_START


def plan_addresses(
    prefix: ipaddress.IPv6Network,
    count: int,
    pins: Pins | None,
    exclude=(),
    use_pins: bool = True,
    rng: random.Random | None = None,
) -> PinPlan:
    """IPv6 cho proxy 0..count-1. Cùng dải -> dùng lại bản lưu; thiếu / không dùng được -> sinh mới (không trùng exclude)."""
    taken = {ip_tools.normalize_ip(ip) for ip in exclude if ip}
    chosen: list[str | None] = [None] * count
    plan = PinPlan(addresses=[])
    if pins and use_pins:
        if pins.prefix != str(prefix):
            plan.prefix_changed = True
            plan.old_prefix = pins.prefix
        else:
            for index in range(count):
                entry = pins.entries.get(index)
                if entry is None:
                    continue
                address = entry["ipv6"]
                if not _usable(address, prefix) or address in taken:
                    plan.unusable.append(address)
                    continue
                taken.add(address)
                chosen[index] = address
    missing = [i for i, address in enumerate(chosen) if address is None]
    fresh = ip_tools.generate_ipv6_addresses(prefix, len(missing), exclude=taken, rng=rng) if missing else []
    for index, address in zip(missing, fresh):
        chosen[index] = address
    plan.addresses = [str(address) for address in chosen]
    plan.kept = count - len(missing)
    plan.fresh = len(missing)
    return plan


def save_pins(path: Path, prefix: str, entries: list[dict], reason: str, clock=datetime.now) -> bool:
    """Ghi bản lưu. Cùng dải -> giữ thêm các proxy cũ ngoài danh sách mới (vd giảm SO_LUONG_PROXY);
    khác dải -> lưu đè hoàn toàn. Trả về True nếu có ghi (nội dung không đổi thì không ghi)."""
    path = Path(path)
    prefix = str(ipaddress.IPv6Network(str(prefix), strict=True))
    merged: dict[int, dict] = {}
    current = load_pins(path)
    if current and current.prefix == prefix:
        merged.update(current.entries)
    for entry in entries:
        index = int(entry["index"])
        merged[index] = {
            "index": index,
            "ipv6": ip_tools.normalize_ip(entry["ipv6"]),
            "http_port": entry.get("http_port"),
            "socks_port": entry.get("socks_port"),
        }
    ordered = [merged[i] for i in sorted(merged)]
    if current and current.prefix == prefix and [current.entries[i] for i in sorted(current.entries)] == ordered:
        return False
    now = clock().isoformat(timespec="seconds")
    data = {
        "_meta": {
            "file": "ipv6_pinned.json",
            "updated_at": now,
            "description": "IPv6 cố định của từng proxy. setup_proxy.py dùng lại khi cùng dải /64. "
                           "Chép cả thư mục state\\ipv6-backup sang máy mới để giữ IP. Không sửa tay.",
            "version": PINS_VERSION,
        },
        "prefix": prefix,
        "saved_at": now,
        "reason": reason,
        "entries": ordered,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_suffix(path.suffix + ".tmp")
    temp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp_path, path)
    return True


def save_from_state(path: Path, state: dict | None, reason: str, clock=datetime.now) -> bool:
    """Lưu danh sách IPv6 từ proxy_state.json (thiếu dải / danh sách thì bỏ qua). True nếu có ghi."""
    if not state or not state.get("prefix") or not state.get("entries"):
        return False
    try:
        return save_pins(path, state["prefix"], list(state["entries"]), reason, clock=clock)
    except (ValueError, KeyError, TypeError):
        return False
