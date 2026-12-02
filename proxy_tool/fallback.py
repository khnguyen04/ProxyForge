"""
File: proxy_tool/fallback.py
Ngày cập nhật: 2026-12-02
Chức năng: Lựa chọn fallback IPv4 THEO TỪNG CỔNG proxy + blacklist tên miền, lưu ở state\\ipv4_fallback.json
  (trang /danh-sach ghi). Chưa có file -> lấy mặc định từ config.py: IPV4_FALLBACK (True = mọi cổng bật)
  và IPV4_FALLBACK_BLACKLIST. File không bị xóa khi cleanup / setup lại; lưu theo SỐ CỔNG (cổng giữ nguyên khi
  setup lại, IPv6 thì đổi). Cổng không còn trong cấu hình thì bị bỏ qua khi dựng 3proxy.cfg.
Các hàm / class chính:
  - FallbackChoice: cổng bật fallback + blacklist; is_on(port)
  - default_choice(settings): mặc định theo config.py
  - load_choice(path, settings): đọc file (thiếu / hỏng -> mặc định)
  - save_choice(path, choice): ghi file (ghi file tạm rồi thay, không để file dở dang)
  - change_choice(choice, valid_ports, enable, disable, blacklist): áp thay đổi từ trang -> (lựa chọn mới, lỗi)
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .settings import Settings, normalize_domain

FILE_VERSION = 1
MAX_BLACKLIST = 500


@dataclass(frozen=True)
class FallbackChoice:
    ports: frozenset = frozenset()   # các cổng bật fallback IPv4
    blacklist: tuple = ()            # tên miền đã chuẩn hóa, không trùng (mỗi tên miền gồm cả tên miền con)

    def is_on(self, port: int | None) -> bool:
        return port is not None and port in self.ports


def _clean_blacklist(items) -> tuple[list[str], list[str]]:
    """(tên miền hợp lệ đã chuẩn hóa + bỏ trùng, các mục không hợp lệ)."""
    domains: list[str] = []
    bad: list[str] = []
    for item in items:
        domain = normalize_domain(item)
        if not domain:
            bad.append(str(item))
        elif domain not in domains:
            domains.append(domain)
    return domains, bad


def default_choice(settings: Settings) -> FallbackChoice:
    ports = frozenset(settings.all_ports()) if settings.ipv4_fallback is True else frozenset()
    return FallbackChoice(ports=ports, blacklist=tuple(settings.fallback_blacklist_domains))


def load_choice(path: Path, settings: Settings) -> FallbackChoice:
    """Đọc lựa chọn đã lưu. Chưa có file / file hỏng -> mặc định theo config.py (không làm chết setup / watchdog)."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        ports = data["fallback_ports"]
        blacklist = data["blacklist"]
        if not isinstance(ports, list) or not isinstance(blacklist, list):
            raise ValueError("sai kiểu")
    except (OSError, ValueError, KeyError, TypeError):
        return default_choice(settings)
    valid_ports = frozenset(p for p in ports if isinstance(p, int) and not isinstance(p, bool))
    return FallbackChoice(ports=valid_ports, blacklist=tuple(_clean_blacklist(blacklist)[0]))


def save_choice(path: Path, choice: FallbackChoice) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "_meta": {
            "file": "ipv4_fallback.json",
            "updated_at": datetime.now().isoformat(timespec="seconds"),
            "description": "Fallback IPv4 theo cổng + blacklist tên miền. Sửa qua trang /danh-sach (cổng 9999).",
            "version": FILE_VERSION,
        },
        "fallback_ports": sorted(choice.ports),
        "blacklist": list(choice.blacklist),
    }
    temp_path = path.with_suffix(path.suffix + ".tmp")
    temp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp_path, path)


def change_choice(choice: FallbackChoice, valid_ports, enable=None, disable=None,
                  blacklist=None) -> tuple[FallbackChoice | None, list[str]]:
    """Áp thay đổi gửi từ trang. enable / disable: danh sách cổng; blacklist: danh sách tên miền MỚI (thay hết).
    None = không đổi phần đó. Trả về (lựa chọn mới, []) hoặc (None, [lỗi])."""
    errors: list[str] = []
    valid = set(valid_ports)
    ports = set(choice.ports)
    for values, on in ((enable, True), (disable, False)):
        if values is None:
            continue
        if not isinstance(values, list) or not all(isinstance(p, int) and not isinstance(p, bool) for p in values):
            errors.append("Danh sách cổng không hợp lệ.")
            continue
        unknown = [p for p in values if p not in valid]
        if unknown:
            errors.append(f"Cổng {unknown[0]} không có trong danh sách proxy đang chạy.")
            continue
        ports = ports | set(values) if on else ports - set(values)
    domains = list(choice.blacklist)
    if blacklist is not None:
        if not isinstance(blacklist, list):
            errors.append("Blacklist không hợp lệ.")
        else:
            domains, bad = _clean_blacklist(blacklist)
            if bad:
                errors.append(f"Tên miền không hợp lệ: {', '.join(bad[:3])}")
            if len(domains) > MAX_BLACKLIST:
                errors.append(f"Blacklist tối đa {MAX_BLACKLIST} tên miền.")
    if errors:
        return None, errors
    return FallbackChoice(ports=frozenset(ports), blacklist=tuple(domains)), []
