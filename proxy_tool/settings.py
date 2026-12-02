"""
File: proxy_tool/settings.py
Ngày cập nhật: 2026-12-02
Chức năng: Đọc cấu hình từ config.py + .env, kiểm tra hợp lệ, tính toán cổng HTTP / SOCKS5.
  Biến của watchdog (WATCHDOG_PORT, WATCHDOG_INTERVAL) và fallback IPv4 (IPV4_FALLBACK, IPV4_FALLBACK_BLACKLIST)
  có giá trị mặc định khi config.py không khai báo. 2 biến fallback chỉ là mặc định: trang /danh-sach lưu lựa chọn
  theo từng cổng vào state\\ipv4_fallback.json và lựa chọn đó được ưu tiên.
Các hàm / class chính:
  - Settings: cấu hình đã chuẩn hóa (kèm các hàm tính cổng)
  - parse_dotenv(text): đọc nội dung file .env thành dict
  - load_settings(config_module, env_file): tạo Settings từ config.py + .env
  - load_list_password(env_file): mật khẩu xem trang danh sách proxy (PROXY_LIST_PASS), "" = chưa đặt
  - normalize_domain(text): chuẩn hóa 1 tên miền trong blacklist ("*.ABC.com." -> "abc.com"), "" = không hợp lệ
  - validate_settings(settings): trả về danh sách lỗi (rỗng = hợp lệ)
"""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

MODES = ("test", "production")
PROXY_TYPES = ("http", "socks5", "both")
MAX_PROXY = 1000
MIN_PORT = 1024
MAX_PORT = 65535
DEFAULT_WATCHDOG_PORT = 9999
DEFAULT_WATCHDOG_INTERVAL = 300  # giây
MIN_WATCHDOG_INTERVAL = 60

# Giới hạn ký tự để không phá cú pháp 3proxy.cfg và định dạng ip:port:user:pass
USER_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
PASS_PATTERN = re.compile(r"^[A-Za-z0-9._@!%+=~-]{1,64}$")
# Tên miền trong blacklist fallback: chỉ chữ thường, số, "-" và ít nhất 1 dấu chấm (không ghi IP, không ký tự đại diện giữa tên)
DOMAIN_PATTERN = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


@dataclass(frozen=True)
class Settings:
    interface: str
    lan_ip: str
    count: int
    start_port: int
    mode: str = "test"
    proxy_type: str = "both"
    socks_port_offset: int = 1000
    lan_subnet: str = ""
    threeproxy_exe: str = r"bin\3proxy.exe"
    proxy_user: str = ""
    proxy_pass: str = ""
    watchdog_port: int = DEFAULT_WATCHDOG_PORT
    watchdog_interval: int = DEFAULT_WATCHDOG_INTERVAL
    # MẶC ĐỊNH khi trang /danh-sach chưa lưu lần nào (state\ipv4_fallback.json, xem proxy_tool/fallback.py).
    # True: mọi cổng bật fallback - đích không có IPv6 thì đi ra bằng IPv4 của máy (mọi proxy chung 1 IP công khai IPv4)
    ipv4_fallback: bool = False
    # Tên miền KHÔNG được fallback (kèm mọi tên miền con): không có IPv6 thì chặn luôn
    ipv4_fallback_blacklist: tuple = ()

    @property
    def fallback_blacklist_domains(self) -> list[str]:
        """Blacklist đã chuẩn hóa, bỏ trùng, giữ thứ tự (bỏ qua mục không hợp lệ - validate_settings đã báo lỗi)."""
        domains: list[str] = []
        for item in self.ipv4_fallback_blacklist:
            domain = normalize_domain(item)
            if domain and domain not in domains:
                domains.append(domain)
        return domains

    @property
    def use_auth(self) -> bool:
        return bool(self.proxy_user and self.proxy_pass)

    @property
    def address_store(self) -> str:
        """Nơi lưu IPv6: "active" = tạm (mất khi khởi động lại), "persistent" = vĩnh viễn."""
        return "active" if self.mode == "test" else "persistent"

    @property
    def has_http(self) -> bool:
        return self.proxy_type in ("http", "both")

    @property
    def has_socks(self) -> bool:
        return self.proxy_type in ("socks5", "both")

    def http_port(self, index: int) -> int | None:
        return self.start_port + index if self.has_http else None

    def socks_port(self, index: int) -> int | None:
        if self.proxy_type == "socks5":
            return self.start_port + index
        if self.proxy_type == "both":
            return self.start_port + self.socks_port_offset + index
        return None

    def port_range(self, kind: str) -> tuple[int, int] | None:
        """Khoảng cổng (đầu, cuối) của một loại proxy, None nếu loại đó không bật."""
        get_port = self.http_port if kind == "http" else self.socks_port
        first = get_port(0)
        if first is None:
            return None
        return first, get_port(self.count - 1)

    def all_ports(self) -> list[int]:
        ports: list[int] = []
        for index in range(self.count):
            for port in (self.http_port(index), self.socks_port(index)):
                if port is not None:
                    ports.append(port)
        return sorted(ports)


def normalize_domain(text) -> str:
    """Chuẩn hóa 1 tên miền blacklist: bỏ khoảng trắng, "*." / "." ở đầu, "." ở cuối, đổi chữ thường. "" = không hợp lệ."""
    if not isinstance(text, str):
        return ""
    domain = text.strip().lower()
    if domain.startswith("*."):
        domain = domain[2:]
    domain = domain.strip(".")
    if not DOMAIN_PATTERN.match(domain) or domain.rsplit(".", 1)[-1].isdigit():  # nhãn cuối toàn số = địa chỉ IP
        return ""
    return domain


def parse_dotenv(text: str) -> dict[str, str]:
    """Đọc nội dung .env dạng KEY=VALUE (bỏ dòng trống, dòng #, dấu nháy bao ngoài)."""
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key.strip()] = value
    return values


def load_settings(config_module: ModuleType | None = None, env_file: Path | None = None) -> Settings:
    """Tạo Settings từ config.py (biến người dùng đặt) và .env (user/pass)."""
    if config_module is None:
        import config as config_module  # noqa: PLC0415 - config.py nằm ở thư mục gốc dự án

    env: dict[str, str] = {}
    if env_file is not None and Path(env_file).is_file():
        env = parse_dotenv(Path(env_file).read_text(encoding="utf-8-sig"))

    def env_value(key: str) -> str:
        return (env.get(key) or os.environ.get(key) or "").strip()

    def cfg(name: str, default):
        return getattr(config_module, name, default)

    return Settings(
        interface=str(cfg("CARD_MANG", "")).strip(),
        lan_ip=str(cfg("IP_LAN_LAPTOP", "")).strip(),
        count=cfg("SO_LUONG_PROXY", 0),
        start_port=cfg("PORT_BAT_DAU", 0),
        mode=str(cfg("MODE", "test")).strip().lower(),
        proxy_type=str(cfg("PROXY_TYPE", "both")).strip().lower(),
        socks_port_offset=cfg("SOCKS_PORT_OFFSET", 1000),
        lan_subnet=str(cfg("LAN_SUBNET", "")).strip(),
        threeproxy_exe=str(cfg("THREEPROXY_EXE", r"bin\3proxy.exe")).strip(),
        proxy_user=env_value("PROXY_USER"),
        proxy_pass=env_value("PROXY_PASS"),
        watchdog_port=cfg("WATCHDOG_PORT", DEFAULT_WATCHDOG_PORT),
        watchdog_interval=cfg("WATCHDOG_INTERVAL", DEFAULT_WATCHDOG_INTERVAL),
        ipv4_fallback=cfg("IPV4_FALLBACK", False),
        ipv4_fallback_blacklist=_as_tuple(cfg("IPV4_FALLBACK_BLACKLIST", ())),
    )


def _as_tuple(value):
    """list / tuple / set -> tuple (để Settings bất biến). Kiểu khác giữ nguyên cho validate_settings báo lỗi."""
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(value)
    return value


def load_list_password(env_file: Path) -> str:
    """Đọc riêng (không nằm trong Settings): thiếu / sai mật khẩu này chỉ khóa trang danh sách, không ảnh hưởng proxy."""
    try:
        env = parse_dotenv(Path(env_file).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError):
        return ""
    return env.get("PROXY_LIST_PASS", "").strip()


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_settings(settings: Settings) -> list[str]:
    """Kiểm tra cấu hình. Trả về danh sách lỗi tiếng Việt (không in giá trị mật khẩu)."""
    errors: list[str] = []

    if not settings.interface:
        errors.append("CARD_MANG đang trống.")
    if not _is_int(settings.count) or not 1 <= settings.count <= MAX_PROXY:
        errors.append(f"SO_LUONG_PROXY phải là số nguyên từ 1 đến {MAX_PROXY}.")
    if not _is_int(settings.start_port) or not MIN_PORT <= settings.start_port <= MAX_PORT:
        errors.append(f"PORT_BAT_DAU phải là số nguyên từ {MIN_PORT} đến {MAX_PORT}.")
    if settings.mode not in MODES:
        errors.append(f"MODE phải là một trong: {', '.join(MODES)}.")
    if settings.proxy_type not in PROXY_TYPES:
        errors.append(f"PROXY_TYPE phải là một trong: {', '.join(PROXY_TYPES)}.")
    if not _is_int(settings.socks_port_offset) or settings.socks_port_offset < 1:
        errors.append("SOCKS_PORT_OFFSET phải là số nguyên dương.")

    # Chỉ tính cổng khi các giá trị số đã hợp lệ
    if not errors:
        if settings.proxy_type == "both" and settings.socks_port_offset < settings.count:
            errors.append("SOCKS_PORT_OFFSET phải >= SO_LUONG_PROXY để cổng HTTP và SOCKS5 không trùng nhau.")
        elif settings.all_ports()[-1] > MAX_PORT:
            errors.append(f"Cổng cuối cùng vượt quá {MAX_PORT}. Giảm PORT_BAT_DAU / SO_LUONG_PROXY / SOCKS_PORT_OFFSET.")

    if settings.lan_ip:
        try:
            ipaddress.IPv4Address(settings.lan_ip)
        except ValueError:
            errors.append("IP_LAN_LAPTOP không phải địa chỉ IPv4 hợp lệ.")
    if settings.lan_subnet:
        try:
            ipaddress.IPv4Network(settings.lan_subnet, strict=False)
        except ValueError:
            errors.append("LAN_SUBNET không phải dải IPv4 hợp lệ (vd 192.168.0.0/22).")

    if bool(settings.proxy_user) != bool(settings.proxy_pass):
        errors.append("Trong .env phải có cả PROXY_USER và PROXY_PASS (hoặc để trống cả hai).")
    elif settings.use_auth:
        if not USER_PATTERN.match(settings.proxy_user):
            errors.append("PROXY_USER chỉ được dùng chữ, số và . _ - (tối đa 32 ký tự).")
        if not PASS_PATTERN.match(settings.proxy_pass):
            errors.append("PROXY_PASS chỉ được dùng chữ, số và . _ @ ! % + = ~ - (tối đa 64 ký tự, không dấu cách, không dấu :).")

    if not settings.threeproxy_exe:
        errors.append("THREEPROXY_EXE đang trống.")

    if not _is_int(settings.watchdog_port) or not MIN_PORT <= settings.watchdog_port <= MAX_PORT:
        errors.append(f"WATCHDOG_PORT phải là số nguyên từ {MIN_PORT} đến {MAX_PORT}.")
    elif not errors and settings.watchdog_port in settings.all_ports():
        errors.append("WATCHDOG_PORT trùng với một cổng proxy. Chọn cổng khác.")
    if not _is_int(settings.watchdog_interval) or settings.watchdog_interval < MIN_WATCHDOG_INTERVAL:
        errors.append(f"WATCHDOG_INTERVAL phải là số nguyên (giây) >= {MIN_WATCHDOG_INTERVAL}.")

    if not isinstance(settings.ipv4_fallback, bool):
        errors.append("IPV4_FALLBACK phải là True hoặc False.")
    if not isinstance(settings.ipv4_fallback_blacklist, tuple):
        errors.append('IPV4_FALLBACK_BLACKLIST phải là danh sách, vd ["abc.com", "xyz.vn"].')
    else:
        bad = [str(item) for item in settings.ipv4_fallback_blacklist if not normalize_domain(item)]
        if bad:
            errors.append(
                f"IPV4_FALLBACK_BLACKLIST có tên miền không hợp lệ: {', '.join(bad[:3])}"
                " (chỉ ghi tên miền như abc.com, không ghi IP, http:// hay đường dẫn)."
            )
    return errors
