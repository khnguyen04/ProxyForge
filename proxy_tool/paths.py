"""
File: proxy_tool/paths.py
Ngày cập nhật: 2026-12-03
Chức năng: Khai báo đường dẫn dùng chung, tên nhóm luật tường lửa và tên task watchdog.
Các hằng chính: ROOT, ENV_FILE, STATE_DIR, STATE_FILE, FALLBACK_FILE, HEALTH_FILE, PINS_FILE, DESIRED_FILE, WATCHDOG_STATUS_FILE, OPS_LOCK_FILE,
  OUTPUT_DIR, CFG_FILE, LOG_DIR, WATCHDOG_LOG_FILE, FIREWALL_GROUP, WATCHDOG_FIREWALL_GROUP, WATCHDOG_TASK_NAME,
  list_file()
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"
STATE_DIR = ROOT / "state"
STATE_FILE = STATE_DIR / "proxy_state.json"
# Fallback IPv4 theo từng cổng + blacklist (trang /danh-sach ghi). Không bị xóa khi cleanup / setup lại
FALLBACK_FILE = STATE_DIR / "ipv4_fallback.json"
# Sức khỏe mạng: độ trễ từng lượt kiểm tra + các lần đo tốc độ (trang /danh-sach). Không bị xóa khi cleanup / setup lại
HEALTH_FILE = STATE_DIR / "network_health.json"
# IPv6 cố định của từng proxy (proxy_tool/ipv6_pins.py). Không bị xóa khi cleanup / setup lại; chép cả thư mục sang máy mới
PINS_DIR = STATE_DIR / "ipv6-backup"
PINS_FILE = PINS_DIR / "ipv6_pinned.json"
# Ý định chạy / tắt proxy (watchdog chỉ tự dựng lại khi = "running")
DESIRED_FILE = STATE_DIR / "watchdog_desired.json"
# Trạng thái + lịch sử do watchdog ghi (trang trạng thái đọc lại sau khi khởi động lại)
WATCHDOG_STATUS_FILE = STATE_DIR / "watchdog_status.json"
# Khóa thao tác: setup / cleanup / watchdog không chạy chồng lên nhau
OPS_LOCK_FILE = STATE_DIR / "ops.lock"
OUTPUT_DIR = ROOT / "output"
CFG_FILE = OUTPUT_DIR / "3proxy.cfg"
LOG_DIR = ROOT / "logs"
WATCHDOG_LOG_FILE = LOG_DIR / "watchdog.log"

# Tất cả luật tường lửa do script tạo đều nằm trong nhóm này -> gỡ theo nhóm, không đụng luật khác
FIREWALL_GROUP = "test-proxy-3proxy"
# Nhóm riêng cho luật mở cổng trang trạng thái (cleanup proxy không đụng tới)
WATCHDOG_FIREWALL_GROUP = "test-proxy-watchdog"
WATCHDOG_TASK_NAME = "test-proxy-watchdog"


def list_file(kind: str) -> Path:
    """Đường dẫn file danh sách proxy cho Launcher theo loại ("http" / "socks5")."""
    return OUTPUT_DIR / f"danh_sach_launcher_{kind}.txt"
