"""
File: config.py
Ngày cập nhật: 2026-11-25
Chức năng: Cấu hình do người dùng tự chỉnh cho bộ script tạo IPv6 proxy bằng 3proxy trên Windows.
Các biến chính:
  - CARD_MANG, IP_LAN_LAPTOP, SO_LUONG_PROXY, PORT_BAT_DAU (giữ tên từ script gốc)
  - MODE, PROXY_TYPE, SOCKS_PORT_OFFSET, LAN_SUBNET, THREEPROXY_EXE
  - WATCHDOG_PORT, WATCHDOG_INTERVAL (không bắt buộc - thiếu thì dùng mặc định 9999 / 300 giây)
User/pass proxy KHÔNG ghi ở đây: đặt PROXY_USER / PROXY_PASS trong file .env (xem .env.example).
"""

# ================= CẤU HÌNH CỦA BẠN =================
CARD_MANG = "Wi-Fi"             # Tên card mạng trong Windows ("Wi-Fi", "Ethernet"...)
IP_LAN_LAPTOP = ""              # IP LAN của máy. Để trống = tự lấy IP IPv4 hiện tại của CARD_MANG.
                                # Nên đặt IP cố định cho máy trên modem (DHCP reservation) để boxphone không phải sửa.
SO_LUONG_PROXY = 10             # Số lượng proxy cần tạo (1 - 1000)
PORT_BAT_DAU = 10001            # Cổng bắt đầu

MODE = "test"                   # "test": IPv6 gắn TẠM, khởi động lại máy là tự mất (dùng khi thử nghiệm)
                                # "production": IPv6 gắn VĨNH VIỄN (dùng trên máy triển khai)
PROXY_TYPE = "socks5"           # "http" | "socks5" | "both"  (socks5: cổng SOCKS5 bắt đầu từ PORT_BAT_DAU)
SOCKS_PORT_OFFSET = 1000        # Khi PROXY_TYPE = "both": cổng SOCKS5 = cổng HTTP + giá trị này (10001 -> 11001)
LAN_SUBNET = ""                 # Dải được phép dùng proxy. Để trống = tự lấy theo dải của card (vd "192.168.0.0/22")
THREEPROXY_EXE = r"bin\3proxy.exe"  # Đường dẫn 3proxy.exe (tương đối so với thư mục dự án hoặc tuyệt đối)
WATCHDOG_PORT = 9999            # Cổng trang trạng thái của watchdog (http://IP_LAN_LAPTOP:9999)
WATCHDOG_INTERVAL = 300         # Watchdog kiểm tra mỗi bao nhiêu giây (>= 60)
# ====================================================
