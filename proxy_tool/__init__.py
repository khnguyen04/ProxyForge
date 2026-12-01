"""
File: proxy_tool/__init__.py
Ngày cập nhật: 2026-11-23
Chức năng: Gói thư viện dùng chung cho các script setup_proxy / check_proxy / cleanup_proxy.
Các module:
  - paths: đường dẫn file, tên nhóm tường lửa
  - settings: đọc + kiểm tra cấu hình (config.py, .env)
  - ip_tools: xử lý địa chỉ IPv4/IPv6 (thuần Python, không gọi hệ thống)
  - proxy_config: sinh 3proxy.cfg, danh sách proxy, luật tường lửa
  - state: đọc / ghi file trạng thái
  - windows_net: gọi PowerShell / netsh (gắn, gỡ IPv6, tường lửa, kiểm tra cổng)
  - process_tools: chạy / dừng 3proxy.exe
  - teardown: gỡ toàn bộ những gì đã tạo theo file trạng thái
  - checker: kiểm tra proxy HTTP / SOCKS5 ra đúng IPv6
"""
