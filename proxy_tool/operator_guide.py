"""
File: proxy_tool/operator_guide.py
Ngày cập nhật: 2026-11-25
Chức năng: Nội dung hướng dẫn cho NGƯỜI VẬN HÀNH BOXPHONE trên trang trạng thái (không chuyên kỹ thuật):
  - "Việc cần làm" ngắn theo từng tình trạng (hiện ngay dưới tình trạng trên trang chính).
  - Trang /huong-dan: ý nghĩa các tình trạng, sự cố hệ thống tự sửa, sự cố cần người xử lý,
    sự cố ngoài khả năng của hệ thống, lệnh cho người phụ trách kỹ thuật.
  Nội dung tĩnh, không chứa user / pass hay IP đi ra của proxy.
Các hàm / hằng chính:
  - OPERATOR_HINTS: tình trạng -> việc cần làm
  - operator_hint(status_code): việc cần làm của 1 tình trạng
  - render_guide_html(page_style, lan_ip): dựng trang /huong-dan (IP LAN lấy từ trạng thái, không ghi cứng)
"""
from __future__ import annotations

import html

OPERATOR_HINTS = {
    "ok": "Không cần làm gì. Proxy đang chạy bình thường.",
    "starting": "Hệ thống vừa khởi động. Chờ 1–2 phút rồi xem lại.",
    "warning": "Chưa cần làm gì. Hệ thống đang theo dõi và sẽ tự sửa nếu lỗi lặp lại. "
               "Nếu vẫn là \"Cảnh báo\" sau 30 phút, báo người phụ trách laptop phát proxy.",
    "waiting_network": "Mạng / modem đang có vấn đề, không phải lỗi proxy. Kiểm tra Internet chung (các máy khác có vào mạng được không). "
                       "Có mạng lại, hệ thống tự chạy tiếp.",
    "busy": "Hệ thống đang dựng lại proxy. Chờ vài phút.",
    "repairing": "Hệ thống đang tự sửa. Chờ 1–2 phút; proxy có thể ngắt quãng một lúc.",
    "error": "CẦN NGƯỜI XỬ LÝ: đọc lý do ngay bên dưới tình trạng, báo người phụ trách laptop phát proxy "
             "(gửi kèm ảnh chụp trang này).",
    "stopped": "Proxy đang được tắt chủ động – không phải sự cố. Cần bật lại thì báo người phụ trách.",
}


def operator_hint(status_code: str) -> str:
    return OPERATOR_HINTS.get(status_code, "Báo người phụ trách laptop phát proxy.")


_GUIDE_BODY = """
<h1>Hướng dẫn cho người vận hành boxphone</h1>
<p><a href="/">&larr; Về trang trạng thái</a></p>

<h2>1. Xem nhanh</h2>
<table>
<tr><th>Tình trạng</th><th>Ý nghĩa</th><th>Việc cần làm</th></tr>
<tr><td><b class="c-ok">OK</b></td><td>Proxy chạy bình thường</td><td>Không cần làm gì</td></tr>
<tr><td><b class="c-warn">Cảnh báo</b></td><td>Có cổng lỗi hoặc thấy dải IP mới, đang chờ xác nhận</td><td>Chờ. Quá 30 phút vẫn vậy thì báo người phụ trách</td></tr>
<tr><td><b class="c-warn">Chờ mạng</b></td><td>Mạng / modem đang lỗi, hoặc Wi-Fi của laptop phát proxy chưa kết nối</td><td>Kiểm tra Internet chung. Có mạng lại thì tự chạy tiếp</td></tr>
<tr><td><b class="c-busy">Đang setup</b> / <b class="c-fix">Đang sửa</b></td><td>Hệ thống đang tự dựng lại / tự sửa proxy</td><td>Chờ vài phút</td></tr>
<tr><td><b class="c-err">Lỗi – cần xử lý tay</b></td><td>Hệ thống không tự sửa được</td><td>Báo người phụ trách, gửi kèm ảnh chụp trang</td></tr>
<tr><td><b class="c-off">Đã tắt chủ động</b></td><td>Người phụ trách đang tắt proxy</td><td>Không phải sự cố</td></tr>
<tr><td><b>Không mở được trang này</b></td><td>Laptop phát proxy đang tắt, treo, hoặc rời khỏi mạng</td><td>Ra kiểm tra laptop phát proxy (xem mục 4)</td></tr>
</table>

<h2>2. Hệ thống tự sửa – không cần người</h2>
<p>Laptop phát proxy kiểm tra mỗi 5 phút và tự sửa các sự cố sau:</p>
<table>
<tr><th>Sự cố</th><th>IP đi ra của từng cổng</th><th>Thời gian tự sửa</th></tr>
<tr><td>Chương trình proxy bị tắt / bị lỗi</td><td>Giữ nguyên</td><td>Tối đa 5 phút</td></tr>
<tr><td>Laptop khởi động lại (cập nhật Windows, lỗi màn hình xanh, bật lại sau khi hết pin)</td><td>Giữ nguyên</td><td>Vài phút sau khi máy lên</td></tr>
<tr><td>Wi-Fi của laptop rớt rồi vào lại</td><td>Giữ nguyên</td><td>Tối đa 5 phút</td></tr>
<tr><td>Proxy còn chạy nhưng không ra được mạng (bị treo)</td><td>Giữ nguyên</td><td>Khoảng 10 phút</td></tr>
<tr><td>Modem khởi động lại và nhà mạng cấp <b>dải IPv6 mới</b></td><td><b>Bắt buộc đổi</b> (dải cũ không dùng được nữa)</td><td>Khoảng 10 phút</td></tr>
<tr><td>Mất mạng / modem lỗi</td><td>Giữ nguyên</td><td>Hệ thống chờ, có mạng lại thì tự chạy tiếp</td></tr>
</table>
<p class="note"><b>Danh sách proxy trong Launcher KHÔNG phải sửa</b> trong mọi trường hợp trên
(địa chỉ <code>__LAN_IP__</code> và các cổng giữ nguyên). Khi dải IPv6 đổi, chỉ có IP đi ra Internet của từng tài khoản thay đổi.</p>

<h2>3. Chỉ báo lỗi – cần người phụ trách xử lý</h2>
<ul>
<li><b>IP LAN của laptop phát proxy bị đổi</b> (router mất thiết lập IP cố định): danh sách trong Launcher đang dùng <code>__LAN_IP__</code> nên sẽ không vào được proxy.</li>
<li><b>Vẫn có cổng lỗi sau khi hệ thống đã tự chạy lại proxy</b>: hệ thống chỉ báo, không tự đổi IP.</li>
<li><b>File cấu hình bị sửa sai</b>.</li>
<li><b>Đổi user / pass của proxy</b> mà chưa chạy lại bước tạo proxy.</li>
<li><b>Sửa thất bại</b> (vd Windows Defender xóa mất chương trình proxy): hệ thống báo lỗi và tự thử lại mỗi lượt.</li>
</ul>

<h2>4. Ngoài khả năng tự sửa của hệ thống</h2>
<ul>
<li><b>Laptop phát proxy tắt hẳn</b> (vd mất điện lâu đến hết pin): laptop không tự bật khi có điện lại → <b>bấm nút nguồn bật máy</b>.
    Chỉ cần bật lên, <b>không cần đăng nhập Windows</b>; hệ thống tự chạy lại proxy sau vài phút.</li>
<li><b>Không mở được trang này</b>: laptop phát proxy đang tắt, treo, hoặc Wi-Fi không tự kết nối lại → ra kiểm tra laptop
    (máy có bật không, có đang kết nối Wi-Fi công ty không). Laptop treo cứng → giữ nút nguồn để tắt rồi bật lại.</li>
<li><b>Không bật VPN Twingate</b> trên laptop phát proxy.</li>
<li><b>Giới hạn sẵn có của proxy</b> (không phải sự cố): trang / ứng dụng chỉ có IPv4 không đi qua proxy được; UDP tới đích chỉ có IPv4 cũng không đi được.</li>
<li><b>IP bị website / ứng dụng chặn hoặc đánh giá xấu</b>: hệ thống chỉ kiểm tra proxy có ra Internet đúng IP hay không, không kiểm tra chất lượng IP.</li>
</ul>
<p class="note">Lưu ý điện: hệ thống mạng công ty có nguồn dự phòng (khoảng 2 giờ). Laptop phát proxy chạy bằng pin khi mất điện.
Mất điện lâu hơn thời gian đó thì proxy sẽ ngừng cho tới khi có điện và bật lại laptop.</p>

<h2>5. Dành cho người phụ trách kỹ thuật</h2>
<p>Trên laptop phát proxy, mở cmd bằng <i>Run as administrator</i>, chạy tại <code>C:\\test-proxy</code>:</p>
<table>
<tr><th>Việc</th><th>Lệnh</th></tr>
<tr><td>Kiểm tra từng cổng proxy</td><td><code>.venv\\Scripts\\python -X utf8 check_proxy.py</code></td></tr>
<tr><td>Chạy tay 1 lượt kiểm tra / tự sửa, xem lý do ngay</td><td><code>.venv\\Scripts\\python -X utf8 watchdog_proxy.py --once</code></td></tr>
<tr><td>Xem tình trạng watchdog</td><td><code>.venv\\Scripts\\python -X utf8 install_watchdog.py status</code></td></tr>
<tr><td>Tạo lại proxy (vd sau khi đổi user / pass)</td><td><code>.venv\\Scripts\\python -X utf8 setup_proxy.py</code></td></tr>
<tr><td>Tắt proxy chủ động (hệ thống không tự bật lại)</td><td><code>.venv\\Scripts\\python -X utf8 cleanup_proxy.py</code></td></tr>
</table>
<p>Log chi tiết: <a href="/log">/log</a> (hoặc file <code>C:\\test-proxy\\logs\\watchdog.log</code>). Tài liệu đầy đủ: <code>WATCHDOG.md</code>.</p>
"""


def render_guide_html(page_style: str, lan_ip: str = "") -> str:
    body = _GUIDE_BODY.replace("__LAN_IP__", html.escape(lan_ip or "IP LAN của laptop phát proxy"))
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hướng dẫn vận hành proxy</title>
<style>
{page_style}
  ul {{ max-width: 960px; line-height: 1.5; }}
  .note {{ max-width: 960px; background: #fffbeb; border: 1px solid #fde68a; padding: 8px 12px; }}
  code {{ font-family: Consolas, monospace; background: #f3f4f6; padding: 1px 4px; }}
  .c-ok {{ color: #15803d; }} .c-warn {{ color: #b45309; }} .c-busy {{ color: #1d4ed8; }}
  .c-fix {{ color: #c2410c; }} .c-err {{ color: #b91c1c; }} .c-off {{ color: #6b7280; }}
</style>
</head>
<body>
{body}
</body>
</html>
"""
