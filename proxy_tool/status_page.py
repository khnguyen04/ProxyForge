"""
File: proxy_tool/status_page.py
Ngày cập nhật: 2026-12-03
Chức năng: Trang trạng thái của watchdog trong LAN (http://<IP LAN>:9999). Chỉ đọc, trừ fallback IPv4 / blacklist
  sửa qua POST "/danh-sach/cap-nhat" (phải kèm PROXY_LIST_PASS).
  Không hiện user / pass, trừ trang "/danh-sach" (phải nhập đúng PROXY_LIST_PASS trong .env).
  Chỉ trả lời máy trong dải LAN (và chính máy này); tường lửa cũng chỉ mở cổng cho dải LAN.
  Đường dẫn: "/" = trang HTML (tự làm mới 30 giây), "/status.json" = dữ liệu thô,
  "/log" = các dòng cuối của logs\\watchdog.log (mới nhất ở trên). KHÔNG đưa log 3proxy lên trang
  (log đó ghi từng kết nối của điện thoại ảo).
  "/huong-dan" = hướng dẫn cho người vận hành boxphone (proxy_tool/operator_guide.py);
  trang chính hiện "Việc cần làm" theo tình trạng hiện tại.
  "/danh-sach" = danh sách proxy (proxy_tool/proxy_list_page.py), dữ liệu lấy bằng POST "/danh-sach/du-lieu"
  kèm mật khẩu (proxy_tool/proxy_list.py). Mật khẩu nằm trong nội dung POST, không nằm trên đường dẫn.
  POST "/danh-sach/do-toc-do" (kèm mật khẩu) = đo tốc độ đường mạng cho tab "Sức khỏe mạng" (proxy_tool/net_health.py).
Các hàm chính:
  - STATUS_LABELS: nhãn tiếng Việt + màu cho từng tình trạng
  - render_html(status, now): dựng trang HTML từ dict trạng thái (thuần, test được)
  - read_log_tail(path, max_lines, max_bytes): đọc các dòng cuối của file log
  - render_log_html(lines, now): dựng trang /log
  - is_client_allowed(client_ip, subnet): máy gọi có được xem trang không
  - parse_json_object(body): nội dung POST dạng đối tượng JSON (None = sai định dạng)
  - parse_password(body): lấy mật khẩu từ nội dung POST (None = sai định dạng)
  - make_server(host, port, get_status, get_subnet, get_log_lines, get_proxy_list, update_proxy_list, run_speed_test):
    tạo HTTP server (chưa chạy)
"""
from __future__ import annotations

import html
import ipaddress
import json
import socket
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .operator_guide import operator_hint, render_guide_html
from .proxy_list_page import LIST_DATA_PATH, LIST_PATH, LIST_SPEED_PATH, LIST_UPDATE_PATH, render_list_html
from .proxy_usage import relative_text

# CSS chung cho trang phụ (/huong-dan, /danh-sach)
BASE_STYLE = """
  body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #111827; background: #f9fafb; }
  h1 { font-size: 20px; margin: 0 0 12px; }
  h2 { font-size: 16px; margin: 24px 0 8px; }
  table { border-collapse: collapse; background: #fff; }
  th, td { border: 1px solid #e5e7eb; padding: 6px 10px; text-align: left; font-size: 14px; vertical-align: top; }
  th { background: #f3f4f6; }
"""

STATUS_LABELS = {
    "starting": ("Đang khởi động", "#6b7280"),
    "ok": ("OK", "#15803d"),
    "warning": ("Cảnh báo", "#b45309"),
    "waiting_network": ("Chờ mạng", "#b45309"),
    "busy": ("Đang setup", "#1d4ed8"),
    "repairing": ("Đang sửa", "#c2410c"),
    "error": ("Lỗi – cần xử lý tay", "#b91c1c"),
    "stopped": ("Đã tắt chủ động", "#6b7280"),
}
KIND_LABELS = {"http": "HTTP", "socks5": "TCP", "socks5-udp": "UDP"}
EVENT_ICONS = {"ok": "✅", "warn": "⚠️", "error": "❌", "info": "ℹ️", "repair": "🔧"}
REFRESH_SECONDS = 30
LOG_MAX_LINES = 300
LOG_MAX_BYTES = 200_000
MAX_POST_BYTES = 2048
MAX_UPDATE_BYTES = 65536  # yêu cầu sửa fallback / blacklist (tối đa 500 tên miền)
REQUEST_TIMEOUT = 15  # giây chờ máy gọi gửi dữ liệu


def _e(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _parse_time(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None


def _ago(text: str, now: datetime) -> str:
    moment = _parse_time(text)
    if moment is None:
        return "-"
    return f"{moment.strftime('%d/%m %H:%M:%S')} ({relative_text((now - moment).total_seconds())})"


def _check_cell(check: dict | None) -> str:
    if not check:
        return '<td class="muted">-</td>'
    if check.get("ok"):
        return '<td class="ok">OK</td>'
    return f'<td class="bad" title="{_e(check.get("error"))}">Lỗi: {_e(check.get("error") or "sai IP")}</td>'


def render_html(status: dict, now: datetime | None = None) -> str:
    now = now or datetime.now()
    code = status.get("overall", "starting")
    label, color = STATUS_LABELS.get(code, (code, "#6b7280"))
    interval = int(status.get("interval_seconds") or 300)

    stale_note = ""
    updated = _parse_time(status.get("updated_at", ""))
    if updated is not None and (now - updated).total_seconds() > interval * 2 + 120:
        stale_note = ('<p class="bad">Trạng thái đã lâu không cập nhật – watchdog có thể đang bị treo. '
                      'Báo người phụ trách laptop phát proxy.</p>')

    kinds = [k for k in ("http", "socks5", "socks5-udp") if any(k in (row.get("checks") or {}) for row in status.get("ports") or [])]
    head_cells = "".join(f"<th>{KIND_LABELS[k]}</th>" for k in kinds)
    rows = []
    for row in status.get("ports") or []:
        checks = row.get("checks") or {}
        cells = "".join(_check_cell(checks.get(k)) for k in kinds)
        rows.append(f"<tr><td>{_e(row.get('port'))}</td><td class='mono'>{_e(row.get('ipv6'))}</td>{cells}</tr>")
    ports_table = (
        f"<table><tr><th>Cổng</th><th>IPv6 đi ra</th>{head_cells}</tr>{''.join(rows)}</table>"
        if rows else '<p class="muted">Chưa có kết quả kiểm tra cổng.</p>'
    )

    events = []
    for event in reversed(status.get("history") or []):
        icon = EVENT_ICONS.get(event.get("level"), "")
        events.append(f"<tr><td class='nowrap'>{_e(_ago(event.get('time', ''), now))}</td><td>{icon} {_e(event.get('text'))}</td></tr>")
    history_table = f"<table>{''.join(events)}</table>" if events else '<p class="muted">Chưa có sự kiện.</p>'

    info = [
        ("Kiểm tra gần nhất", _ago(status.get("last_check_at", ""), now)),
        ("Cập nhật trạng thái", _ago(status.get("updated_at", ""), now)),
        ("IP LAN", status.get("lan_ip") or "-"),
        ("Dải IPv6", status.get("prefix") or "-"),
        ("Chế độ", status.get("mode") or "-"),
        ("3proxy", status.get("process_text") or "-"),
        ("Watchdog chạy từ", _ago(status.get("watchdog_started_at", ""), now)),
        ("Chu kỳ kiểm tra", f"{interval // 60} phút"),
    ]
    info_rows = "".join(f"<tr><th>{_e(k)}</th><td>{_e(v)}</td></tr>" for k, v in info)

    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="{REFRESH_SECONDS}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Proxy – {_e(label)}</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #111827; background: #f9fafb; }}
  h1 {{ font-size: 20px; margin: 0 0 12px; }}
  h2 {{ font-size: 16px; margin: 24px 0 8px; }}
  .badge {{ display: inline-block; padding: 8px 16px; border-radius: 8px; color: #fff; font-size: 18px; font-weight: 600; background: {color}; }}
  .reason {{ margin: 10px 0 0; font-size: 15px; }}
  table {{ border-collapse: collapse; background: #fff; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 6px 10px; text-align: left; font-size: 14px; vertical-align: top; }}
  th {{ background: #f3f4f6; }}
  .ok {{ color: #15803d; font-weight: 600; }}
  .bad {{ color: #b91c1c; font-weight: 600; }}
  .muted {{ color: #6b7280; }}
  .mono {{ font-family: Consolas, monospace; }}
  .nowrap {{ white-space: nowrap; }}
  .todo {{ max-width: 960px; margin: 12px 0 0; padding: 10px 14px; background: #fff; border-left: 5px solid {color}; font-size: 15px; }}
  .guide {{ float: right; font-size: 15px; }}
  .button {{ display: inline-block; padding: 8px 14px; border-radius: 6px; background: #1d4ed8; color: #fff; font-size: 15px; text-decoration: none; }}
  .button:focus-visible {{ outline: 3px solid #93c5fd; outline-offset: 1px; }}
</style>
</head>
<body>
<a class="guide" href="/huong-dan">📘 Hướng dẫn cho người vận hành</a>
<h1>Trạng thái proxy</h1>
<span class="badge">{_e(label)}</span>
<p class="reason">{_e(status.get("message") or "")}</p>
<p class="todo"><b>Việc cần làm:</b> {_e(operator_hint(code))}</p>
{stale_note}
<p><a class="button" href="{LIST_PATH}">📋 Danh sách proxy</a></p>
<h2>Thông tin</h2>
<table>{info_rows}</table>
<h2>Các cổng</h2>
{ports_table}
<h2>Lịch sử (mới nhất ở trên)</h2>
{history_table}
<p><a href="/huong-dan">Hướng dẫn cho người vận hành</a> · <a href="/log">Xem log chi tiết của watchdog</a></p>
<p class="muted">Trang tự làm mới mỗi {REFRESH_SECONDS} giây. Dữ liệu thô: <a href="/status.json">/status.json</a></p>
</body>
</html>
"""


def read_log_tail(path: Path, max_lines: int = LOG_MAX_LINES, max_bytes: int = LOG_MAX_BYTES) -> list[str]:
    """Các dòng cuối của file log (chỉ đọc phần đuôi tối đa max_bytes). Không có file -> []."""
    try:
        with open(path, "rb") as handle:
            handle.seek(0, 2)
            size = handle.tell()
            handle.seek(max(0, size - max_bytes))
            data = handle.read()
    except OSError:
        return []
    lines = data.decode("utf-8", errors="replace").splitlines()
    if size > max_bytes and lines:
        lines = lines[1:]  # dòng đầu có thể bị cắt giữa chừng
    return lines[-max_lines:]


def render_log_html(lines: list[str], now: datetime | None = None) -> str:
    now = now or datetime.now()
    body = "\n".join(_e(line) for line in reversed(lines)) if lines else "Chưa có log."
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="{REFRESH_SECONDS}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log watchdog</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 24px; color: #111827; background: #f9fafb; }}
  h1 {{ font-size: 20px; margin: 0 0 8px; }}
  pre {{ background: #fff; border: 1px solid #e5e7eb; padding: 12px; font-family: Consolas, monospace; font-size: 13px;
        white-space: pre-wrap; word-break: break-word; }}
  .muted {{ color: #6b7280; }}
</style>
</head>
<body>
<h1>Log watchdog</h1>
<p><a href="/">&larr; Về trang trạng thái</a></p>
<p class="muted">{len(lines)} dòng cuối của logs\\watchdog.log, mới nhất ở trên. Cập nhật lúc {now.strftime('%d/%m %H:%M:%S')},
tự làm mới mỗi {REFRESH_SECONDS} giây.</p>
<pre>{body}</pre>
</body>
</html>
"""


def is_client_allowed(client_ip: str, subnet: str) -> bool:
    try:
        address = ipaddress.ip_address(client_ip.split("%", 1)[0])
    except ValueError:
        return False
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    if address.is_loopback:
        return True
    if subnet:
        try:
            return address in ipaddress.ip_network(subnet, strict=False)
        except (ValueError, TypeError):
            return False
    return address.is_private


def parse_json_object(body: bytes) -> dict | None:
    """Nội dung POST phải là 1 đối tượng JSON (None = sai định dạng)."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def parse_password(body: bytes) -> str | None:
    data = parse_json_object(body)
    password = data.get("password") if data is not None else None
    return password if isinstance(password, str) else None


def make_server(host: str, port: int, get_status, get_subnet, get_log_lines=None, get_proxy_list=None,
                update_proxy_list=None, run_speed_test=None) -> ThreadingHTTPServer:
    """get_status() -> dict trạng thái; get_subnet() -> dải LAN được xem trang ("" = mọi dải riêng);
    get_log_lines() -> các dòng log cho trang /log (None = không có trang /log);
    get_proxy_list(ip máy gọi, mật khẩu) -> (mã HTTP, dict) cho trang /danh-sach (None = không có trang này);
    update_proxy_list(ip máy gọi, dict yêu cầu) -> (mã HTTP, dict): lưu fallback / blacklist (None = không cho sửa).
    run_speed_test(ip máy gọi, dict yêu cầu) -> (mã HTTP, dict): đo tốc độ đường mạng (None = không có)."""

    class Handler(BaseHTTPRequestHandler):
        server_version = "proxy-watchdog"
        timeout = REQUEST_TIMEOUT

        def _send(self, code: int, body: str, content_type: str) -> None:
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, code: int, payload: dict) -> None:
            self._send(code, json.dumps(payload, ensure_ascii=False), "application/json; charset=utf-8")

        def do_GET(self) -> None:  # noqa: N802 - tên do http.server quy định
            if not is_client_allowed(self.client_address[0], get_subnet()):
                self._send(403, "Chỉ máy trong LAN được xem.", "text/plain; charset=utf-8")
                return
            path = self.path.split("?", 1)[0]
            if path == "/":
                self._send(200, render_html(get_status()), "text/html; charset=utf-8")
            elif path == "/status.json":
                self._send(200, json.dumps(get_status(), ensure_ascii=False, indent=2), "application/json; charset=utf-8")
            elif path == "/huong-dan":
                self._send(200, render_guide_html(BASE_STYLE, str(get_status().get("lan_ip") or "")), "text/html; charset=utf-8")
            elif path == "/log" and get_log_lines is not None:
                self._send(200, render_log_html(get_log_lines()), "text/html; charset=utf-8")
            elif path == LIST_PATH and get_proxy_list is not None:
                self._send(200, render_list_html(BASE_STYLE), "text/html; charset=utf-8")
            else:
                self._send(404, "Không có trang này.", "text/plain; charset=utf-8")

        def _discard_body(self) -> None:
            """Đọc bỏ phần thân yêu cầu trước khi từ chối sớm. Windows: đóng kết nối khi còn dữ liệu chưa đọc
            -> gửi RST, máy gọi có thể mất luôn câu trả lời (WinError 10053). Chỉ đọc khi độ dài hợp lệ và nhỏ."""
            length = self.headers.get("Content-Length", "")
            if not (length.isascii() and length.isdigit()) or len(length) > 9 or int(length) > MAX_UPDATE_BYTES:
                return
            try:
                self.rfile.read(int(length))
            except OSError:
                self.close_connection = True

        def do_POST(self) -> None:  # noqa: N802 - tên do http.server quy định
            if not is_client_allowed(self.client_address[0], get_subnet()):
                self._discard_body()
                self._send_json(403, {"error": "Chỉ máy trong LAN được xem."})
                return
            if self.path == LIST_DATA_PATH and get_proxy_list is not None:
                limit = MAX_POST_BYTES
            elif self.path == LIST_UPDATE_PATH and update_proxy_list is not None:
                limit = MAX_UPDATE_BYTES
            elif self.path == LIST_SPEED_PATH and run_speed_test is not None:
                limit = MAX_POST_BYTES
            else:
                self._discard_body()
                self._send_json(404, {"error": "Không có trang này."})
                return
            # Bắt buộc JSON: trang web lạ không gửi được yêu cầu này bằng form thường
            length = self.headers.get("Content-Length", "")
            if self.headers.get_content_type() != "application/json" or not (length.isascii() and length.isdigit()):
                self._discard_body()
                self._send_json(400, {"error": "Yêu cầu không hợp lệ."})
                return
            if len(length) > 9 or int(length) > limit:
                self._send_json(413, {"error": "Yêu cầu quá lớn."})
                return
            try:
                body = self.rfile.read(int(length))
            except OSError:  # máy gọi ngắt kết nối hoặc gửi quá chậm
                self.close_connection = True
                return
            if self.path == LIST_UPDATE_PATH:
                data = parse_json_object(body)
                if data is None:
                    self._send_json(400, {"error": "Yêu cầu không hợp lệ."})
                    return
                self._send_json(*update_proxy_list(self.client_address[0], data))
                return
            if self.path == LIST_SPEED_PATH:
                data = parse_json_object(body)
                if data is None:
                    self._send_json(400, {"error": "Yêu cầu không hợp lệ."})
                    return
                self._send_json(*run_speed_test(self.client_address[0], data))
                return
            password = parse_password(body)
            if password is None:
                self._send_json(400, {"error": "Yêu cầu không hợp lệ."})
                return
            self._send_json(*get_proxy_list(self.client_address[0], password))

        def log_message(self, format, *args) -> None:  # noqa: A002 - không ghi log từng lượt xem trang
            return

    return _ExclusiveServer((host, port), Handler)


class _ExclusiveServer(ThreadingHTTPServer):
    """Giữ cổng độc quyền: trên Windows SO_REUSEADDR cho 2 tiến trình cùng mở 1 cổng -> tắt đi,
    dùng SO_EXCLUSIVEADDRUSE. Nhờ vậy mở cổng thất bại = đã có watchdog khác đang chạy."""

    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self) -> None:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()
