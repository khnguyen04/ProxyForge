"""
File: apply_config.py
Ngày cập nhật: 2026-12-02
Chức năng: Áp dụng thay đổi cấu hình 3proxy (fallback IPv4 theo cổng, blacklist, user/pass trong .env)
  mà KHÔNG đổi IPv6: dựng lại 3proxy.cfg + danh sách proxy từ file trạng thái (giữ nguyên IPv6 và cổng
  của từng proxy) rồi chạy lại 3proxy (chạy ngầm, như watchdog). 3proxy mới không chạy được -> tự trả lại
  cấu hình cũ và chạy lại bản cũ.
  Trang /danh-sach (watchdog) gọi apply_to_running() sau khi lưu lựa chọn fallback.
  Không dùng được khi đổi SO_LUONG_PROXY / PORT_BAT_DAU / PROXY_TYPE / SOCKS_PORT_OFFSET / IP LAN / MODE
  -> những thay đổi đó phải chạy setup_proxy.py (IPv6 sẽ đổi).
Các hàm chính:
  - check_state_compatible(settings, state): lỗi chặn (danh sách rỗng = dùng được state hiện tại)
  - state_warnings(settings, state): cảnh báo không chặn (vd MODE khác lúc setup)
  - entries_from_state(state): danh sách ProxyEntry đang chạy
  - apply_to_running(settings, choice, log): dựng lại cfg + chạy lại 3proxy, trả về PID (lỗi -> ApplyError)
  - run_apply(): chạy tay, trả về mã thoát (0 = thành công)
Cách chạy (PowerShell "Run as administrator", tại thư mục dự án):
  .venv\\Scripts\\python -X utf8 apply_config.py
"""
from __future__ import annotations

import sys
import time
from datetime import datetime
from pathlib import Path

import setup_proxy
from proxy_tool import control, paths, process_tools, windows_net
from proxy_tool import state as state_store
from proxy_tool.proxy_config import ProxyEntry
from proxy_tool.settings import Settings, load_settings, validate_settings


class ApplyError(Exception):
    """Lỗi làm dừng việc áp dụng cấu hình (thông báo đã sẵn sàng để in)."""


def entries_from_state(state: dict) -> list[ProxyEntry]:
    return [ProxyEntry.from_dict(item) for item in state.get("entries") or []]


def check_state_compatible(settings: Settings, state: dict) -> list[str]:
    """So cấu hình hiện tại với lần setup đang chạy. Khác số lượng / cổng / loại / IP LAN -> phải setup lại."""
    need_setup = " -> phải chạy setup_proxy.py (IPv6 sẽ đổi), hoặc trả config.py về như lúc setup."
    errors: list[str] = []
    if state.get("proxy_type") != settings.proxy_type:
        errors.append(f"PROXY_TYPE = {settings.proxy_type}, lúc setup là {state.get('proxy_type')}{need_setup}")
    entries = entries_from_state(state)
    if len(entries) != settings.count:
        errors.append(f"SO_LUONG_PROXY = {settings.count}, đang chạy {len(entries)} proxy{need_setup}")
    elif not errors:
        wrong = [
            entry for entry in entries
            if (entry.http_port, entry.socks_port) != (settings.http_port(entry.index), settings.socks_port(entry.index))
        ]
        if wrong:
            errors.append(f"Cổng trong config.py khác cổng đang chạy (vd proxy số {wrong[0].index + 1}){need_setup}")
    if settings.lan_ip and settings.lan_ip != state.get("lan_ip"):
        errors.append(f"IP_LAN_LAPTOP = {settings.lan_ip}, lúc setup là {state.get('lan_ip')}{need_setup}")
    if not state.get("lan_ip") or not state.get("lan_subnet"):
        errors.append("File trạng thái thiếu IP LAN / dải LAN -> chạy setup_proxy.py.")
    return errors


def state_warnings(settings: Settings, state: dict) -> list[str]:
    warnings: list[str] = []
    if state.get("mode") and state.get("mode") != settings.mode:
        warnings.append(
            f"MODE trong config.py là {settings.mode}, lúc setup là {state.get('mode')}. "
            "Lệnh này KHÔNG đổi MODE (IPv6 vẫn gắn như cũ); muốn đổi phải chạy setup_proxy.py."
        )
    return warnings


def _read_existing(files: list[Path]) -> dict[Path, str | None]:
    """Lưu nội dung file cũ để trả lại khi 3proxy mới không chạy được (None = file chưa có)."""
    return {path: (path.read_text(encoding="ascii") if path.is_file() else None) for path in files}


def _restore(backup: dict[Path, str | None]) -> None:
    for path, content in backup.items():
        if content is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(content, encoding="ascii")


def _stop_current(state: dict, log) -> None:
    pid = state.get("process_pid")
    if pid and process_tools.is_3proxy_running(pid):
        log(f"[*] Dừng 3proxy đang chạy (PID {pid})...")
        if not process_tools.stop_process(pid):
            raise ApplyError(f"Không dừng được 3proxy PID {pid} (cần quyền Administrator).")
        time.sleep(1)


def _start(exe: Path, settings: Settings) -> process_tools.StartResult:
    busy = windows_net.get_listening_ports(settings.all_ports())
    if busy:
        raise ApplyError(f"{len(busy)} cổng proxy đang bị chương trình khác giữ (vd {busy[0]}) - có thể còn 3proxy cũ.")
    return process_tools.start_3proxy_detailed(exe, paths.CFG_FILE, paths.ROOT, background=True)


def _save_started(state: dict, started: process_tools.StartResult) -> None:
    state.update(
        process_pid=started.pid, process_background=True, process_detached=started.detached_from_job,
        process_started_at=datetime.now().isoformat(timespec="seconds"),
    )
    state_store.save_state(paths.STATE_FILE, state)


def apply_to_running(settings: Settings, choice=None, log=setup_proxy.log) -> int:
    """Dựng lại 3proxy.cfg + danh sách (giữ IPv6, cổng) rồi chạy lại 3proxy. Trả về PID mới.
    Người gọi phải giữ khóa thao tác (control.OperationLock). Lỗi -> ApplyError (3proxy cũ vẫn chạy
    hoặc đã được chạy lại với cấu hình cũ). choice: lựa chọn fallback (None = đọc file đã lưu)."""
    errors = validate_settings(settings)
    if errors:
        raise ApplyError("Cấu hình chưa hợp lệ: " + "; ".join(errors))
    try:
        exe = setup_proxy.ensure_environment(settings)
    except setup_proxy.SetupError as exc:
        raise ApplyError(str(exc)) from exc
    state = state_store.load_state(paths.STATE_FILE)
    if not state or state.get("status") != "running":
        raise ApplyError("Chưa có proxy đang chạy (không có file trạng thái 'running') -> chạy setup_proxy.py.")
    problems = check_state_compatible(settings, state)
    if problems:
        raise ApplyError("Không áp dụng được: " + " | ".join(problems))
    for warning in state_warnings(settings, state):
        log(f"[!] {warning}")

    entries = entries_from_state(state)
    targets = [paths.CFG_FILE] + [paths.list_file(kind) for kind, on in
                                  (("http", settings.has_http), ("socks5", settings.has_socks)) if on]
    backup = _read_existing(targets)
    setup_proxy.write_outputs(settings, entries, state["lan_ip"], state["lan_subnet"], choice)
    log(f"[+] Đã ghi lại {paths.CFG_FILE.relative_to(paths.ROOT)} ({len(entries)} proxy, IPv6 giữ nguyên).")

    _stop_current(state, log)
    try:
        started = _start(exe, settings)
    except process_tools.ProcessError as exc:
        log(f"[LỖI] 3proxy không chạy được với cấu hình mới: {exc}")
        log("[*] Trả lại cấu hình cũ và chạy lại 3proxy...")
        _restore(backup)
        old = _start(exe, settings)
        _save_started(state, old)
        raise ApplyError(f"3proxy không chạy được với cấu hình mới ({exc}). Đã chạy lại bản cũ, PID {old.pid}.") from exc

    state["use_auth"] = settings.use_auth
    _save_started(state, started)
    return started.pid


def run_apply() -> int:
    log = setup_proxy.log
    log("=== ÁP DỤNG CẤU HÌNH 3PROXY (GIỮ NGUYÊN IPv6) ===")
    try:
        settings = load_settings(env_file=paths.ENV_FILE)
        pid = apply_to_running(settings, log=log)
    except (ApplyError, windows_net.PowerShellError, process_tools.ProcessError, RuntimeError, OSError, ValueError) as exc:
        log(f"[LỖI] {exc}")
        return 1
    log(f"[OK] 3proxy chạy ngầm, PID {pid}. Fallback IPv4 theo cổng + blacklist lấy từ trang /danh-sach"
        " (chưa lưu lần nào thì theo config.py).")
    log("  Kiểm tra: .venv\\Scripts\\python -X utf8 check_proxy.py")
    return 0


def main() -> int:
    try:
        with control.OperationLock(paths.OPS_LOCK_FILE, timeout=300):
            return run_apply()
    except control.LockTimeout as exc:
        log_error = setup_proxy.log
        log_error(f"[LỖI] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
