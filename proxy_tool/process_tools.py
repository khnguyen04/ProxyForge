"""
File: proxy_tool/process_tools.py
Ngày cập nhật: 2026-11-25
Chức năng: Chạy và dừng 3proxy.exe. Chỉ dừng tiến trình khi PID đúng là 3proxy.exe
  (tránh tắt nhầm chương trình khác dùng lại PID cũ).
  Hai cách chạy:
  - Cửa sổ riêng (chạy tay setup_proxy.py): đóng cửa sổ = dừng proxy.
  - Chạy ngầm (watchdog, tài khoản SYSTEM qua Task Scheduler): không cửa sổ, TÁCH khỏi job của task
    để 3proxy không bị tắt theo khi task watchdog dừng / khởi động lại. Nếu Windows không cho tách
    (job không cho breakaway) thì chạy lại không tách và báo cho người gọi biết.
Các hàm / class chính:
  - StartResult: PID + đã tách khỏi job hay chưa
  - background_flags(breakaway): cờ CreateProcess khi chạy ngầm
  - start_3proxy(exe, cfg, cwd, background): chạy 3proxy, trả về PID
  - start_3proxy_detailed(...): như trên, trả về StartResult
  - parse_tasklist_csv(text): lấy tên chương trình từ kết quả tasklist
  - is_3proxy_running(pid): PID còn chạy và đúng là 3proxy.exe?
  - stop_process(pid): dừng tiến trình theo PID
"""
from __future__ import annotations

import csv
import io
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

CREATE_NEW_CONSOLE = 0x00000010
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
CREATE_NO_WINDOW = 0x08000000
ERROR_ACCESS_DENIED = 5
THREEPROXY_IMAGE = "3proxy.exe"


class ProcessError(RuntimeError):
    """Lỗi khi chạy / dừng 3proxy."""


@dataclass(frozen=True)
class StartResult:
    pid: int
    background: bool
    detached_from_job: bool


def background_flags(breakaway: bool) -> int:
    flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
    if breakaway:
        flags |= CREATE_BREAKAWAY_FROM_JOB
    return flags


def _is_access_denied(exc: OSError) -> bool:
    return getattr(exc, "winerror", None) == ERROR_ACCESS_DENIED or getattr(exc, "errno", None) == 13


def start_3proxy_detailed(
    exe: Path, cfg: Path, cwd: Path, background: bool = False, wait_seconds: float = 2.0,
    popen=subprocess.Popen, sleep=time.sleep,
) -> StartResult:
    command = [str(exe), str(cfg)]
    detached = False
    if background:
        common = {"cwd": str(cwd), "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
        try:
            process = popen(command, creationflags=background_flags(breakaway=True), **common)
            detached = True
        except OSError as exc:
            if not _is_access_denied(exc):
                raise
            # Job của Task Scheduler không cho tách -> vẫn chạy, nhưng 3proxy sẽ dừng theo khi task dừng
            process = popen(command, creationflags=background_flags(breakaway=False), **common)
    else:
        process = popen(command, cwd=str(cwd), creationflags=CREATE_NEW_CONSOLE)
    sleep(wait_seconds)
    code = process.poll()
    if code is not None:
        raise ProcessError(f"3proxy thoát ngay với mã {code}. Xem log trong thư mục logs\\ hoặc kiểm tra 3proxy.cfg.")
    return StartResult(pid=int(process.pid), background=background, detached_from_job=detached)


def start_3proxy(exe: Path, cfg: Path, cwd: Path, wait_seconds: float = 2.0, popen=subprocess.Popen, sleep=time.sleep,
                 background: bool = False) -> int:
    """Chạy 3proxy (mặc định trong cửa sổ console riêng: đóng cửa sổ = dừng proxy). Trả về PID."""
    return start_3proxy_detailed(exe, cfg, cwd, background, wait_seconds, popen, sleep).pid


def parse_tasklist_csv(text: str) -> str | None:
    """`tasklist /FO CSV /NH` -> tên chương trình của dòng đầu (None nếu không có tiến trình)."""
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 2 and row[1].strip().isdigit():
            return row[0].strip()
    return None


def is_3proxy_running(pid: int, runner=subprocess.run) -> bool:
    proc = runner(["tasklist", "/FI", f"PID eq {int(pid)}", "/FO", "CSV", "/NH"], capture_output=True, timeout=30)
    output = proc.stdout.decode("utf-8", errors="replace") if isinstance(proc.stdout, bytes) else str(proc.stdout or "")
    name = parse_tasklist_csv(output)
    return bool(name) and name.lower() == THREEPROXY_IMAGE


def stop_process(pid: int, runner=subprocess.run) -> bool:
    proc = runner(["taskkill", "/PID", str(int(pid)), "/F"], capture_output=True, timeout=30)
    return proc.returncode == 0
