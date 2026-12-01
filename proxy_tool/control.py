"""
File: proxy_tool/control.py
Ngày cập nhật: 2026-11-25
Chức năng: Lưu "ý định" chạy / tắt proxy cho watchdog và khóa thao tác giữa các script.
  - Ý định (state/watchdog_desired.json): setup_proxy.py chạy xong -> "running"; cleanup_proxy.py -> "stopped".
    Watchdog chỉ tự dựng lại proxy khi ý định = "running" (gỡ chủ động thì không dựng lại).
  - Khóa thao tác (state/ops.lock): setup / cleanup / watchdog không sửa hệ thống cùng lúc.
    Khóa do hệ điều hành giữ theo tiến trình -> tiến trình chết là khóa tự nhả, không bị khóa treo.
Các hàm / class chính:
  - get_desired(path, has_state): "running" | "stopped"
  - set_desired(path, value, by)
  - OperationLock(path, timeout): context manager khóa thao tác; LockTimeout khi chờ quá lâu
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime
from pathlib import Path

RUNNING = "running"
STOPPED = "stopped"
DESIRED_VALUES = (RUNNING, STOPPED)


def get_desired(path: Path, has_state: bool) -> str:
    """Đọc ý định. Chưa có file (vd proxy được tạo trước khi có watchdog) -> suy ra từ việc có file trạng thái."""
    path = Path(path)
    try:
        value = json.loads(path.read_text(encoding="utf-8")).get("desired")
    except (OSError, ValueError, AttributeError):
        value = None
    if value in DESIRED_VALUES:
        return value
    return RUNNING if has_state else STOPPED


def set_desired(path: Path, value: str, by: str) -> None:
    if value not in DESIRED_VALUES:
        raise ValueError(f"desired phải là một trong: {', '.join(DESIRED_VALUES)}")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "desired": value,
        "by": by,
        "updated_at": datetime.now().isoformat(timespec="seconds"),
        "_meta": {
            "file": "watchdog_desired.json",
            "description": "Ý định chạy / tắt proxy cho watchdog. setup_proxy.py ghi running, cleanup_proxy.py ghi stopped.",
        },
    }
    temp_path = path.with_suffix(path.suffix + ".tmp")
    temp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp_path, path)


class LockTimeout(RuntimeError):
    """Chờ khóa thao tác quá lâu (đang có script khác sửa hệ thống)."""


def _try_lock(handle) -> bool:
    try:
        import msvcrt  # noqa: PLC0415 - chỉ có trên Windows

        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        return True
    except ImportError:
        import fcntl  # noqa: PLC0415 - dự phòng cho hệ khác Windows (chỉ dùng khi chạy test)

        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False
    except OSError:
        return False


def _unlock(handle) -> None:
    try:
        import msvcrt  # noqa: PLC0415

        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    except ImportError:
        import fcntl  # noqa: PLC0415

        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


class OperationLock:
    """Khóa thao tác dùng chung giữa setup / cleanup / watchdog (khác tiến trình)."""

    def __init__(self, path: Path, timeout: float = 300.0, poll: float = 1.0, sleep=time.sleep, clock=time.monotonic):
        self.path = Path(path)
        self.timeout = timeout
        self.poll = poll
        self._sleep = sleep
        self._clock = clock
        self._handle = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(self.path, "a+b")  # noqa: SIM115 - giữ mở trong suốt thời gian khóa
        deadline = self._clock() + self.timeout
        while not _try_lock(handle):
            if self._clock() >= deadline:
                handle.close()
                raise LockTimeout(
                    "Đang có thao tác khác (setup / cleanup / watchdog) sửa hệ thống. Chờ một lát rồi chạy lại."
                )
            self._sleep(self.poll)
        self._handle = handle

    def release(self) -> None:
        if self._handle is not None:
            _unlock(self._handle)
            self._handle.close()
            self._handle = None

    def __enter__(self) -> "OperationLock":
        self.acquire()
        return self

    def __exit__(self, *exc) -> None:
        self.release()
