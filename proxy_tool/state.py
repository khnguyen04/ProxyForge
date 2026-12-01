"""
File: proxy_tool/state.py
Ngày cập nhật: 2026-11-23
Chức năng: Đọc / ghi file trạng thái (state/proxy_state.json) - ghi lại MỌI thứ script đã tạo
  (IPv6 đã gắn, nhóm tường lửa, PID 3proxy, file đã sinh, danh sách IP gắn tay ban đầu)
  để gỡ chính xác và đối chiếu với trạng thái ban đầu. Không lưu mật khẩu.
Các hàm chính:
  - load_state(path): đọc trạng thái (None nếu chưa có)
  - save_state(path, state): ghi trạng thái (ghi file tạm rồi thay thế, tránh hỏng file)
  - delete_state(path): xóa file trạng thái
"""
from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path

STATE_VERSION = 1


def load_state(path: Path) -> dict | None:
    path = Path(path)
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def save_state(path: Path, state: dict) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = dict(state)
    data["_meta"] = {
        "file": "proxy_state.json",
        "updated_at": datetime.now().isoformat(timespec="seconds"),
        "description": "Trạng thái do setup_proxy.py ghi để cleanup_proxy.py gỡ đúng những gì đã tạo. Không sửa tay.",
        "version": STATE_VERSION,
    }
    temp_path = path.with_suffix(path.suffix + ".tmp")
    temp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp_path, path)


def delete_state(path: Path) -> None:
    Path(path).unlink(missing_ok=True)
