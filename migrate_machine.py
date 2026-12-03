"""
File: migrate_machine.py
Ngày cập nhật: 2026-12-03
Chức năng: Chuyển proxy sang máy khác cùng modem mà GIỮ NGUYÊN IPv6 của từng proxy.
  - Máy cũ (trong thư mục dự án): đóng gói các file KHÔNG có trên git vào output\\<tên dự án>-chuyen-may\\ + file .zip cùng tên:
      config.py, .env (user/pass, mật khẩu trang danh sách), bin\\ (3proxy.exe), state\\ipv6-backup\\ipv6_pinned.json
      (bản lưu IPv6, làm mới từ proxy đang chạy trước khi gói), state\\ipv4_fallback.json (fallback / blacklist trên trang).
      Kèm manifest.json (mã băm từng file) và khoi_phuc.py (bản sao file này).
  - Máy mới: giải nén thư mục gói CẠNH thư mục clone từ GitHub rồi chạy 1 lệnh: python <thư mục gói>\\khoi_phuc.py
      -> tự tìm thư mục clone, kiểm tra mã băm, chép file vào đúng chỗ (file khác đang có -> đổi tên ...truoc-chuyen-may),
      đặt git skip-worktree cho config.py, kiểm tra CARD_MANG có trên máy, TỰ TẠO .venv (nếu chưa có, cần Python 3.12)
      và CHẠY TEST của dự án; test lỗi -> dừng, báo không chạy setup. In các lệnh còn lại (setup, check, watchdog).
  - KHÔNG chép state\\proxy_state.json (trạng thái máy cũ: PID, tường lửa) và log, số liệu sức khỏe mạng của máy cũ.
  Gói có mật khẩu (.env, config) -> không gửi lên chat / mạng, xóa sau khi chuyển xong.
Các hàm chính:
  - pack(root, out_dir, clock): đóng gói, trả về (thư mục gói, file zip)
  - restore(package_dir, target, run_git, list_adapters, log, clock, make_venv, run_tests): chép vào thư mục clone,
    tạo venv + chạy test, trả về mã thoát (1 = test lỗi)
  - find_target(package_dir): tìm thư mục clone cạnh thư mục gói (giải nén kiểu Windows có thể lồng thêm 1 cấp)
  - main(argv, script_path): "pack" | "restore [--dich <thư mục clone>]"; bản khoi_phuc.py chạy không tham số = restore
Cách chạy:
  Máy cũ : .venv\\Scripts\\python -X utf8 migrate_machine.py pack
  Máy mới: python <thư mục gói>\\khoi_phuc.py            (hoặc thêm --dich <thư mục clone>)
Chỉ dùng thư viện chuẩn; phần khôi phục không import proxy_tool (chạy được bằng Python chưa có venv).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path

PACKAGE_SUFFIX = "-chuyen-may"
MANIFEST = "manifest.json"
FILES_DIR = "files"
RESTORE_SCRIPT = "khoi_phuc.py"
BACKUP_SUFFIX = ".truoc-chuyen-may"
PINS_REL = "state/ipv6-backup/ipv6_pinned.json"
REQUIRED = ("config.py", PINS_REL)
OPTIONAL = (".env", "state/ipv4_fallback.json")
FORMAT_VERSION = 1


class MigrateError(Exception):
    """Lỗi làm dừng đóng gói / khôi phục (thông báo tiếng Việt, sẵn sàng để in)."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_project(folder: Path) -> bool:
    return (folder / "setup_proxy.py").is_file() and (folder / "proxy_tool").is_dir()


# ---------------- máy cũ: đóng gói ----------------
def _refresh_pins(root: Path) -> None:
    """Làm mới bản lưu IPv6 từ proxy đang chạy (nếu có state\\proxy_state.json)."""
    sys.path.insert(0, str(root))
    from proxy_tool import ipv6_pins  # noqa: PLC0415 - chỉ cần khi đóng gói trong thư mục dự án

    state_file = root / "state" / "proxy_state.json"
    if state_file.is_file():
        state = json.loads(state_file.read_text(encoding="utf-8"))
        if state.get("status") == "running":
            ipv6_pins.save_from_state(root / PINS_REL, state, reason="migrate_machine pack")


def _pins_summary(path: Path) -> tuple[str, int]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return str(data.get("prefix", "")), len(data.get("entries") or [])


def pack(root: Path, out_dir: Path | None = None, clock=datetime.now, log=None) -> tuple[Path, Path]:
    log = log or print
    root = Path(root).resolve()
    if not _is_project(root):
        raise MigrateError(f"{root} không phải thư mục dự án (thiếu setup_proxy.py / proxy_tool).")
    out_dir = Path(out_dir) if out_dir else root / "output"
    _refresh_pins(root)
    if not (root / PINS_REL).is_file():
        raise MigrateError(f"Chưa có bản lưu IPv6 {PINS_REL}. Cài lại watchdog bản mới (hoặc chạy setup) rồi đóng gói lại.")

    files = [rel for rel in REQUIRED if (root / rel).is_file()]
    missing = [rel for rel in REQUIRED if rel not in files]
    if missing:
        raise MigrateError(f"Thiếu file bắt buộc: {', '.join(missing)}")
    files += [rel for rel in OPTIONAL if (root / rel).is_file()]
    bin_dir = root / "bin"
    if not (bin_dir / "3proxy.exe").is_file():
        raise MigrateError("Không thấy bin\\3proxy.exe.")
    files += sorted(p.relative_to(root).as_posix() for p in bin_dir.rglob("*") if p.is_file())

    name = root.name + PACKAGE_SUFFIX
    package = out_dir / name
    if package.exists():
        if not (package / MANIFEST).is_file():
            raise MigrateError(f"{package} đã có và không phải gói chuyển máy -> không xóa. Đổi tên / xóa tay rồi chạy lại.")
        shutil.rmtree(package)
    (package / FILES_DIR).mkdir(parents=True)

    entries = []
    for rel in files:
        target = package / FILES_DIR / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / rel, target)
        entries.append({"path": rel, "size": target.stat().st_size, "sha256": _sha256(target)})
    shutil.copy2(Path(__file__).resolve(), package / RESTORE_SCRIPT)

    prefix, count = _pins_summary(root / PINS_REL)
    manifest = {
        "_meta": {"file": MANIFEST, "description": "Danh sách file của gói chuyển máy (migrate_machine.py).",
                  "version": FORMAT_VERSION},
        "created_at": clock().isoformat(timespec="seconds"),
        "source_folder": root.name,
        "ipv6_prefix": prefix,
        "ipv6_count": count,
        "files": entries,
    }
    (package / MANIFEST).write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    zip_path = out_dir / f"{name}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(package.rglob("*")):
            if path.is_file():
                archive.write(path, f"{name}/{path.relative_to(package).as_posix()}")

    log(f"[OK] Đã đóng gói {len(entries)} file, {count} IPv6 (dải {prefix}).")
    for entry in entries:
        log(f"     - {entry['path']}")
    if not (root / ".env").is_file():
        log("[!] Không có .env (proxy không user/pass?) -> gói không có .env.")
    log(f"     Thư mục: {package}")
    log(f"     File zip: {zip_path}")
    log("     Gói có mật khẩu (.env, config): chỉ chép bằng USB / thư mục chia sẻ trong nhà, xóa sau khi chuyển xong.")
    return package, zip_path


# ---------------- máy mới: khôi phục ----------------
def find_target(package_dir: Path) -> Path:
    """Thư mục clone cạnh thư mục gói. Giải nén "Extract All" của Windows có thể lồng thêm 1 cấp -> xét tới 3 cấp cha."""
    package_dir = Path(package_dir).resolve()
    level = package_dir
    for _ in range(3):
        parent = level.parent
        if parent == level:
            break
        found = [d for d in sorted(parent.iterdir()) if d.is_dir() and d != level and _is_project(d)]
        if len(found) == 1:
            return found[0]
        if len(found) > 1:
            names = ", ".join(d.name for d in found)
            raise MigrateError(f"Thấy nhiều thư mục dự án cạnh gói ({names}). Chạy lại với --dich <thư mục clone>.")
        level = parent
    raise MigrateError("Không thấy thư mục clone cạnh thư mục gói. Đặt thư mục gói cùng cấp với thư mục clone, "
                       "hoặc chạy lại với --dich <thư mục clone>.")


def _backup_name(path: Path, clock=datetime.now) -> Path:
    candidate = path.with_name(path.name + BACKUP_SUFFIX)
    if candidate.exists():
        candidate = path.with_name(f"{path.name}{BACKUP_SUFFIX}-{clock():%Y%m%d-%H%M%S}")
    return candidate


def _run_git(target: Path, args: list[str]) -> tuple[bool, str]:
    try:
        done = subprocess.run(["git", "-C", str(target), *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return done.returncode == 0, (done.stdout + done.stderr).strip()


def _list_adapters() -> list[str] | None:
    """Tên các card mạng trên máy (None = không đọc được, vd không phải Windows)."""
    if sys.platform != "win32":
        return None
    command = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-NetAdapter | ForEach-Object { $_.Name }"
    try:
        done = subprocess.run(["powershell", "-NoProfile", "-Command", command], capture_output=True,
                              timeout=30, encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    return [line.strip() for line in done.stdout.splitlines() if line.strip()]


def _read_config(path: Path) -> dict:
    try:
        values = runpy.run_path(str(path))
    except Exception:  # noqa: BLE001 - config lỗi cú pháp thì setup sẽ báo, ở đây chỉ bỏ qua bước kiểm tra
        return {}
    return {key: values.get(key) for key in ("CARD_MANG", "IP_LAN_LAPTOP", "SO_LUONG_PROXY", "MODE")}


def _venv_python(target: Path) -> Path:
    folder = "Scripts" if sys.platform == "win32" else "bin"
    name = "python.exe" if sys.platform == "win32" else "python"
    return target / ".venv" / folder / name


def _make_venv(target: Path) -> tuple[bool, str]:
    try:
        done = subprocess.run([sys.executable, "-m", "venv", str(target / ".venv")], capture_output=True,
                              timeout=300, encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    return done.returncode == 0, (done.stdout + done.stderr).strip()


def _run_tests(target: Path) -> tuple[bool, str]:
    """Chạy unittest của dự án bằng Python trong venv. Trả về (đạt?, dòng tóm tắt "Ran N tests ... OK / FAILED")."""
    command = [str(_venv_python(target)), "-X", "utf8", "-m", "unittest", "discover", "-s", "tests", "-t", "."]
    try:
        done = subprocess.run(command, cwd=str(target), capture_output=True, timeout=600,
                              encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"không chạy được test: {exc}"
    lines = [line.strip() for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    ran = next((line for line in reversed(lines) if line.startswith("Ran ")), "")
    result = lines[-1] if lines else "(không có kết quả)"
    return done.returncode == 0, f"{ran} - {result}" if ran else result


def _prepare_venv(target: Path, make_venv, log) -> bool:
    """Có .venv thì dùng luôn; chưa có thì tạo bằng Python đang chạy script này. True = venv dùng được."""
    if _venv_python(target).is_file():
        log("[OK] Đã có .venv.")
        return True
    if sys.version_info < (3, 12):
        log(f"[!] Python đang chạy là {sys.version.split()[0]}, dự án cần Python 3.12 -> chưa tạo .venv. "
            "Cài Python 3.12 rồi chạy lại khoi_phuc.py.")
        return False
    log(f"[*] Tạo .venv bằng Python {sys.version.split()[0]} (không cần cài thư viện ngoài)...")
    ok, text = make_venv(target)
    if not ok:
        log(f"[!] Tạo .venv lỗi: {text[-300:]}")
        return False
    log("[OK] Đã tạo .venv.")
    return True


def restore(package_dir: Path, target: Path | None = None, run_git=None, list_adapters=None,
            log=None, clock=datetime.now, make_venv=None, run_tests=None) -> int:
    log = log or print
    run_git = run_git or _run_git
    list_adapters = list_adapters or _list_adapters
    make_venv = make_venv or _make_venv
    run_tests = run_tests or _run_tests
    package_dir = Path(package_dir).resolve()
    manifest_path = package_dir / MANIFEST
    if not manifest_path.is_file():
        raise MigrateError(f"Không thấy {MANIFEST} trong {package_dir} (giải nén chưa đủ?).")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("files") or []

    broken = []
    for entry in entries:
        source = package_dir / FILES_DIR / entry["path"]
        if not source.is_file() or _sha256(source) != entry["sha256"]:
            broken.append(entry["path"])
    if broken:
        raise MigrateError(f"File trong gói bị thiếu / hỏng khi chép: {', '.join(broken)}. Chép lại file zip rồi giải nén lại.")

    target = Path(target).resolve() if target else find_target(package_dir)
    if not _is_project(target):
        raise MigrateError(f"{target} không phải thư mục dự án (thiếu setup_proxy.py / proxy_tool).")
    log(f"[*] Gói từ máy cũ ({manifest.get('source_folder')}, {manifest.get('created_at')}): "
        f"{manifest.get('ipv6_count')} IPv6, dải {manifest.get('ipv6_prefix')}")
    log(f"[*] Chép vào: {target}")

    for entry in entries:
        rel = entry["path"]
        source = package_dir / FILES_DIR / rel
        dest = target / rel
        if dest.is_file() and _sha256(dest) == entry["sha256"]:
            log(f"    = {rel} (đã giống, bỏ qua)")
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            backup = _backup_name(dest, clock)
            os.replace(dest, backup)
            log(f"    + {rel} (file cũ đổi tên thành {backup.name})")
        else:
            log(f"    + {rel}")
        shutil.copy2(source, dest)

    ok, text = run_git(target, ["update-index", "--skip-worktree", "config.py"])
    if ok:
        log("[OK] git: config.py đặt skip-worktree (git pull không ghi đè cấu hình máy này).")
    else:
        log(f"[!] Chưa đặt được skip-worktree cho config.py ({text or 'không chạy được git'}). Chạy tay trong thư mục clone:")
        log("      git update-index --skip-worktree config.py")

    config = _read_config(target / "config.py")
    card = config.get("CARD_MANG")
    adapters = list_adapters()
    if card and adapters is not None and card not in adapters:
        log(f'[!] CARD_MANG = "{card}" KHÔNG có trên máy này. Card đang có: {", ".join(adapters) or "(không có)"}.')
        log("    Sửa CARD_MANG trong config.py thành card đang nối mạng trước khi chạy setup.")
    elif card:
        log(f'[OK] CARD_MANG = "{card}" có trên máy này.')
    if config.get("IP_LAN_LAPTOP"):
        log(f"[*] IP_LAN_LAPTOP = {config['IP_LAN_LAPTOP']}: máy này phải nhận đúng IP đó (sửa bản ghi IP cố định trên modem "
            "sang MAC máy này) thì setup mới chạy.")

    venv_ok = _prepare_venv(target, make_venv, log)
    tests_ok = None
    if venv_ok:
        log("[*] Chạy test của dự án (khoảng 10–20 giây, không đụng mạng / hệ thống)...")
        tests_ok, summary = run_tests(target)
        log(f"{'[OK]' if tests_ok else '[LỖI]'} Test: {summary}")

    python = r".venv\Scripts\python -X utf8"
    log("")
    if tests_ok is False:
        log("[!] Test LỖI -> KHÔNG chạy setup. Gửi kết quả cho người hỗ trợ. Chạy lại test để xem chi tiết:")
        log(f"  cd /d {target}" if sys.platform == "win32" else f"  cd {target}")
        log(f"  {python} -m unittest discover -s tests -t .")
        return 1
    log("[OK] Đã đặt file xong. Các bước còn lại (cmd / PowerShell quyền Administrator):")
    log(f"  cd /d {target}" if sys.platform == "win32" else f"  cd {target}")
    if not venv_ok:
        log("  python -m venv .venv")
        log(f"  {python} -m unittest discover -s tests -t .")
    total = config.get("SO_LUONG_PROXY") or "..."
    log(f"  {python} setup_proxy.py          (phải báo: Giữ nguyên {manifest.get('ipv6_count')}/{total} IPv6)")
    log(f"  {python} check_proxy.py")
    log(f"  {python} install_watchdog.py install")
    log("  Trước khi setup: máy cũ phải đã gỡ proxy (cleanup_proxy.py báo ĐÃ SẠCH), nếu không setup sẽ báo IPv6 trùng.")
    log("  Chuyển xong: xóa thư mục gói và file zip (có mật khẩu).")
    return 0


def _use_utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None, script_path: Path | None = None) -> int:
    _use_utf8_console()
    script_dir = Path(script_path or __file__).resolve().parent
    in_package = (script_dir / MANIFEST).is_file()
    parser = argparse.ArgumentParser(description="Chuyển proxy sang máy khác, giữ nguyên IPv6 từng proxy.")
    parser.add_argument("command", nargs="?", choices=["pack", "restore"],
                        help="pack = đóng gói ở máy cũ; restore = chép vào thư mục clone ở máy mới")
    parser.add_argument("--dich", dest="target", help="thư mục clone ở máy mới (mặc định: tự tìm cạnh thư mục gói)")
    args = parser.parse_args(argv)
    command = args.command or ("restore" if in_package else None)
    try:
        if command == "pack":
            pack(script_dir)
            return 0
        if command == "restore":
            if not in_package:
                raise MigrateError(f"Chạy khôi phục bằng file {RESTORE_SCRIPT} trong thư mục gói đã giải nén.")
            return restore(script_dir, args.target)
    except (MigrateError, OSError, ValueError) as exc:
        print(f"[LỖI] {exc}")
        return 1
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
