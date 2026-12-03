"""
File: setup_proxy.py
Ngày cập nhật: 2026-12-03
Chức năng: Tạo hệ thống IPv6 proxy bằng 3proxy trên Windows (viết lại từ script gốc của người dùng).
  Các bước: kiểm tra cấu hình -> gỡ lần chạy trước (nếu có, lưu IPv6 của nó vào bản lưu trước) -> nhận diện dải /64 của card
  -> chọn IPv6: cùng dải với bản lưu state\\ipv6-backup\\ipv6_pinned.json thì GIỮ ĐÚNG IPv6 cũ của từng proxy,
     chưa có thì sinh ngẫu nhiên (proxy_tool/ipv6_pins.py) -> gắn vào card (skipassource, MODE="test" thì gắn tạm)
  -> chờ IPv6 sẵn sàng -> mở tường lửa (chỉ 3proxy.exe, chỉ dải LAN) -> sinh 3proxy.cfg + danh sách proxy
  -> chạy 3proxy. Lỗi ở bất kỳ bước nào -> tự hoàn tác những gì đã làm.
  Chạy xong -> lưu IPv6 vào bản lưu + ghi ý định "running" cho watchdog. Watchdog cũng gọi run_setup() (3proxy chạy ngầm).
  Modem đổi dải /64 -> không giữ được IP cũ -> sinh mới, ghi dòng "[CẢNH BÁO] ..." (watchdog đưa lên trang) và lưu đè bản lưu.
Các hàm chính:
  - main(argv): chạy tay (giữ khóa thao tác để không chồng với watchdog / cleanup); --ip-moi = bỏ bộ IPv6 cũ, lấy mới
  - run_setup(background, new_ips): luồng chính, trả về mã thoát (0 = thành công)
  - choose_addresses(settings, prefix, existing, new_ips): chọn IPv6 theo bản lưu, ghi thông báo
  - set_log_sink(func): đổi nơi ghi thông báo (watchdog ghi vào log của nó)
  - ensure_environment(settings): kiểm tra Windows, quyền Admin, file 3proxy.exe
  - cleanup_previous_run(): gỡ lần chạy trước theo file trạng thái
  - detect_network(settings): IP LAN, dải LAN, dải IPv6 /64
  - check_ports(settings): cổng không bị Windows giữ riêng / không bị chương trình khác dùng
  - write_outputs(...): ghi 3proxy.cfg (kèm fallback IPv4 theo cổng, đọc state\\ipv4_fallback.json) và file danh sách cho Launcher
  - rollback(state): hoàn tác khi lỗi
Cách chạy (PowerShell "Run as administrator", tại thư mục dự án):
  .venv\\Scripts\\python -X utf8 setup_proxy.py            (giữ IPv6 cũ nếu có bản lưu cùng dải)
  .venv\\Scripts\\python -X utf8 setup_proxy.py --ip-moi   (bỏ bộ IPv6 cũ, lấy bộ mới; hỏi xác nhận)
"""
from __future__ import annotations

import argparse
import ipaddress
import sys
from datetime import datetime
from pathlib import Path

from proxy_tool import control, fallback, ip_tools, ipv6_pins, paths, process_tools, proxy_config, windows_net
from proxy_tool import state as state_store
from proxy_tool.settings import Settings, load_settings, validate_settings
from proxy_tool.teardown import remove_generated_files, teardown


WARNING_TAG = "[CẢNH BÁO]"  # watchdog đưa các dòng bắt đầu bằng nhãn này lên lịch sử trang trạng thái


class SetupError(Exception):
    """Lỗi làm dừng setup (thông báo đã sẵn sàng để in)."""


def _print(message: str) -> None:
    print(message, flush=True)


_log_sink = _print


def set_log_sink(func) -> None:
    """Đổi nơi ghi thông báo (None = in ra màn hình)."""
    global _log_sink
    _log_sink = func or _print


def log(message: str) -> None:
    _log_sink(message)


def ensure_environment(settings: Settings) -> Path:
    if sys.platform != "win32":
        raise SetupError("Script chỉ chạy trên Windows.")
    if not windows_net.is_admin():
        raise SetupError("Cần chạy bằng quyền Administrator (mở PowerShell bằng 'Run as administrator').")
    exe = Path(settings.threeproxy_exe)
    if not exe.is_absolute():
        exe = paths.ROOT / exe
    if not exe.is_file():
        raise SetupError(
            f"Không thấy 3proxy tại: {exe}\n"
            "    Tải bản Windows tại https://github.com/3proxy/3proxy/releases (file ...-x64.zip),\n"
            "    chép 3proxy.exe vào thư mục bin\\ của dự án."
        )
    return exe.resolve()


def cleanup_previous_run() -> list[str] | None:
    """Gỡ lần chạy trước (nếu còn). Trả về danh sách IP gắn tay ban đầu đã lưu (nếu có)."""
    old_state = state_store.load_state(paths.STATE_FILE)
    if not old_state:
        return None
    log("[*] Phát hiện lần chạy trước -> gỡ trước khi tạo mới...")
    if ipv6_pins.save_from_state(paths.PINS_FILE, old_state, reason="setup: gỡ lần chạy trước"):
        log(f"[*] Đã lưu IPv6 của lần chạy trước vào {paths.PINS_FILE.relative_to(paths.ROOT)}.")
    report = teardown(old_state, log=log)
    if not report.ok:
        raise SetupError("Gỡ lần chạy trước chưa sạch. Chạy cleanup_proxy.py để xem chi tiết rồi thử lại.")
    remove_generated_files(old_state, paths.ROOT)
    state_store.delete_state(paths.STATE_FILE)
    return old_state.get("baseline_manual_addresses")


def detect_network(settings: Settings) -> tuple[str, str, ipaddress.IPv6Network, list[dict]]:
    iface = settings.interface
    if not windows_net.is_ipv6_enabled(iface):
        raise SetupError(
            f'IPv6 đang TẮT trên card "{iface}".\n'
            f'    Bật bằng lệnh (PowerShell quyền Admin): Enable-NetAdapterBinding -Name "{iface}" -ComponentID ms_tcpip6'
        )

    lan = ip_tools.pick_lan_ipv4(windows_net.get_interface_ipv4(iface), settings.lan_ip)
    if lan is None:
        if settings.lan_ip:
            raise SetupError(f'IP_LAN_LAPTOP = {settings.lan_ip} không có trên card "{iface}".')
        raise SetupError(f'Card "{iface}" chưa có IP LAN IPv4.')
    lan_ip, lan_prefix_length = lan
    lan_subnet = settings.lan_subnet or str(ipaddress.IPv4Network(f"{lan_ip}/{lan_prefix_length}", strict=False))
    lan_subnet = str(ipaddress.IPv4Network(lan_subnet, strict=False))

    ipv6_records = windows_net.get_interface_ipv6(iface)
    prefix = ip_tools.pick_global_ipv6_prefix(ipv6_records)
    if prefix is None:
        raise SetupError(
            f'Card "{iface}" chưa có IPv6 toàn cầu do modem cấp.\n'
            "    Kiểm tra modem / tổng đài nhà mạng đã bật IPv6 chưa, rồi tắt-bật lại Wi-Fi."
        )
    return lan_ip, lan_subnet, prefix, ipv6_records


def check_ports(settings: Settings) -> None:
    ports = settings.all_ports()
    excluded = windows_net.get_excluded_port_ranges()
    blocked = [p for p in ports if any(start <= p <= end for start, end in excluded)]
    if blocked:
        raise SetupError(f"{len(blocked)} cổng nằm trong dải Windows giữ riêng (vd {blocked[0]}). Đổi PORT_BAT_DAU.")
    busy = windows_net.get_listening_ports(ports)
    if busy:
        raise SetupError(f"{len(busy)} cổng đang bị chương trình khác dùng (vd {busy[0]}). Đổi PORT_BAT_DAU.")


def write_outputs(settings: Settings, entries, lan_ip: str, lan_subnet: str, choice=None) -> list[str]:
    """Ghi 3proxy.cfg + danh sách proxy. Trả về đường dẫn tương đối các file đã ghi.
    choice: lựa chọn fallback IPv4 (None = đọc state\\ipv4_fallback.json, chưa có thì theo config.py)."""
    paths.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    paths.LOG_DIR.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now().isoformat(timespec="seconds")
    if choice is None:
        choice = fallback.load_choice(paths.FALLBACK_FILE, settings)
    files: dict[Path, str] = {
        paths.CFG_FILE: proxy_config.build_3proxy_config(settings, entries, lan_ip, lan_subnet, generated_at, choice),
    }
    user, password = (settings.proxy_user, settings.proxy_pass) if settings.use_auth else ("", "")
    for kind, enabled in (("http", settings.has_http), ("socks5", settings.has_socks)):
        if enabled:
            files[paths.list_file(kind)] = proxy_config.build_proxy_list(entries, lan_ip, kind, user, password)
    for path, content in files.items():
        path.write_text(content, encoding="ascii")
    return [str(path.relative_to(paths.ROOT)) for path in files]


def choose_addresses(settings: Settings, prefix: ipaddress.IPv6Network, existing: list[str],
                     new_ips: bool = False) -> ipv6_pins.PinPlan:
    """Chọn IPv6 cho từng proxy theo bản lưu (giữ IP cũ khi cùng dải) và ghi thông báo."""
    pins = ipv6_pins.load_pins(paths.PINS_FILE)
    plan = ipv6_pins.plan_addresses(prefix, settings.count, pins, exclude=existing, use_pins=not new_ips)
    backup = paths.PINS_FILE.relative_to(paths.ROOT)
    if new_ips and pins:
        log(f"{WARNING_TAG} Chạy với --ip-moi: bỏ bộ IPv6 cũ, lấy {plan.fresh} IPv6 mới (bản lưu {backup} sẽ được ghi đè).")
    elif plan.prefix_changed:
        log(f"{WARNING_TAG} Dải IPv6 đổi từ {plan.old_prefix} sang {prefix}: không giữ được IPv6 cũ. "
            f"Lấy {plan.fresh} IPv6 mới và lưu đè bản lưu {backup}.")
    elif pins is None:
        log(f"[*] Chưa có bản lưu IPv6 ({backup}) -> sinh {plan.fresh} IPv6 mới, setup xong sẽ lưu lại.")
    else:
        log(f"[+] Giữ nguyên {plan.kept}/{settings.count} IPv6 theo bản lưu {backup}.")
        if plan.unusable:
            log(f"{WARNING_TAG} {len(plan.unusable)} IPv6 trong bản lưu không dùng được (vd {plan.unusable[0]}) "
                "-> các proxy đó nhận IPv6 mới.")
        if plan.fresh > len(plan.unusable):
            log(f"[*] {plan.fresh - len(plan.unusable)} proxy chưa có trong bản lưu -> IPv6 mới.")
    return plan


def rollback(state: dict | None) -> None:
    if not state:
        return
    log("[*] Đang hoàn tác những gì đã làm...")
    report = teardown(state, log=log)
    remove_generated_files(state, paths.ROOT)
    if report.ok:
        state_store.delete_state(paths.STATE_FILE)
        log("[*] Đã hoàn tác xong, máy trở về như trước khi chạy.")
    else:
        log("[!] Hoàn tác chưa sạch. Giữ file trạng thái, hãy chạy: python -X utf8 cleanup_proxy.py")


def print_summary(settings: Settings, state: dict, lan_ip: str, lan_subnet: str) -> None:
    mode_text = "THỬ NGHIỆM (IPv6 tạm, khởi động lại máy là mất)" if settings.mode == "test" else "TRIỂN KHAI (IPv6 vĩnh viễn)"
    log("")
    log(f"[OK] Hoàn tất {settings.count} proxy | chế độ {mode_text}")
    log(f"     Dải IPv6: {state['prefix']}")
    for kind, label in (("http", "HTTP  "), ("socks5", "SOCKS5")):
        port_range = settings.port_range(kind)
        if port_range:
            log(f"     {label}: {lan_ip}:{port_range[0]} -> {port_range[1]}  (danh sách: {paths.list_file(kind).relative_to(paths.ROOT)})")
    auth_text = "user/pass (từ .env) + chỉ dải LAN" if settings.use_auth else "không user/pass, chỉ thiết bị trong dải LAN"
    log(f"     Xác thực: {auth_text} {lan_subnet}")
    if state.get("process_background"):
        log(f"     3proxy PID {state['process_pid']} chạy ngầm (do watchdog khởi chạy).")
    else:
        log(f"     3proxy PID {state['process_pid']} chạy trong cửa sổ riêng (đóng cửa sổ = dừng proxy).")
    log("")
    log("  Kiểm tra : .venv\\Scripts\\python -X utf8 check_proxy.py")
    log("  Gỡ hết   : .venv\\Scripts\\python -X utf8 cleanup_proxy.py")
    if settings.mode == "test":
        log("  Lưu ý    : khởi động lại máy chỉ xóa IPv6; luật tường lửa vẫn còn -> vẫn nên chạy cleanup_proxy.py.")


def confirm_new_ips(read=input) -> bool:
    """--ip-moi: hỏi lại vì bộ IPv6 cũ sẽ mất hẳn (các điện thoại ảo ra Internet bằng IP khác)."""
    log(f"{WARNING_TAG} --ip-moi: TẤT CẢ proxy sẽ đổi sang IPv6 mới, bộ IPv6 cũ trong bản lưu bị ghi đè.")
    try:
        answer = read("  Gõ DOI để xác nhận (Enter để hủy): ")
    except EOFError:
        answer = ""
    return answer.strip().upper() == "DOI"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tạo IPv6 proxy bằng 3proxy (giữ IPv6 cũ theo bản lưu nếu cùng dải).")
    parser.add_argument("--ip-moi", dest="new_ips", action="store_true",
                        help="bỏ bộ IPv6 cũ trong bản lưu, lấy bộ IPv6 mới cho tất cả proxy")
    args = parser.parse_args(argv)
    if args.new_ips and not confirm_new_ips():
        log("[*] Đã hủy, không thay đổi gì.")
        return 1
    try:
        with control.OperationLock(paths.OPS_LOCK_FILE, timeout=300):
            return run_setup(background=False, new_ips=args.new_ips)
    except control.LockTimeout as exc:
        log(f"[LỖI] {exc}")
        return 1


def run_setup(background: bool = False, new_ips: bool = False) -> int:
    """Luồng setup đầy đủ. background=True: 3proxy chạy ngầm (watchdog, tài khoản SYSTEM).
    new_ips=True: không dùng bản lưu IPv6 (lấy bộ mới, ghi đè bản lưu khi xong)."""
    log("=== TẠO IPv6 PROXY BẰNG 3PROXY ===")
    settings = load_settings(env_file=paths.ENV_FILE)
    errors = validate_settings(settings)
    if errors:
        log("[LỖI] Cấu hình chưa hợp lệ:")
        for error in errors:
            log(f"  - {error}")
        return 1

    state: dict | None = None
    try:
        exe = ensure_environment(settings)
        baseline = cleanup_previous_run()

        lan_ip, lan_subnet, prefix, ipv6_records = detect_network(settings)
        log(f'[+] Card "{settings.interface}" | IP LAN {lan_ip} | dải LAN {lan_subnet} | dải IPv6 {prefix}')
        if ipaddress.IPv4Address(lan_ip) not in ipaddress.IPv4Network(lan_subnet):
            log("[!] IP LAN của máy không nằm trong LAN_SUBNET -> check_proxy.py chạy trên máy này sẽ bị từ chối.")

        check_ports(settings)
        if baseline is None:
            baseline = ip_tools.manual_addresses(ipv6_records)

        existing = [record.get("IPAddress", "") for record in ipv6_records]
        plan = choose_addresses(settings, prefix, existing, new_ips)
        addresses = plan.addresses
        entries = proxy_config.build_entries(settings, addresses)

        # Ghi trạng thái TRƯỚC khi gắn để dù lỗi / tắt ngang vẫn gỡ được
        state = {
            "mode": settings.mode,
            "interface": settings.interface,
            "prefix": str(prefix),
            "lan_ip": lan_ip,
            "lan_subnet": lan_subnet,
            "proxy_type": settings.proxy_type,
            "use_auth": settings.use_auth,
            "created_at": datetime.now().isoformat(timespec="seconds"),
            "status": "adding_addresses",
            "addresses": addresses,
            "entries": [entry.to_dict() for entry in entries],
            "baseline_manual_addresses": baseline,
            "firewall_group": paths.FIREWALL_GROUP,
            "process_pid": None,
            "generated_files": [],
        }
        state_store.save_state(paths.STATE_FILE, state)

        store_text = "tạm thời" if settings.address_store == "active" else "vĩnh viễn"
        log(f"[*] Gắn {len(addresses)} IPv6 vào card ({store_text}, skipassource)...")
        results = windows_net.add_ipv6_addresses(settings.interface, addresses, settings.address_store)
        failed = [r for r in results if not r.get("ok")]
        if failed or len(results) != len(addresses):
            detail = "; ".join(f"{r.get('ip')}: {r.get('error')}" for r in failed[:3])
            raise SetupError(f"Gắn IPv6 lỗi {len(failed)}/{len(addresses)} địa chỉ. {detail}")

        log("[*] Chờ IPv6 qua bước kiểm tra trùng (DAD)...")
        try:
            windows_net.wait_until_ready(settings.interface, addresses)
        except RuntimeError as exc:
            if plan.kept and "trùng" in str(exc):
                raise SetupError(
                    f"{exc}\n    IPv6 lấy theo bản lưu đang bị máy khác giữ - thường là máy phát proxy cũ chưa gỡ.\n"
                    "    Chạy cleanup_proxy.py ở máy cũ rồi chạy lại setup. Muốn bỏ IP cũ, lấy IP mới: setup_proxy.py --ip-moi"
                ) from None
            raise

        log("[*] Mở tường lửa cho các cổng proxy (chỉ 3proxy.exe, chỉ dải LAN)...")
        state["status"] = "adding_firewall"
        state_store.save_state(paths.STATE_FILE, state)
        windows_net.add_firewall_rules(
            paths.FIREWALL_GROUP, proxy_config.build_firewall_rules(settings), lan_ip, lan_subnet, str(exe)
        )

        state["generated_files"] = write_outputs(settings, entries, lan_ip, lan_subnet)
        state["status"] = "starting_3proxy"
        state_store.save_state(paths.STATE_FILE, state)

        log("[*] Khởi chạy 3proxy...")
        started = process_tools.start_3proxy_detailed(exe, paths.CFG_FILE, paths.ROOT, background=background)
        state["process_pid"] = started.pid
        state["process_background"] = started.background
        state["process_detached"] = started.detached_from_job
        state["process_started_at"] = datetime.now().isoformat(timespec="seconds")
        state["status"] = "running"
        state_store.save_state(paths.STATE_FILE, state)
        try:
            ipv6_pins.save_from_state(paths.PINS_FILE, state, reason="setup --ip-moi" if new_ips else "setup")
        except OSError as exc:
            log(f"{WARNING_TAG} Không ghi được bản lưu IPv6 {paths.PINS_FILE.relative_to(paths.ROOT)}: {exc}")
        control.set_desired(paths.DESIRED_FILE, control.RUNNING, by="watchdog" if background else "setup_proxy")

        print_summary(settings, state, lan_ip, lan_subnet)
        return 0
    except (SetupError, windows_net.PowerShellError, process_tools.ProcessError, RuntimeError, OSError, ValueError) as exc:
        log(f"[LỖI] {exc}")
        rollback(state)
        return 1
    except KeyboardInterrupt:
        log("\n[!] Bị dừng giữa chừng.")
        rollback(state)
        return 130


if __name__ == "__main__":
    sys.exit(main())
