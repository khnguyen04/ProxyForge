"""
File: watchdog_proxy.py
Ngày cập nhật: 2026-12-03
Chức năng: Watchdog tự kiểm tra / tự sửa proxy + trang trạng thái trong LAN (xem WATCHDOG.md).
  Chạy liên tục bằng tài khoản SYSTEM (Task Scheduler, cài bằng install_watchdog.py):
  - Mỗi WATCHDOG_INTERVAL giây (mặc định 5 phút; chờ mạng / đang setup thì 1 phút): quan sát -> quyết định
    (proxy_tool/watchdog_logic.py) -> sửa theo mức nhẹ nhất, giữ IPv6 cũ khi được -> kiểm tra lại, ghi "Đã ổn".
  - Trang trạng thái http://<IP LAN>:WATCHDOG_PORT (mặc định 9999), chỉ cho dải LAN, không hiện user / pass;
    /log = các dòng cuối của logs\\watchdog.log;
    /danh-sach = danh sách proxy có user / pass + tình trạng sử dụng (phải nhập PROXY_LIST_PASS trong .env),
    bật / tắt fallback IPv4 theo từng proxy + sửa blacklist (lưu xong chạy lại 3proxy, giữ IPv6; make_list_service);
    tab "Sức khỏe mạng": độ trễ lấy từ mỗi lượt kiểm tra (Watchdog._record_health -> state\\network_health.json),
    tốc độ đường mạng đo khi bấm nút trên trang.
  - IPv6 cố định: mỗi lượt, proxy đang chạy thì đồng bộ bản lưu state\\ipv6-backup\\ipv6_pinned.json (Watchdog._sync_pins);
    setup lại giữ IPv6 theo bản lưu. Dòng "[CẢNH BÁO]" của setup (vd modem đổi dải -> IPv6 mới) được đưa lên lịch sử trang.
  - Mở cổng trang thất bại = đã có watchdog khác chạy -> thoát (không chạy 2 bản).
  - Log: logs\\watchdog.log (xoay vòng). Trạng thái + lịch sử: state\\watchdog_status.json.
Các hàm / class chính:
  - StatusStore: trạng thái + lịch sử dùng chung giữa vòng kiểm tra và trang web (an toàn đa luồng, lưu file)
  - Watchdog: observe(), run_cycle(), restart_3proxy(), readd_addresses(), full_setup(), verify()
  - build_port_rows(results), summarize_results(results), describe_process(state, alive)
  - main(argv): "--once" chạy 1 lượt in ra màn hình (cần Admin); mặc định chạy liên tục + trang trạng thái
Cách chạy tay 1 lượt (PowerShell "Run as administrator"): .venv\\Scripts\\python -X utf8 watchdog_proxy.py --once
"""
from __future__ import annotations

import argparse
import copy
import importlib
import json
import logging
import os
import sys
import threading
import time
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

import apply_config
import setup_proxy
from proxy_tool import checker, control, ipv6_pins, paths, process_tools, proxy_config, windows_net
from proxy_tool.net_health import NetworkHealth
from proxy_tool import state as state_store
from proxy_tool.proxy_list import ProxyListService
from proxy_tool.settings import DEFAULT_WATCHDOG_INTERVAL, DEFAULT_WATCHDOG_PORT, load_settings, validate_settings
from proxy_tool.status_page import make_server, read_log_tail
from proxy_tool.watchdog_logic import (
    RECENT_BOOT_SECONDS, Action, Decision, Memory, Observation, Status, decide_checks, decide_local,
)

HISTORY_LIMIT = 100
SHORT_DELAY = 60          # chờ mạng / đang setup -> kiểm tra lại sau 1 phút
VERIFY_DELAY = 10         # sửa xong chờ 10 giây rồi kiểm tra lại
LOCK_TIMEOUT = 120
QUICK_STATUSES = (Status.WAITING_NETWORK, Status.BUSY, Status.STARTING)


class RepairError(RuntimeError):
    """Sửa thất bại (thông báo tiếng Việt)."""


def now_text() -> str:
    return datetime.now().isoformat(timespec="seconds")


class StatusStore:
    """Trạng thái hiển thị trên trang + lịch sử sự kiện. Lưu ra file để giữ lịch sử khi khởi động lại."""

    def __init__(self, path: Path | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._data: dict = {"overall": Status.STARTING, "message": "Watchdog đang khởi động.", "history": [], "ports": []}
        if self.path and self.path.is_file():
            try:
                saved = json.loads(self.path.read_text(encoding="utf-8"))
                self._data["history"] = list(saved.get("history") or [])[-HISTORY_LIMIT:]
                self._data["ports"] = list(saved.get("ports") or [])
            except (OSError, ValueError):
                pass

    def update(self, **fields) -> None:
        with self._lock:
            self._data.update(fields)
            self._data["updated_at"] = now_text()
            self._save_locked()

    def add_event(self, level: str, text: str) -> None:
        with self._lock:
            history = self._data.setdefault("history", [])
            history.append({"time": now_text(), "level": level, "text": text})
            del history[:-HISTORY_LIMIT]
            self._data["updated_at"] = now_text()
            self._save_locked()

    def snapshot(self) -> dict:
        with self._lock:
            return copy.deepcopy(self._data)

    def subnet(self) -> str:
        with self._lock:
            return str(self._data.get("lan_subnet") or "")

    def _save_locked(self) -> None:
        if not self.path:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            data = dict(self._data)
            data["_meta"] = {
                "file": "watchdog_status.json",
                "description": "Trạng thái + lịch sử do watchdog_proxy.py ghi (trang trạng thái đọc). Không sửa tay.",
            }
            temp = self.path.with_suffix(self.path.suffix + ".tmp")
            temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(temp, self.path)
        except OSError:
            pass  # không lưu được file không được làm dừng watchdog


def build_port_rows(results: list) -> list[dict]:
    rows: dict[int, dict] = {}
    for result in results:
        row = rows.setdefault(result.port, {"port": result.port, "ipv6": result.expected_ip, "checks": {}})
        row["checks"][result.kind] = {"ok": result.ok, "error": result.error}
    return [rows[port] for port in sorted(rows)]


def summarize_results(results: list) -> str:
    parts = []
    for kind, label in (("http", "HTTP"), ("socks5", "TCP"), ("socks5-udp", "UDP")):
        group = [r for r in results if r.kind == kind]
        if group:
            parts.append(f"{label} {sum(1 for r in group if r.ok)}/{len(group)}")
    return ", ".join(parts) or "không có cổng nào"


def describe_process(state: dict | None, alive: bool) -> str:
    if not state or not state.get("process_pid"):
        return "Chưa chạy"
    if not alive:
        return f"Không chạy (PID cũ {state['process_pid']})"
    if state.get("process_background"):
        how = "chạy ngầm, " + ("đã tách khỏi task" if state.get("process_detached") else "KHÔNG tách được khỏi task")
    else:
        how = "cửa sổ riêng (chạy tay)"
    started = state.get("process_started_at") or "-"
    return f"Đang chạy, PID {state['process_pid']} ({how}), từ {started}"


def _ipv4_addresses(records: list[dict]) -> list[str]:
    result = []
    for record in records:
        address = str(record.get("IPAddress", ""))
        if address and not address.startswith("169.254.") and address != "127.0.0.1":
            result.append(address)
    return result


class Watchdog:
    def __init__(self, logger: logging.Logger, store: StatusStore, net=windows_net, proc=process_tools, chk=checker,
                 sleep=time.sleep, clock=time.time, settings_loader=None, setup_runner=None, health=None):
        self.logger = logger
        self.store = store
        self.net = net
        self.proc = proc
        self.chk = chk
        self.sleep = sleep
        self.clock = clock
        self.memory = Memory()
        self.settings_loader = settings_loader or self._load_settings
        self.setup_runner = setup_runner or self._run_setup
        self.health = health  # NetworkHealth: ghi độ trễ từng lượt kiểm tra (None = không ghi)
        self._last_status = None

    # ---------- đọc cấu hình / quan sát ----------
    @staticmethod
    def _load_settings():
        import config  # noqa: PLC0415 - config.py ở thư mục gốc dự án

        importlib.reload(config)  # người dùng sửa config.py thì lượt sau dùng giá trị mới
        return load_settings(config, env_file=paths.ENV_FILE)

    def observe(self, settings) -> tuple[Observation, dict | None]:
        state = state_store.load_state(paths.STATE_FILE)
        state_age = None
        if state is not None:
            try:
                state_age = max(0.0, self.clock() - paths.STATE_FILE.stat().st_mtime)
            except OSError:
                state_age = None
        desired = control.get_desired(paths.DESIRED_FILE, has_state=state is not None)
        obs = Observation(desired=desired, state=state, state_age_seconds=state_age,
                          uptime_seconds=self.net.system_uptime_seconds())
        if desired == control.STOPPED:
            return obs, state

        interface = (state or {}).get("interface") or settings.interface
        try:
            obs.lan_ipv4 = _ipv4_addresses(self.net.get_interface_ipv4(interface))
            obs.ipv6_records = self.net.get_interface_ipv6(interface)
        except windows_net.PowerShellError as exc:
            self.logger.warning("Không đọc được địa chỉ của card %s: %s", interface, exc)
            obs.lan_ipv4, obs.ipv6_records = [], []
        if state:
            pid = state.get("process_pid")
            obs.process_alive = bool(pid) and self.proc.is_3proxy_running(pid)
            obs.firewall_rules = self.net.count_firewall_rules(paths.FIREWALL_GROUP)
            obs.cfg_exists = paths.CFG_FILE.is_file()
        return obs, state

    def credentials(self, state: dict, settings) -> tuple[str, str]:
        if not state.get("use_auth"):
            return "", ""
        if not settings.use_auth:
            raise RepairError("Proxy có user/pass nhưng .env không có PROXY_USER / PROXY_PASS.")
        return settings.proxy_user, settings.proxy_pass

    # ---------- một lượt ----------
    def run_cycle(self) -> str:
        settings = self.settings_loader()
        errors = validate_settings(settings)
        if errors:
            return self._report(Decision(Action.NONE, Status.ERROR, "Cấu hình lỗi: " + " ".join(errors)), None, None)

        obs, state = self.observe(settings)
        self._sync_pins(state)
        decision = decide_local(obs, self.memory)
        results = None
        from_checks = False
        if decision is None:
            network_ok = self.chk.has_direct_ipv6()
            if network_ok:
                user, password = self.credentials(state, settings)
                results = self.chk.check_all(state, user, password)
                self._record_health(results)
            decision = decide_checks(network_ok, results or [], self.memory, self.clock())
            from_checks = True

        self._report(decision, state, results, obs.process_alive)
        if decision.action == Action.NONE:
            return decision.status

        if from_checks and decision.action == Action.RESTART:
            self.memory.last_check_restart_at = self.clock()
            self.memory.check_fail_streak = 0
        return self._repair(decision, settings, state)

    def _report(self, decision: Decision, state: dict | None, results, alive: bool = False) -> str:
        fields = {"overall": decision.status, "message": decision.reason, "last_check_at": now_text()}
        if state:
            fields.update(
                lan_ip=state.get("lan_ip"), lan_subnet=state.get("lan_subnet"), prefix=state.get("prefix"),
                mode=state.get("mode"), process_text=describe_process(state, alive),
            )
        if results is not None:
            fields["ports"] = build_port_rows(results)
        self.store.update(**fields)

        changed = (decision.status, decision.reason) != self._last_status
        if decision.action != Action.NONE:
            self.store.add_event("repair", decision.reason)
            self.logger.warning("SỬA: %s", decision.reason)
        elif changed:
            level = {Status.OK: "ok", Status.ERROR: "error", Status.STOPPED: "info"}.get(decision.status, "warn")
            self.store.add_event(level, decision.reason)
            self.logger.info("%s: %s", decision.status, decision.reason)
        self._last_status = (decision.status, decision.reason)
        return decision.status

    def _sync_pins(self, state: dict | None) -> None:
        """Proxy đang chạy -> bản lưu IPv6 khớp với IPv6 đang dùng (chỉ ghi khi khác). Lỗi chỉ ghi log."""
        if not state or state.get("status") != "running":
            return
        try:
            if ipv6_pins.save_from_state(paths.PINS_FILE, state, reason="watchdog"):
                self.logger.info("Đã cập nhật bản lưu IPv6 %s.", paths.PINS_FILE)
        except OSError as exc:
            self.logger.warning("Không ghi được bản lưu IPv6: %s", exc)

    def _setup_message(self, message: str) -> None:
        self.logger.info("[setup] %s", message)
        if message.startswith(setup_proxy.WARNING_TAG):
            self.store.add_event("warn", message[len(setup_proxy.WARNING_TAG):].strip())

    def _record_health(self, results) -> None:
        if self.health is None or not results:
            return
        try:
            self.health.record_checks(results)
        except Exception:  # noqa: BLE001 - số liệu sức khỏe mạng lỗi không được làm dừng watchdog
            self.logger.exception("Không ghi được số liệu sức khỏe mạng")

    # ---------- sửa ----------
    def _repair(self, decision: Decision, settings, state: dict | None) -> str:
        try:
            if decision.action == Action.RESTART:
                self.restart_3proxy(state, settings, decision.needs_firewall)
            elif decision.action == Action.READD:
                self.readd_addresses(state, settings, decision.addresses)
            elif decision.action == Action.FULL_SETUP:
                self.full_setup()
        except (RepairError, windows_net.PowerShellError, process_tools.ProcessError, RuntimeError, OSError, ValueError) as exc:
            text = f"Sửa thất bại: {exc}. Sẽ thử lại ở lượt sau."
            self.logger.error(text)
            self.store.add_event("error", text)
            self.store.update(overall=Status.ERROR, message=text)
            self._last_status = (Status.ERROR, text)
            return Status.ERROR
        return self.verify(settings)

    def restart_3proxy(self, state: dict, settings, needs_firewall: bool) -> None:
        exe = setup_proxy.ensure_environment(settings)
        pid = state.get("process_pid")
        if pid and self.proc.is_3proxy_running(pid):
            self.proc.stop_process(pid)
            self.sleep(1)
        busy = self.net.get_listening_ports(settings.all_ports())
        if busy:
            raise RepairError(f"{len(busy)} cổng proxy đang bị chương trình khác giữ (vd {busy[0]}) - có thể còn 3proxy cũ.")
        if needs_firewall:
            self.net.remove_firewall_rules(paths.FIREWALL_GROUP)
            self.net.add_firewall_rules(
                paths.FIREWALL_GROUP, proxy_config.build_firewall_rules(settings),
                state["lan_ip"], state["lan_subnet"], str(exe),
            )
        started = self.proc.start_3proxy_detailed(exe, paths.CFG_FILE, paths.ROOT, background=True)
        state.update(
            process_pid=started.pid, process_background=True, process_detached=started.detached_from_job,
            process_started_at=now_text(),
        )
        state_store.save_state(paths.STATE_FILE, state)
        self.logger.info("Đã chạy lại 3proxy, PID %s (tách khỏi task: %s).", started.pid, started.detached_from_job)

    def readd_addresses(self, state: dict, settings, addresses: list[str]) -> None:
        interface = state["interface"]
        store = "active" if state.get("mode") == "test" else "persistent"
        self.net.remove_ipv6_addresses(interface, addresses)  # dọn bản ghi cũ (vd còn trong PersistentStore)
        results = self.net.add_ipv6_addresses(interface, addresses, store)
        failed = [r for r in results if not r.get("ok")]
        if failed or len(results) != len(addresses):
            detail = "; ".join(f"{r.get('ip')}: {r.get('error')}" for r in failed[:3])
            raise RepairError(f"Gắn lại IPv6 lỗi {len(failed)}/{len(addresses)} địa chỉ. {detail}")
        self.net.wait_until_ready(interface, addresses)
        self.logger.info("Đã gắn lại %d IPv6 cũ.", len(addresses))
        needs_firewall = self.net.count_firewall_rules(paths.FIREWALL_GROUP) == 0
        self.restart_3proxy(state, settings, needs_firewall)

    @staticmethod
    def _run_setup() -> int:
        return setup_proxy.run_setup(background=True)

    def full_setup(self) -> None:
        setup_proxy.set_log_sink(self._setup_message)
        try:
            code = self.setup_runner()
        finally:
            setup_proxy.set_log_sink(None)
        if code != 0:
            raise RepairError(f"Setup lỗi (mã {code}), xem logs\\watchdog.log.")

    def verify(self, settings) -> str:
        """Sửa xong: chờ một chút rồi kiểm tra lại toàn bộ, ghi "Đã ổn" hoặc cảnh báo."""
        self.sleep(VERIFY_DELAY)
        state = state_store.load_state(paths.STATE_FILE) or {}
        alive = bool(state.get("process_pid")) and self.proc.is_3proxy_running(state["process_pid"])
        results = self.chk.check_all(state, *self.credentials(state, settings)) if alive and state.get("entries") else []
        self._record_health(results)
        summary = summarize_results(results)
        fields = {
            "ports": build_port_rows(results), "last_check_at": now_text(), "lan_ip": state.get("lan_ip"),
            "lan_subnet": state.get("lan_subnet"), "prefix": state.get("prefix"), "mode": state.get("mode"),
            "process_text": describe_process(state, alive),
        }
        if alive and results and all(r.ok for r in results):
            text = f"Đã ổn: {summary} (dải {state.get('prefix')})."
            self.store.add_event("ok", text)
            self.store.update(overall=Status.OK, message=text, **fields)
            self.logger.info(text)
            self.memory.check_fail_streak = 0
            self._last_status = (Status.OK, text)
            return Status.OK
        text = f"Đã sửa nhưng kiểm tra lại còn lỗi ({summary if results else '3proxy không chạy'}). Kiểm tra lại ở lượt sau."
        self.store.add_event("warn", text)
        self.store.update(overall=Status.WARNING, message=text, **fields)
        self.logger.warning(text)
        self._last_status = (Status.WARNING, text)
        return Status.WARNING

    def run_cycle_locked(self) -> str:
        try:
            with control.OperationLock(paths.OPS_LOCK_FILE, timeout=LOCK_TIMEOUT):
                return self.run_cycle()
        except control.LockTimeout:
            text = "Đang có setup / cleanup chạy tay. Chờ lượt sau."
            self.store.update(overall=Status.BUSY, message=text)
            return Status.BUSY
        except Exception as exc:  # noqa: BLE001 - watchdog không được chết vì lỗi bất ngờ
            self.logger.exception("Watchdog gặp lỗi bất ngờ")
            text = f"Watchdog gặp lỗi bất ngờ: {exc}"
            self.store.add_event("error", text)
            self.store.update(overall=Status.ERROR, message=text)
            return Status.ERROR


def make_logger(console: bool) -> logging.Logger:
    logger = logging.getLogger("watchdog")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
    paths.LOG_DIR.mkdir(parents=True, exist_ok=True)
    file_handler = RotatingFileHandler(paths.WATCHDOG_LOG_FILE, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    if console:
        stream = logging.StreamHandler(sys.stdout)
        stream.setFormatter(formatter)
        logger.addHandler(stream)
    return logger


def _safe_settings_value(name: str, default: int) -> int:
    try:
        value = getattr(Watchdog._load_settings(), name)
        return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else default
    except Exception:  # noqa: BLE001 - config hỏng vẫn phải mở được trang để báo lỗi
        return default


def run_once() -> int:
    logger = make_logger(console=True)
    if not windows_net.is_admin():
        print("[LỖI] Cần chạy bằng quyền Administrator.")
        return 1
    store = StatusStore(paths.WATCHDOG_STATUS_FILE)
    status = Watchdog(logger, store, health=NetworkHealth(paths.HEALTH_FILE)).run_cycle_locked()
    snapshot = store.snapshot()
    print(f"\nTình trạng: {status} - {snapshot.get('message')}")
    return 0 if status in (Status.OK, Status.STOPPED) else 1


def make_list_service(logger: logging.Logger, store: StatusStore, health: NetworkHealth | None = None) -> ProxyListService:
    """Trang /danh-sach: xem danh sách + sửa fallback IPv4 theo cổng / blacklist (lưu xong chạy lại 3proxy, giữ IPv6)
    + tab sức khỏe mạng (health)."""
    def notify(level: str, text: str) -> None:
        store.add_event(level, text)
        (logger.error if level == "error" else logger.info)(text)

    def applier(settings, choice) -> int:
        return apply_config.apply_to_running(settings, choice, log=lambda message: logger.info("[trang] %s", message))

    return ProxyListService(get_settings=Watchdog._load_settings, applier=applier, notify=notify, health=health)


def run_service() -> int:
    logger = make_logger(console=False)
    port = _safe_settings_value("watchdog_port", DEFAULT_WATCHDOG_PORT)
    interval = _safe_settings_value("watchdog_interval", DEFAULT_WATCHDOG_INTERVAL)
    store = StatusStore(paths.WATCHDOG_STATUS_FILE)
    health = NetworkHealth(paths.HEALTH_FILE)
    list_service = make_list_service(logger, store, health)
    try:
        server = make_server("0.0.0.0", port, store.snapshot, store.subnet,
                             lambda: read_log_tail(paths.WATCHDOG_LOG_FILE), list_service.handle, list_service.update,
                             list_service.speed_test)
    except OSError as exc:
        logger.warning("Không mở được cổng %s (%s) - có thể đã có watchdog khác đang chạy. Thoát.", port, exc)
        return 0
    threading.Thread(target=server.serve_forever, name="status-page", daemon=True).start()

    uptime = windows_net.system_uptime_seconds()
    boot = " (máy vừa khởi động lại)" if uptime is not None and uptime < RECENT_BOOT_SECONDS else ""
    store.update(overall=Status.STARTING, message="Watchdog đang khởi động.", watchdog_started_at=now_text(),
                 interval_seconds=interval)
    store.add_event("info", f"Watchdog khởi động{boot}. Trang trạng thái cổng {port}.")
    logger.info("Watchdog khởi động%s, cổng trang %s, chu kỳ %s giây.", boot, port, interval)

    watchdog = Watchdog(logger, store, health=health)
    while True:
        status = watchdog.run_cycle_locked()
        time.sleep(SHORT_DELAY if status in QUICK_STATUSES else interval)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Watchdog tự kiểm tra / tự sửa proxy.")
    parser.add_argument("--once", action="store_true", help="Chạy 1 lượt kiểm tra / sửa, in ra màn hình rồi thoát.")
    args = parser.parse_args(argv)
    return run_once() if args.once else run_service()


if __name__ == "__main__":
    sys.exit(main())
