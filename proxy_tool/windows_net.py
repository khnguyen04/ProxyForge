"""
File: proxy_tool/windows_net.py
Ngày cập nhật: 2026-12-04
Chức năng: Thao tác mạng Windows qua PowerShell / netsh: đọc địa chỉ của card, gắn / gỡ IPv6,
  tạo / xóa luật tường lửa, kiểm tra cổng, task watchdog trong Task Scheduler.
  Mỗi thao tác chạy MỘT lần PowerShell cho cả danh sách.
  Dữ liệu truyền sang PowerShell qua file JSON tạm (tránh lỗi trích dẫn chuỗi);
  kết quả trả về là 1 dòng JSON {"ok":..., "result"/"error":...}.
Các hàm chính:
  - is_admin(): đang chạy quyền Administrator?
  - run_powershell(body, data, timeout, runner): chạy đoạn PowerShell, trả về result
  - get_interface_ipv6 / get_interface_ipv4(interface): danh sách địa chỉ của card
  - is_ipv6_enabled(interface), get_network_category(interface)
  - add_ipv6_addresses(interface, addresses, store), remove_ipv6_addresses(interface, addresses)
  - wait_until_ready(interface, addresses, timeout): chờ IPv6 qua bước DAD
  - add_firewall_rules / remove_firewall_rules / count_firewall_rules
  - get_excluded_port_ranges(), parse_excluded_port_ranges(text), get_listening_ports(ports)
  - get_established_connections(ports): kết nối TCP đang mở vào các cổng (cho trang danh sách proxy)
  - add_port_firewall_rule(group, name, port, remote_address): mở 1 cổng TCP cho dải LAN (trang trạng thái)
  - register_watchdog_task / unregister_task / start_task / get_task_info: task watchdog (SYSTEM)
  - system_uptime_seconds(): máy đã chạy bao lâu kể từ lúc bật
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import tempfile
import time

from . import ip_tools

POWERSHELL = "powershell.exe"
DATA_FILE_ENV = "PROXY_TOOL_DATA_FILE"


class PowerShellError(RuntimeError):
    """Lỗi khi chạy lệnh PowerShell."""


_PS_TEMPLATE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try {
    $data = Get-Content -LiteralPath $env:PROXY_TOOL_DATA_FILE -Raw -Encoding UTF8 | ConvertFrom-Json
    $result = $null
__BODY__
    [ordered]@{ ok = $true; result = $result } | ConvertTo-Json -Depth 6 -Compress
} catch {
    [ordered]@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Depth 3 -Compress
    exit 1
}
"""

_BODY_GET_IPV6 = r"""
    $null = Get-NetAdapter -Name $data.interface -ErrorAction Stop
    $result = @(Get-NetIPAddress -InterfaceAlias $data.interface -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            IPAddress = ([string]$_.IPAddress).Split('%')[0]
            PrefixLength = [int]$_.PrefixLength
            PrefixOrigin = [string]$_.PrefixOrigin
            SuffixOrigin = [string]$_.SuffixOrigin
            AddressState = [string]$_.AddressState
            SkipAsSource = [bool]$_.SkipAsSource
        }
    })
"""

_BODY_GET_IPV4 = r"""
    $null = Get-NetAdapter -Name $data.interface -ErrorAction Stop
    $result = @(Get-NetIPAddress -InterfaceAlias $data.interface -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{
            IPAddress = [string]$_.IPAddress
            PrefixLength = [int]$_.PrefixLength
            PrefixOrigin = [string]$_.PrefixOrigin
        }
    })
"""

_BODY_IPV6_ENABLED = r"""
    $result = [bool](Get-NetAdapterBinding -Name $data.interface -ComponentID ms_tcpip6 -ErrorAction Stop).Enabled
"""

_BODY_NETWORK_CATEGORY = r"""
    $result = [string](@(Get-NetConnectionProfile -InterfaceAlias $data.interface -ErrorAction SilentlyContinue)[0].NetworkCategory)
"""

# SkipAsSource = $true: Windows KHÔNG tự dùng các IP này cho kết nối thường của máy,
# 3proxy vẫn chỉ định được bằng -e. Store "active" = tạm (mất khi khởi động lại).
_BODY_ADD_IPV6 = r"""
    $out = @()
    foreach ($ip in @($data.addresses)) {
        $p = @{
            InterfaceAlias = $data.interface
            IPAddress = $ip
            PrefixLength = [byte]$data.prefix_length
            AddressFamily = 'IPv6'
            SkipAsSource = $true
            ErrorAction = 'Stop'
        }
        if ($data.store -eq 'active') { $p['PolicyStore'] = 'ActiveStore' }
        try {
            New-NetIPAddress @p | Out-Null
            $out += [pscustomobject]@{ ip = $ip; ok = $true; error = '' }
        } catch {
            $out += [pscustomobject]@{ ip = $ip; ok = $false; error = $_.Exception.Message }
        }
    }
    $result = $out
"""

# Gỡ ở cả ActiveStore và PersistentStore, sau đó đọc lại để xác nhận không còn
_BODY_REMOVE_IPV6 = r"""
    $targets = @{}
    foreach ($ip in @($data.addresses)) { $targets[[System.Net.IPAddress]::Parse($ip).ToString()] = $ip }
    $errs = @{}
    foreach ($store in @('ActiveStore', 'PersistentStore')) {
        foreach ($f in @(Get-NetIPAddress -InterfaceAlias $data.interface -AddressFamily IPv6 -PolicyStore $store -ErrorAction SilentlyContinue)) {
            $key = [System.Net.IPAddress]::Parse(([string]$f.IPAddress).Split('%')[0]).ToString()
            if ($targets.ContainsKey($key)) {
                try { $f | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop }
                catch { $errs[$key] = ([string]$errs[$key] + '[' + $store + '] ' + $_.Exception.Message + ' ') }
            }
        }
    }
    $left = @{}
    foreach ($store in @('ActiveStore', 'PersistentStore')) {
        foreach ($f in @(Get-NetIPAddress -InterfaceAlias $data.interface -AddressFamily IPv6 -PolicyStore $store -ErrorAction SilentlyContinue)) {
            $key = [System.Net.IPAddress]::Parse(([string]$f.IPAddress).Split('%')[0]).ToString()
            if ($targets.ContainsKey($key)) { $left[$key] = $true }
        }
    }
    $result = @(foreach ($key in $targets.Keys) {
        [pscustomobject]@{ ip = $targets[$key]; ok = (-not $left.ContainsKey($key)); error = ([string]$errs[$key]).Trim() }
    })
"""

# Luật chỉ cho: đúng chương trình 3proxy.exe, đúng IP LAN của máy, đúng dải LAN, đúng giao thức + cổng
_BODY_ADD_FIREWALL = r"""
    foreach ($r in @($data.rules)) {
        New-NetFirewallRule -DisplayName $r.name -Group $data.group -Direction Inbound -Action Allow -Protocol $r.protocol -LocalPort $r.ports -LocalAddress $data.local_address -RemoteAddress $data.remote_address -Program $data.program -Profile Any -ErrorAction Stop | Out-Null
    }
    $result = @($data.rules).Count
"""

_BODY_REMOVE_FIREWALL = r"""
    $rules = @(Get-NetFirewallRule -Group $data.group -ErrorAction SilentlyContinue)
    if ($rules.Count -gt 0) { $rules | Remove-NetFirewallRule -ErrorAction Stop }
    $result = $rules.Count
"""

_BODY_COUNT_FIREWALL = r"""
    $result = @(Get-NetFirewallRule -Group $data.group -ErrorAction SilentlyContinue).Count
"""

# Luật theo CỔNG (không theo chương trình): python.exe trong venv chỉ là bộ chuyển tiếp,
# tiến trình thật lắng nghe là python.exe gốc -> lọc theo chương trình không tin cậy.
_BODY_ADD_PORT_FIREWALL = r"""
    New-NetFirewallRule -DisplayName $data.name -Group $data.group -Direction Inbound -Action Allow -Protocol TCP -LocalPort ([string]$data.port) -RemoteAddress $data.remote_address -Profile Any -ErrorAction Stop | Out-Null
    $result = 1
"""

# Task chạy bằng SYSTEM (không cần đăng nhập): khi khởi động máy + lặp lại định kỳ (dự phòng khi watchdog bị tắt,
# hoặc khi Fast Startup làm trigger "At startup" không chạy). IgnoreNew: đang chạy thì không mở thêm bản thứ 2.
# ExecutionTimeLimit = 0: chạy không giới hạn thời gian. Cho chạy và không dừng khi dùng pin.
_BODY_REGISTER_TASK = r"""
    # Cài lại khi đang chạy: dừng bản cũ trước, nếu không bản cũ (code cũ) vẫn chạy và IgnoreNew chặn bản mới
    if (Get-ScheduledTask -TaskName $data.name -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $data.name -ErrorAction SilentlyContinue
    }
    $action = New-ScheduledTaskAction -Execute $data.execute -Argument $data.arguments -WorkingDirectory $data.workdir
    $boot = New-ScheduledTaskTrigger -AtStartup
    $repeat = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes ([int]$data.repeat_minutes))
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $task = New-ScheduledTask -Action $action -Trigger @($boot, $repeat) -Settings $settings -Principal $principal -Description $data.description
    Register-ScheduledTask -TaskName $data.name -InputObject $task -Force | Out-Null
    $result = $true
"""

_BODY_UNREGISTER_TASK = r"""
    $t = Get-ScheduledTask -TaskName $data.name -ErrorAction SilentlyContinue
    if ($t) {
        Stop-ScheduledTask -TaskName $data.name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $data.name -Confirm:$false -ErrorAction Stop
        $result = $true
    } else { $result = $false }
"""

_BODY_START_TASK = r"""
    Start-ScheduledTask -TaskName $data.name -ErrorAction Stop
    $result = $true
"""

_BODY_TASK_INFO = r"""
    $t = Get-ScheduledTask -TaskName $data.name -ErrorAction SilentlyContinue
    if ($t) {
        $i = $t | Get-ScheduledTaskInfo
        $result = [ordered]@{
            state = [string]$t.State
            last_run = [string]$i.LastRunTime
            last_result = [int64]$i.LastTaskResult
            next_run = [string]$i.NextRunTime
        }
    }
"""

_BODY_LISTENING_PORTS = r"""
    $wanted = @{}
    foreach ($p in @($data.ports)) { $wanted[[int]$p] = $true }
    $result = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $wanted.ContainsKey([int]$_.LocalPort) } | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
"""

# Dùng .NET thay cho Get-NetTCPConnection: nhanh hơn nhiều khi có nhiều kết nối, không phụ thuộc ngôn ngữ Windows
_BODY_ESTABLISHED = r"""
    $wanted = @{}
    foreach ($p in @($data.ports)) { $wanted[[int]$p] = $true }
    $found = @{}
    foreach ($c in [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections()) {
        if ($c.State -ne [System.Net.NetworkInformation.TcpState]::Established) { continue }
        $port = [int]$c.LocalEndPoint.Port
        if (-not $wanted.ContainsKey($port)) { continue }
        $local = [string]$c.LocalEndPoint.Address
        $remote = [string]$c.RemoteEndPoint.Address
        $rport = [int]$c.RemoteEndPoint.Port
        $found["$port|$local|$remote|$rport"] = [pscustomobject]@{ port = $port; local = $local; remote = $remote; remote_port = $rport }
    }
    $result = @($found.Values)
"""


def is_admin() -> bool:
    try:
        import ctypes  # noqa: PLC0415 - chỉ có trên Windows

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def build_script(body: str) -> str:
    return _PS_TEMPLATE.replace("__BODY__", body)


def encode_command(script: str) -> str:
    """Mã hóa cho tham số -EncodedCommand (Base64 của UTF-16LE)."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def parse_ps_output(stdout: str):
    """Lấy dòng JSON cuối cùng trong stdout. ok=false -> PowerShellError."""
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if payload.get("ok"):
            return payload.get("result")
        raise PowerShellError(payload.get("error") or "Lỗi PowerShell không rõ.")
    raise PowerShellError("Không đọc được kết quả từ PowerShell.")


def _decode(raw) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def run_powershell(body: str, data: dict | None = None, timeout: int = 120, runner=subprocess.run):
    """Chạy đoạn PowerShell `body` (dữ liệu vào là biến $data), trả về giá trị $result."""
    fd, data_path = tempfile.mkstemp(prefix="proxy_tool_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data or {}, handle)
        env = os.environ.copy()
        env[DATA_FILE_ENV] = data_path
        command = [
            POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-EncodedCommand", encode_command(build_script(body)),
        ]
        proc = runner(command, capture_output=True, env=env, timeout=timeout)
    finally:
        try:
            os.remove(data_path)
        except OSError:
            pass
    stdout = _decode(proc.stdout)
    try:
        return parse_ps_output(stdout)
    except PowerShellError as exc:
        stderr = _decode(proc.stderr).strip()
        if stderr and "Không đọc được" in str(exc):
            raise PowerShellError(f"{exc} Chi tiết: {stderr[-500:]}") from None
        raise


def _as_list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def get_interface_ipv6(interface: str) -> list[dict]:
    return _as_list(run_powershell(_BODY_GET_IPV6, {"interface": interface}))


def get_interface_ipv4(interface: str) -> list[dict]:
    return _as_list(run_powershell(_BODY_GET_IPV4, {"interface": interface}))


def is_ipv6_enabled(interface: str) -> bool:
    return bool(run_powershell(_BODY_IPV6_ENABLED, {"interface": interface}))


def get_network_category(interface: str) -> str:
    return str(run_powershell(_BODY_NETWORK_CATEGORY, {"interface": interface}) or "")


def add_ipv6_addresses(interface: str, addresses: list[str], store: str, prefix_length: int = 64) -> list[dict]:
    """Gắn IPv6 (skipassource). store: "active" (tạm) hoặc "persistent" (vĩnh viễn). Trả về [{ip, ok, error}]."""
    if store not in ("active", "persistent"):
        raise ValueError("store phải là 'active' hoặc 'persistent'")
    data = {"interface": interface, "addresses": list(addresses), "store": store, "prefix_length": prefix_length}
    return _as_list(run_powershell(_BODY_ADD_IPV6, data, timeout=max(120, len(addresses) * 3)))


def remove_ipv6_addresses(interface: str, addresses: list[str]) -> list[dict]:
    """Gỡ IPv6 ở cả 2 nơi lưu (tạm + vĩnh viễn). Trả về [{ip, ok, error}], ok = đã không còn."""
    if not addresses:
        return []
    data = {"interface": interface, "addresses": list(addresses)}
    return _as_list(run_powershell(_BODY_REMOVE_IPV6, data, timeout=max(120, len(addresses) * 3)))


def wait_until_ready(
    interface: str,
    addresses: list[str],
    timeout: float = 20.0,
    poll: float = 1.0,
    fetch=None,
    sleep=time.sleep,
    clock=time.monotonic,
) -> None:
    """Chờ mọi IPv6 chuyển sang "Preferred" (qua bước kiểm tra trùng DAD)."""
    fetch = fetch or get_interface_ipv6
    deadline = clock() + timeout
    while True:
        pending, duplicate = ip_tools.summarize_address_states(addresses, fetch(interface))
        if duplicate:
            raise RuntimeError(f"{len(duplicate)} IPv6 bị trùng với thiết bị khác trong mạng (DAD): {', '.join(duplicate[:3])}")
        if not pending:
            return
        if clock() >= deadline:
            raise RuntimeError(f"{len(pending)} IPv6 chưa sẵn sàng sau {timeout:.0f} giây (vd {pending[0]}).")
        sleep(poll)


def add_firewall_rules(group: str, rules: list[dict], local_address: str, remote_address: str, program: str) -> int:
    data = {
        "group": group,
        "rules": rules,
        "local_address": local_address,
        "remote_address": remote_address,
        "program": program,
    }
    return int(run_powershell(_BODY_ADD_FIREWALL, data) or 0)


def remove_firewall_rules(group: str) -> int:
    return int(run_powershell(_BODY_REMOVE_FIREWALL, {"group": group}) or 0)


def count_firewall_rules(group: str) -> int:
    return int(run_powershell(_BODY_COUNT_FIREWALL, {"group": group}) or 0)


_RANGE_LINE = re.compile(r"^\s*(\d+)\s+(\d+)")


def parse_excluded_port_ranges(text: str) -> list[tuple[int, int]]:
    """Đọc kết quả `netsh int ipv4 show excludedportrange protocol=tcp`."""
    ranges = []
    for line in text.splitlines():
        match = _RANGE_LINE.match(line)
        if match:
            ranges.append((int(match.group(1)), int(match.group(2))))
    return ranges


def get_excluded_port_ranges(runner=subprocess.run) -> list[tuple[int, int]]:
    """Các dải cổng Windows giữ riêng (Hyper-V, WSL...) cho cả IPv4 và IPv6."""
    ranges: set[tuple[int, int]] = set()
    for family in ("ipv4", "ipv6"):
        proc = runner(
            ["netsh", "int", family, "show", "excludedportrange", "protocol=tcp"],
            capture_output=True,
            timeout=30,
        )
        ranges.update(parse_excluded_port_ranges(_decode(proc.stdout)))
    return sorted(ranges)


def get_listening_ports(ports: list[int]) -> list[int]:
    """Các cổng trong danh sách đang bị chương trình khác lắng nghe."""
    return [int(p) for p in _as_list(run_powershell(_BODY_LISTENING_PORTS, {"ports": list(ports)}))]


def get_established_connections(ports: list[int]) -> list[dict]:
    """[{port, local, remote, remote_port}] các kết nối TCP đang mở vào những cổng này (remote_port = cổng nguồn của máy gọi)."""
    return _as_list(run_powershell(_BODY_ESTABLISHED, {"ports": list(ports)}, timeout=30))


def add_port_firewall_rule(group: str, name: str, port: int, remote_address: str) -> int:
    data = {"group": group, "name": name, "port": int(port), "remote_address": remote_address}
    return int(run_powershell(_BODY_ADD_PORT_FIREWALL, data) or 0)


def register_watchdog_task(name: str, execute: str, arguments: str, workdir: str, repeat_minutes: int, description: str) -> bool:
    data = {
        "name": name,
        "execute": execute,
        "arguments": arguments,
        "workdir": workdir,
        "repeat_minutes": int(repeat_minutes),
        "description": description,
    }
    return bool(run_powershell(_BODY_REGISTER_TASK, data))


def unregister_task(name: str) -> bool:
    """Dừng + xóa task. Trả về False nếu không có task đó."""
    return bool(run_powershell(_BODY_UNREGISTER_TASK, {"name": name}))


def start_task(name: str) -> bool:
    return bool(run_powershell(_BODY_START_TASK, {"name": name}))


def get_task_info(name: str) -> dict | None:
    """{state, last_run, last_result, next_run} hoặc None nếu chưa có task."""
    info = run_powershell(_BODY_TASK_INFO, {"name": name})
    return info if isinstance(info, dict) else None


def system_uptime_seconds() -> float | None:
    """Số giây kể từ lúc bật máy (None nếu không đọc được)."""
    try:
        import ctypes  # noqa: PLC0415 - chỉ có trên Windows

        getter = ctypes.windll.kernel32.GetTickCount64
        getter.restype = ctypes.c_uint64
        return getter() / 1000.0
    except (AttributeError, OSError):
        return None
