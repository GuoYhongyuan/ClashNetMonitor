"""Clash Net Monitor - Windows 11 lightweight network status overlay.

The program is intentionally polling-based: it avoids a WebView, animations and
continuous disk logging. Mihomo's REST API and Windows adapter counters are
queried from one daemon worker; the native alpha text window only paints
received snapshots.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import winreg
from dataclasses import asdict, dataclass, replace
from functools import lru_cache
from logging.handlers import RotatingFileHandler
from pathlib import Path
from tkinter import BOTH, RIGHT, StringVar, Tk, Toplevel, ttk
import tkinter as tk
import ctypes
from ctypes import wintypes

from PIL import Image, ImageColor, ImageDraw, ImageFont
import psutil
import websocket


APP_NAME = "Clash Net Monitor"
SETTINGS_PATH = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "ClashNetMonitor" / "settings.json"
DEFAULT_PORTS = "9090,9097"
DEFAULT_TEST_URL = "https://cp.cloudflare.com/generate_204"
GEOLOCATION_URL = "https://ipwho.is/?fields=success,ip,country,region,city&lang=zh-CN"
CODEX_DESKTOP_ROOT = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "OpenAI" / "Codex"
CODEX_USAGE_REFRESH_SECONDS = 60
CODEX_USAGE_RETRY_SECONDS = 10
CODEX_USAGE_MAX_STALE_SECONDS = 300
EXIT_LOOKUP_RETRY_SECONDS = 20
EXIT_LOOKUP_STALE_GRACE_SECONDS = 300
INSTANCE_MUTEX_NAME = "Local\\ClashNetMonitor_8B1032EC"
AUTOSTART_VALUE_NAME = "ClashNetMonitor"
ERROR_ALREADY_EXISTS = 183
HWND_TOPMOST = -1
SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_NOACTIVATE = 0x0010
SWP_SHOWWINDOW = 0x0040
# Calibrated from the user's preferred 120-DPI layout: 18 physical px from
# the right edge and 1 px above the taskbar. The small extra horizontal DIP
# allowance compensates for Tk's invisible high-DPI window bounds.
RIGHT_INSET_DIP = 17
TASKBAR_GAP_DIP = 1
RENDER_PADDING_DIP = 2
ULW_ALPHA = 0x00000002
AC_SRC_OVER = 0x00
AC_SRC_ALPHA = 0x01
COMMON_GROUPS = ("节点选择", "代理选择", "PROXY", "Proxy", "代理", "自动选择", "GLOBAL")
_codex_desktop_process: psutil.Process | None = None
logger = logging.getLogger("ClashNetMonitor")


def configure_diagnostics() -> None:
    try:
        SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            SETTINGS_PATH.parent / "monitor.log", maxBytes=32_768, backupCount=1, encoding="utf-8"
        )
    except OSError:
        return
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    logger.addHandler(handler)
    logger.propagate = False
    logger.setLevel(logging.INFO)


@dataclass
class Settings:
    ports: str = DEFAULT_PORTS
    secret: str = ""
    preferred_group: str = ""
    test_url: str = DEFAULT_TEST_URL
    dock_mode: str = "above_taskbar"
    manual_x: int | None = None
    manual_y: int | None = None
    manual_right: int | None = None
    health_interval_seconds: int = 15
    latency_interval_seconds: int = 20
    geolocation_interval_seconds: int = 600
    autostart: bool = True

    @classmethod
    def load(cls) -> "Settings":
        try:
            raw = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            valid = {key: raw[key] for key in cls.__dataclass_fields__ if key in raw}
            settings = cls(**valid)
            # The two early automatic taskbar modes cannot reliably identify
            # unoccupied taskbar space across Windows 11 layouts. Migrate them
            # to the non-overlapping mode.
            if settings.dock_mode in {"taskbar_left", "taskbar_before_tray", "above_tray"}:
                settings.dock_mode = "above_taskbar"
            return settings
        except (OSError, ValueError, TypeError):
            return cls()

    def save(self) -> None:
        SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS_PATH.write_text(json.dumps(asdict(self), ensure_ascii=False, indent=2), encoding="utf-8")

    def candidate_ports(self) -> list[int]:
        ports: list[int] = []
        for item in self.ports.split(","):
            try:
                value = item.strip()
                # Accept the form users naturally copy from Clash Verge's UI,
                # e.g. "127.0.0.1:9097", while still keeping all requests on
                # localhost inside MihomoClient.
                if ":" in value:
                    value = value.rsplit(":", 1)[1]
                port = int(value)
                if 1 <= port <= 65535:
                    ports.append(port)
            except ValueError:
                pass
        return ports or [9090, 9097]


@dataclass
class Snapshot:
    mode: str = "LOCAL"
    name: str = "本机网络"
    latency_ms: int | None = None
    up_bps: float = 0.0
    down_bps: float = 0.0
    detail: str = "正在检测…"
    api_port: int | None = None
    source_node: str = ""
    exit_ip: str = ""
    exit_stale: bool = False
    memory_percent: int | None = None


def format_rate(value: float) -> str:
    value = max(0.0, value)
    units = ("B/s", "KB/s", "MB/s", "GB/s")
    index = 0
    while value >= 1024 and index < len(units) - 1:
        value /= 1024
        index += 1
    if index == 0:
        return f"{value:.0f}{units[index]}"
    return f"{value:.1f}{units[index]}"


def latency_color(value: int | None) -> str:
    if value is None:
        return "#8b949e"
    if value <= 100:
        return "#3fb950"
    if value <= 250:
        return "#d29922"
    return "#f85149"


def memory_percent() -> int:
    """Return current physical-memory use as Task Manager-style percentage."""
    return int(round(psutil.virtual_memory().percent))


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
    ]


@lru_cache(maxsize=1)
def process_snapshot_api():
    """Configure the small native process-name iterator once."""
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    api.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for name in ("Process32FirstW", "Process32NextW"):
        function = getattr(api, name)
        function.argtypes = (wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W))
        function.restype = wintypes.BOOL
    api.CloseHandle.argtypes = (wintypes.HANDLE,)
    api.CloseHandle.restype = wintypes.BOOL
    return api


def codex_desktop_is_running() -> bool:
    """Detect Codex Desktop itself, without treating short-lived CLI jobs as it."""
    global _codex_desktop_process
    desktop_root = str(CODEX_DESKTOP_ROOT).casefold()
    if _codex_desktop_process is not None:
        try:
            # is_running also checks creation time, so recycled PIDs are safe.
            if _codex_desktop_process.is_running():
                return True
        except (psutil.Error, OSError):
            pass
        _codex_desktop_process = None
    try:
        api = process_snapshot_api()
        handle = api.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
        if handle == ctypes.c_void_p(-1).value or not handle:
            return False
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(entry)
            available = api.Process32FirstW(handle, ctypes.byref(entry))
            while available:
                if entry.szExeFile.casefold() == "codex.exe":
                    try:
                        process = psutil.Process(entry.th32ProcessID)
                        executable = Path(process.exe())
                        package = executable.parents[2].name.casefold() if len(executable.parents) > 2 else ""
                        packaged = (
                            package.startswith("openai.codex_")
                            and package.endswith("__2p2nqsd0c76g0")
                            and executable.parents[3].name.casefold() == "windowsapps"
                            and executable.parent.name.casefold() == "resources"
                            and executable.parents[1].name.casefold() == "app"
                        ) if len(executable.parents) > 3 else False
                        if packaged or any(str(parent).casefold() == desktop_root for parent in executable.parents):
                            _codex_desktop_process = process
                            return True
                    except (psutil.Error, OSError):
                        pass
                available = api.Process32NextW(handle, ctypes.byref(entry))
        finally:
            api.CloseHandle(handle)
    except (psutil.Error, OSError):
        pass
    return False


class CodexUsageClient:
    """Read limits through a short-lived, already authenticated app-server."""

    def __init__(self) -> None:
        self.process: subprocess.Popen[str] | None = None
        self.messages: queue.Queue[dict | None] = queue.Queue()
        self.next_id = 1
        self.reader: threading.Thread | None = None

    @staticmethod
    def command() -> list[str]:
        if _codex_desktop_process is not None:
            try:
                return [_codex_desktop_process.exe(), "app-server", "--stdio"]
            except (psutil.Error, OSError):
                pass
        command = shutil.which("codex.cmd") or shutil.which("codex")
        if not command:
            raise RuntimeError("未找到 Codex CLI")

        # The npm .cmd shim starts cmd.exe, node.exe and the native Codex
        # process. Calling the bundled native executable directly avoids the
        # two wrapper processes while using the same installation and login.
        command_path = Path(command)
        if command_path.suffix.casefold() == ".cmd":
            native_command = (
                command_path.parent
                / "node_modules"
                / "@openai"
                / "codex"
                / "node_modules"
                / "@openai"
                / "codex-win32-x64"
                / "vendor"
                / "x86_64-pc-windows-msvc"
                / "bin"
                / "codex.exe"
            )
            if native_command.is_file():
                command = str(native_command)
        return [command, "app-server", "--stdio"]

    def start(self) -> None:
        if self.process and self.process.poll() is None:
            return
        self.process = subprocess.Popen(
            self.command(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        self.messages = queue.Queue()
        self.reader = threading.Thread(
            target=self._read_stdout, args=(self.process, self.messages),
            name="codex-usage-reader", daemon=True,
        )
        self.reader.start()
        self._request(
            "initialize",
            {"clientInfo": {"name": APP_NAME, "version": "1.2.0"}, "capabilities": {"experimentalApi": True}},
        )
        self._write({"method": "initialized", "params": {}})

    @staticmethod
    def _read_stdout(process, messages) -> None:
        try:
            for raw_line in process.stdout:
                try:
                    message = json.loads(raw_line)
                    if isinstance(message, dict) and "id" in message:
                        messages.put(message)
                except json.JSONDecodeError:
                    continue
        except (OSError, ValueError):
            pass
        finally:
            messages.put(None)

    def _write(self, message: dict) -> None:
        process = self.process
        if not process or not process.stdin:
            raise RuntimeError("Codex app-server 未启动")
        try:
            process.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
            process.stdin.flush()
        except (OSError, ValueError) as error:
            raise RuntimeError("Codex app-server 连接已关闭") from error

    def _request(self, method: str, params: dict | None, timeout: float = 10.0) -> dict:
        request_id = self.next_id
        self.next_id += 1
        self._write({"id": request_id, "method": method, "params": params})
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"{method} timed out")
            try:
                message = self.messages.get(timeout=remaining)
            except queue.Empty as error:
                raise TimeoutError(f"{method} timed out") from error
            if message is None:
                raise RuntimeError(f"{method}: app-server closed")
            if message.get("id") != request_id:
                continue
            if "error" in message:
                rpc_error = message["error"]
                code = rpc_error.get("code") if isinstance(rpc_error, dict) else None
                raise RuntimeError(f"{method}: RPC error {code if isinstance(code, int) else 'unknown'}")
            result = message.get("result")
            if not isinstance(result, dict):
                raise RuntimeError(f"{method}: invalid response")
            return result

    def fetch_remaining_percentages(self) -> tuple[int, int]:
        self.start()
        result = self._request("account/rateLimits/read", None)
        limits = (result.get("rateLimitsByLimitId") or {}).get("codex") or result.get("rateLimits") or {}
        primary, secondary = limits.get("primary") or {}, limits.get("secondary") or {}
        if "usedPercent" not in primary or "usedPercent" not in secondary:
            raise RuntimeError("Codex 未返回完整的五小时或每周额度")
        five_hour = max(0, min(100, 100 - int(primary["usedPercent"])))
        weekly = max(0, min(100, 100 - int(secondary["usedPercent"])))
        return five_hour, weekly

    def close(self) -> None:
        process = self.process
        self.process = None
        if process is None:
            return
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        if self.reader is not None:
            self.reader.join(timeout=2)
            self.reader = None
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()
        self.messages = queue.Queue()


@dataclass(frozen=True)
class CodexUsageSnapshot:
    running: bool = False
    five_hour_remaining_percent: int | None = None
    weekly_remaining_percent: int | None = None
    stale: bool = False
    failed: bool = False


class CodexUsageWorker(threading.Thread):
    """Isolate optional Codex work so it cannot stall the network monitor."""

    def __init__(self, stop_event: threading.Event):
        super().__init__(name="codex-usage-monitor", daemon=True)
        self.stop_event = stop_event
        self.client = CodexUsageClient()
        self._state = CodexUsageSnapshot()
        self._state_lock = threading.Lock()

    def current(self) -> CodexUsageSnapshot:
        with self._state_lock:
            return self._state

    def set_state(self, state: CodexUsageSnapshot) -> None:
        with self._state_lock:
            self._state = state

    def run(self) -> None:
        next_usage = 0.0
        retry_delay = CODEX_USAGE_RETRY_SECONDS
        last_values: tuple[int, int] | None = None
        last_success = 0.0
        last_error = ""
        desktop_process = None
        try:
            while not self.stop_event.wait(1.0):
                running = codex_desktop_is_running()
                if not running:
                    self.set_state(CodexUsageSnapshot())
                    last_values = None
                    last_error = ""
                    next_usage = 0.0
                    retry_delay = CODEX_USAGE_RETRY_SECONDS
                    desktop_process = None
                    continue
                if _codex_desktop_process is not desktop_process:
                    desktop_process = _codex_desktop_process
                    next_usage = 0.0
                    retry_delay = CODEX_USAGE_RETRY_SECONDS
                    last_values = None
                    self.set_state(CodexUsageSnapshot(running=True))
                if not self.current().running:
                    self.set_state(CodexUsageSnapshot(running=True))
                now = time.monotonic()
                if now >= next_usage:
                    try:
                        last_values = self.client.fetch_remaining_percentages()
                        last_success = time.monotonic()
                        self.set_state(CodexUsageSnapshot(True, *last_values))
                        if last_error:
                            logger.info("Codex 额度查询已恢复")
                            last_error = ""
                        retry_delay = CODEX_USAGE_RETRY_SECONDS
                        next_usage = last_success + CODEX_USAGE_REFRESH_SECONDS
                    except (OSError, RuntimeError, ValueError, TypeError, AttributeError, OverflowError) as error:
                        # Runtime and timeout messages here are authored locally.
                        reason = str(error) if isinstance(error, (RuntimeError, TimeoutError)) else type(error).__name__
                        if reason != last_error:
                            logger.warning("Codex 额度查询失败: %s", reason)
                            last_error = reason
                        failed_at = time.monotonic()
                        can_reuse = last_values is not None and failed_at - last_success < CODEX_USAGE_MAX_STALE_SECONDS
                        if can_reuse:
                            self.set_state(CodexUsageSnapshot(True, *last_values, stale=True, failed=True))
                        else:
                            self.set_state(CodexUsageSnapshot(running=True, failed=True))
                        next_usage = failed_at + retry_delay
                        retry_delay = min(retry_delay * 2, CODEX_USAGE_REFRESH_SECONDS)
                    finally:
                        try:
                            self.client.close()
                        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                            logger.warning("Codex 查询进程清理失败: %s", type(error).__name__)
        finally:
            if self.client.process is not None:
                try:
                    self.client.close()
                except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                    logger.warning("Codex 查询进程清理失败: %s", type(error).__name__)


class RECT(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG), ("right", wintypes.LONG), ("bottom", wintypes.LONG)]


class POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class SIZE(ctypes.Structure):
    _fields_ = [("cx", wintypes.LONG), ("cy", wintypes.LONG)]


class BLENDFUNCTION(ctypes.Structure):
    _fields_ = [
        ("BlendOp", ctypes.c_byte),
        ("BlendFlags", ctypes.c_byte),
        ("SourceConstantAlpha", ctypes.c_byte),
        ("AlphaFormat", ctypes.c_byte),
    ]


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 1)]


class MONITORINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("rcMonitor", RECT),
        ("rcWork", RECT),
        ("dwFlags", wintypes.DWORD),
    ]


MONITORINFOF_PRIMARY = 0x00000001


def target_monitor() -> MONITORINFO | None:
    """Prefer the rightmost secondary display; fall back to the primary."""
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        monitors: list[MONITORINFO] = []
        callback_type = ctypes.WINFUNCTYPE(
            wintypes.BOOL, wintypes.HANDLE, wintypes.HDC, ctypes.POINTER(RECT), wintypes.LPARAM
        )

        @callback_type
        def collect(handle, _hdc, _rect, _data):
            info = MONITORINFO()
            info.cbSize = ctypes.sizeof(MONITORINFO)
            if user32.GetMonitorInfoW(handle, ctypes.byref(info)):
                monitors.append(info)
            return True

        user32.EnumDisplayMonitors(None, None, collect, 0)
        if not monitors:
            return None
        secondary = [item for item in monitors if not (item.dwFlags & MONITORINFOF_PRIMARY)]
        # With more than one secondary screen, the rightmost one matches the
        # conventional "secondary screen on the right" desktop arrangement.
        return max(secondary or monitors, key=lambda item: (item.rcMonitor.right, item.rcMonitor.bottom))
    except OSError:
        return None


def manual_anchor_position(right: int, y: int, width: int, height: int, dpi: int) -> tuple[int, int]:
    """Keep a saved right edge inside its own display, including manual docking."""
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.MonitorFromPoint.argtypes = (POINT, wintypes.DWORD)
    user32.MonitorFromPoint.restype = wintypes.HANDLE
    user32.GetMonitorInfoW.argtypes = (wintypes.HANDLE, ctypes.POINTER(MONITORINFO))
    user32.GetMonitorInfoW.restype = wintypes.BOOL
    handle = user32.MonitorFromPoint(POINT(right - 1, y + height // 2), 2)
    monitor = MONITORINFO()
    monitor.cbSize = ctypes.sizeof(monitor)
    if handle and user32.GetMonitorInfoW(handle, ctypes.byref(monitor)):
        bounds = monitor.rcMonitor
        inset = max(2, round(2 * dpi / 96))
        # Bounds depend only on the saved anchor, never on text width.
        right = min(max(right, bounds.left + inset), bounds.right - inset)
        y = min(max(y, bounds.top), bounds.bottom - height)
    return right - width, y


def enable_high_dpi_text() -> None:
    """Opt into per-monitor V2 DPI before Tk creates any windows."""
    try:
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 is -4. It prevents
        # Windows from bitmap-scaling the Tk text on high-DPI displays.
        ctypes.WinDLL("user32", use_last_error=True).SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except (AttributeError, OSError):
        pass


def acquire_single_instance() -> int | None:
    """Allow only one visible monitor, even if the exe is opened repeatedly."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR)
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.CreateMutexW(None, False, INSTANCE_MUTEX_NAME)
    if not handle or ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        if handle:
            kernel32.CloseHandle(handle)
        return None
    return handle


def set_autostart(enabled: bool) -> None:
    """Add or remove the packaged executable from the current user's Run key."""
    if not getattr(sys, "frozen", False):
        return
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            if enabled:
                winreg.SetValueEx(key, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, f'"{sys.executable}"')
            else:
                try:
                    winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
                except FileNotFoundError:
                    pass
    except OSError:
        # Startup registration is convenience-only; monitoring must still run
        # if a restricted Windows profile disallows changing the Run key.
        pass


class MihomoClient:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.port: int | None = None
        self.traffic_socket = None
        self.local_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def close_traffic_socket(self) -> None:
        if self.traffic_socket is not None:
            try:
                self.traffic_socket.close()
            except OSError:
                pass
            self.traffic_socket = None

    def _request(self, path: str, timeout: float = 1.5) -> dict:
        if self.port is None:
            raise ConnectionError("Mihomo API 未连接")
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}")
        if self.settings.secret:
            request.add_header("Authorization", f"Bearer {self.settings.secret}")
        try:
            with self.local_opener.open(request, timeout=timeout) as response:
                payload = json.load(response)
            if not isinstance(payload, dict):
                raise ValueError("Mihomo API response is not an object")
            return payload
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise ConnectionError(str(exc)) from exc

    def discover(self) -> bool:
        original = self.port
        ports = self.settings.candidate_ports()
        if original in ports:
            ports.remove(original)
            ports.insert(0, original)
        for port in ports:
            self.port = port
            try:
                result = self._request("/version", timeout=0.8)
                if "version" in result:
                    if port != original:
                        self.close_traffic_socket()
                    return True
            except ConnectionError:
                continue
        self.port = original
        return False

    def traffic(self) -> tuple[float, float]:
        """Read one `/traffic` WebSocket event.

        Mihomo keeps the HTTP form of `/traffic` open as a stream. Reading it
        with ``response.read()`` blocks forever, so the monitor uses the API's
        supported WebSocket form and keeps one low-overhead connection alive.
        """
        if self.port is None:
            raise ConnectionError("Mihomo API 未连接")
        try:
            if self.traffic_socket is None:
                headers = [f"Authorization: Bearer {self.settings.secret}"] if self.settings.secret else []
                self.traffic_socket = websocket.create_connection(
                    f"ws://127.0.0.1:{self.port}/traffic", header=headers,
                    timeout=2.0, http_no_proxy=["127.0.0.1"],
                )
            # Keep a local reference while shutdown may clear the field.
            traffic_socket = self.traffic_socket
            if traffic_socket is None:
                raise ConnectionError("流量连接已关闭")
            traffic_socket.settimeout(2.0)
            payload = json.loads(traffic_socket.recv())
            if not isinstance(payload, dict):
                raise ValueError("Mihomo traffic response is not an object")
            return float(payload.get("up", 0)), float(payload.get("down", 0))
        except (OSError, websocket.WebSocketException, ValueError, TypeError) as exc:
            self.close_traffic_socket()
            raise ConnectionError(str(exc)) from exc

    def current_node(self) -> tuple[str, str]:
        proxies = self._request("/proxies").get("proxies", {})
        if not isinstance(proxies, dict):
            raise ConnectionError("Mihomo 未返回节点列表")
        proxies = {name: data for name, data in proxies.items() if isinstance(data, dict)}
        strategy_groups = {
            name: data
            for name, data in proxies.items()
            if data.get("type") in {"Selector", "URLTest", "Fallback", "LoadBalance"}
        }
        group_name = self.settings.preferred_group.strip()
        if group_name not in proxies and group_name:
            # Let users enter a readable part of an emoji-prefixed group name,
            # such as "节点选择" for "🔰 节点选择".
            group_name = next((name for name in strategy_groups if group_name.casefold() in name.casefold()), "")
        if not group_name:
            # Clash configurations commonly keep GLOBAL set to DIRECT while
            # actual proxy rules point at an emoji-prefixed "节点选择" group.
            # Prefer those explicit node-selection groups before GLOBAL.
            for keyword in COMMON_GROUPS:
                group_name = next(
                    (name for name in strategy_groups if keyword.casefold() in name.casefold()), ""
                )
                if group_name:
                    break
        if not group_name:
            group_name = next(iter(strategy_groups), "")
        if not group_name:
            return "Mihomo", "未找到策略组"

        current = group_name
        visited: set[str] = set()
        while current in proxies and current not in visited:
            visited.add(current)
            next_name = proxies[current].get("now")
            if not next_name:
                break
            current = str(next_name)
        return current, group_name

    def delay(self, node_name: str) -> int | None:
        encoded_name = urllib.parse.quote(node_name, safe="")
        query = urllib.parse.urlencode({"url": self.settings.test_url, "timeout": 5000, "expected": "204"})
        try:
            value = self._request(f"/proxies/{encoded_name}/delay?{query}", timeout=6.0).get("delay")
            return int(value) if value is not None else None
        except (ConnectionError, TypeError, ValueError):
            return None

    def http_proxy_port(self) -> int:
        configs = self._request("/configs")
        for key in ("mixed-port", "port"):
            try:
                port = int(configs.get(key, 0))
            except (TypeError, ValueError, OverflowError):
                continue
            if 1 <= port <= 65535:
                return port
        raise RuntimeError("Clash 未开启混合端口或 HTTP 代理端口")


@dataclass(frozen=True)
class ExitLocation:
    city: str
    ip: str


class ExitGeoLocator:
    """Resolve the location of the current exit IP through Mihomo itself."""

    @staticmethod
    def locate(proxy_port: int) -> ExitLocation:
        url = urllib.parse.urlsplit(GEOLOCATION_URL)
        connection = http.client.HTTPSConnection("127.0.0.1", proxy_port, timeout=5)
        connection.set_tunnel(url.hostname, 443)
        try:
            connection.request("GET", f"{url.path}?{url.query}",
                               headers={"Host": url.netloc, "User-Agent": "ClashNetMonitor/1.0"})
            with connection.getresponse() as response:
                if response.status != 200:
                    raise RuntimeError(f"HTTP {response.status}")
                payload = json.loads(response.read(8192))
            if not isinstance(payload, dict) or not payload.get("success"):
                raise RuntimeError("定位服务未返回有效结果")
            ip = str(ipaddress.ip_address(payload.get("ip")))
            city = str(payload.get("city") or payload.get("region") or payload.get("country") or "").strip()
            return ExitLocation(city or "出口城市未知", ip)
        finally:
            connection.close()


class LocalNetworkMonitor:
    """Uses Windows' adapter counters through psutil; no active speed test is run."""

    def __init__(self) -> None:
        self.previous: dict[str, tuple[int, int, float]] = {}

    @staticmethod
    def _is_physical(name: str) -> bool:
        lowered = name.lower()
        excluded = ("loopback", "veth", "vethernet", "wsl", "tunnel", "tap", "tun", "virtual", "vmware", "hyper-v")
        return not any(item in lowered for item in excluded)

    def sample(self) -> tuple[float, float, str]:
        stats = psutil.net_if_stats()
        counters = psutil.net_io_counters(pernic=True)
        now = time.monotonic()
        candidates: list[tuple[float, float, str]] = []
        for name, counter in counters.items():
            stat = stats.get(name)
            if not stat or not stat.isup or not self._is_physical(name):
                continue
            before = self.previous.get(name)
            self.previous[name] = (counter.bytes_sent, counter.bytes_recv, now)
            if before is None:
                continue
            sent, received, at = before
            elapsed = max(now - at, 0.2)
            up = max(0, counter.bytes_sent - sent) / elapsed
            down = max(0, counter.bytes_recv - received) / elapsed
            candidates.append((up, down, name))
        if not candidates:
            active = next((name for name, stat in stats.items() if stat.isup and self._is_physical(name)), "未连接")
            return 0.0, 0.0, active
        # The recently busiest physical adapter is the most useful one to show.
        return max(candidates, key=lambda row: row[0] + row[1])


def probe_internet(url: str) -> int | None:
    started = time.perf_counter()
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "ClashNetMonitor/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=3.0) as response:
            if 200 <= response.status < 400:
                return round((time.perf_counter() - started) * 1000)
    except (urllib.error.URLError, TimeoutError, ValueError):
        pass
    return None


class MonitorWorker(threading.Thread):
    def __init__(self, settings: Settings, output: queue.Queue[Snapshot], stop_event: threading.Event):
        super().__init__(name="network-monitor", daemon=True)
        self.settings = replace(settings)
        self.output = output
        self.stop_event = stop_event
        self.mihomo = MihomoClient(self.settings)
        self.local = LocalNetworkMonitor()
        self.snapshot = Snapshot()
        self.consecutive_api_failures = 0

    def publish(self) -> None:
        if self.stop_event.is_set():
            return
        while True:
            try:
                self.output.get_nowait()
            except queue.Empty:
                break
        self.output.put(replace(self.snapshot))

    def close(self) -> None:
        self.mihomo.close_traffic_socket()

    def run(self) -> None:
        try:
            self._run_monitor()
        finally:
            self.stop_event.set()
            self.close()

    def _run_monitor(self) -> None:
        next_api = next_local = next_health = next_node = next_delay = next_traffic = next_publish = next_geo = next_memory = 0.0
        node_name = group = ""
        exit_location: ExitLocation | None = None
        geo_error = ""
        geo_failed_at: float | None = None
        geo_retry_delay = EXIT_LOOKUP_RETRY_SECONDS
        api_unavailable = False
        # All high-frequency metrics are sampled once per second. Matching
        # the scheduler cadence avoids an extra idle wake-up every second.
        while not self.stop_event.wait(1.0):
            now = time.monotonic()
            if now >= next_memory:
                self.snapshot.memory_percent = memory_percent()
                next_memory = now + 5.0
            if now >= next_local:
                up, down, adapter = self.local.sample()
                if self.snapshot.mode != "CLASH":
                    # Preserve memory, health and any future snapshot fields
                    # instead of recreating the dataclass every second.
                    self.snapshot.mode = "LOCAL"
                    self.snapshot.name = "本机网络"
                    self.snapshot.up_bps = up
                    self.snapshot.down_bps = down
                    self.snapshot.detail = f"{adapter} · 设备总流量"
                next_local = now + 1.0

            if now >= next_api:
                old_port = self.snapshot.api_port
                available = self.mihomo.discover()
                if available:
                    if api_unavailable:
                        logger.info("Clash 控制器连接已恢复")
                        api_unavailable = False
                    self.consecutive_api_failures = 0
                    self.snapshot.mode = "CLASH"
                    self.snapshot.api_port = self.mihomo.port
                    if self.mihomo.port != old_port:
                        node_name = group = ""
                        exit_location = None
                        geo_failed_at = None
                        geo_retry_delay = EXIT_LOOKUP_RETRY_SECONDS
                        next_node = next_traffic = next_geo = next_delay = now
                else:
                    self.consecutive_api_failures += 1
                    if self.consecutive_api_failures >= 3:
                        if not api_unavailable:
                            logger.warning("Clash 控制器连续连接失败，请检查本地端口和密钥")
                            api_unavailable = True
                        self.snapshot.mode = "LOCAL"
                        self.snapshot.name = "本机网络"
                        self.snapshot.api_port = None
                        self.mihomo.close_traffic_socket()
                next_api = now + (5.0 if self.snapshot.mode == "LOCAL" else 3.0)

            if self.snapshot.mode == "CLASH":
                if now >= next_traffic:
                    try:
                        up, down = self.mihomo.traffic()
                        self.snapshot.up_bps, self.snapshot.down_bps = up, down
                    except ConnectionError:
                        pass
                    next_traffic = now + 1.0

                if now >= next_node:
                    try:
                        new_node, new_group = self.mihomo.current_node()
                        if new_node != node_name or new_group != group:
                            exit_location = None
                            geo_failed_at = None
                            geo_retry_delay = EXIT_LOOKUP_RETRY_SECONDS
                            self.snapshot.exit_stale = False
                            self.snapshot.latency_ms = None
                            self.snapshot.exit_ip = ""
                            self.snapshot.name = "出口定位中…"
                            self.snapshot.detail = "正在查询新节点的出口公网 IP…"
                            self.publish()
                            next_delay = now
                            next_geo = now
                        node_name, group = new_node, new_group
                    except ConnectionError:
                        pass
                    next_node = now + 5.0
                if node_name and now >= next_geo:
                    try:
                        exit_location = ExitGeoLocator.locate(self.mihomo.http_proxy_port())
                        geo_failed_at = None
                        geo_retry_delay = EXIT_LOOKUP_RETRY_SECONDS
                        self.snapshot.exit_stale = False
                        if geo_error:
                            logger.info("Clash 出口定位已恢复")
                            geo_error = ""
                        next_geo = time.monotonic() + max(60, self.settings.geolocation_interval_seconds)
                    except (OSError, http.client.HTTPException, ValueError, RuntimeError) as error:
                        reason = str(error) if isinstance(error, RuntimeError) else type(error).__name__
                        if reason != geo_error:
                            logger.warning("Clash 出口定位失败: %s", reason)
                            geo_error = reason
                        failed_at = time.monotonic()
                        if geo_failed_at is None:
                            geo_failed_at = failed_at
                        next_geo = failed_at + geo_retry_delay
                        geo_retry_delay = min(geo_retry_delay * 2, 60)
                if geo_failed_at is not None and time.monotonic() - geo_failed_at >= EXIT_LOOKUP_STALE_GRACE_SECONDS:
                    exit_location = None
                self.snapshot.exit_stale = exit_location is not None and geo_failed_at is not None
                self.snapshot.source_node = node_name
                self.snapshot.name = exit_location.city if exit_location else ("出口城市未知" if node_name else "出口定位中…")
                self.snapshot.exit_ip = exit_location.ip if exit_location else ""
                ip_text = self.snapshot.exit_ip or ("暂不可用" if node_name else "查询中")
                if self.snapshot.exit_stale:
                    ip_text += "（上次结果，正在重试）"
                self.snapshot.detail = f"节点：{node_name or '识别中'} · 策略组：{group or '识别中'} · Mihomo API：{self.mihomo.port}\n出口公网 IP：{ip_text}"
                if node_name and now >= next_delay:
                    self.snapshot.latency_ms = self.mihomo.delay(node_name)
                    next_delay = now + max(10, self.settings.latency_interval_seconds)
            else:
                self.snapshot.exit_ip = ""
                self.snapshot.exit_stale = False
                if now >= next_health:
                    self.snapshot.latency_ms = probe_internet(self.settings.test_url)
                    if self.snapshot.latency_ms is None:
                        self.snapshot.detail = "无互联网或连通性探测超时"
                    next_health = now + max(10, self.settings.health_interval_seconds)
            if now >= next_publish:
                self.publish()
                next_publish = now + 1.0


def target_monitor_dpi(monitor: MONITORINFO | None) -> int:
    """Read the effective DPI of the selected monitor before rendering text."""
    if not monitor:
        return 96
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        shcore = ctypes.WinDLL("shcore", use_last_error=True)
        user32.MonitorFromPoint.argtypes = (POINT, wintypes.DWORD)
        user32.MonitorFromPoint.restype = wintypes.HANDLE
        shcore.GetDpiForMonitor.argtypes = (
            wintypes.HANDLE, ctypes.c_int, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT)
        )
        shcore.GetDpiForMonitor.restype = ctypes.c_long
        point = POINT((monitor.rcMonitor.left + monitor.rcMonitor.right) // 2, (monitor.rcMonitor.top + monitor.rcMonitor.bottom) // 2)
        handle = user32.MonitorFromPoint(point, 2)  # MONITOR_DEFAULTTONEAREST
        dpi_x = wintypes.UINT()
        dpi_y = wintypes.UINT()
        if handle and shcore.GetDpiForMonitor(handle, 0, ctypes.byref(dpi_x), ctypes.byref(dpi_y)) == 0:
            return int(dpi_x.value) or 96
    except OSError:
        pass
    return 96


class WNDCLASSEX(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT), ("style", wintypes.UINT), ("lpfnWndProc", ctypes.c_void_p),
        ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HANDLE), ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HANDLE),
        ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR), ("hIconSm", wintypes.HANDLE),
    ]


class AlphaTextOverlay:
    """Dedicated native per-pixel alpha window for fringe-free text."""

    CLASS_NAME = "ClashNetMonitorAlphaTextWindow"
    WS_POPUP = 0x80000000
    WS_EX_LAYERED = 0x00080000
    WS_EX_TOOLWINDOW = 0x00000080
    WS_EX_NOACTIVATE = 0x08000000
    BI_RGB = 0
    DIB_RGB_COLORS = 0
    WM_LBUTTONDOWN = 0x0201
    WM_LBUTTONUP = 0x0202
    WM_RBUTTONUP = 0x0205
    WM_MOUSEMOVE = 0x0200
    WM_CAPTURECHANGED = 0x0215
    WM_DESTROY = 0x0002
    VK_MENU = 0x12
    _registered = False
    _callback: object | None = None
    _instances: dict[int, "AlphaTextOverlay"] = {}

    def __init__(self, app: "OverlayApp"):
        self.app = app
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.drag_offset: tuple[int, int] | None = None
        self.drag_position: tuple[int, int] | None = None
        self._configure_apis()
        self._create_window()

    def _configure_apis(self) -> None:
        self.kernel32.GetModuleHandleW.argtypes = (wintypes.LPCWSTR,)
        self.kernel32.GetModuleHandleW.restype = wintypes.HMODULE
        self.user32.GetDC.argtypes = (wintypes.HWND,)
        self.user32.GetDC.restype = wintypes.HDC
        self.user32.ReleaseDC.argtypes = (wintypes.HWND, wintypes.HDC)
        self.gdi32.CreateCompatibleDC.argtypes = (wintypes.HDC,)
        self.gdi32.CreateCompatibleDC.restype = wintypes.HDC
        self.gdi32.CreateDIBSection.argtypes = (
            wintypes.HDC, ctypes.POINTER(BITMAPINFO), wintypes.UINT,
            ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.DWORD,
        )
        self.gdi32.CreateDIBSection.restype = wintypes.HBITMAP
        self.gdi32.SelectObject.argtypes = (wintypes.HDC, wintypes.HGDIOBJ)
        self.gdi32.SelectObject.restype = wintypes.HGDIOBJ
        self.gdi32.DeleteObject.argtypes = (wintypes.HGDIOBJ,)
        self.gdi32.DeleteDC.argtypes = (wintypes.HDC,)
        self.user32.UpdateLayeredWindow.argtypes = (
            wintypes.HWND, wintypes.HDC, ctypes.POINTER(POINT), ctypes.POINTER(SIZE), wintypes.HDC,
            ctypes.POINTER(POINT), wintypes.DWORD, ctypes.POINTER(BLENDFUNCTION), wintypes.DWORD,
        )
        self.user32.UpdateLayeredWindow.restype = wintypes.BOOL
        self.user32.CreatePopupMenu.restype = wintypes.HMENU
        self.user32.AppendMenuW.argtypes = (wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR)
        self.user32.AppendMenuW.restype = wintypes.BOOL
        self.user32.TrackPopupMenuEx.argtypes = (
            wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.LPVOID,
        )
        self.user32.TrackPopupMenuEx.restype = wintypes.UINT
        self.user32.DestroyMenu.argtypes = (wintypes.HMENU,)
        self.user32.SetForegroundWindow.argtypes = (wintypes.HWND,)
        self.user32.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        self.user32.SetCapture.argtypes = (wintypes.HWND,)
        self.user32.SetCapture.restype = wintypes.HWND
        self.user32.ReleaseCapture.argtypes = ()
        self.user32.GetKeyState.argtypes = (ctypes.c_int,)
        self.user32.GetKeyState.restype = wintypes.SHORT
        self.user32.SetWindowPos.argtypes = (
            wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
            ctypes.c_int, ctypes.c_int, wintypes.UINT,
        )

    @staticmethod
    @lru_cache(maxsize=4)
    def _font(pixel_size: int) -> ImageFont.FreeTypeFont:
        fonts = Path(os.environ.get("WINDIR", r"C:\\Windows")) / "Fonts"
        # Pillow does not perform Windows font fallback. Use Microsoft YaHei
        # first so Chinese exit cities and Latin rate figures share one font.
        for name in ("msyhbd.ttc", "segoeuib.ttf"):
            try:
                return ImageFont.truetype(str(fonts / name), pixel_size)
            except OSError:
                pass
        return ImageFont.load_default()

    @classmethod
    @lru_cache(maxsize=4)
    def _color_tables(cls, color: str) -> tuple[list[int], ...]:
        return tuple([value * channel // 255 for value in range(256)]
                     for channel in ImageColor.getrgb(color))

    @classmethod
    def rasterize(cls, text: str, color: str, dpi: int) -> tuple[bytes, int, int]:
        """Create one premultiplied BGRA frame for UpdateLayeredWindow."""
        pixel_size = max(1, int(7.5 * dpi / 72 + 0.5))
        padding = max(2, int(RENDER_PADDING_DIP * dpi / 96 + 0.5))
        font = cls._font(pixel_size)
        bounds = font.getbbox(text, stroke_width=0)
        width = max(1, bounds[2] - bounds[0] + padding * 2)
        height = max(1, bounds[3] - bounds[1] + padding * 2)
        alpha = Image.new("L", (width, height), 0)
        ImageDraw.Draw(alpha).text((padding - bounds[0], padding - bounds[1]), text, font=font, fill=255)
        # One coverage mask replaces the RGBA canvas and split-channel copies.
        # Integer lookup tables preserve the original premultiplied pixels.
        red, green, blue = cls._color_tables(color)
        premultiplied = Image.merge(
            "RGBA",
            # Layered windows pass clicks through alpha-zero pixels, including
            # spaces between letters. A minimum 1/255 coverage makes the whole
            # compact rectangle interactive while remaining visually clear.
            (alpha.point(red), alpha.point(green), alpha.point(blue), alpha.point([max(1, value) for value in range(256)])),
        )
        return premultiplied.tobytes("raw", "BGRA"), width, height

    @classmethod
    def _window_proc(cls, hwnd, message, wparam, lparam):
        instance = cls._instances.get(int(hwnd))
        if instance:
            return instance._handle_message(hwnd, message, wparam, lparam)
        user32 = ctypes.WinDLL("user32")
        user32.DefWindowProcW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        user32.DefWindowProcW.restype = ctypes.c_ssize_t
        return user32.DefWindowProcW(hwnd, message, wparam, lparam)

    def _handle_message(self, hwnd, message, _wparam, lparam):
        if message == self.WM_LBUTTONDOWN and self.user32.GetKeyState(self.VK_MENU) < 0:
            rect = RECT()
            self.user32.GetWindowRect(hwnd, ctypes.byref(rect))
            self.drag_offset = (ctypes.c_short(lparam & 0xFFFF).value, ctypes.c_short((lparam >> 16) & 0xFFFF).value)
            self.drag_position = (rect.left, rect.top)
            self.user32.SetForegroundWindow(hwnd)
            self.user32.SetCapture(hwnd)
            return 0
        if message == self.WM_MOUSEMOVE and self.drag_offset is not None:
            cursor = POINT()
            self.user32.GetCursorPos(ctypes.byref(cursor))
            self.drag_position = (cursor.x - self.drag_offset[0], cursor.y - self.drag_offset[1])
            # Moving the native HWND needs no Tcl or re-rasterization, so it
            # follows the mouse immediately even outside the narrow text.
            self.user32.SetWindowPos(hwnd, None, *self.drag_position, 0, 0,
                                     SWP_NOSIZE | SWP_NOACTIVATE | 0x0004)
            return 0
        if message == self.WM_LBUTTONUP:
            if self.drag_offset is not None:
                cursor = POINT()
                self.user32.GetCursorPos(ctypes.byref(cursor))
                self.drag_position = (cursor.x - self.drag_offset[0], cursor.y - self.drag_offset[1])
                self.user32.SetWindowPos(hwnd, None, *self.drag_position, 0, 0,
                                         SWP_NOSIZE | SWP_NOACTIVATE | 0x0004)
                self.drag_offset = None
                self.app.native_events.put(("finish_drag", *self.drag_position))
                self.user32.ReleaseCapture()
            else:
                self.app.native_events.put(("details",))
            return 0
        if message == self.WM_CAPTURECHANGED and self.drag_offset is not None:
            self.drag_offset = None
            if self.drag_position is not None:
                self.app.native_events.put(("finish_drag", *self.drag_position))
            return 0
        if message == self.WM_RBUTTONUP:
            point = POINT()
            self.user32.GetCursorPos(ctypes.byref(point))
            # Tk may dispatch this foreign WndProc while its Tcl stack is in
            # use. Calling root.after (or any Tcl command) here can abort the
            # process. Only enqueue Python data; Tk drains it from its timer.
            self.app.native_events.put(("menu", point.x, point.y))
            return 0
        if message == self.WM_DESTROY:
            self._instances.pop(int(hwnd), None)
        self.user32.DefWindowProcW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        self.user32.DefWindowProcW.restype = ctypes.c_ssize_t
        return self.user32.DefWindowProcW(hwnd, message, _wparam, lparam)

    def _create_window(self) -> None:
        window_proc_type = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        if not self.__class__._registered:
            self.__class__._callback = window_proc_type(self.__class__._window_proc)
            window_class = WNDCLASSEX()
            window_class.cbSize = ctypes.sizeof(WNDCLASSEX)
            window_class.lpfnWndProc = ctypes.cast(self.__class__._callback, ctypes.c_void_p).value
            window_class.hInstance = self.kernel32.GetModuleHandleW(None)
            window_class.lpszClassName = self.CLASS_NAME
            self.user32.RegisterClassExW(ctypes.byref(window_class))
            self.__class__._registered = True
        self.user32.CreateWindowExW.argtypes = (
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND,
            wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
        )
        self.user32.CreateWindowExW.restype = wintypes.HWND
        hwnd = self.user32.CreateWindowExW(
            self.WS_EX_LAYERED | self.WS_EX_TOOLWINDOW | self.WS_EX_NOACTIVATE,
            self.CLASS_NAME, APP_NAME, self.WS_POPUP, 0, 0, 1, 1, None, None,
            self.kernel32.GetModuleHandleW(None), None,
        )
        if not hwnd:
            raise OSError(ctypes.get_last_error(), "无法创建透明文字窗口")
        self.hwnd = wintypes.HWND(hwnd)
        self._instances[int(hwnd)] = self

    def paint(self, bgra: bytes, width: int, height: int, x: int, y: int) -> None:
        buffer = ctypes.create_string_buffer(bgra)
        info = BITMAPINFO()
        info.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        info.bmiHeader.biWidth = width
        info.bmiHeader.biHeight = -height
        info.bmiHeader.biPlanes = 1
        info.bmiHeader.biBitCount = 32
        bits = ctypes.c_void_p()
        screen_dc = self.user32.GetDC(None)
        memory_dc = self.gdi32.CreateCompatibleDC(screen_dc)
        bitmap = self.gdi32.CreateDIBSection(screen_dc, ctypes.byref(info), self.DIB_RGB_COLORS, ctypes.byref(bits), None, 0)
        old_bitmap = None
        try:
            if not bitmap or not bits.value:
                raise OSError(ctypes.get_last_error(), "无法创建透明文字位图")
            old_bitmap = self.gdi32.SelectObject(memory_dc, bitmap)
            ctypes.memmove(bits, buffer, len(bgra))
            destination, size, source = POINT(x, y), SIZE(width, height), POINT(0, 0)
            blend = BLENDFUNCTION(AC_SRC_OVER, 0, 255, AC_SRC_ALPHA)
            if not self.user32.UpdateLayeredWindow(self.hwnd, screen_dc, ctypes.byref(destination), ctypes.byref(size), memory_dc, ctypes.byref(source), 0, ctypes.byref(blend), ULW_ALPHA):
                raise OSError(ctypes.get_last_error(), "无法更新透明文字窗口")
        finally:
            if old_bitmap:
                self.gdi32.SelectObject(memory_dc, old_bitmap)
            if bitmap:
                self.gdi32.DeleteObject(bitmap)
            self.gdi32.DeleteDC(memory_dc)
            self.user32.ReleaseDC(None, screen_dc)

    def destroy(self) -> None:
        if self.hwnd:
            self.user32.DestroyWindow(self.hwnd)

    def popup_menu(self, x: int, y: int) -> int:
        """Use the actual native overlay as the owner, not the withdrawn Tk root."""
        menu = self.user32.CreatePopupMenu()
        if not menu:
            raise OSError(ctypes.get_last_error(), "无法创建右键菜单")
        try:
            for command, label in ((1, "显示 / 隐藏详情"), (2, "设置…"),
                                   (3, "继续刷新" if self.app.paused else "暂停刷新")):
                self.user32.AppendMenuW(menu, 0, command, label)
            self.user32.AppendMenuW(menu, 0x800, 0, None)  # MF_SEPARATOR
            self.user32.AppendMenuW(menu, 0, 4, "退出")
            self.user32.AppendMenuW(menu, 0x800, 0, None)
            self.user32.AppendMenuW(menu, 0, 5, "恢复默认角落位置")
            self.user32.SetForegroundWindow(self.hwnd)
            # Return the selected command; cancellation returns zero.
            return int(self.user32.TrackPopupMenuEx(menu, 0x0100 | 0x0080 | 0x0002,
                                                   x, y, self.hwnd, None))
        finally:
            self.user32.DestroyMenu(menu)
            self.user32.PostMessageW(self.hwnd, 0, 0, 0)

    def rect(self) -> RECT:
        rect = RECT()
        self.user32.GetWindowRect(self.hwnd, ctypes.byref(rect))
        return rect


class OverlayApp:
    def __init__(self) -> None:
        self.settings = Settings.load()
        set_autostart(self.settings.autostart)
        self.events: queue.Queue[Snapshot] = queue.Queue(maxsize=1)
        self.native_events: queue.SimpleQueue[tuple] = queue.SimpleQueue()
        self.stop_event = threading.Event()
        self.codex_stop_event = threading.Event()
        self.codex_usage = CodexUsageWorker(self.codex_stop_event)
        self.latest_network = Snapshot()
        self.paused = False
        self.last_text = ""
        self.render_error = None
        self.record_status = "--record-status" in sys.argv
        self.last_color = "#e6edf3"
        self.drag_offset: tuple[int, int] | None = None

        self.root = Tk()
        self.root.title(APP_NAME)
        self.root.withdraw()
        self.root.protocol("WM_DELETE_WINDOW", self.quit)
        self.detail = StringVar(value="")
        self.root.update_idletasks()
        self.alpha_overlay = AlphaTextOverlay(self)

        self.menu = tk.Menu(self.root, tearoff=False)
        self.menu.add_command(label="显示 / 隐藏详情", command=self.toggle_details)
        self.menu.add_command(label="设置…", command=self.open_settings)
        self.menu.add_command(label="暂停刷新", command=self.toggle_pause)
        self.menu.add_separator()
        self.menu.add_command(label="退出", command=self.quit)

        self.detail_window: Toplevel | None = None
        self.settings_window: Toplevel | None = None
        self.render_overlay("正在检测网络…", self.last_color)
        self.worker = MonitorWorker(self.settings, self.events, self.stop_event)
        self.worker.start()
        self.codex_usage.start()
        self.root.after(1000, self.consume_updates)
        self.root.after(2000, self.keep_topmost)
        self.root.after(100, self.consume_native_events)

    def consume_native_events(self) -> None:
        """Run UI work only after returning from the foreign native WndProc."""
        try:
            while True:
                action, *coordinates = self.native_events.get_nowait()
                if action == "menu":
                    self.open_menu_at(*coordinates)
                elif action == "details":
                    self.toggle_details()
                elif action == "drag":
                    self.render_at(self.last_text or "正在检测网络…", self.last_color, *coordinates)
                elif action == "finish_drag":
                    self.finish_native_drag(*coordinates)
        except queue.Empty:
            pass
        self.root.after(100, self.consume_native_events)

    def overlay_position(self, width: int, height: int, dpi: int) -> tuple[int, int]:
        """Return a physical-pixel anchor at the selected monitor's taskbar."""
        if self.alpha_overlay.drag_position is not None:
            return self.alpha_overlay.drag_position
        if self.settings.dock_mode == "taskbar_manual" and self.settings.manual_x is not None and self.settings.manual_y is not None:
            right = self.settings.manual_right
            if right is None:
                # Old configurations stored only a left edge. The first real
                # frame migrates it after measuring the actual status text.
                right = self.settings.manual_x + width
            return manual_anchor_position(right, self.settings.manual_y, width, height, dpi)
        monitor = target_monitor()
        right_inset = int(RIGHT_INSET_DIP * dpi / 96 + 0.5)
        taskbar_gap = int(TASKBAR_GAP_DIP * dpi / 96 + 0.5)
        if monitor:
            return monitor.rcWork.right - width - right_inset, monitor.rcWork.bottom - height - taskbar_gap
        return self.root.winfo_screenwidth() - width - right_inset, self.root.winfo_screenheight() - height - 48

    def render_overlay(self, text: str, color: str) -> None:
        """Render directly to a per-pixel alpha window, without any background."""
        monitor = target_monitor()
        dpi = target_monitor_dpi(monitor)
        frame, width, height = self.alpha_overlay.rasterize(text, color, dpi)
        x, y = self.overlay_position(width, height, dpi)
        if (self.settings.dock_mode == "taskbar_manual" and self.settings.manual_right is None
                and self.alpha_overlay.drag_position is None and text != "正在检测网络…"):
            self.settings.manual_right = x + width
            self.settings.manual_x, self.settings.manual_y = x, y
            self.settings.save()
        self.alpha_overlay.paint(frame, width, height, x, y)
        if self.detail_window is not None and self.detail_window.winfo_exists():
            self.place_detail_window(self.detail_window)

    def render_at(self, text: str, color: str, x: int, y: int) -> None:
        """Repaint at explicit physical coordinates while Alt-dragging."""
        dpi = target_monitor_dpi(target_monitor())
        frame, width, height = self.alpha_overlay.rasterize(text, color, dpi)
        self.alpha_overlay.paint(frame, width, height, x, y)

    def place_detail_window(self, window: Toplevel) -> None:
        window.update_idletasks()
        rect = self.alpha_overlay.rect()
        window.geometry(f"+{rect.left}+{rect.top - window.winfo_reqheight() - 4}")

    def keep_topmost(self) -> None:
        """Explorer/taskbar refreshes should not hide the text overlay."""
        try:
            # Tk manages the actual toplevel while SetWindowPos ensures it is
            # placed above Explorer's taskbar in the native z-order. Both are
            # needed because Explorer may rebuild the taskbar at runtime.
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.SetWindowPos.argtypes = (
                wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
                ctypes.c_int, ctypes.c_int, wintypes.UINT,
            )
            user32.SetWindowPos.restype = wintypes.BOOL
            user32.SetWindowPos(
                self.alpha_overlay.hwnd, ctypes.c_void_p(HWND_TOPMOST), 0, 0, 0, 0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
            )
        except (OSError, tk.TclError):
            pass
        if self.root.winfo_exists():
            self.root.after(5000, self.keep_topmost)

    def consume_updates(self) -> None:
        try:
            try:
                self.latest_network = self.events.get_nowait()
            except queue.Empty:
                pass
            if not self.paused:
                snapshot = self.latest_network
                usage = self.codex_usage.current()
                latency = "--" if snapshot.latency_ms is None else f"{snapshot.latency_ms}ms"
                memory = "--%" if snapshot.memory_percent is None else f"{snapshot.memory_percent}%"
                codex_usage = ""
                if usage.running:
                    five_hour = "--" if usage.five_hour_remaining_percent is None else f"{usage.five_hour_remaining_percent}%"
                    weekly = "--" if usage.weekly_remaining_percent is None else f"{usage.weekly_remaining_percent}%"
                    stale = "*" if usage.stale else ""
                    codex_usage = f"   {five_hour}{stale}   {weekly}{stale}"
                if self.settings.dock_mode in {"above_taskbar", "above_tray"}:
                    text = f"{snapshot.name}   {latency}   ↑ {format_rate(snapshot.up_bps)}   ↓ {format_rate(snapshot.down_bps)}   {memory}{codex_usage}"
                else:
                    name = snapshot.name if len(snapshot.name) <= 8 else f"{snapshot.name[:7]}…"
                    text = f"{name}  {latency}  ↑{format_rate(snapshot.up_bps).replace('/s', '')}  ↓{format_rate(snapshot.down_bps).replace('/s', '')}  {memory}{codex_usage}"
                color = latency_color(snapshot.latency_ms)
                if text != self.last_text or color != self.last_color:
                    self.render_overlay(text, color)
                    self.last_text = text
                    self.last_color = color
                detail = snapshot.detail
                if usage.failed:
                    status = "暂时无法刷新，* 为上次结果" if usage.stale else "暂时无法读取"
                    detail += f"\nCodex 额度：{status}，正在重试"
                if self.detail.get() != detail:
                    self.detail.set(detail)
                    if self.detail_window is not None and self.detail_window.winfo_exists():
                        self.place_detail_window(self.detail_window)
                if self.render_error is not None:
                    logger.info("状态条绘制已恢复")
                    self.render_error = None
                if (self.record_status and snapshot.exit_ip and not snapshot.exit_stale
                        and usage.weekly_remaining_percent is not None and not usage.stale):
                    status = {"pid": os.getpid(), "text": self.last_text, "detail": self.detail.get()}
                    (SETTINGS_PATH.parent / "overlay-diagnostic.json").write_text(
                        json.dumps(status, ensure_ascii=False), encoding="utf-8"
                    )
                    self.record_status = False
        except (OSError, tk.TclError) as error:
            reason = (type(error).__name__, getattr(error, "winerror", None), getattr(error, "errno", None))
            if reason != self.render_error:
                logger.warning("状态条刷新失败: %s", reason)
                self.render_error = reason
        finally:
            self.root.after(1000, self.consume_updates)

    def toggle_details(self, _event=None) -> None:
        # Do not open the detail popup when the same click is being used for
        # Alt-drag manual taskbar placement.
        if _event is not None and (_event.state & 0x0008):
            return
        if self.detail_window is not None and self.detail_window.winfo_exists():
            self.detail_window.destroy()
            self.detail_window = None
            return
        self.detail_window = Toplevel(self.root)
        self.detail_window.overrideredirect(True)
        self.detail_window.attributes("-topmost", True)
        self.detail_window.configure(bg="#161b22")
        tk.Label(self.detail_window, textvariable=self.detail, bg="#161b22", fg="#c9d1d9", font=("Segoe UI", 9), padx=10, pady=8).pack()
        self.place_detail_window(self.detail_window)
        if not self.detail.get():
            self.detail.set("正在获取详情…")

    def open_menu_at(self, x: int, y: int) -> None:
        command = self.alpha_overlay.popup_menu(x, y)
        actions = {1: self.toggle_details, 2: self.open_settings,
                   3: self.toggle_pause, 4: self.quit, 5: self.reset_position}
        if command in actions:
            # Leave the native menu's modal loop before opening Tk windows.
            self.root.after_idle(actions[command])

    def open_menu(self, event) -> None:
        self.open_menu_at(event.x_root, event.y_root)

    def finish_native_drag(self, x: int, y: int) -> None:
        rect = self.alpha_overlay.rect()
        dpi = target_monitor_dpi(target_monitor())
        width, height = rect.right - rect.left, rect.bottom - rect.top
        x, y = manual_anchor_position(x + width, y, width, height, dpi)
        self.settings.dock_mode = "taskbar_manual"
        self.settings.manual_x = x
        self.settings.manual_y = y
        self.settings.manual_right = x + width
        self.settings.save()
        self.alpha_overlay.drag_position = None
        self.render_overlay(self.last_text or "正在检测网络…", self.last_color)

    def reset_position(self) -> None:
        self.settings.dock_mode = "above_taskbar"
        self.settings.manual_x = self.settings.manual_y = None
        self.settings.manual_right = None
        self.alpha_overlay.drag_position = None
        self.settings.save()
        self.render_overlay(self.last_text or "正在检测网络…", self.last_color)

    def toggle_pause(self) -> None:
        self.paused = not self.paused
        self.menu.entryconfigure(2, label="继续刷新" if self.paused else "暂停刷新")

    def open_settings(self) -> None:
        if self.settings_window is not None and self.settings_window.winfo_exists():
            self.settings_window.deiconify()
            self.settings_window.lift()
            self.settings_window.focus_force()
            return
        window = Toplevel(self.root)
        self.settings_window = window
        window.title(f"{APP_NAME} 设置")
        window.resizable(False, False)
        window.attributes("-topmost", True)
        fields = [
            ("API 地址或端口（逗号分隔）", "ports"),
            ("API 密钥", "secret"),
            ("监控策略组（可留空）", "preferred_group"),
            ("延迟测试地址", "test_url"),
        ]
        values: dict[str, StringVar] = {}
        content = ttk.Frame(window, padding=14)
        content.pack(fill=BOTH, expand=True)
        for row, (title, field) in enumerate(fields):
            ttk.Label(content, text=title).grid(row=row, column=0, sticky="w", pady=5)
            value = StringVar(value=str(getattr(self.settings, field)))
            values[field] = value
            ttk.Entry(content, textvariable=value, width=42, show="•" if field == "secret" else "").grid(row=row, column=1, padx=(10, 0), pady=5)

        ttk.Label(content, text="停靠位置").grid(row=len(fields), column=0, sticky="w", pady=5)
        dock_choices = {
            "taskbar_manual": "任务栏内：手动定位（按住 Alt 拖动）",
            "above_taskbar": "右下角：任务栏上方（推荐）",
        }
        dock_label = StringVar(value=dock_choices.get(self.settings.dock_mode, dock_choices["above_taskbar"]))
        ttk.Combobox(content, textvariable=dock_label, values=list(dock_choices.values()), state="readonly", width=39).grid(row=len(fields), column=1, padx=(10, 0), pady=5)

        autostart_enabled = tk.BooleanVar(value=self.settings.autostart)
        ttk.Checkbutton(content, text="开机自动启动 Clash Net Monitor", variable=autostart_enabled).grid(
            row=len(fields) + 1, column=0, columnspan=2, sticky="w", pady=(6, 0)
        )

        def save_and_restart() -> None:
            self.settings.ports = values["ports"].get().strip() or DEFAULT_PORTS
            self.settings.secret = values["secret"].get().strip()
            self.settings.preferred_group = values["preferred_group"].get().strip()
            self.settings.test_url = values["test_url"].get().strip() or DEFAULT_TEST_URL
            self.settings.dock_mode = next((key for key, label in dock_choices.items() if label == dock_label.get()), "above_taskbar")
            self.settings.autostart = bool(autostart_enabled.get())
            self.settings.save()
            set_autostart(self.settings.autostart)
            self.render_overlay(self.last_text or "正在检测网络…", self.last_color)
            # Applying networking configuration safely means restarting the
            # one worker; the GUI and its placement remain untouched.
            self.stop_event.set()
            self.worker.join(timeout=2)
            self.worker.close()
            self.stop_event = threading.Event()
            self.events = queue.Queue()
            self.latest_network = Snapshot()
            self.worker = MonitorWorker(self.settings, self.events, self.stop_event)
            self.worker.start()
            window.destroy()

        actions = ttk.Frame(content)
        actions.grid(row=len(fields) + 2, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(actions, text="取消", command=window.destroy).pack(side=RIGHT)
        ttk.Button(actions, text="保存", command=save_and_restart).pack(side=RIGHT, padx=(0, 8))
        window.update_idletasks()
        window.lift()
        window.focus_force()

    def quit(self) -> None:
        self.stop_event.set()
        self.codex_stop_event.set()
        self.worker.close()
        self.worker.join(timeout=2)
        if self.detail_window is not None and self.detail_window.winfo_exists():
            self.detail_window.destroy()
        self.alpha_overlay.destroy()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


if __name__ == "__main__":
    if "--diagnose-codex" in sys.argv:
        result = {"running": codex_desktop_is_running()}
        client = CodexUsageClient()
        try:
            result["remaining"] = client.fetch_remaining_percentages()
        except Exception as error:
            result["error"] = str(error)
        finally:
            client.close()
        SETTINGS_PATH.parent.mkdir(parents=True, exist_ok=True)
        (SETTINGS_PATH.parent / "codex-diagnostic.json").write_text(json.dumps(result), encoding="utf-8")
        sys.exit(0)
    enable_high_dpi_text()
    mutex_handle = acquire_single_instance()
    if mutex_handle is None:
        sys.exit(0)
    try:
        configure_diagnostics()
        OverlayApp().run()
    finally:
        ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(mutex_handle)
