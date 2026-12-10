"""Windows foreground window, process name, idle time, and session-lock inspection."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import getpass
import logging
import socket
from typing import Optional

import psutil
import win32gui
import win32process

_LOGGER = logging.getLogger("scs_agent.win_sampler")

_DESKTOP_SWITCHDESKTOP = 0x0100


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.UINT),
        ("dwTime", wintypes.DWORD),
    ]


def get_idle_seconds() -> float:
    """Read OS idle duration via GetLastInputInfo only (never captures input events)."""
    try:
        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            return 0.0
        # GetTickCount() returns 32-bit ms matching dwTime wraparound.
        tick_now = ctypes.windll.kernel32.GetTickCount()
        elapsed_ms = (tick_now - lii.dwTime) & 0xFFFFFFFF
        return max(0.0, elapsed_ms / 1000.0)
    except Exception as exc:
        _LOGGER.debug("GetLastInputInfo check failed: %s", exc)
        return 0.0


def is_session_locked() -> bool:
    """Return True if the Windows workstation desktop is locked or switched to Winlogon."""
    try:
        user32 = ctypes.windll.user32
        hdesk = user32.OpenInputDesktop(0, False, _DESKTOP_SWITCHDESKTOP)
        if not hdesk:
            return True
        user32.CloseDesktop(hdesk)
        return False
    except Exception as exc:
        _LOGGER.debug("Desktop lock check failed: %s", exc)
        return False


def get_foreground_activity() -> Optional[tuple[str, str]]:
    """Return (process_name, window_title) for the active foreground window, or None."""
    try:
        hwnd = win32gui.GetForegroundWindow()
        if not hwnd:
            return None
        title = win32gui.GetWindowText(hwnd) or ""
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        if not pid or pid <= 0:
            return None
        proc_name = psutil.Process(pid).name()
        return proc_name, title
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess) as exc:
        _LOGGER.debug("Process inspection skipped: %s", exc)
        return None
    except Exception as exc:
        _LOGGER.debug("Foreground window inspection error: %s", exc)
        return None


def get_host_metadata() -> dict[str, str]:
    """Collect minimized host metadata for Contract v2 heartbeat."""
    hostname = socket.gethostname() or "unknown-host"
    ip_addr = "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.2)
            sock.connect(("8.8.8.8", 80))
            ip_addr = sock.getsockname()[0]
    except OSError:
        try:
            ip_addr = socket.gethostbyname(hostname)
        except OSError:
            ip_addr = "127.0.0.1"

    return {
        "hostname": hostname,
        "ip_address": ip_addr,
        "username": getpass.getuser() or "unknown",
    }
