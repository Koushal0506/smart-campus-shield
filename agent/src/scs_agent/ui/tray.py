"""Persistent, visible system tray icon using pystray and Pillow."""

from __future__ import annotations

from enum import Enum
import json
import logging
import os
from pathlib import Path
import threading
import tkinter as tk
from tkinter import messagebox
from typing import Callable, Optional

from PIL import Image, ImageDraw
import pystray

from scs_agent import __version__
from scs_agent.config.store import AgentConfig
from scs_agent.ui.consent_window import show_consent_window

_LOGGER = logging.getLogger("scs_agent.tray")


class AgentState(str, Enum):
    """Supported visible tray icon states."""

    STOPPED = "Stopped"
    CONNECTING = "Connecting"
    CONNECTED = "Connected"
    OFFLINE = "Offline"
    LOCKED = "Locked"


_STATE_COLORS: dict[AgentState, str] = {
    AgentState.STOPPED: "#64748b",
    AgentState.CONNECTING: "#2563eb",
    AgentState.CONNECTED: "#16a34a",
    AgentState.OFFLINE: "#ea580c",
    AgentState.LOCKED: "#dc2626",
}


def build_tray_icon_image(state: AgentState, size: int = 64) -> Image.Image:
    """Render a crisp shield-colored status badge icon for the Windows system tray."""
    color = _STATE_COLORS.get(state, "#64748b")
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    pad = 4
    draw.ellipse((pad, pad, size - pad, size - pad), fill=color, outline="#ffffff", width=3)
    inner = size // 3
    draw.rectangle((inner, inner, size - inner, size - inner), fill="#ffffff")
    return img


def _show_info_dialog(title: str, message: str) -> None:
    root = tk.Tk()
    root.withdraw()
    messagebox.showinfo(title, message, parent=root)
    root.destroy()


def _confirm_exit_dialog() -> bool:
    root = tk.Tk()
    root.withdraw()
    answer = messagebox.askyesno(
        "Confirm Exit",
        "Stop Smart Campus Shield AI Agent? Your exit will be logged.",
        parent=root,
    )
    root.destroy()
    return bool(answer)


class AgentTrayApp:
    """Visible system tray controller; never runs in hidden mode."""

    def __init__(
        self,
        config: AgentConfig,
        logs_dir: Path,
        *,
        last_sample_fn: Optional[Callable[[], Optional[dict]]] = None,
        on_reenter_credentials_fn: Optional[Callable[[], None]] = None,
        on_exit_fn: Optional[Callable[[], None]] = None,
    ) -> None:
        self.config = config
        self.logs_dir = logs_dir
        self._last_sample_fn = last_sample_fn
        self._on_reenter_credentials_fn = on_reenter_credentials_fn
        self._on_exit_fn = on_exit_fn
        self.warning_message = ""
        self.state = AgentState.STOPPED
        self._lock = threading.Lock()
        self._icon = pystray.Icon(
            name="SmartCampusShieldAI",
            icon=build_tray_icon_image(self.state),
            title=f"Smart Campus Shield AI ({self.state.value})",
            menu=self._build_menu(),
        )

    def _build_menu(self) -> pystray.Menu:
        return pystray.Menu(
            pystray.MenuItem(lambda item: f"Status: {self.state.value}", self._on_status),
            pystray.MenuItem("Show last sample", self._on_show_last_sample),
            pystray.MenuItem("Bridge Info (Testing)", self._on_bridge_info),
            pystray.MenuItem("Re-enter Credentials", self._on_reenter_credentials),
            pystray.MenuItem("View Notice", self._on_view_notice),
            pystray.MenuItem("About / Version", self._on_about),
            pystray.MenuItem("Open Logs Folder", self._on_open_logs),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exit", self._on_exit),
        )

    def set_state(self, new_state: AgentState) -> None:
        """Update tray icon color and tooltip for the given AgentState."""
        with self._lock:
            self.state = new_state
            self._icon.icon = build_tray_icon_image(new_state)
            self._icon.title = f"Smart Campus Shield AI ({new_state.value})"
            self._icon.update_menu()

    def show_warning(self, title: str, message: str) -> None:
        """Display a visible warning message and remember it in Status."""
        self.warning_message = message
        threading.Thread(
            target=_show_info_dialog,
            args=(title, message),
            daemon=True,
        ).start()

    def _on_bridge_info(self, icon, item) -> None:
        def _show_bridge_window() -> None:
            from tkinter import ttk

            root = tk.Tk()
            root.title("Local Bridge Configuration (Testing Only)")
            root.geometry("460x210")
            root.resizable(False, False)
            frame = ttk.Frame(root, padding=16)
            frame.pack(fill=tk.BOTH, expand=True)

            ttk.Label(
                frame,
                text=f"Bridge URL: http://127.0.0.1:{self.config.bridge_port}",
                font=("Segoe UI", 10, "bold"),
            ).pack(anchor=tk.W, pady=(0, 8))

            ttk.Label(frame, text="Bridge Shared Token:").pack(anchor=tk.W)
            tok_var = tk.StringVar(value=self.config.bridge_token)
            entry = ttk.Entry(frame, textvariable=tok_var, width=54, state="readonly")
            entry.pack(fill=tk.X, pady=(4, 10))

            status_lbl = ttk.Label(frame, text="", foreground="#15803d")
            status_lbl.pack(anchor=tk.W)

            def _copy() -> None:
                root.clipboard_clear()
                root.clipboard_append(self.config.bridge_token)
                root.update()
                status_lbl.configure(text="Token copied to clipboard.")

            btn_row = ttk.Frame(frame)
            btn_row.pack(fill=tk.X, pady=(6, 0))
            ttk.Button(btn_row, text="Copy Token", command=_copy).pack(side=tk.LEFT)
            ttk.Button(btn_row, text="Close", command=root.destroy).pack(side=tk.RIGHT)
            root.mainloop()

        threading.Thread(target=_show_bridge_window, daemon=True).start()

    def _on_reenter_credentials(self, icon, item) -> None:
        if self._on_reenter_credentials_fn is not None:
            threading.Thread(target=self._on_reenter_credentials_fn, daemon=True).start()

    def _on_status(self, icon, item) -> None:
        warn_line = f"\nWarning: {self.warning_message}" if self.warning_message else ""
        threading.Thread(
            target=_show_info_dialog,
            args=(
                "Agent Status",
                f"State: {self.state.value}\n"
                f"Device ID: {self.config.device_id}\n"
                f"Server URL: {self.config.server_url}\n"
                f"Bridge Port: 127.0.0.1:{self.config.bridge_port}\n"
                f"Consent Accepted: {self.config.consent_timestamp}{warn_line}",
            ),
            daemon=True,
        ).start()

    def _on_show_last_sample(self, icon, item) -> None:
        sample = self._last_sample_fn() if self._last_sample_fn is not None else None
        if sample is None:
            msg = "No activity sample collected yet (session may be idle, locked, or starting)."
        else:
            msg = json.dumps(sample, indent=2)
        threading.Thread(
            target=_show_info_dialog,
            args=("Last Collected Sample (Sanitized)", msg),
            daemon=True,
        ).start()

    def _on_view_notice(self, icon, item) -> None:
        threading.Thread(
            target=show_consent_window,
            kwargs={"read_only": True},
            daemon=True,
        ).start()

    def _on_about(self, icon, item) -> None:
        threading.Thread(
            target=_show_info_dialog,
            args=(
                "About Smart Campus Shield AI",
                f"Smart Campus Shield AI Windows Agent\n"
                f"Version: {__version__}\n"
                f"Notice Version: {self.config.consent_version}\n"
                "Authorized College Lab Workstation Monitor",
            ),
            daemon=True,
        ).start()

    def _on_open_logs(self, icon, item) -> None:
        try:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            os.startfile(str(self.logs_dir))
        except Exception as exc:
            _LOGGER.error("Failed to open logs folder: %s", exc)

    def _on_exit(self, icon, item) -> None:
        def _ask_and_stop() -> None:
            if _confirm_exit_dialog():
                _LOGGER.info("User confirmed agent exit from system tray.")
                if self._on_exit_fn is not None:
                    self._on_exit_fn()
                self.set_state(AgentState.STOPPED)
                self._icon.stop()

        threading.Thread(target=_ask_and_stop, daemon=True).start()

    def run(self) -> None:
        """Start the visible system tray loop (blocks until user exits)."""
        _LOGGER.info("Starting visible system tray icon (device_id=%s)", self.config.device_id)
        self._icon.run()
