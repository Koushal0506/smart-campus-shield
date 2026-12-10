"""Full-screen topmost soft-lock overlay with Emergency Unlock (scrypt + attempt limiting).

Note: This is a classroom/lab soft-lock deterrent only. It does NOT disable Ctrl+Alt+Del,
Task Manager, or Windows security mechanisms.
"""

from __future__ import annotations

import ctypes
from datetime import datetime, timedelta, timezone
import logging
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable, Optional

from scs_agent.config.store import verify_emergency_password

_LOGGER = logging.getLogger("scs_agent.lock_overlay")

MAX_EMERGENCY_ATTEMPTS = 5
EMERGENCY_COOLDOWN_SECONDS = 60


class EmergencyUnlockGuard:
    """Rate-limited emergency password verifier using scrypt."""

    def __init__(
        self,
        password_hash: str,
        *,
        max_attempts: int = MAX_EMERGENCY_ATTEMPTS,
        cooldown_seconds: int = EMERGENCY_COOLDOWN_SECONDS,
        now_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._hash = password_hash
        self.max_attempts = max_attempts
        self.cooldown_seconds = cooldown_seconds
        self._now_fn = now_fn
        self.failed_attempts = 0
        self.cooldown_until: Optional[datetime] = None

    def try_unlock(self, password: str) -> tuple[bool, str]:
        now = self._now_fn()
        if self.cooldown_until is not None and now < self.cooldown_until:
            rem = int((self.cooldown_until - now).total_seconds()) + 1
            return False, f"Too many failed attempts. Try again in {rem}s."

        if verify_emergency_password(password, self._hash):
            self.failed_attempts = 0
            self.cooldown_until = None
            return True, "Emergency unlock verified."

        self.failed_attempts += 1
        if self.failed_attempts >= self.max_attempts:
            self.cooldown_until = now + timedelta(seconds=self.cooldown_seconds)
            self.failed_attempts = 0
            return False, f"Too many failed attempts. Locked for {self.cooldown_seconds}s."
        remaining = self.max_attempts - self.failed_attempts
        return False, f"Incorrect emergency password ({remaining} attempt(s) remaining)."


def _get_virtual_screen_geometry() -> str:
    """Return 'WxH+X+Y' covering all monitors on Windows."""
    try:
        u32 = ctypes.windll.user32
        x = u32.GetSystemMetrics(76)  # SM_XVIRTUALSCREEN
        y = u32.GetSystemMetrics(77)  # SM_YVIRTUALSCREEN
        w = u32.GetSystemMetrics(78)  # SM_CXVIRTUALSCREEN
        h = u32.GetSystemMetrics(79)  # SM_CYVIRTUALSCREEN
        if w > 0 and h > 0:
            return f"{w}x{h}+{x}+{y}"
    except Exception:
        pass
    return "1280x720+0+0"


class SoftLockManager:
    """Manage a single active soft-lock overlay window across lock/unlock/expiry."""

    def __init__(
        self,
        *,
        emergency_password_hash: str,
        on_expired: Optional[Callable[[], None]] = None,
        on_emergency_override: Optional[Callable[[], None]] = None,
    ) -> None:
        self._guard = EmergencyUnlockGuard(emergency_password_hash)
        self._on_expired = on_expired
        self._on_emergency_override = on_emergency_override
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._expires_at: Optional[datetime] = None
        self._reason: str = ""

    def show(self, expires_at: datetime, reason: str) -> None:
        """Display or update the full-screen soft-lock overlay until `expires_at`."""
        with self._lock:
            self._expires_at = expires_at
            self._reason = reason
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._run_overlay, name="scs-softlock", daemon=True)
            self._thread.start()

    def hide(self) -> None:
        """Dismiss the overlay immediately."""
        self._stop_event.set()

    def _run_overlay(self) -> None:
        root = tk.Tk()
        root.title("Smart Campus Shield AI — Workstation Locked")
        root.overrideredirect(True)
        root.geometry(_get_virtual_screen_geometry())
        root.configure(bg="#0f172a")
        root.attributes("-topmost", True)
        root.protocol("WM_DELETE_WINDOW", lambda: None)

        container = tk.Frame(root, bg="#1e293b", padx=32, pady=28, highlightbackground="#334155", highlightthickness=1)
        container.place(relx=0.5, rely=0.5, anchor=tk.CENTER)

        tk.Label(
            container,
            text="WORKSTATION SOFT-LOCKED",
            font=("Segoe UI", 18, "bold"),
            fg="#f8fafc",
            bg="#1e293b",
        ).pack(pady=(0, 8))

        reason_lbl = tk.Label(
            container,
            text=self._reason or "Locked by authorized lab administration.",
            font=("Segoe UI", 11),
            fg="#cbd5e1",
            bg="#1e293b",
            wraplength=520,
        )
        reason_lbl.pack(pady=(0, 12))

        timer_lbl = tk.Label(
            container,
            text="Remaining: --:--",
            font=("Segoe UI", 14, "bold"),
            fg="#38bdf8",
            bg="#1e293b",
        )
        timer_lbl.pack(pady=(0, 18))

        # Visible Emergency Unlock panel
        unlock_frame = tk.Frame(container, bg="#1e293b")
        unlock_frame.pack(fill=tk.X, pady=(6, 0))

        tk.Label(
            unlock_frame,
            text="Emergency Unlock (Password Required):",
            font=("Segoe UI", 9),
            fg="#94a3b8",
            bg="#1e293b",
        ).pack(anchor=tk.W)

        pw_var = tk.StringVar()
        pw_entry = ttk.Entry(unlock_frame, textvariable=pw_var, show="*", width=34)
        pw_entry.pack(side=tk.LEFT, pady=(4, 0), padx=(0, 8))

        status_lbl = tk.Label(container, text="", font=("Segoe UI", 9), fg="#fca5a5", bg="#1e293b")
        status_lbl.pack(pady=(8, 0))

        def _attempt_emergency_unlock() -> None:
            ok, msg = self._guard.try_unlock(pw_var.get())
            pw_var.set("")
            if ok:
                _LOGGER.warning("Soft-lock overridden via emergency password.")
                self._stop_event.set()
                if self._on_emergency_override is not None:
                    self._on_emergency_override()
                root.destroy()
            else:
                status_lbl.configure(text=msg)

        ttk.Button(unlock_frame, text="Emergency Unlock", command=_attempt_emergency_unlock).pack(
            side=tk.LEFT, pady=(4, 0)
        )

        def _tick() -> None:
            if self._stop_event.is_set():
                root.destroy()
                return
            now = datetime.now(timezone.utc)
            exp = self._expires_at
            if exp is None or now >= exp:
                self._stop_event.set()
                if self._on_expired is not None:
                    self._on_expired()
                root.destroy()
                return
            rem_secs = int((exp - now).total_seconds())
            mins, secs = divmod(rem_secs, 60)
            timer_lbl.configure(text=f"Remaining: {mins:02d}:{secs:02d}")
            reason_lbl.configure(text=self._reason)
            root.lift()
            root.after(500, _tick)

        root.after(200, _tick)
        root.mainloop()
