"""Visible consent notice dialog using tkinter."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from scs_agent import CONSENT_NOTICE_VERSION

CONSENT_NOTICE_TEXT = (
    "SMART CAMPUS SHIELD AI — AUTHORIZED LAB MONITORING NOTICE\n"
    f"Notice Version: {CONSENT_NOTICE_VERSION}\n\n"
    "1. WHY MONITORING IS ENABLED:\n"
    "This college-owned lab workstation is monitored to support academic integrity during "
    "scheduled lab sessions, protect campus network cybersecurity, and assist lab management.\n\n"
    "2. WHO ADMINISTERS THIS SYSTEM:\n"
    "Authorized College IT / Lab Administrators and your assigned Lab Faculty.\n\n"
    "3. WHAT INFORMATION IS COLLECTED:\n"
    "• Device ID, computer hostname, local LAN IP address, and Windows session username\n"
    "• Foreground application process name (e.g., code.exe, chrome.exe)\n"
    "• Trimmed active window title and usage duration\n"
    "• Active browser domain and URL path (with query strings and fragments stripped)\n\n"
    "4. WHAT INFORMATION IS NEVER COLLECTED:\n"
    "• Keystrokes or raw keyboard input (NO keylogging)\n"
    "• Screenshots, screen recordings, webcam, or microphone audio\n"
    "• Clipboard contents, saved passwords, cookies, or session tokens\n"
    "• Private messages, personal emails, or chat contents\n"
)


def show_consent_window(*, read_only: bool = False) -> bool:
    """Display the consent notice. Returns True if accepted (or closed in read_only mode)."""
    accepted = False
    root = tk.Tk()
    root.title("Smart Campus Shield AI — Monitoring Consent Notice")
    root.geometry("620x520")
    root.resizable(False, False)

    frame = ttk.Frame(root, padding=16)
    frame.pack(fill=tk.BOTH, expand=True)

    ttk.Label(
        frame,
        text="Authorized College Lab Monitoring Notice",
        font=("Segoe UI", 12, "bold"),
    ).pack(anchor=tk.W, pady=(0, 8))

    text_box = tk.Text(frame, wrap=tk.WORD, height=19, font=("Segoe UI", 9))
    text_box.insert("1.0", CONSENT_NOTICE_TEXT)
    text_box.configure(state=tk.DISABLED)
    text_box.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

    if read_only:
        ttk.Button(frame, text="Close", command=root.destroy).pack(anchor=tk.E)
        root.mainloop()
        return True

    agree_var = tk.BooleanVar(value=False)
    ttk.Checkbutton(
        frame,
        text="I have read and understood this monitoring notice and consent to continue.",
        variable=agree_var,
    ).pack(anchor=tk.W, pady=(0, 10))

    btn_row = ttk.Frame(frame)
    btn_row.pack(fill=tk.X)

    def _on_accept() -> None:
        nonlocal accepted
        if not agree_var.get():
            messagebox.showwarning(
                "Consent Required",
                "You must check the consent box before monitoring can start.",
                parent=root,
            )
            return
        accepted = True
        root.destroy()

    def _on_decline() -> None:
        nonlocal accepted
        accepted = False
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", _on_decline)
    ttk.Button(btn_row, text="Decline & Exit", command=_on_decline).pack(side=tk.RIGHT, padx=(8, 0))
    ttk.Button(btn_row, text="I Agree & Accept", command=_on_accept).pack(side=tk.RIGHT)

    root.mainloop()
    return accepted
