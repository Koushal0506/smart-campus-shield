"""Always-on-top tkinter warning popup for `warn` commands."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import ttk


def show_warn_dialog(message: str, sender: str = "Lab Faculty / Admin") -> None:
    """Display an always-on-top warning popup in a non-blocking daemon thread."""

    def _run() -> None:
        root = tk.Tk()
        root.title("Smart Campus Shield AI — Workstation Warning")
        root.geometry("460x240")
        root.resizable(False, False)
        root.attributes("-topmost", True)

        frame = ttk.Frame(root, padding=16)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(
            frame,
            text="Notice from Lab Administration",
            font=("Segoe UI", 12, "bold"),
            foreground="#b91c1c",
        ).pack(anchor=tk.W, pady=(0, 6))

        ttk.Label(
            frame,
            text=f"From: {sender}",
            font=("Segoe UI", 9, "italic"),
            foreground="#475569",
        ).pack(anchor=tk.W, pady=(0, 10))

        msg_lbl = ttk.Label(
            frame,
            text=message,
            wraplength=420,
            font=("Segoe UI", 10),
        )
        msg_lbl.pack(anchor=tk.W, fill=tk.BOTH, expand=True, pady=(0, 12))

        ttk.Button(frame, text="Dismiss", command=root.destroy).pack(anchor=tk.E)
        root.lift()
        root.focus_force()
        root.mainloop()

    threading.Thread(target=_run, name="scs-warn-dialog", daemon=True).start()
