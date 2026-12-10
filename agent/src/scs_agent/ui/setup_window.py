"""First-run onboarding and DPAPI configuration setup window using tkinter."""

from __future__ import annotations

import tkinter as tk
from tkinter import messagebox, ttk

from scs_agent.config.store import (
    AgentConfig,
    ConfigError,
    generate_bridge_token,
    validate_setup_inputs,
)


def show_setup_window() -> AgentConfig | None:
    """Prompt the administrator/installer for initial agent settings. Returns AgentConfig or None."""
    result: AgentConfig | None = None
    root = tk.Tk()
    root.title("Smart Campus Shield AI — First-Run Agent Setup")
    root.geometry("500x400")
    root.resizable(False, False)

    frame = ttk.Frame(root, padding=16)
    frame.pack(fill=tk.BOTH, expand=True)

    ttk.Label(
        frame,
        text="Agent Configuration (Protected by Windows DPAPI)",
        font=("Segoe UI", 11, "bold"),
    ).grid(row=0, column=0, columnspan=2, sticky=tk.W, pady=(0, 10))

    fields = [
        ("Server URL:", "http://127.0.0.1:5000", False),
        ("Device ID:", "", False),
        ("API Key:", "", True),
        ("Emergency Password:", "", True),
        ("Confirm Password:", "", True),
        ("Local Bridge Port:", "47821", False),
    ]
    vars_list: list[tk.StringVar] = []
    for idx, (label_text, default_val, is_secret) in enumerate(fields, start=1):
        ttk.Label(frame, text=label_text).grid(row=idx, column=0, sticky=tk.W, pady=5)
        var = tk.StringVar(value=default_val)
        entry = ttk.Entry(frame, textvariable=var, width=42, show="*" if is_secret else "")
        entry.grid(row=idx, column=1, sticky=tk.EW, pady=5, padx=(8, 0))
        vars_list.append(var)

    ttk.Label(
        frame,
        text="Emergency password requires 12+ chars with upper, lower, digit, and symbol.",
        foreground="#555555",
        font=("Segoe UI", 8),
    ).grid(row=7, column=0, columnspan=2, sticky=tk.W, pady=(4, 10))

    btn_frame = ttk.Frame(frame)
    btn_frame.grid(row=8, column=0, columnspan=2, sticky=tk.EW, pady=(8, 0))

    def _on_test_connection() -> None:
        messagebox.showinfo(
            "Test Connection",
            "Live server connectivity testing is not yet available in Phase 16.\n"
            "It will be enabled in Phase 18/19 (Agent HTTP Client).",
            parent=root,
        )

    def _on_save() -> None:
        nonlocal result
        server_url, device_id, api_key, pw, pw_confirm, bridge_port = [v.get() for v in vars_list]
        if pw != pw_confirm:
            messagebox.showerror("Validation Error", "Emergency passwords do not match.", parent=root)
            return
        try:
            clean_url, clean_dev, clean_key, pw_hash, port = validate_setup_inputs(
                server_url=server_url,
                device_id=device_id,
                api_key=api_key,
                emergency_password=pw,
                bridge_port=bridge_port,
            )
        except ConfigError as exc:
            messagebox.showerror("Validation Error", str(exc), parent=root)
            return

        result = AgentConfig(
            server_url=clean_url,
            device_id=clean_dev,
            api_key=clean_key,
            emergency_password_hash=pw_hash,
            bridge_port=port,
            bridge_token=generate_bridge_token(),
        )
        root.destroy()

    def _on_cancel() -> None:
        nonlocal result
        result = None
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", _on_cancel)
    ttk.Button(
        btn_frame,
        text="Test Connection (Phase 18)",
        command=_on_test_connection,
    ).pack(side=tk.LEFT)
    ttk.Button(btn_frame, text="Cancel", command=_on_cancel).pack(side=tk.RIGHT, padx=(8, 0))
    ttk.Button(btn_frame, text="Save & Continue", command=_on_save).pack(side=tk.RIGHT)

    frame.columnconfigure(1, weight=1)
    root.mainloop()
    return result
