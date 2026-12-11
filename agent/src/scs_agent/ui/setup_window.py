"""First-run onboarding and DPAPI configuration setup window using tkinter."""

from __future__ import annotations

import os
import threading
import tkinter as tk
from tkinter import messagebox, ttk
import requests

from scs_agent import __version__
from scs_agent.collector.win_sampler import get_host_metadata
from scs_agent.config.store import (
    AgentConfig,
    ConfigError,
    generate_bridge_token,
    validate_setup_inputs,
)
from scs_agent.network.api_client import AgentApiClient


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

    default_server_url = os.environ.get(
        "SCS_SERVER_URL",
        "https://scs-web-production-efe9dc44.up.railway.app",
    )
    fields = [
        ("Server URL:", default_server_url, False),
        ("Enrollment Token (optional):", "", True),
        ("Device ID:", "", False),
        ("API Key:", "", True),
        ("Emergency Password:", "", True),
        ("Confirm Password:", "", True),
        ("Local Bridge Port:", "47821", False),
    ]
    vars_list: list[tk.StringVar] = []
    for idx, (label_text, default_val, is_secret) in enumerate(fields, start=1):
        ttk.Label(frame, text=label_text).grid(row=idx, column=0, sticky=tk.W, pady=4)
        var = tk.StringVar(value=default_val)
        entry = ttk.Entry(frame, textvariable=var, width=42, show="*" if is_secret else "")
        entry.grid(row=idx, column=1, sticky=tk.EW, pady=4, padx=(8, 0))
        vars_list.append(var)

    ttk.Label(
        frame,
        text="Emergency password requires 12+ chars with upper, lower, digit, and symbol.",
        foreground="#555555",
        font=("Segoe UI", 8),
    ).grid(row=8, column=0, columnspan=2, sticky=tk.W, pady=(4, 10))

    btn_frame = ttk.Frame(frame)
    btn_frame.grid(row=9, column=0, columnspan=2, sticky=tk.EW, pady=(8, 0))

    def _on_enroll_token() -> None:
        server_url = vars_list[0].get().strip().rstrip("/")
        token = vars_list[1].get().strip()
        if not server_url or not token:
            messagebox.showwarning(
                "Missing Fields",
                "Enter Server URL and Enrollment Token (SC_ENROLL_...) first.",
                parent=root,
            )
            return
        enroll_btn.configure(state=tk.DISABLED, text="Enrolling...")

        def _worker() -> None:
            meta = get_host_metadata()
            try:
                resp = requests.post(
                    f"{server_url}/api/agent/enroll",
                    json={
                        "enrollment_token": token,
                        "hostname": meta["hostname"],
                        "os_platform": "windows",
                    },
                    timeout=10,
                )
                payload = resp.json()
                ok = resp.ok and payload.get("ok")
                err = payload.get("error", f"HTTP {resp.status_code}")
            except Exception as exc:
                ok = False
                payload = {}
                err = str(exc)

            def _finish() -> None:
                enroll_btn.configure(state=tk.NORMAL, text="Enroll Token")
                if ok:
                    vars_list[2].set(payload["device_id"])
                    vars_list[3].set(payload["api_key"])
                    messagebox.showinfo(
                        "Enrolled",
                        f"Device {payload['device_id']} registered for {payload['user_id']}.\n"
                        "Now set an Emergency Password and click Save & Continue.",
                        parent=root,
                    )
                else:
                    messagebox.showerror("Enrollment Failed", err, parent=root)

            root.after(0, _finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_test_connection() -> None:
        server_url, _, device_id, api_key, _, _, _ = [v.get() for v in vars_list]
        url_clean = server_url.strip().rstrip("/")
        dev_clean = device_id.strip()
        key_clean = api_key.strip()
        if not url_clean or not dev_clean or not key_clean:
            messagebox.showwarning(
                "Missing Fields",
                "Enter Server URL, Device ID, and API Key first.",
                parent=root,
            )
            return

        test_btn.configure(state=tk.DISABLED, text="Testing...")

        def _worker() -> None:
            client = AgentApiClient(server_url=url_clean, device_id=dev_clean, api_key=key_clean)
            meta = get_host_metadata()
            resp = client.send_heartbeat(
                hostname=meta["hostname"],
                ip_address=meta["ip_address"],
                username=meta["username"],
                agent_version=__version__,
            )

            def _finish() -> None:
                test_btn.configure(state=tk.NORMAL, text="Test Connection")
                if resp.ok:
                    messagebox.showinfo(
                        "Connection Succeeded",
                        f"Heartbeat accepted (200 OK).\nServer time: {resp.data.get('server_time', 'unknown')}",
                        parent=root,
                    )
                else:
                    messagebox.showerror(
                        "Connection Failed",
                        f"Status: {resp.status_code}\nError: {resp.error}",
                        parent=root,
                    )

            root.after(0, _finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_save() -> None:
        nonlocal result
        server_url, enroll_tok, device_id, api_key, pw, pw_confirm, bridge_port = [v.get() for v in vars_list]
        if pw != pw_confirm:
            messagebox.showerror("Validation Error", "Emergency passwords do not match.", parent=root)
            return

        # If the user pasted an SC_ENROLL_* token into Enrollment Token or API Key without clicking Enroll Token,
        # automatically exchange it for permanent (device_id, api_key) before saving.
        candidate_enroll = enroll_tok.strip() or (api_key.strip() if api_key.strip().startswith("SC_ENROLL_") else "")
        if candidate_enroll and (not device_id.strip() or device_id.strip().startswith("SCU-") or api_key.strip().startswith("SC_ENROLL_")):
            clean_url = server_url.strip().rstrip("/")
            try:
                meta = get_host_metadata()
                resp = requests.post(
                    f"{clean_url}/api/agent/enroll",
                    json={
                        "enrollment_token": candidate_enroll,
                        "hostname": meta["hostname"],
                        "os_platform": "windows",
                    },
                    timeout=10,
                )
                payload = resp.json()
                if not resp.ok or not payload.get("ok"):
                    messagebox.showerror("Enrollment Failed", payload.get("error", f"HTTP {resp.status_code}"), parent=root)
                    return
                device_id = payload["device_id"]
                api_key = payload["api_key"]
                vars_list[2].set(device_id)
                vars_list[3].set(api_key)
            except Exception as exc:
                messagebox.showerror("Enrollment Failed", str(exc), parent=root)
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
    enroll_btn = ttk.Button(
        btn_frame,
        text="Enroll Token",
        command=_on_enroll_token,
    )
    enroll_btn.pack(side=tk.LEFT, padx=(0, 6))
    test_btn = ttk.Button(
        btn_frame,
        text="Test Connection",
        command=_on_test_connection,
    )
    test_btn.pack(side=tk.LEFT)
    ttk.Button(btn_frame, text="Cancel", command=_on_cancel).pack(side=tk.RIGHT, padx=(8, 0))
    ttk.Button(btn_frame, text="Save & Continue", command=_on_save).pack(side=tk.RIGHT)

    frame.columnconfigure(1, weight=1)
    root.mainloop()
    return result
