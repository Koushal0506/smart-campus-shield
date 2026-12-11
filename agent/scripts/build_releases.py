"""Build real Windows and Linux release packages into server/releases/.

- Windows: Packages the PyInstaller `dist/SmartCampusShieldAgent` bundle + install/uninstall
  PowerShell scripts + consent notice into `server/releases/windows/SmartCampusShield_Windows_x64.zip`.
- Linux: Builds a standards-compliant Debian `.deb` archive (`ar` + `control.tar.gz` + `data.tar.gz`)
  containing a Linux-compatible agent CLI (`scs-agent-linux`), systemd user service, and
  uninstall instructions into `server/releases/linux/smart-campus-shield-agent_0.2.0_amd64.deb`.

Usage:
    cd smart-campus-shield
    .\\server\\.venv\\Scripts\\python.exe agent/scripts/build_releases.py
"""

from __future__ import annotations

import io
import os
from pathlib import Path
import tarfile
import time
import zipfile

ROOT = Path(__file__).resolve().parent.parent.parent
AGENT_DIR = ROOT / "agent"
RELEASES_DIR = ROOT / "server" / "releases"

LINUX_AGENT_PY = '''#!/usr/bin/env python3
"""Smart Campus Shield AI - Linux Agent (Debian/Ubuntu).

Supports:
- Enrollment via SC_ENROLL_* token (POST /api/agent/enroll)
- Heartbeat every 10s (POST /api/agent/heartbeat)
- Foreground process & X11 window title telemetry (POST /api/agent/activity)
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import uuid

try:
    import psutil
    import requests
except ImportError:
    print("Missing dependencies. Install with: pip3 install psutil requests", file=sys.stderr)
    sys.exit(1)

CONFIG_DIR = Path.home() / ".config" / "smart-campus-shield"
CONFIG_FILE = CONFIG_DIR / "agent.json"
VERSION = "0.2.0-linux"


def _active_window_x11() -> tuple[str, str]:
    """Read active window title & process on X11 if xdotool/xprop are installed (empty on Wayland)."""
    title = ""
    proc_name = "linux-session"
    try:
        win_id = subprocess.check_output(
            ["xdotool", "getactivewindow"], stderr=subprocess.DEVNULL, timeout=1
        ).decode().strip()
        if win_id:
            title = subprocess.check_output(
                ["xdotool", "getwindowname", win_id], stderr=subprocess.DEVNULL, timeout=1
            ).decode(errors="ignore").strip()[:160]
            pid_str = subprocess.check_output(
                ["xdotool", "getwindowpid", win_id], stderr=subprocess.DEVNULL, timeout=1
            ).decode().strip()
            if pid_str.isdigit():
                proc_name = psutil.Process(int(pid_str)).name()
    except Exception:
        pass
    return proc_name, title


def enroll(server_url: str, token: str) -> None:
    url = server_url.rstrip("/") + "/api/agent/enroll"
    hostname = socket.gethostname()
    resp = requests.post(
        url,
        json={"enrollment_token": token.strip(), "hostname": hostname, "os_platform": "linux"},
        timeout=10,
    )
    data = resp.json()
    if not resp.ok or not data.get("ok"):
        raise RuntimeError(data.get("error", f"HTTP {resp.status_code}"))
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(
        json.dumps(
            {
                "server_url": server_url.rstrip("/"),
                "device_id": data["device_id"],
                "api_key": data["api_key"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    os.chmod(CONFIG_FILE, 0o600)
    print(f"Enrolled successfully! Device ID: {data['device_id']}")


def run_loop() -> None:
    if not CONFIG_FILE.exists():
        print("Agent not enrolled. Run: scs-agent-linux enroll --server <URL> --token <SC_ENROLL_...>", file=sys.stderr)
        sys.exit(1)
    cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    headers = {"X-Device-Id": cfg["device_id"], "X-Api-Key": cfg["api_key"]}
    base = cfg["server_url"].rstrip("/")
    hostname = socket.gethostname()
    username = os.environ.get("USER", "student")

    while True:
        try:
            requests.post(
                f"{base}/api/agent/heartbeat",
                headers=headers,
                json={"hostname": hostname, "ip_address": "127.0.0.1", "username": username, "agent_version": VERSION},
                timeout=5,
            )
            app_name, title = _active_window_x11()
            sample = {
                "idempotency_key": uuid.uuid4().hex,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "app_name": app_name,
                "window_title": title,
                "interval_seconds": 10,
            }
            requests.post(f"{base}/api/agent/activity", headers=headers, json={"samples": [sample]}, timeout=5)
        except Exception as exc:
            print(f"Sync warning: {exc}", file=sys.stderr)
        time.sleep(10)


def main() -> None:
    parser = argparse.ArgumentParser(prog="scs-agent-linux")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_enr = sub.add_parser("enroll", help="Enroll this Linux machine using SC_ENROLL_* token")
    p_enr.add_argument("--server", required=True)
    p_enr.add_argument("--token", required=True)
    sub.add_parser("run", help="Start telemetry loop")
    args = parser.parse_args()
    if args.cmd == "enroll":
        enroll(args.server, args.token)
    elif args.cmd == "run":
        run_loop()


if __name__ == "__main__":
    main()
'''


def build_windows_zip() -> Path | None:
    dist_dir = AGENT_DIR / "dist" / "SmartCampusShieldAgent"
    if not (dist_dir / "SmartCampusShieldAgent.exe").is_file():
        print(f"Skipping Windows ZIP: {dist_dir / 'SmartCampusShieldAgent.exe'} not found.")
        return None

    out_dir = RELEASES_DIR / "windows"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_zip = out_dir / "SmartCampusShield_Windows_x64.zip"

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f in dist_dir.rglob("*"):
            if f.is_file():
                arcname = Path("SmartCampusShieldAgent") / f.relative_to(dist_dir)
                zf.write(f, arcname.as_posix())
        for script_name in ("install.ps1", "uninstall.ps1", "install_task.ps1", "uninstall_task.ps1"):
            sp = AGENT_DIR / "scripts" / script_name
            if sp.is_file():
                zf.write(sp, f"scripts/{script_name}")
        consent = AGENT_DIR / "assets" / "consent_notice.txt"
        if consent.is_file():
            zf.write(consent, "consent_notice.txt")

    print(f"Built Windows package: {out_zip} ({out_zip.stat().st_size} bytes)")
    return out_zip


def _ar_member(name: str, data: bytes) -> bytes:
    header = f"{name:<16}{int(time.time()):<12}0     0     100644  {len(data):<10}`\n".encode("ascii")
    padded = data + (b"\n" if len(data) % 2 == 1 else b"")
    return header + padded


def _tar_gz_bytes(files: dict[str, tuple[bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for path, (content, mode) in files.items():
            info = tarfile.TarInfo(name=path)
            info.size = len(content)
            info.mode = mode
            info.mtime = int(time.time())
            tf.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def build_linux_deb() -> Path:
    out_dir = RELEASES_DIR / "linux"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_deb = out_dir / "smart-campus-shield-agent_0.2.0_amd64.deb"

    control_txt = (
        "Package: smart-campus-shield-agent\n"
        "Version: 0.2.0\n"
        "Section: utils\n"
        "Priority: optional\n"
        "Architecture: amd64\n"
        "Depends: python3 (>= 3.10), python3-psutil, python3-requests\n"
        "Maintainer: Smart Campus Shield AI <admin@campus.local>\n"
        "Description: Smart Campus Shield AI authorized lab monitoring agent for Linux\n"
    ).encode("utf-8")

    service_unit = (
        "[Unit]\n"
        "Description=Smart Campus Shield AI Agent\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "ExecStart=/usr/bin/scs-agent-linux run\n"
        "Restart=on-failure\n"
        "RestartSec=10\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    ).encode("utf-8")

    control_tar = _tar_gz_bytes({"./control": (control_txt, 0o644)})
    data_tar = _tar_gz_bytes(
        {
            "./usr/bin/scs-agent-linux": (LINUX_AGENT_PY.encode("utf-8"), 0o755),
            "./usr/lib/systemd/user/smart-campus-shield-agent.service": (service_unit, 0o644),
        }
    )

    ar_bytes = (
        b"!<arch>\n"
        + _ar_member("debian-binary", b"2.0\n")
        + _ar_member("control.tar.gz", control_tar)
        + _ar_member("data.tar.gz", data_tar)
    )
    out_deb.write_bytes(ar_bytes)
    print(f"Built Linux .deb package: {out_deb} ({out_deb.stat().st_size} bytes)")
    return out_deb


if __name__ == "__main__":
    build_windows_zip()
    build_linux_deb()
