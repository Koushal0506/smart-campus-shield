"""Whitelisted 6-command executor with local revalidation and duplicate protection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import getpass
import logging
import os
import re
from typing import Any, Callable, Optional

import psutil

from scs_agent.commands.state_store import CommandStateStore

_LOGGER = logging.getLogger("scs_agent.executor")

ALLOWED_COMMANDS: frozenset[str] = frozenset(
    {"warn", "kill_process", "lock", "unlock", "block_domain", "unblock_domain", "close_tab"}
)

MAX_WARN_MESSAGE_LEN = 200
MAX_LOCAL_LOCK_MINUTES = 120

_EXACT_PROC_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

# Protected Windows OS, shell, explorer, agent, and antivirus processes that may NEVER be killed.
PROTECTED_PROCESSES: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "winlogon.exe",
        "dwm.exe",
        "explorer.exe",
        "taskmgr.exe",
        "conhost.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "securityhealthservice.exe",
        "avp.exe",
        "avastui.exe",
        "avgui.exe",
        "mcshield.exe",
        "smartcampusshieldagent.exe",
    }
)


class CommandExecutor:
    """Validate and execute only the 6 whitelisted Contract v2 commands once per command_id."""

    def __init__(
        self,
        *,
        state_store: CommandStateStore,
        report_result_fn: Callable[[str, str, str], Any],
        show_warn_fn: Callable[[str, str], None],
        show_lock_fn: Callable[[datetime, str], None],
        hide_lock_fn: Callable[[], None],
        close_tab_fn: Optional[Callable[[str, dict[str, Any]], tuple[str, str]]] = None,
        extra_denylist: Optional[set[str]] = None,
        current_username_fn: Callable[[], str] = getpass.getuser,
        process_iter_fn: Callable[[list[str]], Any] = psutil.process_iter,
    ) -> None:
        self.state_store = state_store
        self._report_result_fn = report_result_fn
        self._show_warn_fn = show_warn_fn
        self._show_lock_fn = show_lock_fn
        self._hide_lock_fn = hide_lock_fn
        self._close_tab_fn = close_tab_fn
        self._denylist = PROTECTED_PROCESSES | {
            p.strip().lower() for p in (extra_denylist or set()) if p.strip()
        }
        self._current_username_fn = current_username_fn
        self._process_iter_fn = process_iter_fn

    def handle_commands(self, commands: list[dict[str, Any]]) -> None:
        """Process a batch of polled commands in order."""
        for cmd in commands:
            if not isinstance(cmd, dict):
                continue
            cmd_id = str(cmd.get("command_id") or "").strip()
            if not cmd_id:
                continue

            # Duplicate protection: never execute a command_id twice; re-report stored result.
            existing = self.state_store.get_executed_result(cmd_id)
            if existing is not None:
                _LOGGER.info("Duplicate command %s ignored; re-reporting %s", cmd_id, existing["status"])
                self._report_result_fn(cmd_id, existing["status"], existing["detail"])
                continue

            status, detail = self._execute_single(cmd_id, cmd)
            self.state_store.record_executed_result(cmd_id, status, detail)
            self._report_result_fn(cmd_id, status, detail)

    def _execute_single(self, cmd_id: str, cmd: dict[str, Any]) -> tuple[str, str]:
        cmd_type = str(cmd.get("type") or "").strip()
        params = cmd.get("params")
        if not isinstance(params, dict):
            return "failed", "Invalid command parameters."

        if cmd_type not in ALLOWED_COMMANDS:
            return "failed", "unsupported command"

        if cmd_type == "warn":
            return self._exec_warn(params, sender=str(cmd.get("sender") or "Lab Faculty / Admin"))
        if cmd_type == "kill_process":
            return self._exec_kill_process(params)
        if cmd_type == "lock":
            return self._exec_lock(params)
        if cmd_type == "unlock":
            return self._exec_unlock()
        if cmd_type == "block_domain":
            return self._exec_block_domain(params, block=True)
        if cmd_type == "unblock_domain":
            return self._exec_block_domain(params, block=False)
        if cmd_type == "close_tab":
            return self._exec_close_tab(cmd_id, params)
        return "failed", "unsupported command"

    def _exec_warn(self, params: dict[str, Any], *, sender: str) -> tuple[str, str]:
        msg = params.get("message")
        if not isinstance(msg, str) or not msg.strip():
            return "failed", "warn requires a non-empty message."
        clean_msg = re.sub(r"[\x00-\x1f\x7f]", " ", msg).strip()
        if len(clean_msg) > MAX_WARN_MESSAGE_LEN:
            return "failed", f"warn message exceeds {MAX_WARN_MESSAGE_LEN} characters."
        self._show_warn_fn(clean_msg, sender)
        return "done", "Warning dialog displayed to user."

    def _exec_kill_process(self, params: dict[str, Any]) -> tuple[str, str]:
        proc_name = params.get("process_name")
        if not isinstance(proc_name, str) or not proc_name.strip():
            return "failed", "kill_process requires process_name."
        raw = proc_name.strip()
        if any(ch in raw for ch in ("/", "\\", "*", "?", ":", ";", "&", "|", " ")) or ".." in raw:
            return "failed", "Rejected process_name containing path, wildcard, or invalid characters."
        if not _EXACT_PROC_RE.fullmatch(raw):
            return "failed", "Invalid process_name format."

        target = raw.lower()
        if target in self._denylist:
            return "failed", f"Refused: '{raw}' is a protected system/agent/antivirus process."

        current_pid = os.getpid()
        current_user = self._current_username_fn().strip().lower()
        terminated = 0
        access_denied = 0

        for proc in self._process_iter_fn(["pid", "name", "username"]):
            try:
                info = proc.info
                pname = str(info.get("name") or "").strip().lower()
                pid = int(info.get("pid") or 0)
                if pname != target or pid == current_pid or pid <= 4:
                    continue
                # Restrict termination to processes owned by the current logged-in user session.
                puser = str(info.get("username") or "").split("\\")[-1].strip().lower()
                if puser and current_user and puser != current_user:
                    continue
                proc.terminate()
                terminated += 1
            except psutil.AccessDenied:
                access_denied += 1
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue

        if terminated > 0:
            return "done", f"Terminated {terminated} instance(s) of '{raw}'."
        if access_denied > 0:
            return "failed", f"Access denied terminating '{raw}'."
        return "done", f"No running user-session instance of '{raw}' found."

    def _exec_lock(self, params: dict[str, Any]) -> tuple[str, str]:
        dur = params.get("duration_minutes")
        if isinstance(dur, bool) or not isinstance(dur, int):
            return "failed", "lock duration_minutes must be an integer."
        if dur < 1 or dur > MAX_LOCAL_LOCK_MINUTES:
            return "failed", f"lock duration_minutes must be between 1 and {MAX_LOCAL_LOCK_MINUTES}."

        expires_at = datetime.now(timezone.utc) + timedelta(minutes=dur)
        reason = f"Workstation soft-locked for {dur} minute(s) by authorized lab administrator."
        self.state_store.set_lock(expires_at, reason)
        self._show_lock_fn(expires_at, reason)
        return "done", f"Soft-lock overlay activated for {dur} minute(s)."

    def _exec_unlock(self) -> tuple[str, str]:
        self.state_store.clear_lock()
        self._hide_lock_fn()
        return "done", "Soft-lock overlay dismissed."

    def _exec_block_domain(self, params: dict[str, Any], *, block: bool) -> tuple[str, str]:
        dom = params.get("domain")
        if not isinstance(dom, str) or not dom.strip():
            return "failed", "domain parameter is required."
        clean_dom = dom.strip().lower()
        if not _DOMAIN_RE.fullmatch(clean_dom):
            return "failed", "Invalid domain hostname."

        if block:
            ok, detail = self.state_store.add_blocked_domain(clean_dom)
            return ("done" if ok else "failed"), detail
        ok, detail = self.state_store.remove_blocked_domain(clean_dom)
        return ("done" if ok else "failed"), detail

    def _exec_close_tab(self, cmd_id: str, params: dict[str, Any]) -> tuple[str, str]:
        dom = params.get("domain")
        if not isinstance(dom, str) or not dom.strip():
            return "failed", "close_tab requires a valid domain."
        clean_dom = dom.strip().lower()
        if not _DOMAIN_RE.fullmatch(clean_dom):
            return "failed", "Invalid domain hostname for close_tab."
        inc_id = params.get("incident_id")
        if not isinstance(inc_id, str) or not inc_id.strip():
            return "failed", "close_tab requires an authorized incident_id."
        tab_id = params.get("tab_id")
        if tab_id is not None and (isinstance(tab_id, bool) or not isinstance(tab_id, int) or tab_id < 1):
            return "failed", "Invalid tab_id."
        if self._close_tab_fn is None:
            return "failed", "Browser bridge is unavailable for close_tab."
        return self._close_tab_fn(
            cmd_id,
            {
                "domain": clean_dom,
                "incident_id": inc_id.strip(),
                "tab_id": tab_id,
                "warn_before_close": bool(params.get("warn_before_close", True)),
                "reason": str(params.get("reason") or "Restricted policy")[:200],
            },
        )
