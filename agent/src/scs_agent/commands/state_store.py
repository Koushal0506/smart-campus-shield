"""Bounded persistent local state for command idempotency, lock expiry, and domain blocklist."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import threading
from typing import Any, Optional

_LOGGER = logging.getLogger("scs_agent.command_state")

MAX_EXECUTED_COMMANDS = 1000
MAX_BLOCKED_DOMAINS = 500


class CommandStateStore:
    """Thread-safe atomic JSON state store under %LOCALAPPDATA%\\SmartCampusShield\\Agent\\."""

    def __init__(
        self,
        state_path: Path,
        *,
        max_commands: int = MAX_EXECUTED_COMMANDS,
        max_domains: int = MAX_BLOCKED_DOMAINS,
    ) -> None:
        self.state_path = Path(state_path)
        self.max_commands = max(10, int(max_commands))
        self.max_domains = max(10, int(max_domains))
        self._lock = threading.Lock()
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self._state: dict[str, Any] = self._load()

    def _default_state(self) -> dict[str, Any]:
        return {
            "executed_commands": [],  # list of {"command_id", "status", "detail", "executed_at"}
            "lock": None,  # {"expires_at": ISO8601_UTC, "reason": str} or None
            "blocked_domains": [],  # sorted unique list of lowercase hostnames
        }

    def _load(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return self._default_state()
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return self._default_state()
            base = self._default_state()
            if isinstance(raw.get("executed_commands"), list):
                base["executed_commands"] = raw["executed_commands"][-self.max_commands :]
            if isinstance(raw.get("lock"), dict) and raw["lock"].get("expires_at"):
                base["lock"] = raw["lock"]
            if isinstance(raw.get("blocked_domains"), list):
                base["blocked_domains"] = sorted(
                    {str(d).strip().lower() for d in raw["blocked_domains"] if str(d).strip()}
                )[: self.max_domains]
            return base
        except Exception as exc:
            _LOGGER.warning("Corrupted command state file reset cleanly: %s", exc)
            return self._default_state()

    def _save_unlocked(self) -> None:
        tmp = self.state_path.with_name(f"{self.state_path.name}.tmp.{os.getpid()}")
        data = json.dumps(self._state, indent=2, sort_keys=True).encode("utf-8")
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.state_path)

    def get_executed_result(self, command_id: str) -> Optional[dict[str, str]]:
        """Return previously recorded {status, detail} if command_id was already executed."""
        with self._lock:
            for item in self._state["executed_commands"]:
                if item.get("command_id") == command_id:
                    return {"status": str(item["status"]), "detail": str(item["detail"])}
        return None

    def record_executed_result(self, command_id: str, status: str, detail: str) -> None:
        """Record executed command result in bounded FIFO history."""
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock:
            cmds = [c for c in self._state["executed_commands"] if c.get("command_id") != command_id]
            cmds.append(
                {
                    "command_id": command_id,
                    "status": status,
                    "detail": detail,
                    "executed_at": now_iso,
                }
            )
            self._state["executed_commands"] = cmds[-self.max_commands :]
            self._save_unlocked()

    def set_lock(self, expires_at: datetime, reason: str = "") -> None:
        with self._lock:
            self._state["lock"] = {
                "expires_at": expires_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "reason": reason[:200],
            }
            self._save_unlocked()

    def clear_lock(self) -> None:
        with self._lock:
            self._state["lock"] = None
            self._save_unlocked()

    def get_active_lock(self, now: Optional[datetime] = None) -> Optional[dict[str, Any]]:
        """Return active lock dict with parsed expires_at if not yet expired, else clear & return None."""
        ref = now or datetime.now(timezone.utc)
        with self._lock:
            lock_info = self._state.get("lock")
            if not lock_info:
                return None
            try:
                exp_dt = datetime.fromisoformat(str(lock_info["expires_at"]).replace("Z", "+00:00"))
            except ValueError:
                self._state["lock"] = None
                self._save_unlocked()
                return None
            if exp_dt <= ref:
                self._state["lock"] = None
                self._save_unlocked()
                return None
            return {"expires_at": exp_dt, "reason": str(lock_info.get("reason", ""))}

    def add_blocked_domain(self, domain: str) -> tuple[bool, str]:
        """Add validated lowercase domain to deduplicated, bounded local blocklist."""
        clean = domain.strip().lower()
        with self._lock:
            domains: list[str] = list(self._state["blocked_domains"])
            if clean in domains:
                return True, f"Domain '{clean}' is already in local blocklist."
            if len(domains) >= self.max_domains:
                return False, f"Local blocklist limit ({self.max_domains}) reached."
            domains.append(clean)
            self._state["blocked_domains"] = sorted(set(domains))
            self._save_unlocked()
            return True, f"Added '{clean}' to local blocklist."

    def remove_blocked_domain(self, domain: str) -> tuple[bool, str]:
        """Remove domain from local blocklist."""
        clean = domain.strip().lower()
        with self._lock:
            domains: list[str] = list(self._state["blocked_domains"])
            if clean in domains:
                domains.remove(clean)
                self._state["blocked_domains"] = domains
                self._save_unlocked()
                return True, f"Removed '{clean}' from local blocklist."
            return True, f"Domain '{clean}' was not in local blocklist."

    def get_blocked_domains(self) -> list[str]:
        with self._lock:
            return list(self._state["blocked_domains"])
