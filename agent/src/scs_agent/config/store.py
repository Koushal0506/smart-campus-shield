"""Atomic DPAPI-encrypted configuration store, scrypt emergency password, and consent persistence."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
from typing import Any
from urllib.parse import urlparse

from scs_agent import CONSENT_NOTICE_VERSION
from scs_agent.config.dpapi import protect_bytes, unprotect_bytes

# Documented scrypt parameters (OWASP/interactive-friendly memory-hard cost):
# N=16384 (2^14), r=8, p=1, dklen=32 bytes (256-bit derived key).
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 32 * 1024 * 1024

_MAGIC_HEADER = b"SCSDPAPI1\n"
_DEFAULT_BRIDGE_PORT = 47821


class ConfigError(Exception):
    """Base configuration validation or storage error."""


class CorruptedConfigError(ConfigError):
    """Raised when the encrypted config file cannot be decrypted or parsed."""


@dataclass
class AgentConfig:
    """Validated agent configuration stored encrypted via Windows DPAPI."""

    server_url: str
    device_id: str
    api_key: str
    emergency_password_hash: str
    bridge_port: int
    bridge_token: str
    consent_accepted: bool = False
    consent_timestamp: str = ""
    consent_version: str = CONSENT_NOTICE_VERSION

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentConfig":
        if not isinstance(data, dict):
            raise CorruptedConfigError("Configuration payload is not a JSON object.")
        required = (
            "server_url",
            "device_id",
            "api_key",
            "emergency_password_hash",
            "bridge_port",
            "bridge_token",
        )
        for key in required:
            if key not in data:
                raise CorruptedConfigError(f"Missing required config field: {key}")
        return cls(
            server_url=str(data["server_url"]),
            device_id=str(data["device_id"]),
            api_key=str(data["api_key"]),
            emergency_password_hash=str(data["emergency_password_hash"]),
            bridge_port=int(data["bridge_port"]),
            bridge_token=str(data["bridge_token"]),
            consent_accepted=bool(data.get("consent_accepted", False)),
            consent_timestamp=str(data.get("consent_timestamp", "")),
            consent_version=str(data.get("consent_version", CONSENT_NOTICE_VERSION)),
        )


def get_app_data_dir() -> Path:
    """Return per-user Windows LocalAppData directory for Smart Campus Shield Agent.

    Why %LOCALAPPDATA%:
    - The agent runs strictly in the logged-in user's session (not a system service).
    - DPAPI user-scope keys are tied to the local Windows user profile.
    - %LOCALAPPDATA% is writable without elevation and protected by Windows NTFS user ACLs.
    """
    base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    app_dir = Path(base) / "SmartCampusShield" / "Agent"
    app_dir.mkdir(parents=True, exist_ok=True)
    return app_dir


def get_config_path(app_dir: Path | None = None) -> Path:
    return (app_dir or get_app_data_dir()) / "config.dpapi"


def get_logs_dir(app_dir: Path | None = None) -> Path:
    logs_dir = (app_dir or get_app_data_dir()) / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    return logs_dir


def validate_emergency_password(password: str) -> str:
    """Enforce strong emergency password (min 12 chars, upper, lower, digit, symbol)."""
    if not isinstance(password, str) or len(password) < 12 or len(password) > 128:
        raise ConfigError("Emergency password must be between 12 and 128 characters.")
    if not (
        any(c.isupper() for c in password)
        and any(c.islower() for c in password)
        and any(c.isdigit() for c in password)
        and any(not c.isalnum() and not c.isspace() for c in password)
    ):
        raise ConfigError(
            "Emergency password must include uppercase, lowercase, digit, and symbol characters."
        )
    return password


def hash_emergency_password(password: str) -> str:
    """Hash emergency password with hashlib.scrypt and a random 16-byte salt."""
    validate_emergency_password(password)
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_emergency_password(password: str, stored_hash: str) -> bool:
    """Verify emergency password against stored scrypt hash in constant time."""
    if not isinstance(password, str) or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n_val = int(parts[1])
        r_val = int(parts[2])
        p_val = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False

    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n_val,
        r=r_val,
        p=p_val,
        maxmem=SCRYPT_MAXMEM,
        dklen=len(expected),
    )
    return hmac.compare_digest(derived, expected)


def validate_setup_inputs(
    *,
    server_url: str,
    device_id: str,
    api_key: str,
    emergency_password: str,
    bridge_port: str | int = _DEFAULT_BRIDGE_PORT,
) -> tuple[str, str, str, str, int]:
    """Validate first-run setup fields and return normalized values + scrypt hash."""
    clean_url = str(server_url or "").strip().rstrip("/")
    parsed = urlparse(clean_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ConfigError("Server URL must be a valid http:// or https:// URL.")

    clean_dev = str(device_id or "").strip()
    if len(clean_dev) < 4 or len(clean_dev) > 64:
        raise ConfigError("Device ID must be between 4 and 64 characters.")

    clean_key = str(api_key or "").strip()
    if len(clean_key) < 16 or len(clean_key) > 256:
        raise ConfigError("API key must be between 16 and 256 characters.")

    pw_hash = hash_emergency_password(emergency_password)

    try:
        port = int(bridge_port)
    except (TypeError, ValueError) as exc:
        raise ConfigError("Bridge port must be an integer between 1024 and 65535.") from exc
    if port < 1024 or port > 65535:
        raise ConfigError("Bridge port must be between 1024 and 65535.")

    return clean_url, clean_dev, clean_key, pw_hash, port


def generate_bridge_token() -> str:
    """Generate a high-entropy random shared token for the 127.0.0.1 browser bridge."""
    return secrets.token_urlsafe(32)


def save_config(config: AgentConfig, config_path: Path | None = None) -> Path:
    """Atomically write DPAPI-protected configuration to disk."""
    target = config_path or get_config_path()
    target.parent.mkdir(parents=True, exist_ok=True)

    raw_json = json.dumps(config.to_dict(), sort_keys=True).encode("utf-8")
    encrypted = protect_bytes(raw_json)
    payload = _MAGIC_HEADER + encrypted

    tmp_path = target.with_name(f"{target.name}.tmp.{os.getpid()}")
    with open(tmp_path, "wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, target)
    return target


def load_config(config_path: Path | None = None) -> AgentConfig | None:
    """Load and decrypt DPAPI-protected config, returning None if absent."""
    target = config_path or get_config_path()
    if not target.exists():
        return None
    try:
        blob = target.read_bytes()
        if not blob.startswith(_MAGIC_HEADER):
            raise CorruptedConfigError("Configuration file header is invalid.")
        encrypted = blob[len(_MAGIC_HEADER) :]
        plaintext = unprotect_bytes(encrypted)
        data = json.loads(plaintext.decode("utf-8"))
        return AgentConfig.from_dict(data)
    except CorruptedConfigError:
        raise
    except Exception as exc:
        raise CorruptedConfigError(f"Failed to decrypt or parse configuration: {exc}") from exc


def backup_corrupted_config(config_path: Path | None = None) -> Path | None:
    """Move a corrupted config file aside so setup can recover cleanly."""
    target = config_path or get_config_path()
    if not target.exists():
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    backup = target.with_name(f"{target.name}.corrupt.{stamp}")
    shutil.move(str(target), str(backup))
    return backup


def record_consent(config: AgentConfig, *, version: str = CONSENT_NOTICE_VERSION) -> AgentConfig:
    """Stamp explicit consent acceptance timestamp and notice version onto AgentConfig."""
    config.consent_accepted = True
    config.consent_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    config.consent_version = version
    return config
