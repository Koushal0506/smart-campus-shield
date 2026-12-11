"""Software release management, SHA-256 verification, and download tracking."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import secrets
from typing import Any
from pymongo import DESCENDING
from pymongo.database import Database

from app.models.db import get_db
from app.services.audit_service import log_event

RELEASES_ROOT = Path(__file__).resolve().parent.parent.parent / "releases"

PLATFORM_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "platform": "windows",
        "name": "Windows 10 / 11 (64-bit)",
        "format": ".zip / .exe",
        "requirements": "Windows 10 or Windows 11 (x64), 150 MB free disk space",
        "notes": "Includes SmartCampusShieldAgent.exe, dependencies, install/uninstall scripts, and Chrome extension.",
    },
    {
        "platform": "linux",
        "name": "Linux (Debian / Ubuntu)",
        "format": ".deb",
        "requirements": "Ubuntu 22.04+ / Debian 12+, Python 3.10+, systemd (X11 for window titles)",
        "notes": "Process & network telemetry supported; active window titles require X11 (restricted under Wayland).",
    },
    {
        "platform": "macos",
        "name": "macOS (12+)",
        "format": ".dmg / .pkg",
        "requirements": "macOS 12+, Apple Developer notarization & Accessibility permissions",
        "notes": "Coming soon — requires macOS build host for .dmg/.pkg packaging and Apple notarization.",
    },
    {
        "platform": "android",
        "name": "Android (Companion)",
        "format": ".apk",
        "requirements": "Android 11+, UsageStatsManager permission",
        "notes": "Planned companion app (limited telemetry; background browser-tab inspection is restricted by Android OS).",
    },
    {
        "platform": "ios",
        "name": "iOS",
        "format": "App Store",
        "requirements": "iOS 16+",
        "notes": "Not supported for background monitoring due to Apple iOS sandbox restrictions.",
    },
)


def compute_sha256(file_path: Path) -> str:
    """Compute lowercase SHA-256 hex digest for a release file."""
    h = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def register_release(
    *,
    platform: str,
    version: str,
    file_format: str,
    relative_path: str,
    requirements: str = "",
    notes: str = "",
    db: Database | None = None,
) -> dict[str, Any]:
    """Register or update a software release in MongoDB only if the file exists on disk."""
    target_db = db if db is not None else get_db()
    clean_platform = platform.strip().lower()
    rel_clean = relative_path.strip().lstrip("/\\")
    full_path = (RELEASES_ROOT / rel_clean).resolve()
    if not str(full_path).startswith(str(RELEASES_ROOT.resolve())):
        raise ValueError("Invalid release file path.")
    if not full_path.is_file():
        raise FileNotFoundError(f"Release file does not exist on disk: {full_path}")

    now = datetime.now(timezone.utc)
    size_bytes = full_path.stat().st_size
    sha256 = compute_sha256(full_path)

    # Deactivate older active releases for this platform.
    target_db["software_releases"].update_many(
        {"platform": clean_platform, "is_active": True},
        {"$set": {"is_active": False, "updated_at": now}},
    )

    release_id = f"REL-{clean_platform.upper()}-{secrets.token_hex(3).upper()}"
    doc: dict[str, Any] = {
        "release_id": release_id,
        "platform": clean_platform,
        "version": version.strip(),
        "format": file_format.strip(),
        "filename": full_path.name,
        "relative_path": rel_clean.replace("\\", "/"),
        "file_size_bytes": int(size_bytes),
        "sha256": sha256,
        "requirements": requirements.strip(),
        "notes": notes.strip(),
        "is_active": True,
        "released_at": now,
        "updated_at": now,
    }
    res = target_db["software_releases"].insert_one(doc)
    doc["_id"] = res.inserted_id
    return doc


def sync_local_releases(*, db: Database | None = None) -> list[dict[str, Any]]:
    """Scan server/releases/ and register any built installers that are not yet recorded."""
    target_db = db if db is not None else get_db()
    candidates = [
        {
            "platform": "windows",
            "version": "0.2.0-phase2",
            "format": ".zip",
            "relative_path": (
                "windows/SmartCampusShield_Windows_x64.zip"
                if (RELEASES_ROOT / "windows/SmartCampusShield_Windows_x64.zip").is_file()
                else "windows/SmartCampusShield_Windows_Installer.zip"
            ),
            "requirements": "Windows 10 / 11 (x64)",
            "notes": "Windows agent package, install/start scripts, and Chrome extension.",
        },
        {
            "platform": "linux",
            "version": "0.2.0-phase2",
            "format": ".deb",
            "relative_path": "linux/smart-campus-shield-agent_0.2.0_amd64.deb",
            "requirements": "Ubuntu 22.04+ / Debian 12+, Python 3.10+",
            "notes": "Debian/Ubuntu package with systemd user/system service and uninstall support.",
        },
    ]
    registered: list[dict[str, Any]] = []
    for item in candidates:
        full_path = (RELEASES_ROOT / item["relative_path"]).resolve()
        if not full_path.is_file():
            continue
        sha = compute_sha256(full_path)
        existing = target_db["software_releases"].find_one(
            {"platform": item["platform"], "sha256": sha, "is_active": True}
        )
        if existing is not None:
            registered.append(existing)
            continue
        registered.append(
            register_release(
                platform=item["platform"],
                version=item["version"],
                file_format=item["format"],
                relative_path=item["relative_path"],
                requirements=item["requirements"],
                notes=item["notes"],
                db=target_db,
            )
        )
    return registered


def get_platform_releases_overview(*, db: Database | None = None) -> list[dict[str, Any]]:
    """Return platform catalog merged with real active releases verified on disk."""
    target_db = db if db is not None else get_db()
    active_by_platform: dict[str, dict[str, Any]] = {}
    for rel in target_db["software_releases"].find({"is_active": True}).sort("released_at", DESCENDING):
        plat = rel.get("platform")
        if plat not in active_by_platform:
            full_path = (RELEASES_ROOT / str(rel.get("relative_path", ""))).resolve()
            if full_path.is_file() and str(full_path).startswith(str(RELEASES_ROOT.resolve())):
                active_by_platform[plat] = rel

    rows: list[dict[str, Any]] = []
    for meta in PLATFORM_CATALOG:
        rel = active_by_platform.get(meta["platform"])
        rows.append(
            {
                **meta,
                "available": rel is not None,
                "release": rel,
            }
        )
    return rows


def resolve_release_file(release_id: str, *, db: Database | None = None) -> tuple[dict[str, Any], Path] | None:
    """Resolve an active release_id to a verified file path inside RELEASES_ROOT."""
    target_db = db if db is not None else get_db()
    rel = target_db["software_releases"].find_one(
        {"release_id": release_id.strip().upper(), "is_active": True}
    )
    if rel is None:
        return None
    full_path = (RELEASES_ROOT / str(rel.get("relative_path", ""))).resolve()
    if not str(full_path).startswith(str(RELEASES_ROOT.resolve())) or not full_path.is_file():
        return None
    return rel, full_path


def record_download(
    *,
    release: dict[str, Any],
    user_id: str | None = None,
    ip_address: str | None = None,
    user_agent: str = "",
    db: Database | None = None,
) -> dict[str, Any]:
    """Record a verified software download in download_records and audit_logs."""
    target_db = db if db is not None else get_db()
    now = datetime.now(timezone.utc)
    doc = {
        "release_id": release["release_id"],
        "platform": release["platform"],
        "version": release["version"],
        "filename": release["filename"],
        "user_id": user_id,
        "ip_address": ip_address,
        "user_agent": str(user_agent or "")[:200],
        "downloaded_at": now,
    }
    res = target_db["download_records"].insert_one(doc)
    doc["_id"] = res.inserted_id
    log_event(
        actor_id=None,
        action="software_downloaded",
        target=release["release_id"],
        ip=ip_address,
        outcome="success",
        details={"platform": release["platform"], "user_id": user_id},
    )
    return doc


def list_download_records(*, limit: int = 50, db: Database | None = None) -> list[dict[str, Any]]:
    """Return recent software download records."""
    target_db = db if db is not None else get_db()
    return list(target_db["download_records"].find().sort("downloaded_at", DESCENDING).limit(limit))
