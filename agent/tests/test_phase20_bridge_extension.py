"""Phase 20 tests: 127.0.0.1 bridge auth, DNS rebinding defense, URL sanitization, MV3 static checks."""

from __future__ import annotations

import json
from pathlib import Path

import requests

from scs_agent.bridge.server import (
    BrowserContextState,
    LocalBridgeServer,
    sanitize_bridge_url,
)
from scs_agent.commands.state_store import CommandStateStore


def test_bridge_url_sanitization():
    """http/https strip query+fragment; chrome:// and file:// retain only safe labels."""
    assert sanitize_bridge_url("https://docs.python.org/3/lib?token=abc#frag") == (
        "docs.python.org",
        "https://docs.python.org/3/lib",
    )
    assert sanitize_bridge_url("chrome://settings/passwords") == (
        "chrome.internal",
        "chrome://internal",
    )
    assert sanitize_bridge_url("file:///C:/Users/stu/secret.txt") == (
        "local-file",
        "file://local",
    )


def test_bridge_localhost_binding_auth_origin_and_validation(tmp_path):
    """Bridge binds strictly to 127.0.0.1, enforces token + Host/Origin, and validates JSON."""
    store = CommandStateStore(tmp_path / "state.json")
    store.add_blocked_domain("gaming.example.com")
    ctx = BrowserContextState()

    bridge = LocalBridgeServer(
        port=0,  # ephemeral free port
        bridge_token="valid_bridge_token_1234567890",
        context_state=ctx,
        get_blocklist_fn=store.get_blocked_domains,
    )
    assert bridge.host == "127.0.0.1"
    port = bridge.start()
    base = f"http://127.0.0.1:{port}"

    try:
        # Missing/wrong token -> 401
        r_no_tok = requests.get(f"{base}/blocklist", timeout=2)
        assert r_no_tok.status_code == 401
        assert "Access-Control-Allow-Origin" not in r_no_tok.headers

        r_bad_tok = requests.get(
            f"{base}/blocklist", headers={"X-Bridge-Token": "wrong"}, timeout=2
        )
        assert r_bad_tok.status_code == 401

        # Webpage Origin -> 403 (blocks ordinary webpage/CSRF requests)
        r_bad_origin = requests.get(
            f"{base}/blocklist",
            headers={
                "X-Bridge-Token": "valid_bridge_token_1234567890",
                "Origin": "https://evil.example.com",
            },
            timeout=2,
        )
        assert r_bad_origin.status_code == 403

        # DNS rebinding Host header -> 403
        r_bad_host = requests.get(
            f"{base}/blocklist",
            headers={
                "X-Bridge-Token": "valid_bridge_token_1234567890",
                "Host": "rebind.evil.com",
            },
            timeout=2,
        )
        assert r_bad_host.status_code == 403

        # Valid GET /blocklist
        r_ok = requests.get(
            f"{base}/blocklist",
            headers={"X-Bridge-Token": "valid_bridge_token_1234567890"},
            timeout=2,
        )
        assert r_ok.status_code == 200
        assert r_ok.json() == {"ok": True, "domains": ["gaming.example.com"]}

        # Non-JSON Content-Type -> 415
        r_ct = requests.post(
            f"{base}/browser-event",
            data="hello",
            headers={
                "X-Bridge-Token": "valid_bridge_token_1234567890",
                "Content-Type": "text/plain",
            },
            timeout=2,
        )
        assert r_ct.status_code == 415

        # Invalid event_type -> 400
        r_bad_ev = requests.post(
            f"{base}/browser-event",
            json={"event_type": "keystroke", "timestamp": "2026-12-10T18:00:00Z"},
            headers={"X-Bridge-Token": "valid_bridge_token_1234567890"},
            timeout=2,
        )
        assert r_bad_ev.status_code == 400

        # Valid POST /browser-event updates BrowserContextState for chrome.exe
        r_ev = requests.post(
            f"{base}/browser-event",
            json={
                "event_type": "tab_activated",
                "url": "https://docs.python.org/3/library/?secret=1#top",
                "domain": "docs.python.org",
                "timestamp": "2026-12-10T18:00:00Z",
            },
            headers={"X-Bridge-Token": "valid_bridge_token_1234567890"},
            timeout=2,
        )
        assert r_ev.status_code == 200
        assert ctx.get_for_process("chrome.exe") == (
            "docs.python.org",
            "https://docs.python.org/3/library/",
        )
        assert ctx.get_for_process("notepad.exe") == (None, None)
    finally:
        bridge.stop()


def test_chrome_extension_mv3_manifest_and_forbidden_api_scan():
    """Verify MV3 manifest permissions, managed_schema, and absence of forbidden browser APIs."""
    ext_dir = Path(__file__).resolve().parent.parent / "extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert set(manifest["permissions"]) == {"tabs", "storage", "declarativeNetRequest", "alarms"}
    assert manifest["host_permissions"] == ["http://127.0.0.1/*"]
    assert (ext_dir / "managed_schema.json").exists()

    forbidden = ("chrome.cookies", "chrome.history", "document.cookie", "<all_urls>", "eval(")
    for js_file in ext_dir.glob("*.js"):
        text = js_file.read_text(encoding="utf-8")
        for token in forbidden:
            assert token not in text, f"Forbidden token {token!r} found in {js_file.name}"
