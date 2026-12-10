"""Phase 26 agent tests: close_tab command validation, bridge /tab-actions, and extension unavailability."""

from __future__ import annotations

from pathlib import Path
import threading
import time

import requests

from scs_agent.bridge.server import BrowserContextState, LocalBridgeServer
from scs_agent.commands.executor import CommandExecutor
from scs_agent.commands.state_store import CommandStateStore


def test_close_tab_bridge_confirmation_and_extension_unavailable(tmp_path):
    """close_tab reports done only when extension confirms, and failed when extension is unavailable."""
    store = CommandStateStore(tmp_path / "state.json")
    ctx = BrowserContextState()
    token = "phase26_bridge_token_1234567890"
    bridge = LocalBridgeServer(
        port=0,
        bridge_token=token,
        context_state=ctx,
        get_blocklist_fn=store.get_blocked_domains,
    )
    port = bridge.start()
    base = f"http://127.0.0.1:{port}"
    reports: list[tuple[str, str, str]] = []

    executor = CommandExecutor(
        state_store=store,
        report_result_fn=lambda cid, st, det: reports.append((cid, st, det)),
        show_warn_fn=lambda m, s: None,
        show_lock_fn=lambda e, r: None,
        hide_lock_fn=lambda: None,
        close_tab_fn=lambda cid, params: bridge.request_tab_close(cid, params, timeout_seconds=1.5),
    )

    try:
        # 1. Extension unavailable -> must fail honestly, never fabricate closure.
        executor.handle_commands(
            [
                {
                    "command_id": "ct-fail-1",
                    "type": "close_tab",
                    "params": {"domain": "poki.com", "incident_id": "inc1", "warn_before_close": True},
                }
            ]
        )
        assert reports[-1][0] == "ct-fail-1"
        assert reports[-1][1] == "failed"
        assert "unavailable" in reports[-1][2].lower()

        # 2. Extension polls GET /tab-actions and posts real confirmation -> done.
        def _fake_extension() -> None:
            for _ in range(20):
                r = requests.get(f"{base}/tab-actions", headers={"X-Bridge-Token": token}, timeout=2).json()
                if r.get("actions"):
                    act = r["actions"][0]
                    requests.post(
                        f"{base}/tab-actions/{act['command_id']}/result",
                        json={"status": "done", "closed_tab_id": 42, "detail": "Closed 1 matching tab(s) for poki.com."},
                        headers={"X-Bridge-Token": token},
                        timeout=2,
                    )
                    return
                time.sleep(0.05)

        ext_t = threading.Thread(target=_fake_extension, daemon=True)
        ext_t.start()
        executor.handle_commands(
            [
                {
                    "command_id": "ct-ok-1",
                    "type": "close_tab",
                    "params": {"domain": "poki.com", "incident_id": "inc2", "tab_id": 42, "warn_before_close": True},
                }
            ]
        )
        ext_t.join(timeout=2.0)
        assert reports[-1] == ("ct-ok-1", "done", "Closed 1 matching tab(s) for poki.com.")

        # 3. Replay of ct-ok-1 does NOT re-execute, just re-reports.
        executor.handle_commands(
            [
                {
                    "command_id": "ct-ok-1",
                    "type": "close_tab",
                    "params": {"domain": "poki.com", "incident_id": "inc2"},
                }
            ]
        )
        assert len(reports) == 3

        # 4. Parameter injection / invalid domain rejected.
        executor.handle_commands(
            [
                {
                    "command_id": "ct-bad-1",
                    "type": "close_tab",
                    "params": {"domain": "https://poki.com/evil;rm", "incident_id": "inc3"},
                }
            ]
        )
        assert reports[-1][1] == "failed"
    finally:
        bridge.stop()


def test_service_worker_uses_tabs_remove_for_close_tab():
    """Verify service_worker.js closes matching tabs via chrome.tabs.remove without killing chrome.exe."""
    sw = (Path(__file__).resolve().parent.parent / "extension" / "service_worker.js").read_text(encoding="utf-8")
    assert "chrome.tabs.remove" in sw
    assert "/tab-actions" in sw
    assert "domainMatches" in sw
