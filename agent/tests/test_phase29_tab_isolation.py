"""Phase 29 tests: tab_id tracking, single-tab closure isolation (unrelated tabs stay open)."""

from __future__ import annotations

import threading
import time

import requests

from scs_agent.bridge.server import BrowserContextState, LocalBridgeServer
from scs_agent.commands.executor import CommandExecutor
from scs_agent.commands.state_store import CommandStateStore


def test_target_tab_closes_while_unrelated_tabs_remain_open(tmp_path):
    """BrowserContextState tracks tab_id; close_tab closes ONLY the matching tab."""
    store = CommandStateStore(tmp_path / "state.json")
    ctx = BrowserContextState()
    token = "phase29_bridge_token_1234567890"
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
        close_tab_fn=lambda cid, params: bridge.request_tab_close(cid, params, timeout_seconds=2.0),
    )

    # Simulated open Chrome tabs on the workstation
    open_tabs = {
        101: "poki.com",
        102: "docs.python.org",
        103: "github.com",
    }

    try:
        # Invalid tab_id rejected
        r_bad = requests.post(
            f"{base}/browser-event",
            json={"event_type": "tab_activated", "tab_id": -5, "url": "https://poki.com/", "timestamp": "2026-12-11T01:00:00Z"},
            headers={"X-Bridge-Token": token},
            timeout=2,
        )
        assert r_bad.status_code == 400

        # Active tab 101 reported by extension
        r_ev = requests.post(
            f"{base}/browser-event",
            json={"event_type": "tab_activated", "tab_id": 101, "url": "https://poki.com/en/g/game", "domain": "poki.com", "timestamp": "2026-12-11T01:00:05Z"},
            headers={"X-Bridge-Token": token},
            timeout=2,
        )
        assert r_ev.status_code == 200
        assert ctx.get_tab_id_for_domain("poki.com") == 101

        def _simulated_extension() -> None:
            for _ in range(25):
                actions = requests.get(f"{base}/tab-actions", headers={"X-Bridge-Token": token}, timeout=2).json().get("actions", [])
                if actions:
                    act = actions[0]
                    assert act["tab_id"] == 101
                    target_dom = act["domain"]
                    to_close = [
                        tid for tid, dom in list(open_tabs.items())
                        if (dom == target_dom or dom.endswith(f".{target_dom}")) and (act["tab_id"] is None or tid == act["tab_id"])
                    ]
                    for tid in to_close:
                        open_tabs.pop(tid, None)
                    requests.post(
                        f"{base}/tab-actions/{act['command_id']}/result",
                        json={"status": "done", "closed_tab_id": to_close[0], "detail": f"Closed tab {to_close[0]} for {target_dom}."},
                        headers={"X-Bridge-Token": token},
                        timeout=2,
                    )
                    return
                time.sleep(0.05)

        t = threading.Thread(target=_simulated_extension, daemon=True)
        t.start()
        executor.handle_commands(
            [
                {
                    "command_id": "cmd-p29-1",
                    "type": "close_tab",
                    "params": {"domain": "poki.com", "incident_id": "inc-p29", "warn_before_close": True},
                }
            ]
        )
        t.join(timeout=2.0)

        assert reports[-1][1] == "done"
        assert 101 not in open_tabs
        assert open_tabs == {102: "docs.python.org", 103: "github.com"}
    finally:
        bridge.stop()
