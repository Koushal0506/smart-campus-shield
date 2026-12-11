"""Main entry point for Smart Campus Shield AI Windows Agent (user session only)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tkinter as tk
from tkinter import messagebox

from scs_agent import CONSENT_NOTICE_VERSION, __version__
from scs_agent.bridge.server import BrowserContextState, LocalBridgeServer
from scs_agent.collector.collector import ActivityCollector
from scs_agent.commands.executor import CommandExecutor
from scs_agent.commands.state_store import CommandStateStore
from scs_agent.config.store import (
    CorruptedConfigError,
    backup_corrupted_config,
    get_app_data_dir,
    get_config_path,
    get_logs_dir,
    load_config,
    record_consent,
    save_config,
)
from scs_agent.integrity.monitor import TamperMonitor
from scs_agent.network.api_client import AgentApiClient
from scs_agent.network.offline_queue import OfflineQueue
from scs_agent.network.workers import AgentWorkers
from scs_agent.ui.consent_window import show_consent_window
from scs_agent.ui.lock_overlay import SoftLockManager
from scs_agent.ui.setup_window import show_setup_window
from scs_agent.ui.tray import AgentState, AgentTrayApp
from scs_agent.ui.warn_dialog import show_warn_dialog
from scs_agent.utils.logging_setup import configure_agent_logging
from scs_agent.utils.single_instance import SingleInstanceGuard
from scs_agent.utils.watchdog import (
    consume_intentional_exit,
    consume_restart_notice,
    mark_intentional_exit,
)


def _notify_already_running() -> None:
    root = tk.Tk()
    root.withdraw()
    messagebox.showinfo(
        "Already Running",
        "Smart Campus Shield AI Agent is already running in your system tray.",
        parent=root,
    )
    root.destroy()


def main() -> int:
    """Run the Windows Agent in the logged-in user session."""
    if "--reenter-setup" in sys.argv:
        cfg_path = get_config_path(get_app_data_dir())
        existing_cfg = load_config(cfg_path)
        new_cfg = show_setup_window()
        if new_cfg is None:
            return 0
        if existing_cfg is not None:
            new_cfg.consent_accepted = existing_cfg.consent_accepted
            new_cfg.consent_timestamp = existing_cfg.consent_timestamp
            new_cfg.consent_version = existing_cfg.consent_version
        save_config(new_cfg, cfg_path)
        return 0

    app_dir = get_app_data_dir()
    logs_dir = get_logs_dir(app_dir)
    logger, mask_filter = configure_agent_logging(logs_dir)

    guard = SingleInstanceGuard()
    if not guard.acquire():
        _notify_already_running()
        return 1

    try:
        logger.info("Smart Campus Shield AI Agent %s starting (user session)", __version__)
        cfg_path = get_config_path(app_dir)
        config = None
        try:
            config = load_config(cfg_path)
        except CorruptedConfigError as exc:
            logger.error("Corrupted DPAPI config detected: %s", exc)
            backup = backup_corrupted_config(cfg_path)
            root = tk.Tk()
            root.withdraw()
            messagebox.showwarning(
                "Configuration Reset",
                f"Existing encrypted configuration could not be read and was backed up to:\n{backup}\n\n"
                "Please complete the setup window.",
                parent=root,
            )
            root.destroy()

        if config is None:
            config = show_setup_window()
            if config is None:
                logger.info("First-run setup cancelled by user. Exiting.")
                return 0
            save_config(config, cfg_path)
            logger.info("Saved DPAPI-encrypted agent configuration for device_id=%s", config.device_id)

        mask_filter.add_secret(config.api_key)
        mask_filter.add_secret(config.bridge_token)

        if not config.consent_accepted or config.consent_version != CONSENT_NOTICE_VERSION:
            accepted = show_consent_window(read_only=False)
            if not accepted:
                logger.warning("User declined monitoring consent notice. Exiting without starting.")
                return 0
            record_consent(config, version=CONSENT_NOTICE_VERSION)
            save_config(config, cfg_path)
            logger.info("Consent accepted (version=%s, ts=%s)", config.consent_version, config.consent_timestamp)

        offline_queue = OfflineQueue(app_dir / "queue.db")
        state_store = CommandStateStore(app_dir / "command_state.json")
        browser_context = BrowserContextState()
        bridge_server = LocalBridgeServer(
            port=config.bridge_port,
            bridge_token=config.bridge_token,
            context_state=browser_context,
            get_blocklist_fn=state_store.get_blocked_domains,
        )
        api_client = AgentApiClient(
            server_url=config.server_url,
            device_id=config.device_id,
            api_key=config.api_key,
        )
        collector = ActivityCollector(browser_context_fn=browser_context.get_for_process)

        tray_holder: dict[str, AgentTrayApp] = {}

        def _set_tray_state(st: AgentState) -> None:
            t = tray_holder.get("tray")
            if t is not None:
                t.set_state(st)

        def _on_lock_expired() -> None:
            state_store.clear_lock()
            _set_tray_state(AgentState.CONNECTED)

        def _on_emergency_override() -> None:
            state_store.clear_lock()
            _set_tray_state(AgentState.CONNECTED)
            try:
                api_client.send_event(
                    event_type="lock_overridden",
                    detail="Soft-lock overlay overridden via emergency password.",
                )
            except Exception as exc:
                logger.warning("Failed to send lock_overridden event: %s", exc)

        lock_manager = SoftLockManager(
            emergency_password_hash=config.emergency_password_hash,
            on_expired=_on_lock_expired,
            on_emergency_override=_on_emergency_override,
        )

        executor = CommandExecutor(
            state_store=state_store,
            report_result_fn=lambda cid, st, det: api_client.send_command_result(
                cid, status=st, detail=det
            ),
            show_warn_fn=show_warn_dialog,
            show_lock_fn=lambda exp, rsn: (
                lock_manager.show(exp, rsn),
                _set_tray_state(AgentState.LOCKED),
            ),
            hide_lock_fn=lambda: (
                lock_manager.hide(),
                _set_tray_state(AgentState.CONNECTED),
            ),
            close_tab_fn=bridge_server.request_tab_close,
        )

        def _on_auth_rejected(err: str) -> None:
            t = tray_holder.get("tray")
            if t is not None:
                t.show_warning(
                    "Device Credentials Rejected (401)",
                    f"Server rejected device credentials ({err}).\n"
                    "Uploads are paused and buffered safely in the offline queue.\n"
                    "Use 'Re-enter Credentials' in the tray menu to update them.",
                )

        workers = AgentWorkers(
            api_client=api_client,
            collector=collector,
            offline_queue=offline_queue,
            on_state_change=lambda st: (
                _set_tray_state(AgentState.LOCKED)
                if state_store.get_active_lock() is not None
                else _set_tray_state(st)
            ),
            on_auth_rejected=_on_auth_rejected,
            on_commands_received=executor.handle_commands,
        )

        def _reenter_credentials() -> None:
            if getattr(sys, "frozen", False):
                cmd = [sys.executable, "--reenter-setup"]
            else:
                cmd = [sys.executable, "-m", "scs_agent", "--reenter-setup"]
            subprocess.run(cmd, check=False)
            new_cfg = load_config(cfg_path)
            if new_cfg is None:
                return
            mask_filter.add_secret(new_cfg.api_key)
            mask_filter.add_secret(new_cfg.bridge_token)
            api_client.update_credentials(
                server_url=new_cfg.server_url,
                device_id=new_cfg.device_id,
                api_key=new_cfg.api_key,
            )
            bridge_server.update_token(new_cfg.bridge_token)
            if "tray" in tray_holder:
                tray_holder["tray"].config = new_cfg
                tray_holder["tray"].warning_message = ""
            workers.resume_after_credential_update()

        consume_intentional_exit(app_dir)
        restart_notice = consume_restart_notice(app_dir)
        if restart_notice:
            logger.warning("Watchdog restart notice: %s", restart_notice)

        tray = AgentTrayApp(
            config=config,
            logs_dir=logs_dir,
            last_sample_fn=collector.get_last_sample,
            on_reenter_credentials_fn=_reenter_credentials,
            on_exit_fn=lambda: (
                mark_intentional_exit(app_dir),
                workers.stop(),
                collector.stop(),
            ),
        )
        if restart_notice:
            tray.warning_message = restart_notice
        tray_holder["tray"] = tray

        tamper_monitor = TamperMonitor(
            emit_event_fn=lambda etype, detail: api_client.send_event(
                event_type=etype, detail=detail
            ),
            root_dir=Path(__file__).resolve().parent,
            manifest_path=app_dir / "integrity_manifest.json",
            config_path=cfg_path,
            bridge_last_seen_fn=browser_context.last_contact_monotonic,
            heartbeat_last_ok_fn=lambda: workers.last_heartbeat_ok_mono,
        )

        bridge_server.start()
        collector.start()
        workers.start()
        tamper_monitor.start()
        active_lock = state_store.get_active_lock()
        if active_lock is not None:
            lock_manager.show(active_lock["expires_at"], active_lock["reason"])
            tray.set_state(AgentState.LOCKED)
        try:
            tray.run()
        finally:
            tamper_monitor.stop()
            lock_manager.hide()
            workers.stop()
            collector.stop()
            bridge_server.stop()
        return 0
    finally:
        guard.release()


if __name__ == "__main__":
    sys.exit(main())
