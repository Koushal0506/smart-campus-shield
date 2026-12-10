"""Main entry point for Smart Campus Shield AI Windows Agent (user session only)."""

from __future__ import annotations

import logging
import sys
import tkinter as tk
from tkinter import messagebox

from scs_agent import CONSENT_NOTICE_VERSION, __version__
from scs_agent.collector.collector import ActivityCollector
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
from scs_agent.network.api_client import AgentApiClient
from scs_agent.network.offline_queue import OfflineQueue
from scs_agent.network.workers import AgentWorkers
from scs_agent.ui.consent_window import show_consent_window
from scs_agent.ui.setup_window import show_setup_window
from scs_agent.ui.tray import AgentTrayApp
from scs_agent.utils.logging_setup import configure_agent_logging
from scs_agent.utils.single_instance import SingleInstanceGuard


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
        api_client = AgentApiClient(
            server_url=config.server_url,
            device_id=config.device_id,
            api_key=config.api_key,
        )
        collector = ActivityCollector()

        tray_holder: dict[str, AgentTrayApp] = {}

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
            on_state_change=lambda st: tray_holder["tray"].set_state(st) if "tray" in tray_holder else None,
            on_auth_rejected=_on_auth_rejected,
        )

        def _reenter_credentials() -> None:
            new_cfg = show_setup_window()
            if new_cfg is None:
                return
            new_cfg.consent_accepted = config.consent_accepted
            new_cfg.consent_timestamp = config.consent_timestamp
            new_cfg.consent_version = config.consent_version
            save_config(new_cfg, cfg_path)
            mask_filter.add_secret(new_cfg.api_key)
            mask_filter.add_secret(new_cfg.bridge_token)
            api_client.update_credentials(
                server_url=new_cfg.server_url,
                device_id=new_cfg.device_id,
                api_key=new_cfg.api_key,
            )
            if "tray" in tray_holder:
                tray_holder["tray"].config = new_cfg
                tray_holder["tray"].warning_message = ""
            workers.resume_after_credential_update()

        tray = AgentTrayApp(
            config=config,
            logs_dir=logs_dir,
            last_sample_fn=collector.get_last_sample,
            on_reenter_credentials_fn=_reenter_credentials,
            on_exit_fn=lambda: (workers.stop(), collector.stop()),
        )
        tray_holder["tray"] = tray

        collector.start()
        workers.start()
        try:
            tray.run()
        finally:
            workers.stop()
            collector.stop()
        return 0
    finally:
        guard.release()


if __name__ == "__main__":
    sys.exit(main())
