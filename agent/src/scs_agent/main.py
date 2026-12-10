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

        collector = ActivityCollector()
        collector.start()
        tray = AgentTrayApp(
            config=config,
            logs_dir=logs_dir,
            last_sample_fn=collector.get_last_sample,
            on_exit_fn=collector.stop,
        )
        try:
            tray.run()
        finally:
            collector.stop()
        return 0
    finally:
        guard.release()


if __name__ == "__main__":
    sys.exit(main())
