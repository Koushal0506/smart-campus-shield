"""Module runner for `python -m scs_agent` (supports `--watchdog` mode for packaged exe)."""

from __future__ import annotations

import sys

from scs_agent.main import main
from scs_agent.utils.watchdog import run_watchdog_loop

if __name__ == "__main__":
    if "--watchdog" in sys.argv:
        sys.exit(run_watchdog_loop())
    sys.exit(main())
