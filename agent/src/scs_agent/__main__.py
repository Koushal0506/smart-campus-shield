"""Module runner for `python -m scs_agent`."""

from __future__ import annotations

import sys

from scs_agent.main import main

if __name__ == "__main__":
    sys.exit(main())
