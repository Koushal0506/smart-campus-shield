"""Development entry point for the Smart Campus Shield AI Central Server."""

from __future__ import annotations

import os
from app import create_app
from app.extensions import socketio

app = create_app()

if __name__ == "__main__":
    # Debug mode is enabled strictly when FLASK_ENV=development.
    is_dev = os.environ.get("FLASK_ENV", "development").strip().lower() == "development"
    socketio.run(
        app,
        host="0.0.0.0",
        port=5000,
        debug=is_dev,
        allow_unsafe_werkzeug=is_dev,
    )
