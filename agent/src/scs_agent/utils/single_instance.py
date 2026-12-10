"""Single-instance protection using a Windows named mutex via pywin32."""

from __future__ import annotations

import logging
import win32api
import win32event
import winerror

_LOGGER = logging.getLogger("scs_agent.single_instance")
DEFAULT_MUTEX_NAME = "Local\\SmartCampusShieldAgentMutex"


class SingleInstanceGuard:
    """Acquire and hold a Windows named mutex for the lifetime of the agent process."""

    def __init__(self, mutex_name: str = DEFAULT_MUTEX_NAME) -> None:
        self.mutex_name = mutex_name
        self._handle = None
        self.acquired = False

    def acquire(self) -> bool:
        """Return True if this process owns the mutex; False if another instance holds it."""
        if self._handle is not None:
            return self.acquired
        handle = win32event.CreateMutex(None, False, self.mutex_name)
        last_err = win32api.GetLastError()
        if last_err == winerror.ERROR_ALREADY_EXISTS:
            win32api.CloseHandle(handle)
            self._handle = None
            self.acquired = False
            _LOGGER.warning("Another Smart Campus Shield Agent instance is already running.")
            return False
        self._handle = handle
        self.acquired = True
        return True

    def release(self) -> None:
        """Release and close the Windows mutex handle."""
        if self._handle is not None:
            try:
                win32api.CloseHandle(self._handle)
            except Exception as exc:
                _LOGGER.debug("Mutex close warning: %s", exc)
            finally:
                self._handle = None
                self.acquired = False

    def __enter__(self) -> "SingleInstanceGuard":
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.release()
