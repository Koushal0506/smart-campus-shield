"""Windows DPAPI wrapper using pywin32 (user scope only)."""

from __future__ import annotations

import win32crypt

_DPAPI_DESCRIPTION = "SmartCampusShieldAgentConfig"


def protect_bytes(plaintext: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI tied to the current logged-in user (flags=0)."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes")
    # flags=0 enforces current-user DPAPI scope rather than machine-wide scope.
    return win32crypt.CryptProtectData(bytes(plaintext), _DPAPI_DESCRIPTION, None, None, None, 0)


def unprotect_bytes(ciphertext: bytes) -> bytes:
    """Decrypt DPAPI-protected bytes for the current logged-in Windows user."""
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("ciphertext must be bytes")
    _, decrypted = win32crypt.CryptUnprotectData(bytes(ciphertext), None, None, None, 0)
    return decrypted
