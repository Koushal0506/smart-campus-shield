"""Phase 16 tests: DPAPI config round-trip, corruption, scrypt, consent, mutex, masking, tray."""

from __future__ import annotations

import logging
import uuid
import pytest

from scs_agent.config.store import (
    AgentConfig,
    ConfigError,
    CorruptedConfigError,
    backup_corrupted_config,
    generate_bridge_token,
    hash_emergency_password,
    load_config,
    record_consent,
    save_config,
    validate_setup_inputs,
    verify_emergency_password,
)
from scs_agent.ui.tray import AgentState, build_tray_icon_image
from scs_agent.utils.logging_setup import configure_agent_logging
from scs_agent.utils.single_instance import SingleInstanceGuard


def test_dpapi_config_round_trip_and_corruption_handling(tmp_path):
    """DPAPI-protected config saves atomically, decrypts accurately, and handles corruption."""
    cfg_path = tmp_path / "config.dpapi"
    url, dev_id, api_key, pw_hash, port = validate_setup_inputs(
        server_url="http://127.0.0.1:5000/",
        device_id="SCS-TEST1234",
        api_key="test_api_key_at_least_16_chars",
        emergency_password="Strong!AgentPass2026",
        bridge_port=47821,
    )
    token = generate_bridge_token()
    cfg = AgentConfig(
        server_url=url,
        device_id=dev_id,
        api_key=api_key,
        emergency_password_hash=pw_hash,
        bridge_port=port,
        bridge_token=token,
    )
    save_config(cfg, cfg_path)

    # Raw file on disk must not contain plaintext API key or bridge token.
    raw_bytes = cfg_path.read_bytes()
    assert api_key.encode("utf-8") not in raw_bytes
    assert token.encode("utf-8") not in raw_bytes

    loaded = load_config(cfg_path)
    assert loaded is not None
    assert loaded.server_url == "http://127.0.0.1:5000"
    assert loaded.device_id == "SCS-TEST1234"
    assert loaded.api_key == api_key
    assert loaded.bridge_token == token
    assert loaded.bridge_port == 47821

    # Corrupt the file and verify CorruptedConfigError + backup.
    cfg_path.write_bytes(b"SCSDPAPI1\ncorrupted-garbage-bytes")
    with pytest.raises(CorruptedConfigError):
        load_config(cfg_path)
    backup = backup_corrupted_config(cfg_path)
    assert backup is not None and backup.exists()
    assert load_config(cfg_path) is None


def test_scrypt_password_hashing_and_validation():
    """scrypt uses random salts, enforces policy, and verifies in constant time."""
    with pytest.raises(ConfigError):
        hash_emergency_password("weak")

    h1 = hash_emergency_password("Campus!Emergency2026")
    h2 = hash_emergency_password("Campus!Emergency2026")
    assert h1.startswith("scrypt$16384$8$1$")
    assert h1 != h2  # Random salt per hash
    assert verify_emergency_password("Campus!Emergency2026", h1) is True
    assert verify_emergency_password("Wrong!Password2026", h1) is False


def test_consent_persistence(tmp_path):
    """Consent acceptance timestamp and version persist across DPAPI save/load."""
    cfg_path = tmp_path / "config.dpapi"
    cfg = AgentConfig(
        server_url="http://127.0.0.1:5000",
        device_id="SCS-CONSENT1",
        api_key="consent_test_api_key_12345",
        emergency_password_hash=hash_emergency_password("Consent!Pass2026"),
        bridge_port=47821,
        bridge_token=generate_bridge_token(),
    )
    assert cfg.consent_accepted is False
    record_consent(cfg, version="1.0")
    save_config(cfg, cfg_path)

    loaded = load_config(cfg_path)
    assert loaded is not None
    assert loaded.consent_accepted is True
    assert loaded.consent_version == "1.0"
    assert loaded.consent_timestamp.endswith("Z")


def test_single_instance_named_mutex():
    """Windows named mutex blocks a second concurrent instance until released."""
    mutex_name = f"Local\\SCSAgentTest_{uuid.uuid4().hex}"
    g1 = SingleInstanceGuard(mutex_name)
    g2 = SingleInstanceGuard(mutex_name)

    assert g1.acquire() is True
    assert g2.acquire() is False
    g1.release()
    assert g2.acquire() is True
    g2.release()


def test_secret_masking_in_rotating_logs(tmp_path):
    """API keys, bridge tokens, and password= values are redacted from log files."""
    logs_dir = tmp_path / "logs"
    secret_key = "super_secret_device_api_key_999"
    secret_tok = "super_secret_bridge_token_888"
    logger, _ = configure_agent_logging(
        logs_dir,
        level=logging.INFO,
        secrets_to_mask=(secret_key, secret_tok),
    )
    logger.info("Connecting with api_key=%s and token=%s password=MyPlainPassword", secret_key, secret_tok)
    for h in logger.handlers:
        h.flush()

    log_text = (logs_dir / "agent.log").read_text(encoding="utf-8")
    assert secret_key not in log_text
    assert secret_tok not in log_text
    assert "MyPlainPassword" not in log_text
    assert "***REDACTED***" in log_text


def test_tray_icon_states_render():
    """All five tray states render valid RGBA Pillow images."""
    for state in AgentState:
        img = build_tray_icon_image(state)
        assert img.size == (64, 64)
        assert img.mode == "RGBA"
