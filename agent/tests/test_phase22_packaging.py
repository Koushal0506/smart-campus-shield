"""Phase 22 tests: packaging assets, spec, scripts, and deployment documentation."""

from __future__ import annotations

from pathlib import Path


def test_packaging_assets_scripts_and_docs_exist():
    """Verify all Phase 22 packaging assets, PowerShell scripts, and 5 docs exist."""
    agent_dir = Path(__file__).resolve().parent.parent
    repo_root = agent_dir.parent

    assert (agent_dir / "assets" / "app_icon.ico").is_file()
    assert (agent_dir / "assets" / "consent_notice.txt").is_file()
    assert (agent_dir / "assets" / "version_info.txt").is_file()

    spec_text = (agent_dir / "scripts" / "scs_agent.spec").read_text(encoding="utf-8")
    assert "COLLECT(" in spec_text  # One-folder build
    assert "console=False" in spec_text

    assert (agent_dir / "scripts" / "build.ps1").is_file()
    assert (agent_dir / "scripts" / "install.ps1").is_file()
    assert (agent_dir / "scripts" / "uninstall.ps1").is_file()

    required_docs = (
        "INSTALL_GUIDE.md",
        "UNINSTALL_GUIDE.md",
        "CHROME_DEPLOYMENT.md",
        "LAB_ROLLOUT.md",
        "AGENT_TROUBLESHOOTING.md",
    )
    for name in required_docs:
        doc_path = repo_root / "docs" / name
        assert doc_path.is_file(), f"Missing doc: {doc_path}"
        assert len(doc_path.read_text(encoding="utf-8").strip()) > 100

    troubleshooting = (repo_root / "docs" / "AGENT_TROUBLESHOOTING.md").read_text(encoding="utf-8")
    assert "SmartScreen" in troubleshooting and "unsigned" in troubleshooting.lower()
