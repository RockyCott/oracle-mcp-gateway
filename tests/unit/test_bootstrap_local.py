from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from scripts import bootstrap_local


def test_personal_bootstrap_creates_and_preserves_local_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    template = bootstrap_local.ROOT / "config/connections.example.yaml"
    (tmp_path / "config").mkdir()
    (tmp_path / "config/connections.example.yaml").write_bytes(template.read_bytes())
    (tmp_path / "infra/keycloak").mkdir(parents=True)
    monkeypatch.setattr(bootstrap_local, "ROOT", tmp_path)
    monkeypatch.setattr(bootstrap_local, "SECRETS", tmp_path / "secrets")
    monkeypatch.setattr("sys.argv", ["bootstrap_local.py"])

    assert bootstrap_local.main() == 0
    dotenv = tmp_path / ".env"
    contents = dotenv.read_text()
    settings = dict(line.split("=", 1) for line in contents.splitlines() if line)
    assert settings["ORACLE_MCP_AUTH_PROVIDER"] == "local"
    assert "ORACLE_MCP_LOCAL_CONNECTION_ID" not in settings
    assert (
        "ORACLE_MCP_LOCAL_USERNAME" not in settings and "ORACLE_MCP_LOCAL_PASSWORD" not in settings
    )
    assert len(settings["ORACLE_MCP_LOCAL_MCP_TOKEN"]) >= 32
    key_file = tmp_path / "secrets/encryption_keys"
    key = key_file.read_text()
    assert Fernet(key.split(":", 1)[1].encode())
    assert dotenv.stat().st_mode & 0o777 == 0o600
    assert bootstrap_local.main() == 0
    assert dotenv.read_text() == contents
    assert key_file.read_text() == key
