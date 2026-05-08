import json
import os
from pathlib import Path

import pytest

from strix.config.config import apply_strix_local_credentials


def test_apply_strix_local_credentials_sets_tracked_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = tmp_path / "strix.local.json"
    cfg.write_text(
        json.dumps(
            {
                "env": {
                    "STRIX_LLM": "openai/test-model",
                    "LLM_API_KEY": "secret-key",
                    "UNKNOWN_STRIX_KEY_XYZ": "should-be-ignored",
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("STRIX_LOCAL_CONFIG", raising=False)
    monkeypatch.setenv("STRIX_LLM", "pre-set")
    monkeypatch.setenv("LLM_API_KEY", "pre-key")

    apply_strix_local_credentials()

    assert os.environ["STRIX_LLM"] == "openai/test-model"
    assert os.environ["LLM_API_KEY"] == "secret-key"
    assert os.getenv("UNKNOWN_STRIX_KEY_XYZ") is None


def test_apply_strix_local_credentials_respects_strix_local_config_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = tmp_path / "other-name.json"
    cfg.write_text(
        json.dumps({"env": {"STRIX_LLM": "anthropic/claude-test"}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("STRIX_LOCAL_CONFIG", str(cfg))
    monkeypatch.delenv("STRIX_LLM", raising=False)

    apply_strix_local_credentials()

    assert os.environ["STRIX_LLM"] == "anthropic/claude-test"


def test_apply_strix_local_credentials_empty_string_unsets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = tmp_path / "strix.local.json"
    cfg.write_text(
        json.dumps({"env": {"LLM_API_BASE": ""}}),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("STRIX_LOCAL_CONFIG", raising=False)
    monkeypatch.setenv("LLM_API_BASE", "https://example.invalid")

    apply_strix_local_credentials()

    assert os.getenv("LLM_API_BASE") is None


def test_apply_strix_local_credentials_missing_file_noop(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("STRIX_LOCAL_CONFIG", raising=False)
    monkeypatch.setenv("STRIX_LLM", "unchanged")

    apply_strix_local_credentials()

    assert os.environ["STRIX_LLM"] == "unchanged"


def test_apply_strix_local_credentials_invalid_json_exits(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = tmp_path / "strix.local.json"
    cfg.write_text("{ not json", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("STRIX_LOCAL_CONFIG", raising=False)

    with pytest.raises(SystemExit):
        apply_strix_local_credentials()


def test_apply_strix_local_credentials_missing_env_key_exits(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cfg = tmp_path / "strix.local.json"
    cfg.write_text(json.dumps({"foo": {}}), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("STRIX_LOCAL_CONFIG", raising=False)

    with pytest.raises(SystemExit):
        apply_strix_local_credentials()


def test_apply_strix_local_credentials_unknown_keys_only_warn(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import logging

    cfg = tmp_path / "strix.local.json"
    cfg.write_text(
        json.dumps({"env": {"NOT_A_STRIX_TRACKED_VAR": "x"}}),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("STRIX_LOCAL_CONFIG", raising=False)

    with caplog.at_level(logging.WARNING):
        apply_strix_local_credentials()

    assert "Ignoring unknown env key" in caplog.text
    assert os.getenv("NOT_A_STRIX_TRACKED_VAR") is None
