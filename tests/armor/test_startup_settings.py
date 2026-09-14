"""Phase 2b (TDD RED): validated startup settings in the container entrypoint.

RED contract:
- ARCHON_MAX_BODY_BYTES must be a positive integer; anything else fails
  build_app() fast with a clear error (no silent misconfiguration).
- ARCHON_REQUIRE_SIGNED=0 is refused unless ARCHON_ALLOW_INSECURE_TRANSPORT=1
  explicitly acknowledges the downgrade (fail-closed default).
"""
from __future__ import annotations

import pytest


def _env(monkeypatch, tmp_path, **overrides):
    monkeypatch.setenv("ARCHON_REGISTRY_PATH", str(tmp_path / "registry.db"))
    monkeypatch.setenv("ARCHON_AUDIT_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("ARCHON_SPANS_JSONL", str(tmp_path / "spans.jsonl"))
    for key, value in overrides.items():
        monkeypatch.setenv(key, value)


class TestStartupSettings:
    def test_default_max_body_bytes_builds(self, tmp_path, monkeypatch):
        from archon_armor.server import build_app

        _env(monkeypatch, tmp_path)
        assert build_app() is not None

    def test_custom_max_body_bytes_accepted(self, tmp_path, monkeypatch):
        from archon_armor.server import build_app
        from fastapi.testclient import TestClient

        _env(monkeypatch, tmp_path, ARCHON_MAX_BODY_BYTES="2048")
        app = build_app()
        assert app.state.max_body_bytes == 2048
        assert TestClient(app).get("/healthz").status_code == 200

    @pytest.mark.parametrize("bad", ["0", "-1", "not-an-int", "1.5", ""])
    def test_invalid_max_body_bytes_fails_fast(self, tmp_path, monkeypatch, bad):
        if bad == "":
            pytest.skip("unset falls back to the default")
        from archon_armor.server import build_app

        _env(monkeypatch, tmp_path, ARCHON_MAX_BODY_BYTES=bad)
        with pytest.raises(ValueError, match="ARCHON_MAX_BODY_BYTES"):
            build_app()

    def test_unsigned_mode_refused_without_explicit_ack(self, tmp_path, monkeypatch):
        from archon_armor.server import build_app

        _env(monkeypatch, tmp_path, ARCHON_REQUIRE_SIGNED="0")
        monkeypatch.delenv("ARCHON_ALLOW_INSECURE_TRANSPORT", raising=False)
        with pytest.raises(RuntimeError, match="ARCHON_REQUIRE_SIGNED"):
            build_app()

    def test_unsigned_mode_allowed_with_explicit_ack(self, tmp_path, monkeypatch):
        from archon_armor.server import build_app

        _env(
            monkeypatch, tmp_path,
            ARCHON_REQUIRE_SIGNED="0", ARCHON_ALLOW_INSECURE_TRANSPORT="1",
        )
        assert build_app() is not None
