"""Phase 6a (TDD RED): the fleet dashboard must not be an unauthenticated
registry dump.

RED contracts:

1. With ``auth_token`` set, every UI route (/ui, /ui/api/summary,
   /ui/api/battles) requires ``Authorization: Bearer <token>`` — 401 without
   it, 401 on a wrong token, 401 on a non-Bearer scheme.
2. Without ``auth_token`` the app stays open (existing tests/dev behaviour).
3. Standalone/CLI wiring is fail-closed: ARCHON_UI_TOKEN enables the gate;
   without it the app refuses to start unless ARCHON_ALLOW_INSECURE_TRANSPORT=1
   explicitly acknowledges the unauthenticated downgrade.

The summary endpoint exposes agent ids, upstream URLs and policy posture —
reconnaissance data an attacker wants before picking targets (audit: "the UI
separately exposes fleet and policy information without authentication").
"""
from __future__ import annotations

import pytest
from archon_core.registry.base import AgentCard, SecurityPolicy
from archon_core.registry.memory import InMemoryRegistry
from archon_core.registry.sqlite import SqliteRegistry


@pytest.fixture()
def registry():
    reg = InMemoryRegistry()
    reg.register(
        AgentCard("demo-agent", "Demo", "1.0.0",
                  policy=SecurityPolicy(upstream_base_url="https://u.test/v1"))
    )
    return reg


class TestTokenGate:
    def _client(self, registry, token):
        from archon_armor.ui import create_ui_app
        from fastapi.testclient import TestClient

        return TestClient(create_ui_app(registry, auth_token=token))

    @pytest.mark.parametrize("path", ["/ui", "/ui/api/summary", "/ui/api/battles"])
    def test_routes_reject_missing_token(self, registry, path):
        client = self._client(registry, "tok-123")
        resp = client.get(path)
        assert resp.status_code == 401, f"{path} open without a token: {resp.status_code}"

    @pytest.mark.parametrize("path", ["/ui", "/ui/api/summary", "/ui/api/battles"])
    def test_routes_accept_correct_bearer(self, registry, path):
        client = self._client(registry, "tok-123")
        resp = client.get(path, headers={"Authorization": "Bearer tok-123"})
        assert resp.status_code == 200, f"{path} refused with the right token"

    @pytest.mark.parametrize("path", ["/ui", "/ui/api/summary"])
    def test_routes_reject_wrong_token(self, registry, path):
        client = self._client(registry, "tok-123")
        resp = client.get(path, headers={"Authorization": "Bearer wrong"})
        assert resp.status_code == 401

    def test_non_bearer_scheme_rejected(self, registry):
        client = self._client(registry, "tok-123")
        resp = client.get("/ui/api/summary", headers={"Authorization": "Basic tok-123"})
        assert resp.status_code == 401

    def test_summary_still_serves_data_with_token(self, registry):
        client = self._client(registry, "tok-123")
        data = client.get(
            "/ui/api/summary", headers={"Authorization": "Bearer tok-123"}
        ).json()
        assert data["total_agents"] == 1

    def test_open_mode_unchanged_without_token(self, registry):
        """Backwards compatibility: explicit None keeps the dashboard open."""
        from archon_armor.ui import create_ui_app
        from fastapi.testclient import TestClient

        client = TestClient(create_ui_app(registry, auth_token=None))
        assert client.get("/ui/api/summary").status_code == 200
        assert client.get("/ui").status_code == 200


class TestStandaloneWiring:
    def test_archon_ui_token_gates_standalone_app(self, monkeypatch, tmp_path):
        from archon_core.registry.sqlite import SqliteRegistry

        monkeypatch.setenv("ARCHON_REGISTRY_PATH", str(tmp_path / "registry.db"))
        monkeypatch.setenv("ARCHON_UI_TOKEN", "env-tok")
        SqliteRegistry(str(tmp_path / "registry.db")).register(
            AgentCard("a1", "A", "1", policy=SecurityPolicy())
        )
        from archon_armor.ui import create_standalone_app
        from fastapi.testclient import TestClient

        client = TestClient(create_standalone_app())
        assert client.get("/ui/api/summary").status_code == 401
        assert (
            client.get(
                "/ui/api/summary", headers={"Authorization": "Bearer env-tok"}
            ).status_code
            == 200
        )

    def test_standalone_refuses_to_start_without_token(self, monkeypatch, tmp_path):
        from archon_core.registry.sqlite import SqliteRegistry

        monkeypatch.setenv("ARCHON_REGISTRY_PATH", str(tmp_path / "registry.db"))
        monkeypatch.delenv("ARCHON_UI_TOKEN", raising=False)
        monkeypatch.delenv("ARCHON_ALLOW_INSECURE_TRANSPORT", raising=False)
        SqliteRegistry(str(tmp_path / "registry.db"))
        from archon_armor.ui import create_standalone_app

        with pytest.raises(RuntimeError, match="ARCHON_UI_TOKEN"):
            create_standalone_app()

    def test_standalone_explicit_insecure_opt_in(self, monkeypatch, tmp_path):
        from archon_core.registry.sqlite import SqliteRegistry

        monkeypatch.setenv("ARCHON_REGISTRY_PATH", str(tmp_path / "registry.db"))
        monkeypatch.delenv("ARCHON_UI_TOKEN", raising=False)
        monkeypatch.setenv("ARCHON_ALLOW_INSECURE_TRANSPORT", "1")
        SqliteRegistry(str(tmp_path / "registry.db"))
        from archon_armor.ui import create_standalone_app
        from fastapi.testclient import TestClient

        assert TestClient(create_standalone_app()).get("/ui/api/summary").status_code == 200


class TestCliUiWiring:
    def test_cli_ui_refuses_without_token(self, monkeypatch, tmp_path, capsys):
        from archon_cli import main as cli_main

        registry_path = str(tmp_path / "registry.db")
        SqliteRegistry(registry_path)
        monkeypatch.delenv("ARCHON_UI_TOKEN", raising=False)
        monkeypatch.delenv("ARCHON_ALLOW_INSECURE_TRANSPORT", raising=False)
        with pytest.raises(SystemExit) as exc:
            cli_main.main(["ui", "--registry", registry_path])
        assert exc.value.code == 2
        assert "ARCHON_UI_TOKEN" in capsys.readouterr().err

    def test_cli_ui_gates_with_token(self, monkeypatch, tmp_path):
        from archon_cli import main as cli_main

        registry_path = str(tmp_path / "registry.db")
        SqliteRegistry(registry_path).register(
            AgentCard("a1", "A", "1", policy=SecurityPolicy())
        )
        monkeypatch.setenv("ARCHON_UI_TOKEN", "cli-tok")
        captured: dict = {}
        monkeypatch.setattr(
            cli_main, "_run_uvicorn",
            lambda app, host="0.0.0.0", port=8081, **k: captured.update(app=app),
        )
        rc = cli_main.main(["ui", "--registry", registry_path])
        assert rc == 0
        from fastapi.testclient import TestClient

        client = TestClient(captured["app"])
        assert client.get("/ui/api/summary").status_code == 401
        assert (
            client.get(
                "/ui/api/summary", headers={"Authorization": "Bearer cli-tok"}
            ).status_code
            == 200
        )

