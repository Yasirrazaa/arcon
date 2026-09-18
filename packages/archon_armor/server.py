"""Standalone server entry: `archon serve`-equivalent for container deployments.

Wires a production-shaped app from environment variables:
    ARCHON_REGISTRY_PATH      SQLite registry file (default /data/registry.db)
    ARCHON_DATABASE_URL       Postgres DSN — when set, uses PostgresRegistry (enterprise)
    ARCHON_AUDIT_PATH         audit trail file    (default /data/audit.db)
    ARCHON_SPANS_JSONL        optional span sink  (default /data/spans.jsonl)
    ARCHON_OTEL_EXPORTER      none|memory|otlp    (default none)
    OTEL_EXPORTER_OTLP_ENDPOINT  collector URL for otlp mode (e.g. Cloud Trace)
    ARCHON_UPSTREAM_BASE_URL  default upstream for agents registered without one
    ARCHON_UPSTREAM_API_KEY   bearer key forwarded to the upstream LLM
    ARCHON_UPSTREAM_MODEL     default model when the client omits it
    ARCHON_REQUIRE_SIGNED     "1" enforces HMAC-signed requests (default on)
    ARCHON_METRICS_TOKEN      when set, /metrics requires Authorization: Bearer
    ARCHON_TENANT_DB          when set, wires TenantStore (fail-closed isolation)
    ARCHON_KILLSWITCH_DB      when set, wires KillSwitch (revoked agents -> 503)
    ARCHON_SCIM_DB            when set, mounts SCIM /scim/v2 (needs OIDC verifier)
    ARCHON_OIDC_ISSUER_URL / ARCHON_OIDC_CLIENT_ID
                              OIDC verifier for SCIM (RS256 JWKS)
    ARCHON_ALLOW_INSECURE_SCIM=1  explicit local-dev opt-in for unauthenticated SCIM

Run: uvicorn archon_armor.server:app --host 0.0.0.0 --port 8080
"""

from __future__ import annotations

import os

from archon_core.registry.sqlite import SqliteRegistry

from archon_armor.bootstrap import (
    apply_default_upstream,
    build_security_stack,
    build_upstream,
)

# Re-exported for backwards compatibility: tests and external callers import
# ``archon_armor.server._KeyedUpstream``. The implementation now lives in
# archon_armor.upstream so the CLI and the container share one transport.
from archon_armor.upstream import KeyedUpstream as _KeyedUpstream  # noqa: F401


def _truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


def build_app():
    registry_path = os.environ.get("ARCHON_REGISTRY_PATH", "/tmp/archon-registry.db")

    database_url = os.environ.get("ARCHON_DATABASE_URL", "")
    if database_url:
        from archon_core.registry.postgres import PostgresRegistry

        registry = PostgresRegistry(dsn=database_url)
    else:
        registry = SqliteRegistry(registry_path)

    # ONE definition of the security stack, shared with `archon serve`: identity
    # + nonce store, audit trail, rate limiter, governance stores, request limit,
    # scrubbed tracer and the upstream SSRF posture (see archon_armor.bootstrap).
    stack = build_security_stack(registry)
    upstream = build_upstream(stack)
    # Fallback for agent cards that carry no upstream URL of their own.
    apply_default_upstream(registry, stack.upstream_base_url)

    # --- SCIM provisioning (OIDC-gated; refuses allow-all by default) ------
    scim_store = None
    oidc_verifier = None
    scim_db = os.environ.get("ARCHON_SCIM_DB", "")
    if scim_db:
        from archon_core.security.scim import ScimUserStore

        scim_store = ScimUserStore(scim_db)
        issuer = os.environ.get("ARCHON_OIDC_ISSUER_URL", "")
        client_id = os.environ.get("ARCHON_OIDC_CLIENT_ID", "")
        if issuer and client_id:
            from archon_core.security.sso import OidcConfig, OidcVerifier

            oidc_verifier = OidcVerifier(OidcConfig(issuer_url=issuer, client_id=client_id))
    allow_insecure_scim = _truthy(os.environ.get("ARCHON_ALLOW_INSECURE_SCIM", ""))

    from archon_armor.app import create_app

    application = create_app(
        registry=registry,
        upstream=upstream,
        scim_store=scim_store,
        oidc_verifier=oidc_verifier,
        allow_insecure_scim=allow_insecure_scim,
        **stack.create_app_kwargs(),
    )
    # Phase 9a (C-4): one vault per process. FastAPI app.state is the shared
    # extension point routes can use for vault-backed operations.
    application.state.secret_vault = getattr(registry, "_vault", None)
    return application

# Module-level app for `uvicorn archon_armor.server:app`
app = None


def initialize_app() -> None:
    """Build the app eagerly and fail fast.

    A container whose dependencies are misconfigured must crash on startup —
    Cloud Run (and any orchestrator with a startup probe) rejects the revision
    — instead of silently serving 500s as an ``app = None`` zombie.
    """
    global app
    if os.environ.get("ARCHON_SERVER_AUTOSTART", "1") == "1":
        app = build_app()


initialize_app()
