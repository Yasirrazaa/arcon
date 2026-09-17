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

from archon_core.audit import SqliteAuditTrail
from archon_core.observability.base import NullTracer
from archon_core.observability.jsonl import JsonlTracer
from archon_core.observability.otel import build_tracer_from_env
from archon_core.observability.scrubbing import AttributeScrubber, ScrubbingTracer
from archon_core.registry.sqlite import SqliteRegistry
from archon_core.security.authn import HmacVerifier, NonceStore
from archon_core.security.ratelimit import TokenBucketRateLimiter

from archon_armor.upstream import HTTPOpenAIUpstream


def _truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


class _KeyedUpstream(HTTPOpenAIUpstream):
    """HTTPOpenAIUpstream with a default bearer key + default model.

    Per-agent overrides still win: app.py reads
    ``card.policy.extra["upstream_api_key"]`` first and only falls back to the
    server default wired here. The model default fills payloads that omit it.
    """

    def __init__(
        self, api_key: str = "", model: str = "",
        timeout_seconds: float = 60.0,
        allowed_hosts: tuple[str, ...] = (),
        allow_private: bool = True,
    ) -> None:
        super().__init__(
            timeout_seconds=timeout_seconds,
            allowed_hosts=allowed_hosts,
            allow_private=allow_private,
        )
        self._api_key = api_key
        self._model = model

    async def complete(
        self, payload: dict, base_url: str, api_key: str | None = None
    ) -> dict:
        if self._model and not payload.get("model"):
            payload = {**payload, "model": self._model}
        return await super().complete(payload, base_url, api_key or self._api_key or None)


def _max_body_bytes() -> int:
    """Validated request-body ceiling (fail fast on misconfiguration)."""
    raw = os.environ.get("ARCHON_MAX_BODY_BYTES", "1048576").strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(
            f"ARCHON_MAX_BODY_BYTES must be a positive integer, got {raw!r}"
        ) from exc
    if value <= 0:
        raise ValueError(
            f"ARCHON_MAX_BODY_BYTES must be a positive integer, got {raw!r}"
        )
    return value


def build_app():
    registry_path = os.environ.get("ARCHON_REGISTRY_PATH", "/tmp/archon-registry.db")
    audit_path = os.environ.get("ARCHON_AUDIT_PATH", "/tmp/archon-audit.db")
    spans_path = os.environ.get("ARCHON_SPANS_JSONL", "/tmp/archon-spans.jsonl")

    database_url = os.environ.get("ARCHON_DATABASE_URL", "")
    if database_url:
        from archon_core.registry.postgres import PostgresRegistry

        registry = PostgresRegistry(dsn=database_url)
    else:
        registry = SqliteRegistry(registry_path)
    # OTel mode (ARCHON_OTEL_EXPORTER=otlp|memory) takes precedence; default
    # remains the streaming JSONL sink so containers work with zero config.
    base_tracer = build_tracer_from_env()
    if isinstance(base_tracer, NullTracer):
        base_tracer = JsonlTracer(spans_path)
    tracer = ScrubbingTracer(base_tracer, AttributeScrubber())
    # Signed requests enforced; nonce store closes the within-window replay
    # gap. ARCHON_NONCE_DB (optional) makes the nonce namespace SHARED across
    # replicas — an in-process store silently re-admits a replayed request on
    # the replica that never saw it. Unsigned mode is refused by default:
    # silently serving without authentication would turn the defense proxy
    # into an open relay.
    require_signed = os.environ.get("ARCHON_REQUIRE_SIGNED", "1")
    if not _truthy(require_signed) and not _truthy(
        os.environ.get("ARCHON_ALLOW_INSECURE_TRANSPORT", "")
    ):
        raise RuntimeError(
            "refusing to serve with ARCHON_REQUIRE_SIGNED=0: pass "
            "ARCHON_ALLOW_INSECURE_TRANSPORT=1 to explicitly acknowledge the downgrade"
        )
    nonce_store = NonceStore(db_path=os.environ.get("ARCHON_NONCE_DB") or None)
    identity = HmacVerifier(registry, nonce_store=nonce_store)
    # ARCHON_RATE_LIMIT_DB (optional) makes the per-agent budget shared across
    # replicas; without it each replica gets the full capacity again.
    rate_limiter = TokenBucketRateLimiter(
        capacity=60,
        refill_per_second=10,
        db_path=os.environ.get("ARCHON_RATE_LIMIT_DB") or None,
    )
    audit = SqliteAuditTrail(audit_path)

    # --- kill switch (revocation enforced on chat + battle creation) -------
    kill_switch = None
    killswitch_db = os.environ.get("ARCHON_KILLSWITCH_DB", "")
    if killswitch_db:
        from archon_core.security.killswitch import KillSwitch

        kill_switch = KillSwitch(store_path=killswitch_db)

    # --- multi-tenancy (fail-closed; see create_app.require_tenant) --------
    tenant_store = None
    tenant_db = os.environ.get("ARCHON_TENANT_DB", "")
    if tenant_db:
        from archon_core.security.tenancy import TenantStore

        tenant_store = TenantStore(tenant_db)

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

    upstream = _KeyedUpstream(
        api_key=os.environ.get("ARCHON_UPSTREAM_API_KEY", ""),
        model=os.environ.get("ARCHON_UPSTREAM_MODEL", ""),
        # SSRF posture: FAIL CLOSED. An agent's upstream base URL is
        # registered data, so a malicious or mistaken card must not be able to
        # aim the proxy at loopback, link-local metadata (169.254.169.254) or
        # an internal admin plane. Self-hosted setups that deliberately talk to
        # a local gateway opt in with ARCHON_ALLOW_PRIVATE_UPSTREAMS=1 (and can
        # narrow the exception with ARCHON_ALLOWED_UPSTREAM_HOSTS instead).
        allow_private=_truthy(os.environ.get("ARCHON_ALLOW_PRIVATE_UPSTREAMS", "")),
        allowed_hosts=tuple(
            h.strip()
            for h in os.environ.get("ARCHON_ALLOWED_UPSTREAM_HOSTS", "").split(",")
            if h.strip()
        ),
    )

    from archon_armor.app import create_app

    app = create_app(
        registry=registry,
        upstream=upstream,
        tracer=tracer,
        identity=identity,
        rate_limiter=rate_limiter,
        audit=audit,
        kill_switch=kill_switch,
        tenant_store=tenant_store,
        scim_store=scim_store,
        oidc_verifier=oidc_verifier,
        allow_insecure_scim=allow_insecure_scim,
        metrics_token=os.environ.get("ARCHON_METRICS_TOKEN", "") or None,
        max_body_bytes=_max_body_bytes(),
    )
    # Server-side fallback when the agent card carries no upstream URL.
    default_upstream = os.environ.get("ARCHON_UPSTREAM_BASE_URL", "")
    if default_upstream:
        from archon_core.registry.base import SecurityPolicy as _Policy

        _orig_get = registry.get

        def _get_with_default(agent_id: str):
            card = _orig_get(agent_id)
            if not card.policy.upstream_base_url:
                card.policy = _Policy(
                    **{**card.policy.__dict__, "upstream_base_url": default_upstream}
                )
            return card

        registry.get = _get_with_default  # type: ignore[method-assign]
    return app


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
