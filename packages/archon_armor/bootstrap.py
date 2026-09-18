"""Shared security-stack construction for every entrypoint.

One definition, two callers: :func:`archon_armor.server.build_app` (the
container) and ``archon_cli.main._cmd_serve`` (the developer surface). Both must
produce the same posture — HMAC identity with replay protection, an audit
trail, rate limiting, governance stores, request limits, scrubbed telemetry and
the upstream SSRF policy.

Why this module exists: ``archon serve`` previously wired only
``HmacVerifier(registry)`` — and nothing at all unless ``--require-signed`` was
passed — so the same agent was protected through the container path and an open,
unrecorded relay through the CLI (no authentication, no replay protection, no
evidence trail, no rate limit, permissive upstream policy). Duplicated wiring is
how a security stack silently diverges; there is now exactly one definition.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Mapping

from archon_core.audit import PostgresAuditTrail, SqliteAuditTrail
from archon_core.observability.base import NullTracer, Tracer
from archon_core.observability.jsonl import JsonlTracer
from archon_core.observability.otel import build_tracer_from_env
from archon_core.observability.scrubbing import AttributeScrubber, ScrubbingTracer
from archon_core.security.authn import HmacVerifier, IdentityVerifier, NonceStore
from archon_core.security.ratelimit import TokenBucketRateLimiter

DEFAULT_MAX_BODY_BYTES = 1_048_576
DEFAULT_AUDIT_PATH = "/tmp/archon-audit.db"
DEFAULT_SPANS_PATH = "/tmp/archon-spans.jsonl"


def truthy(value: str | None) -> bool:
    """Env-var truthiness shared by every entrypoint (1/true/yes/on)."""
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def _validated_max_body_bytes(raw: str) -> int:
    text = raw.strip()
    try:
        value = int(text)
    except ValueError as exc:
        raise ValueError(
            f"ARCHON_MAX_BODY_BYTES must be a positive integer, got {text!r}"
        ) from exc
    if value <= 0:
        raise ValueError(
            f"ARCHON_MAX_BODY_BYTES must be a positive integer, got {text!r}"
        )
    return value


def _validated_rate_limit(
    env: Mapping[str, str],
    capacity: float | None,
    refill: float | None,
) -> tuple[float, float]:
    """Resolve the per-agent budget: explicit argument > env > default.

    Tunable because a fixed 60/10 cannot fit every fleet; validated because a
    typo must fail at startup rather than silently disable limiting.
    """
    raw_capacity = (
        capacity if capacity is not None else env.get("ARCHON_RATE_LIMIT_CAPACITY", "60")
    )
    raw_refill = (
        refill if refill is not None else env.get("ARCHON_RATE_LIMIT_REFILL", "10")
    )
    try:
        capacity_value = float(raw_capacity)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"ARCHON_RATE_LIMIT_CAPACITY must be a number, got {raw_capacity!r}"
        ) from exc
    try:
        refill_value = float(raw_refill)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"ARCHON_RATE_LIMIT_REFILL must be a number, got {raw_refill!r}"
        ) from exc
    if capacity_value <= 0:
        raise ValueError(
            f"ARCHON_RATE_LIMIT_CAPACITY must be positive, got {raw_capacity!r}"
        )
    if refill_value < 0:
        raise ValueError(
            f"ARCHON_RATE_LIMIT_REFILL must be non-negative, got {raw_refill!r}"
        )
    return capacity_value, refill_value


@dataclass(frozen=True)
class SecurityStack:
    """The security-critical wiring shared by the container and the CLI."""

    identity: IdentityVerifier | None
    audit: Any  # SqliteAuditTrail | PostgresAuditTrail (same chained contract)
    rate_limiter: TokenBucketRateLimiter
    tracer: Tracer
    nonce_store: NonceStore | None = None
    kill_switch: Any | None = None
    tenant_store: Any | None = None
    metrics_token: str | None = None
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    upstream_api_key: str = ""
    upstream_model: str = ""
    upstream_base_url: str = ""
    upstream_allow_private: bool = False
    upstream_allowed_hosts: tuple[str, ...] = ()
    require_signed: bool = True

    def create_app_kwargs(self) -> dict[str, Any]:
        """Kwargs for ``archon_armor.app.create_app`` (security subset)."""
        return {
            "identity": self.identity,
            "audit": self.audit,
            "rate_limiter": self.rate_limiter,
            "tracer": self.tracer,
            "kill_switch": self.kill_switch,
            "tenant_store": self.tenant_store,
            "metrics_token": self.metrics_token,
            "max_body_bytes": self.max_body_bytes,
        }


def build_security_stack(
    registry,
    *,
    env: Mapping[str, str] | None = None,
    require_signed: bool | None = None,
    allow_unsigned: bool = False,
    audit_path: str | None = None,
    nonce_db: str | None = None,
    rate_limit_db: str | None = None,
    spans_path: str | None = None,
    killswitch_db: str | None = None,
    tenant_db: str | None = None,
    metrics_token: str | None = None,
    max_body_bytes: int | None = None,
    rate_limit_capacity: float | None = None,
    rate_limit_refill: float | None = None,
) -> SecurityStack:
    """Build the shared security stack. Explicit arguments win over ``env``.

    ``require_signed``/``allow_unsigned`` are fail-closed: serving without
    authentication raises RuntimeError unless ARCHON_ALLOW_INSECURE_TRANSPORT=1
    explicitly acknowledges the downgrade.

    Note: OTel exporter selection (``build_tracer_from_env``) reads the process
    environment directly, so ``env`` overrides apply to every other setting.
    """
    E: Mapping[str, str] = os.environ if env is None else env

    def pick(explicit: Any, key: str, default: str = "") -> str:
        if explicit is not None:
            return str(explicit)
        return E.get(key, default)

    if allow_unsigned:
        signed = False
    elif require_signed is not None:
        signed = require_signed
    else:
        signed = truthy(E.get("ARCHON_REQUIRE_SIGNED", "1"))
    if not signed and not truthy(E.get("ARCHON_ALLOW_INSECURE_TRANSPORT", "")):
        raise RuntimeError(
            "refusing to serve with ARCHON_REQUIRE_SIGNED=0 (or --allow-unsigned): "
            "pass ARCHON_ALLOW_INSECURE_TRANSPORT=1 to explicitly acknowledge the "
            "unauthenticated downgrade"
        )

    nonce_store = NonceStore(db_path=pick(nonce_db, "ARCHON_NONCE_DB") or None)

    # Explicit selection only: ARCHON_AUDIT_DATABASE_URL moves the evidence
    # trail to one shared Postgres store for N replicas. ARCHON_DATABASE_URL
    # (the registry DSN) deliberately does NOT imply this — pointing the
    # registry at Postgres must not move audit rows as a surprise side
    # effect. Missing psycopg fails fast instead of silently keeping SQLite.
    audit_dsn = E.get("ARCHON_AUDIT_DATABASE_URL", "")
    if audit_dsn:
        audit: SqliteAuditTrail | PostgresAuditTrail = PostgresAuditTrail(audit_dsn)
    else:
        audit = SqliteAuditTrail(pick(audit_path, "ARCHON_AUDIT_PATH", DEFAULT_AUDIT_PATH))
    capacity, refill = _validated_rate_limit(E, rate_limit_capacity, rate_limit_refill)

    # Shared-state tier: Redis when configured (N replicas, ONE nonce namespace
    # and ONE budget, no shared filesystem), else SQLite on a shared path, else
    # per-process (single replica / dev only). Fails fast if the redis package
    # is missing — a silent fallback would re-weaken multi-replica guarantees.
    redis_url = E.get("ARCHON_REDIS_URL", "")
    if redis_url:
        from archon_core.security.redis_store import (
            RedisNonceStore,
            RedisRateLimiter,
        )

        nonce_store = RedisNonceStore(redis_url)
        rate_limiter = RedisRateLimiter(redis_url, capacity=int(capacity))
    else:
        rate_limiter = TokenBucketRateLimiter(
            capacity=capacity,
            refill_per_second=refill,
            db_path=pick(rate_limit_db, "ARCHON_RATE_LIMIT_DB") or None,
        )

    # Identity binds AFTER store selection: with ARCHON_REDIS_URL the HMAC
    # verifier shares the Redis nonce namespace, so a replay is rejected by
    # the replica that never saw it (see Phase 4c, 6d).
    identity = HmacVerifier(registry, nonce_store=nonce_store) if signed else None

    base_tracer = build_tracer_from_env()
    if isinstance(base_tracer, NullTracer):
        base_tracer = JsonlTracer(pick(spans_path, "ARCHON_SPANS_JSONL", DEFAULT_SPANS_PATH))
    tracer: Tracer = ScrubbingTracer(base_tracer, AttributeScrubber())

    kill_switch = None
    killswitch_path = pick(killswitch_db, "ARCHON_KILLSWITCH_DB")
    if killswitch_path:
        from archon_core.security.killswitch import KillSwitch

        kill_switch = KillSwitch(store_path=killswitch_path)

    tenant_store = None
    tenant_path = pick(tenant_db, "ARCHON_TENANT_DB")
    if tenant_path:
        from archon_core.security.tenancy import TenantStore

        tenant_store = TenantStore(tenant_path)

    body_limit = (
        max_body_bytes
        if max_body_bytes is not None
        else _validated_max_body_bytes(E.get("ARCHON_MAX_BODY_BYTES", "1048576"))
    )

    return SecurityStack(
        identity=identity,
        audit=audit,
        rate_limiter=rate_limiter,
        tracer=tracer,
        nonce_store=nonce_store,
        kill_switch=kill_switch,
        tenant_store=tenant_store,
        metrics_token=pick(metrics_token, "ARCHON_METRICS_TOKEN") or None,
        max_body_bytes=body_limit,
        upstream_api_key=pick(None, "ARCHON_UPSTREAM_API_KEY"),
        upstream_model=pick(None, "ARCHON_UPSTREAM_MODEL"),
        upstream_base_url=pick(None, "ARCHON_UPSTREAM_BASE_URL"),
        upstream_allow_private=truthy(E.get("ARCHON_ALLOW_PRIVATE_UPSTREAMS", "")),
        upstream_allowed_hosts=tuple(
            host.strip()
            for host in E.get("ARCHON_ALLOWED_UPSTREAM_HOSTS", "").split(",")
            if host.strip()
        ),
        require_signed=signed,
    )


def build_upstream(stack: SecurityStack, *, timeout_seconds: float = 60.0):
    """Keyed upstream transport that honours the stack's SSRF posture."""
    from archon_armor.upstream import KeyedUpstream

    return KeyedUpstream(
        api_key=stack.upstream_api_key,
        model=stack.upstream_model,
        timeout_seconds=timeout_seconds,
        allowed_hosts=stack.upstream_allowed_hosts,
        allow_private=stack.upstream_allow_private,
    )


def apply_default_upstream(registry, base_url: str) -> None:
    """Give agent cards with no upstream URL the configured default.

    Registered data stays authoritative: a card that carries its own URL is
    never overridden.
    """
    if not base_url:
        return
    from archon_core.registry.base import SecurityPolicy

    original_get = registry.get

    def _get_with_default(agent_id: str):
        card = original_get(agent_id)
        if not card.policy.upstream_base_url:
            card.policy = SecurityPolicy(
                **{**card.policy.__dict__, "upstream_base_url": base_url}
            )
        return card

    registry.get = _get_with_default  # type: ignore[method-assign]