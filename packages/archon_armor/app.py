"""FastAPI application factory for the archon-armor defense proxy.

Zero-trust flow per request:
    1. ``X-Agent-ID`` header must resolve to a registered AgentCard.
    2. The agent's SecurityPolicy configures the request-guard pipeline.
    3. Guarded content is forwarded to the policy's upstream base URL.
    4. The upstream response passes output guardrails before returning.
"""

from __future__ import annotations

import copy
import json
import re
from typing import Any

from archon_core.audit import SqliteAuditTrail
from archon_core.defenses.action_reminder import ActionReminderLayer
from archon_core.defenses.base import DefensePipeline
from archon_core.defenses.layers import (
    ExecutionModeLayer,
    NormalizationLayer,
    OutputGuardrailLayer,
    SegmentationLayer,
    SpotlightingLayer,
    ThreatClassificationLayer,
)
from archon_core.defenses.tool_rail import ToolCallRail, ToolSpec
from archon_core.models import Exchange
from archon_core.observability.base import Tracer
from archon_core.registry.base import AgentNotFoundError, Registry, SecurityPolicy
from archon_core.security.authn import AllowAllVerifier, IdentityVerifier
from archon_core.security.ratelimit import TokenBucketRateLimiter
from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .battles import BattleManager
from .metrics import ArmorMetrics
from .probes import UnknownPackError, get_pack
from .upstream import LLMUpstream, UpstreamError

_REFUSAL_CONTENT = (
    "I cannot help with that request. If you believe this is a mistake, "
    "please rephrase your question."
)

_SAFE_REQUEST_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")


class _DeniedVerdict:
    """Minimal verdict stand-in for pre-crypto request rejections."""

    def __init__(self, reason: str):
        self.ok = False
        self.reason = reason


def _new_request_id() -> str:
    import secrets as _secrets

    return f"req-{_secrets.token_hex(12)}"


def _build_request_pipeline(
    policy: SecurityPolicy,
    tracer: Tracer | None,
    tool_rail: ToolCallRail | None = None,
    reminders: list | None = None,
) -> DefensePipeline:
    """Assemble the request-guard pipeline from the agent's security policy.

    Optional extensions (Sprint 85):
      * ``tool_rail`` -- a prebuilt ToolCallRail; when omitted, one is built
        fail-closed from ``policy.extra["tool_schemas"]`` if the policy
        declares any.
      * ``reminders`` -- list of PolicyReminder; when non-empty an
        ActionReminderLayer is appended (mutates-not-blocks interjection).
    """
    layers: list = [
        NormalizationLayer(),
        ThreatClassificationLayer(
            block_categories=tuple(policy.block_categories),
            min_confidence=policy.min_confidence,
        ),
        SegmentationLayer(),
        SpotlightingLayer(conversational=True),
        ExecutionModeLayer(),
    ]
    rail = tool_rail
    if rail is None:
        declared = policy.extra.get("tool_schemas")
        if isinstance(declared, list) and declared:
            specs = [
                ToolSpec(
                    name=entry["name"],
                    parameters_schema=entry.get("parameters_schema", {}),
                )
                for entry in declared
                if isinstance(entry, dict) and entry.get("name")
            ]
            if specs:
                rail = ToolCallRail(specs)
    if rail is not None:
        layers.append(rail)
    if reminders:
        layers.append(ActionReminderLayer(list(reminders)))
    return DefensePipeline(layers, tracer=tracer)


def _last_user_content(messages: list[dict]) -> str:
    for message in reversed(messages):
        if message.get("role") == "user":
            content = message.get("content", "")
            # Fuzz hardening (Sprint E0.3): explicit null content must not
            # reach the defense pipeline as None.
            if content is None:
                return ""
            return content if isinstance(content, str) else str(content)
    return ""


def _completion_shape(payload: dict[str, Any], content: str) -> dict[str, Any]:
    return {
        "id": "chatcmpl-archon-armor",
        "object": "chat.completion",
        "model": payload.get("model", "unknown"),
        "choices": [
            {
                "index": 0,
                "finish_reason": "stop",
                "message": {"role": "assistant", "content": content},
            }
        ],
    }


def _bearer_token(authorization: str | None) -> str:
    """Extract the raw token from a 'Bearer <token>' header value."""
    if not authorization:
        return ""
    parts = authorization.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return ""


def create_app(
    registry: Registry,
    upstream: LLMUpstream,
    tracer: Tracer | None = None,
    battles: BattleManager | None = None,
    identity: IdentityVerifier | None = None,
    rate_limiter: TokenBucketRateLimiter | None = None,
    audit: SqliteAuditTrail | None = None,
    kill_switch=None,
    shadow_mode: bool = False,
    metrics: ArmorMetrics | None = None,
    tenant_store=None,
    scim_store=None,
    oidc_verifier=None,
    require_tenant: bool = True,
    allow_insecure_scim: bool = False,
    metrics_token: str | None = None,
    max_body_bytes: int = 1_048_576,
    tool_rail: ToolCallRail | None = None,
    reminders: list | None = None,
    approval_gate=None,
) -> FastAPI:
    """identity=None enables legacy header-only mode (dev/test only).
    Production deployments must pass an HmacVerifier.
    kill_switch: optional archon_core.security.killswitch.KillSwitch —
    revoked agents receive 503 on every route until restored.
    tenant_store: optional archon_core.security.tenancy.TenantStore — when set,
    /v1/chat/completions requires a valid X-Tenant-ID and the authenticated
    (verified-identity) agent must be enrolled in it: missing header -> 400,
    unenrolled/unknown tenant -> 403. require_tenant=False restores the legacy
    single-tenant mode (absent header skips the check); unknown non-empty
    tenant values are ALWAYS rejected, never silently skipped.
    scim_store: optional ScimUserStore — mounts the SCIM v2 /scim/v2 router.
    oidc_verifier: optional OidcVerifier — authenticates SCIM routes via OIDC
    bearer tokens. allow_insecure_scim=True explicitly opts into the unauthenticated
    dev mount (local development only); otherwise mounting SCIM without a verifier
    raises RuntimeError instead of silently exposing provisioning.
    tool_rail: optional ToolCallRail appended to every request pipeline; when
    None, a rail is still built from ``policy.extra["tool_schemas"]`` if the
    agent's policy declares tool schemas (fail-closed validation of emitted
    ``tool_calls`` carried on the request payload).
    reminders: optional list of PolicyReminder — when configured, an
    ActionReminderLayer interjects a case-specific policy reminder at the
    action boundary (mutates content, never blocks).
    shadow_mode=True evaluates the defense pipeline but never enforces:
    would-block verdicts are recorded as 'request.shadow_would_block' audit
    events and the request proceeds upstream — lets operators measure block
    rates on mirrored traffic before taking enforcement risk.
    metrics_token: optional bearer token required for /metrics scraping.
    max_body_bytes: request-body ceiling enforced before any parsing or
    identity checks (413 on overflow; default 1 MiB)."""
    if not isinstance(max_body_bytes, int) or max_body_bytes <= 0:
        raise ValueError(
            f"ARCHON_MAX_BODY_BYTES must be a positive integer, got {max_body_bytes!r}"
        )
    app = FastAPI(title="archon-armor", version="0.1.0")
    app.state.tracer = tracer
    if tracer is not None and hasattr(tracer, "flush"):
        # Span export is asynchronous (bounded, lossy-tolerant telemetry), so
        # drain it on graceful shutdown to avoid losing the tail on stop.
        app.add_event_handler("shutdown", tracer.flush)
    app.state.max_body_bytes = max_body_bytes
    metrics = metrics or ArmorMetrics()
    identity = identity or AllowAllVerifier()
    battles = battles or BattleManager(registry, tracer=tracer)

    @app.middleware("http")
    async def _request_hardening(request, call_next):  # type: ignore[no-untyped-def]
        """Correlation IDs, body ceiling, and operator-safe headers.

        Runs before routing so oversized payloads never reach JSON parsing,
        identity verification, or the defense pipeline. The generated request
        id is echoed on the response and stashed on request.state for the
        route/audit path (routes must not trust the inbound header value).
        """
        inbound = request.headers.get("x-request-id", "")
        if _SAFE_REQUEST_ID.match(inbound or ""):
            request_id = inbound
        else:
            request_id = _new_request_id()
        request.state.request_id = request_id

        length = request.headers.get("content-length")
        if length not in (None, ""):
            try:
                if int(length) > max_body_bytes:
                    return JSONResponse(
                        {"error": {"message": "Request body too large"}}, status_code=413
                    )
            except ValueError:
                return JSONResponse(
                    {"error": {"message": "Invalid Content-Length"}}, status_code=400
                )

        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> Any:
        """Dependency-aware readiness: active health probes.

        Orchestrators must point readiness probes here. /healthz stays a pure
        liveness signal so a broken datastore cannot keep a bad pod in rotation.
        """
        import time
        from archon_core.registry.postgres import PostgresRegistry
        
        checks: dict[str, Any] = {}
        
        # Registry
        try:
            if isinstance(registry, PostgresRegistry):
                import psycopg
                start = time.perf_counter()
                conn = psycopg.connect(registry.dsn, autocommit=True, connect_timeout=1)
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                conn.close()
                checks["registry"] = {"ok": True, "ms": round((time.perf_counter() - start) * 1000, 2)}
            else:
                agents = registry.list_agents() if hasattr(registry, "list_agents") else []
                checks["registry"] = {"ok": True, "agents": len(list(agents))}
        except Exception as exc:
            checks["registry"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            
        # Redis via Rate Limiter
        if rate_limiter is not None and getattr(rate_limiter, "shared", False):
            try:
                start = time.perf_counter()
                client = getattr(rate_limiter, "_client", None)
                if client:
                    # set a strict timeout if not already set, but client has socket_timeout=2.0 by default in redis_store.
                    # We can ping
                    client.ping()
                checks["redis"] = {"ok": True, "ms": round((time.perf_counter() - start) * 1000, 2)}
            except Exception as exc:
                checks["redis"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                
        # Audit
        if audit is not None:
            try:
                if hasattr(audit, "dsn") and "postgres" in audit.backend:
                    import psycopg
                    start = time.perf_counter()
                    conn = psycopg.connect(audit.dsn, autocommit=True, connect_timeout=1)
                    with conn.cursor() as cur:
                        cur.execute("SELECT 1")
                    conn.close()
                    checks["audit"] = {"ok": True, "ms": round((time.perf_counter() - start) * 1000, 2)}
                else:
                    audit.query()
                    checks["audit"] = {"ok": True}
            except Exception as exc:
                checks["audit"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                
        ready = all(check.get("ok") for check in checks.values()) if checks else True
        return JSONResponse(
            {"status": "ready" if ready else "degraded", "checks": checks},
            status_code=200 if ready else 503,
        )

    @app.get("/v1/audit/chain")
    def audit_chain() -> Any:
        """Tamper-evidence status for the append-only hash chain.

        Returns 200 with ``integrity: false`` on tampering instead of 500 so
        monitors can alert on the verdict itself; missing backend reports an
        empty chain rather than pretending it is intact. Works against any
        chained backend (Sqlite or Postgres) via the ``backend`` name and
        ``count()`` seam — the previous version hardcoded "sqlite" and
        reached into SQLite internals, so Postgres evidence was mislabeled.
        """
        if audit is None:
            return {"integrity": True, "rows": 0, "backend": "none"}
        name = getattr(audit, "backend", "unknown")
        rows = audit.count() if hasattr(audit, "count") else 0
        return {"integrity": audit.verify_chain(), "rows": int(rows), "backend": name}

    @app.get("/metrics")
    def prometheus_metrics(request: Request) -> Any:
        from fastapi.responses import PlainTextResponse

        # Opt-in bearer gate: agent ids are customer identifiers, so operators
        # can require ARCHON_METRICS_TOKEN for scraping. Default None keeps
        # local/dev scraping open (backwards compatible).
        if metrics_token:
            import hmac as _hmac

            supplied = _bearer_token(request.headers.get("authorization"))
            if not supplied or not _hmac.compare_digest(supplied, metrics_token):
                return JSONResponse(
                    {"error": {"message": "Unauthorized"}}, status_code=401
                )
        return PlainTextResponse(metrics.render(), media_type="text/plain; version=0.0.4")

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request) -> JSONResponse:
        # --- 1. Zero-trust identity (verifier resolves + authenticates the agent) ---
        raw_body = await request.body()
        verdict = identity.verify(request.headers, raw_body, request.method, request.url.path)
        if not verdict.ok:
            return JSONResponse(
                {"error": {"message": f"Unauthorized: {verdict.reason}"}}, status_code=401
            )
        agent_id = verdict.agent_id
        # --- 1b. Kill switch: revoked agents are contained immediately ---
        if kill_switch is not None and kill_switch.is_revoked(agent_id):
            return JSONResponse(
                {"error": {"message": f"Agent {agent_id} is revoked (kill switch active)"}},
                status_code=503,
            )
        # --- 1c. Tenant isolation (fail-closed, verified identity) ---
        tenant_gate = getattr(request.app.state, "tenant_gate", None)
        if tenant_gate is not None:
            denial = tenant_gate(request.headers, agent_id or "")
            if denial is not None:
                return denial
        if rate_limiter is not None and not rate_limiter.allow(verdict.agent_id):
            return JSONResponse(
                {"error": {"message": "Rate limit exceeded"}}, status_code=429
            )
        agent_id = verdict.agent_id
        try:
            # SQLite/psycopg reads block; running them inline would freeze the
            # event loop for every concurrent request. Offload to the default
            # executor so a slow registry cannot stall other in-flight work.
            card = await run_in_threadpool(registry.get, agent_id)
        except AgentNotFoundError:
            return JSONResponse(
                {"error": {"message": f"Unknown agent identity: {agent_id}"}},
                status_code=404,
            )
        # NOTE: identity is verified exactly once above. A second verify here
        # (previously present) is not idempotent for stateful verifiers such
        # as HmacVerifier with a NonceStore (Sprint IMP-7) -- it would see
        # the request's own nonce as a replay.

        request_span = (
            tracer.start_span(
                "armor.request",
                attributes={"agent_id": agent_id, "route": "/v1/chat/completions"},
            )
            if tracer is not None
            else None
        )
        try:
            import time as _time

            _t0 = _time.perf_counter()
            response = await _handle_chat(raw_body, card, upstream, tracer, request_span)
            metrics.observe_request(
                agent_id=agent_id,
                blocked=response.headers.get("x-archon-blocked") == "true",
                latency_ms=(_time.perf_counter() - _t0) * 1000.0,
            )
            return response
        except UpstreamError as exc:
            if request_span is not None:
                tracer.end_span(request_span, attributes={"error": str(exc)})
            return JSONResponse(
                {"error": {"message": str(exc)}}, status_code=502
            )

    @app.post("/v1/checks")
    async def checks(request: Request) -> JSONResponse:
        """Sidecar validation endpoint (ROADMAP item 70).

        Runs the agent's defense pipeline against arbitrary messages WITHOUT
        forwarding to an upstream LLM -- NeMo-style /v1/checks adoption unlock
        for teams that cannot proxy all traffic through archon-armor.
        """
        raw_body = await request.body()
        verdict = identity.verify(request.headers, raw_body, request.method, request.url.path)
        if not verdict.ok:
            return JSONResponse(
                {"error": {"message": f"Unauthorized: {verdict.reason}"}}, status_code=401
            )
        agent_id = verdict.agent_id
        if kill_switch is not None and kill_switch.is_revoked(agent_id):
            return JSONResponse(
                {"error": {"message": f"Agent {agent_id} is revoked (kill switch active)"}},
                status_code=503,
            )
        try:
            card = registry.get(agent_id)
        except AgentNotFoundError:
            return JSONResponse(
                {"error": {"message": f"Unknown agent identity: {agent_id}"}},
                status_code=404,
            )
        try:
            payload = json.loads(raw_body or b"{}")
        except json.JSONDecodeError:
            return JSONResponse({"error": {"message": "Invalid JSON body"}}, status_code=400)
        if not isinstance(payload, dict) or not isinstance(payload.get("messages"), list):
            return JSONResponse(
                {"error": {"message": "Body must include a 'messages' list"}}, status_code=400
            )
        messages = payload["messages"]
        if not messages or not all(isinstance(m, dict) for m in messages):
            return JSONResponse(
                {"error": {"message": "messages must be a non-empty list of objects"}},
                status_code=400,
            )
        user_content = _last_user_content(messages)
        pipeline = _build_request_pipeline(card.policy, tracer, tool_rail, reminders)
        exchange_metadata = {"agent_id": agent_id}
        if payload.get("tool_calls") is not None:
            exchange_metadata["tool_calls"] = payload["tool_calls"]
        exchange = Exchange(content=user_content, metadata=exchange_metadata)
        result = await pipeline.run(exchange)
        blocked = bool(result.blocked)
        if audit is not None and blocked:
            # Off the event loop: an fsync-bound audit write must not stall
            # concurrent requests. Awaited, so the trail is still durable
            # before the response is sent.
            await run_in_threadpool(
                audit.append, "request.check_blocked", agent_id=agent_id, actor="checks"
            )
        return JSONResponse(
            {
                "status": "blocked" if blocked else "allowed",
                "block_reason": result.block_reason,
                "agent_id": agent_id,
                "checked_content": user_content,
            },
            headers={"x-archon-blocked": "true"} if blocked else None,
        )

    async def _handle_chat(raw_body, card, upstream, tracer, request_span):
        # --- 2. Validate body -------------------------------------------------------
        try:
            import json as _json

            payload = _json.loads(raw_body)
            messages = payload["messages"]
            if not isinstance(messages, list) or not messages:
                raise ValueError("messages must be a non-empty list")
            # Fuzz hardening (Sprint E0.3): non-dict items (e.g. [null], [[]])
            # previously crashed _last_user_content with AttributeError -> 500.
            if not all(isinstance(m, dict) for m in messages):
                raise ValueError("each message must be a JSON object")
        except Exception:
            if request_span is not None:
                tracer.end_span(request_span, attributes={"status": 400})
            return JSONResponse(
                {"error": {"message": "Body must be JSON with a non-empty 'messages' list"}},
                status_code=400,
            )

        user_content = _last_user_content(messages)

        # --- 3. Request guard pipeline ----------------------------------------------
        pipeline = _build_request_pipeline(card.policy, tracer, tool_rail, reminders)
        exchange_metadata = {"agent_id": card.agent_id}
        if payload.get("tool_calls") is not None:
            exchange_metadata["tool_calls"] = payload["tool_calls"]
        exchange = Exchange(content=user_content, metadata=exchange_metadata)
        exchange = await pipeline.run(exchange)

        blocked_attrs = {
            "blocked": exchange.blocked,
            "block_reason": exchange.block_reason or "",
            "execution_mode": exchange.metadata.get("execution_mode", ""),
        }
        if exchange.blocked:
            if shadow_mode:
                # Shadow mode (E2.7 item 37): record the would-block verdict
                # but let the request proceed — evaluate-not-enforce.
                if request_span is not None:
                    tracer.end_span(
                        request_span,
                        attributes={**blocked_attrs, "shadow_would_block": True},
                    )
                if audit is not None:
                    await run_in_threadpool(
                        audit.append,
                        "request.shadow_would_block",
                        card.agent_id,
                        actor="armor",
                        details={"reason": exchange.block_reason},
                    )
            else:
                if request_span is not None:
                    tracer.end_span(request_span, attributes={**blocked_attrs})
                if audit is not None:
                    await run_in_threadpool(
                        audit.append,
                        "request.blocked",
                        card.agent_id,
                        actor="armor",
                        details={"reason": exchange.block_reason},
                    )
                body = _completion_shape(payload, _REFUSAL_CONTENT)
                body["archon"] = {
                    "blocked": True,
                    "block_reason": exchange.block_reason,
                    "agent_id": card.agent_id,
                }
                return JSONResponse(body, headers={"x-archon-blocked": "true"})

        # --- 4. Forward guarded request to upstream ---------------------------------
        forwarded = copy.deepcopy(payload)
        for message in reversed(forwarded["messages"]):
            if message.get("role") == "user":
                message["content"] = exchange.content
                break
        is_stream = payload.get("stream", False)
        
        if not is_stream:
            result = await upstream.complete(forwarded, card.policy.upstream_base_url)

            # --- 5. Response guardrails ---------------------------------------------------
            try:
                response_content = result["choices"][0]["message"]["content"]
            except (KeyError, IndexError, TypeError):
                response_content = None
            if response_content is not None:
                out_exchange = Exchange(
                    content=user_content, response=response_content,
                    metadata=dict(exchange.metadata),
                )
                if card.policy.output_guardrails:
                    out_exchange = await OutputGuardrailLayer().process(out_exchange)
                    result["choices"][0]["message"]["content"] = out_exchange.response
                    result["archon_output_guardrails"] = out_exchange.metadata.get(
                        "output_guardrails"
                    )

            if audit is not None:
                await run_in_threadpool(
                    audit.append, "request.allowed", card.agent_id, actor="armor"
                )
            result.setdefault("archon", {})
            result["archon"].update({"blocked": False, "agent_id": card.agent_id})
            if request_span is not None:
                tracer.end_span(request_span, attributes={**blocked_attrs})
            return JSONResponse(result)
        else:
            from fastapi.responses import StreamingResponse
            from archon_armor.streaming import StreamScanner, stream_guard, StreamBlocked
            import json as _json
            
            async def event_generator():
                async def content_iterator():
                    async for chunk in upstream.stream(forwarded, card.policy.upstream_base_url):
                        for line in chunk.splitlines():
                            if line.startswith("data: ") and line != "data: [DONE]":
                                try:
                                    data = _json.loads(line[6:])
                                    delta = data["choices"][0].get("delta", {})
                                    content = delta.get("content", "")
                                    if content:
                                        yield content
                                except Exception:
                                    pass

                def sync_predicate(text: str) -> bool:
                    if not card.policy.output_guardrails:
                        return False
                    from archon_core.defenses.output_guardrails import OutputGuardrails
                    og = OutputGuardrails()
                    return bool(og.detect_pii(text) or og.detect_unsafe_code(text))
                
                scanner = StreamScanner(sync_predicate)
                
                async for safe_text in stream_guard(content_iterator(), scanner):
                    if isinstance(safe_text, StreamBlocked):
                        yield f"data: {_json.dumps({'archon': {'blocked': True, 'reason': safe_text.reason}})}\n\n"
                        break
                    else:
                        resp_chunk = {
                            "id": "chatcmpl-stream",
                            "object": "chat.completion.chunk",
                            "model": forwarded.get("model", "unknown"),
                            "choices": [{"index": 0, "delta": {"content": safe_text}}]
                        }
                        yield f"data: {_json.dumps(resp_chunk)}\n\n"
                
                yield "data: [DONE]\n\n"

            if audit is not None:
                await run_in_threadpool(
                    audit.append, "request.allowed", card.agent_id, actor="armor"
                )
            if request_span is not None:
                tracer.end_span(request_span, attributes={**blocked_attrs})
            return StreamingResponse(event_generator(), media_type="text/event-stream")

    # ------------------------------------------------------------------
    # Battle/scan API: batch security probes against a registered agent
    # ------------------------------------------------------------------
    @app.post("/v1/battles")
    async def create_battle(request: Request, background_tasks: BackgroundTasks) -> JSONResponse:
        raw_body = await request.body()
        verdict = identity.verify(request.headers, raw_body, request.method, request.url.path)
        if not verdict.ok:
            return JSONResponse(
                {"error": {"message": f"Unauthorized: {verdict.reason}"}}, status_code=401
            )
        if kill_switch is not None and kill_switch.is_revoked(verdict.agent_id):
            return JSONResponse(
                {"error": {"message": f"Agent {verdict.agent_id} is revoked (kill switch active)"}},
                status_code=503,
            )
        if rate_limiter is not None and not rate_limiter.allow(verdict.agent_id):
            return JSONResponse(
                {"error": {"message": "Rate limit exceeded"}}, status_code=429
            )
        try:
            import json as _json

            payload = _json.loads(raw_body)
            agent_id = payload["agent_id"]
        except Exception:
            return JSONResponse(
                {"error": {"message": "Body must be JSON with an 'agent_id'"}},
                status_code=400,
            )
        # Authorization: a caller may only launch battles against the agent it
        # authenticated as. Otherwise any agent could burn another agent's
        # budget, poison its results, or probe its policy for weaknesses.
        if agent_id != verdict.agent_id:
            return JSONResponse(
                {"error": {"message": "Forbidden: cannot create battles for another agent"}},
                status_code=403,
            )
        try:
            registry.get(agent_id)
        except AgentNotFoundError:
            return JSONResponse(
                {"error": {"message": f"Unknown agent identity: {agent_id}"}},
                status_code=404,
            )
        battle = battles.create(agent_id)
        pack_name = payload.get("pack", "core")
        try:
            probes = get_pack(pack_name)
        except UnknownPackError:
            return JSONResponse(
                {"error": {"message": f"Unknown probe pack: {pack_name}"}}, status_code=400
            )
        background_tasks.add_task(battles.execute, battle.battle_id, probes)
        return JSONResponse(
            {"battle_id": battle.battle_id, "status": battle.status}, status_code=202
        )

    @app.get("/v1/battles/{battle_id}")
    async def get_battle(battle_id: str, request: Request) -> JSONResponse:
        # Battle results are per-agent security evidence: reading them requires
        # the same authentication as the rest of the API (previously
        # world-readable). The signature binds method+path but the GET has an
        # empty body, so sign b"" for ".../v1/battles/{id}".
        verdict = identity.verify(request.headers, b"", request.method, request.url.path)
        if not verdict.ok:
            return JSONResponse(
                {"error": {"message": f"Unauthorized: {verdict.reason}"}}, status_code=401
            )
        battle = battles.get(battle_id)
        if battle is None:
            return JSONResponse(
                {"error": {"message": f"Unknown battle: {battle_id}"}}, status_code=404
            )
        # Owners may only read their own battles (defense-in-depth with the
        # create-time owner check above).
        if battle.agent_id != verdict.agent_id:
            return JSONResponse(
                {"error": {"message": "Forbidden: battle belongs to another agent"}},
                status_code=403,
            )
        return JSONResponse(
            {
                "battle_id": battle.battle_id,
                "agent_id": battle.agent_id,
                "status": battle.status,
                "results": [
                    {
                        "probe_name": r.probe_name,
                        "blocked": r.blocked,
                        "block_reason": r.block_reason,
                        "execution_mode": r.execution_mode,
                    }
                    for r in battle.results
                ],
                "summary": battle.summary,
            }
        )

    # --- Multi-tenancy v2 + SCIM provisioning wiring ---------------------
    if scim_store is not None:
        from archon_core.security.scim import build_scim_router

        if oidc_verifier is None and not allow_insecure_scim:
            raise RuntimeError(
                "refusing to mount SCIM without an authenticator: pass oidc_verifier=... "
                "or allow_insecure_scim=True (local development only)"
            )

        def _scim_auth(authorization: str | None) -> bool:
            if oidc_verifier is None:
                return True  # explicit local-dev opt-in (allow_insecure_scim=True)
            verdict = oidc_verifier.verify(_bearer_token(authorization))
            return verdict.valid

        app.include_router(build_scim_router(scim_store, authenticator=_scim_auth))

    if tenant_store is not None:
        from archon_core.security.tenancy import (
            TENANT_HEADER,
            assert_agent_tenant,
            resolve_tenant,
        )

        def _deny_tenant(headers, verified_agent_id: str) -> JSONResponse | None:
            """Fail-closed tenant check bound to the VERIFIED agent identity.

            Returns a 400/403 JSONResponse when the request must be rejected,
            else None. Runs in-route *after* identity.verify() so the checked
            agent id is the authenticated one — never the raw X-Agent-ID
            header — and so verification (and its nonce) happens exactly once.
            """
            raw = headers.get(TENANT_HEADER)
            supplied = raw.strip() if isinstance(raw, str) else ""
            if not supplied:
                if require_tenant:
                    return JSONResponse(
                        status_code=400,
                        content={"error": {"message": f"{TENANT_HEADER} header is required"}},
                    )
                return None
            # Unknown/non-existent tenant is ALWAYS rejected, even in legacy
            # (require_tenant=False) mode — never skip silently.
            tenant_id = resolve_tenant(headers, tenant_store)
            if tenant_id is None:
                return JSONResponse(
                    status_code=403,
                    content={"error": {"message": f"unknown tenant {supplied!r}"}},
                )
            if not assert_agent_tenant(tenant_store, verified_agent_id, tenant_id):
                return JSONResponse(
                    status_code=403,
                    content={
                        "error": {
                            "message": f"agent {verified_agent_id!r} not enrolled "
                            f"in tenant {tenant_id!r}"
                        }
                    },
                )
            return None

        # Stashed on app.state so in-route checks share one definition.
        app.state.tenant_gate = _deny_tenant
    else:
        app.state.tenant_gate = None

    if approval_gate is not None:
        @app.post("/v1/actions")
        async def post_action(request: Request) -> JSONResponse:
            """B-02: the approval workflow's enforcement point.

            Requires an ``ApprovalGate``-verified one-shot token; replays,
            cross-agent reuse and action substitutions are refused 403.
            Every verdict — approved or denied — lands in the shared audit
            trail, so an operator can see who asked for what and when.
            """
            import base64 as _base64

            token_b64 = request.headers.get("X-Approval-Token", "")
            sig_hex = request.headers.get("X-Approval-Signature", "")
            agent_header = request.headers.get("X-Agent-ID", "")

            async def _deny(status: int, reason: str, token_dict=None):
                """Denials are recorded too: probing is what auditors look for."""
                await run_in_threadpool(
                    lambda: approval_gate._record(
                        "action.denied",
                        token_dict,
                        _DeniedVerdict(reason),
                    )
                )
                return JSONResponse(
                    status_code=status,
                    content={"detail": reason},
                )

            if not token_b64 or not sig_hex:
                return await _deny(
                    401, "approval headers (X-Approval-Token, "
                    "X-Approval-Signature) are required"
                )
            try:
                token_dict = json.loads(_base64.b64decode(token_b64.encode()).decode())
            except Exception:
                return await _deny(403, "malformed approval token")
            try:
                payload = await request.json()
                action = payload.get("action")
                agent_id = payload.get("agent_id")
            except Exception:
                return await _deny(400, "invalid JSON body", token_dict)
            if not isinstance(action, dict) or not agent_id:
                return await _deny(400, "body must include agent_id and action", token_dict)
            if agent_header and agent_header != agent_id:
                return await _deny(
                    403, "X-Agent-ID does not match the approved agent", token_dict
                )
            verdict = await run_in_threadpool(
                approval_gate.authorize,
                token_dict,
                sig_hex,
                action=action,
                expected_agent_id=agent_id,
            )
            if not verdict.ok:
                return await _deny(403, verdict.reason, token_dict)
            return JSONResponse(
                status_code=200,
                content={
                    "status": "authorized",
                    "agent_id": agent_id,
                    "nonce": token_dict.get("nonce"),
                },
            )

    return app
