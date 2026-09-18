"""Phase 4 (TDD RED): chart exposes the multi-replica + SSRF knobs.

RED contract:

- values.yaml exposes ``nonceDb`` / ``rateLimitDb`` (empty = per-process
  stores, i.e. correct for replicaCount: 1 and *wrong* for >1) and
  ``upstreamAllowPrivate`` / ``upstreamAllowedHosts`` for the SSRF posture.
- deployment.yaml wires ARCHON_NONCE_DB, ARCHON_RATE_LIMIT_DB,
  ARCHON_ALLOW_PRIVATE_UPSTREAMS and ARCHON_ALLOWED_UPSTREAM_HOSTS.

Without the env wiring the SQLite-backed shared stores are unreachable in a
real deployment: replicaCount: 2 still means two independent nonce namespaces
and 2× the configured rate limit. SSRF stays permissive by default at the
server level, so the chart must make the posture explicit and reviewable.
"""
from __future__ import annotations

from pathlib import Path

import yaml

CHART = Path(__file__).resolve().parents[2] / "deploy" / "helm" / "archon-armor"


def test_values_expose_multireplica_store_paths():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    # On /data by default so a single replica gets durable replay/rate-limit
    # state, and replicas sharing a RWX volume get ONE namespace/budget.
    assert values["nonceDb"] == "/data/nonce.db"
    assert values["rateLimitDb"] == "/data/rate-limit.db"


def test_values_expose_ssrf_posture():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    assert values["upstreamAllowPrivate"] is False
    assert values["upstreamAllowedHosts"] == ""


def test_deployment_wires_shared_store_env():
    text = (CHART / "templates" / "deployment.yaml").read_text()
    assert "name: ARCHON_NONCE_DB" in text
    assert "name: ARCHON_RATE_LIMIT_DB" in text
    # Paths are optional: unset must render no env var, so the conditional
    # guards have to be present rather than emitting empty strings.
    assert "if .Values.nonceDb" in text
    assert "if .Values.rateLimitDb" in text


def test_deployment_wires_ssrf_env():
    text = (CHART / "templates" / "deployment.yaml").read_text()
    assert "name: ARCHON_ALLOW_PRIVATE_UPSTREAMS" in text
    assert "name: ARCHON_ALLOWED_UPSTREAM_HOSTS" in text
    assert ".Values.upstreamAllowPrivate" in text
    assert ".Values.upstreamAllowedHosts" in text
