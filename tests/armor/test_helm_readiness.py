"""Phase 2c (TDD RED): readiness probe points at /readyz in the Helm chart.

RED contract:
- templates/deployment.yaml readinessProbe uses /readyz (dependency-aware),
  liveness stays on /healthz.
- values.yaml exposes upstreamModel, maxBodyBytes, tenantDb, killswitchDb.
"""
from __future__ import annotations

from pathlib import Path

import yaml

CHART = Path(__file__).resolve().parents[2] / "deploy" / "helm" / "archon-armor"


def test_readiness_uses_readyz():
    text = (CHART / "templates" / "deployment.yaml").read_text()
    readiness = text.split("readinessProbe:", 1)[1].split("      volumes:", 1)[0]
    assert "/readyz" in readiness
    assert "/healthz" not in readiness
    liveness = text.split("livenessProbe:", 1)[1].split("readinessProbe:", 1)[0]
    assert "/healthz" in liveness


def test_values_expose_new_runtime_knobs():
    values = yaml.safe_load((CHART / "values.yaml").read_text())
    assert values["maxBodyBytes"] > 0
    assert "upstreamModel" in values
    assert "tenantDb" in values
    assert "killswitchDb" in values
