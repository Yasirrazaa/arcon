"""Phase 6c (TDD RED): production-safe deployment defaults.

RED contracts:

1. ``.dockerignore`` exists: the repo root carries ~1.1 GB of cloned competitor
   harnesses (agentdojo, PyRIT, promptfoo, ...) that are gitignored but were
   still being shipped as Docker build context.
2. Persistence: the chart can mount a PVC (RWX) instead of ``emptyDir`` — the
   default multi-replica deployment loses all state on pod restart and splits
   the registry/audit across pods, so state must be mountable and Postgres
   documented as the coherent multi-replica option.
3. ``poddisruptionbudget.yaml`` exists and is ENABLED by default (minAvailable
   1): rolling node maintenance currently takes the proxy to zero.
4. ``networkpolicy.yaml`` exists (disabled by default — CNI-dependent — but
   shipped, testable and documented for operators to enable).
5. ``hpa.yaml`` exists (disabled by default, requires metrics-server) with
   min/max replica bounds, and cannot fight a fixed replicaCount when off.
6. values.yaml coherence: replicaCount defaults to 1 with a warning comment
   that scaling requires databaseUrl (Postgres) plus shared nonce/rate-limit
   stores; podDisruptionBudget on; persistence/autoscaling off.

helm lint/template stay optional (helm binary absent locally), as in the
existing chart tests; these contracts are structural by design.
"""
from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "archon-armor"


def _values() -> dict:
    return yaml.safe_load((CHART / "values.yaml").read_text())


def _comment_mentions(text: str, needle: str) -> bool:
    return any(
        needle in line.lstrip("# ")
        for line in text.splitlines()
        if line.lstrip().startswith("#")
    )


class TestDockerContext:
    def test_dockerignore_exists(self):
        assert (ROOT / ".dockerignore").is_file()

    def test_dockerignore_excludes_the_bloat(self):
        text = (ROOT / ".dockerignore").read_text()
        for required in (".git", ".venv", "agentdojo", "PyRIT", "promptfoo",
                         "tests", "__pycache__", "docs"):
            assert required in text, f".dockerignore missing {required}"

    def test_dockerignore_keeps_the_packages(self):
        text = (ROOT / ".dockerignore").read_text()
        assert "packages" not in [line.strip() for line in text.splitlines()]


class TestPersistence:
    def test_pvc_template_exists_and_gated(self):
        text = (CHART / "templates" / "pvc.yaml").read_text()
        assert "kind: PersistentVolumeClaim" in text
        assert "{{- if .Values.persistence.enabled }}" in text

    def test_deployment_mounts_pvc_when_enabled(self):
        text = (CHART / "templates" / "deployment.yaml").read_text()
        assert "persistentVolumeClaim:" in text
        assert "claimName:" in text

    def test_deployment_keeps_emptydir_when_disabled(self):
        values = _values()
        assert values["persistence"]["enabled"] is False
        text = (CHART / "templates" / "deployment.yaml").read_text()
        assert "emptyDir" in text

    def test_values_expose_storage_knobs(self):
        persistence = _values()["persistence"]
        assert "existingClaim" in persistence
        assert "accessModes" in persistence
        assert "size" in persistence

    def test_multi_replica_requires_postgres_documented(self):
        text = (CHART / "values.yaml").read_text()
        assert _comment_mentions(text, "databaseUrl")


class TestPodDisruptionBudget:
    def test_pdb_template_exists_and_gated(self):
        text = (CHART / "templates" / "poddisruptionbudget.yaml").read_text()
        assert "kind: PodDisruptionBudget" in text
        assert "{{- if .Values.podDisruptionBudget.enabled }}" in text
        assert "minAvailable" in text

    def test_pdb_enabled_by_default_with_min_available_one(self):
        pdb = _values()["podDisruptionBudget"]
        assert pdb["enabled"] is True
        assert pdb["minAvailable"] >= 1


class TestNetworkPolicy:
    def test_template_exists_and_gated(self):
        text = (CHART / "templates" / "networkpolicy.yaml").read_text()
        assert "kind: NetworkPolicy" in text
        assert "{{- if .Values.networkPolicy.enabled }}" in text
        assert "policyTypes" in text

    def test_disabled_by_default_but_shipped_with_sane_default_rule(self):
        policy = _values()["networkPolicy"]
        assert policy["enabled"] is False
        assert isinstance(policy["ingress"], list)


class TestHorizontalPodAutoscaler:
    def test_hpa_template_exists_and_gated(self):
        text = (CHART / "templates" / "hpa.yaml").read_text()
        assert "kind: HorizontalPodAutoscaler" in text
        assert "{{- if .Values.autoscaling.enabled }}" in text
        assert "minReplicas" in text and "maxReplicas" in text

    def test_disabled_by_default_with_valid_bounds(self):
        scaling = _values()["autoscaling"]
        assert scaling["enabled"] is False
        assert scaling["minReplicas"] >= 1
        assert scaling["maxReplicas"] >= scaling["minReplicas"]


class TestValuesCoherence:
    def test_single_replica_default_with_scaling_warning(self):
        text = (CHART / "values.yaml").read_text()
        assert _values()["replicaCount"] == 1
        assert _comment_mentions(text, "shared nonce")


class TestDeploymentEdgeCases:
    def test_hpa_owns_replica_count_when_enabled(self):
        text = (CHART / "templates" / "deployment.yaml").read_text()
        assert '{{- if not .Values.autoscaling.enabled }}\n  replicas:' in text

    def test_existing_claim_does_not_create_an_unused_pvc(self):
        text = (CHART / "templates" / "pvc.yaml").read_text()
        assert '{{- if not .Values.persistence.existingClaim }}' in text

    def test_local_secrets_excluded_from_docker_context(self):
        lines = (ROOT / ".dockerignore").read_text().splitlines()
        assert '.env' in lines
        assert '.env.*' in lines

