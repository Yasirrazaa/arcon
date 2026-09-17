"""Phase 6b (TDD RED): audit governance — export, retention, lawful deletion.

RED contracts (all against the hash-chained SqliteAuditTrail):

1. ``export_jsonl(path)`` writes every retained row as valid JSONL (one JSON
   object per line, ordered, ts/action/agent_id/actor/details), suitable for
   WORM buckets and SIEM ingestion; exporting is repeatable and the chain still
   verifies afterwards.
2. ``export_jsonl(path, agent_id=...)`` produces exactly that agent's rows —
   the data-subject export half of DSAR.
3. ``append(..., ts=...)`` accepts an explicit timestamp (injectable clock, the
   same pattern the repo already uses for deterministic expiry tests) so
   retention behaviour can be tested deterministically.
4. ``prune(before=cutoff)`` deletes only rows older than the cutoff, returns
   the number removed, RE-SEALS the chain (deleting rows otherwise breaks the
   link from every successor), appends a ``retention.pruned`` marker event so
   the trail records its own truncation, and is idempotent.
5. ``delete_agent_records(agent_id)`` removes only that agent's rows (the
   erasure half of DSAR), re-seals, and records a ``retention.erased`` marker
   attributed to no agent, so a later identical request cannot erase the
   evidence of the first one.

Before this phase the trail could only grow forever or be edited with raw SQL
(which verify_chain would flag as tampering) — there was no lawful way to
retain bounded or produce per-subject evidence.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from archon_core.audit import SqliteAuditTrail

OLD_TS = "2024-01-01T00:00:00+00:00"
CUTOFF_TS = "2024-06-01T00:00:00+00:00"  # strictly between OLD_TS and MID_TS
MID_TS = "2025-06-01T00:00:00+00:00"
NEW_TS = "2026-01-01T00:00:00+00:00"


@pytest.fixture()
def audit(tmp_path: Path) -> SqliteAuditTrail:
    trail = SqliteAuditTrail(str(tmp_path / "audit.db"))
    trail.append("agent.registered", "a1", actor="system", ts=OLD_TS)
    trail.append("request.allowed", "a1", actor="armor", ts=MID_TS)
    trail.append("request.blocked", "a2", actor="armor", ts=MID_TS,
                 details={"reason": "injection"})
    trail.append("request.allowed", "a2", actor="armor", ts=NEW_TS)
    return trail


class TestJsonlExport:
    def test_exports_every_row_as_valid_jsonl(self, audit, tmp_path):
        out = tmp_path / "export.jsonl"
        assert audit.export_jsonl(str(out)) == 4
        lines = out.read_text().strip().splitlines()
        assert len(lines) == 4
        records = [json.loads(line) for line in lines]
        assert [r["action"] for r in records] == [
            "agent.registered", "request.allowed", "request.blocked", "request.allowed",
        ]
        assert records[0]["ts"] == OLD_TS and records[-1]["ts"] == NEW_TS
        assert {r["agent_id"] for r in records} == {"a1", "a2"}
        assert records[2]["details"] == {"reason": "injection"}

    def test_export_is_repeatable_and_chain_still_verifies(self, audit, tmp_path):
        out = tmp_path / "export.jsonl"
        audit.export_jsonl(str(out))
        first = out.read_text()
        audit.append("request.allowed", "a1", actor="armor", ts=NEW_TS)
        assert audit.export_jsonl(str(out)) == 5
        assert out.read_text().startswith(first.splitlines()[0])
        assert len(out.read_text().strip().splitlines()) == 5
        assert audit.verify_chain() is True

    def test_per_agent_export_for_dsar(self, audit, tmp_path):
        out = tmp_path / "a1-records.jsonl"
        assert audit.export_jsonl(str(out), agent_id="a1") == 2
        records = [json.loads(line) for line in out.read_text().strip().splitlines()]
        assert {r["agent_id"] for r in records} == {"a1"}
        assert [r["action"] for r in records] == ["agent.registered", "request.allowed"]

    def test_per_agent_export_no_match_writes_empty_file(self, audit, tmp_path):
        out = tmp_path / "nobody.jsonl"
        assert audit.export_jsonl(str(out), agent_id="ghost") == 0
        assert out.exists() and out.read_text() == ""


class TestInjectableTimestamp:
    def test_append_honours_explicit_ts(self, tmp_path):
        trail = SqliteAuditTrail(str(tmp_path / "audit.db"))
        trail.append("x", "a1", actor="t", ts=MID_TS)
        assert trail.query()[0]["ts"] == MID_TS
        assert trail.verify_chain() is True


class TestRetentionPrune:
    def test_prune_removes_only_rows_older_than_cutoff(self, audit):
        removed = audit.prune(before=CUTOFF_TS)
        assert removed == 1
        remaining = [
            row["ts"] for row in audit.query()
            if not row["action"].startswith("retention.")
        ]
        assert remaining == [MID_TS, MID_TS, NEW_TS]

    def test_prune_reseals_so_chain_verifies(self, audit):
        audit.prune(before=CUTOFF_TS)
        assert audit.verify_chain() is True

    def test_prune_records_its_own_marker(self, audit):
        audit.prune(before=CUTOFF_TS)
        rows = audit.query()
        assert rows[-1]["action"] == "retention.pruned"
        assert json.loads(rows[-1]["details"])["pruned"] == 1

    def test_prune_is_idempotent(self, audit):
        assert audit.prune(before=CUTOFF_TS) == 1
        assert audit.prune(before=CUTOFF_TS) == 0
        assert audit.verify_chain() is True

    def test_prune_never_deletes_its_own_markers(self, audit):
        audit.prune(before=CUTOFF_TS)
        # A later, wider retention pass must not erase the earlier marker.
        assert audit.prune(before=NEW_TS) == 2
        actions = [row["action"] for row in audit.query()]
        assert actions.count("retention.pruned") == 2
        assert audit.verify_chain() is True

    def test_pruning_middle_rows_keeps_later_rows_intact(self, audit):
        assert audit.prune(before=NEW_TS) == 3
        rows = audit.query()
        assert [row["action"] for row in rows] == ["request.allowed", "retention.pruned"]
        assert audit.verify_chain() is True


class TestLawfulErasure:
    def test_delete_removes_only_that_agent(self, audit):
        removed = audit.delete_agent_records("a2")
        assert removed == 2
        assert {row["agent_id"] for row in audit.query()} == {"a1", None}

    def test_delete_reseals_and_records_marker(self, audit):
        audit.delete_agent_records("a2")
        assert audit.verify_chain() is True
        actions = [row["action"] for row in audit.query()]
        assert actions[-1] == "retention.erased"

    def test_marker_survives_repeat_request(self, audit):
        assert audit.delete_agent_records("a2") == 2
        # The erasure marker is attributed to no agent, so a repeat request
        # (or a colliding new agent) cannot erase the evidence of the first.
        assert audit.delete_agent_records("a2") == 0
        actions = [row["action"] for row in audit.query()]
        assert actions.count("retention.erased") == 1
        assert audit.verify_chain() is True

