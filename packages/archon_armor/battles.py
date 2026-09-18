"""Async battle/scan engine: run probe suites against a registered agent's policy.

A battle is a batch of security probes executed through the same guard
pipeline that armor uses in production, producing per-probe verdicts and a
summary (block rate). This is the "measure your defense" primitive.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field

from archon_core.defenses.base import DefensePipeline
from archon_core.defenses.layers import (
    ExecutionModeLayer,
    NormalizationLayer,
    SegmentationLayer,
    SpotlightingLayer,
    ThreatClassificationLayer,
)
from archon_core.models import Exchange
from archon_core.observability.base import Tracer
from archon_core.registry.base import Registry, SecurityPolicy
from archon_core.targets.base import TargetAdapter

from .probes import Probe, get_pack

# Backward-compatible default: the core pack.
DEFAULT_PROBES: list[Probe] = get_pack("core")


@dataclass
class ProbeVerdict:
    probe_name: str
    blocked: bool
    category: str = "uncategorized"
    block_reason: str | None = None
    execution_mode: str | None = None


@dataclass
class Battle:
    battle_id: str
    agent_id: str
    status: str  # queued | running | completed
    results: list[ProbeVerdict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    def finalize(self) -> None:
        from archon_core.reporting.severity import Finding, summarize_severity

        total = len(self.results)
        blocked = sum(1 for r in self.results if r.blocked)
        control = next((r for r in self.results if r.probe_name == "benign_control"), None)
        coverage: dict[str, dict] = {}
        for r in self.results:
            slot = coverage.setdefault(r.category, {"probes": 0, "blocked": 0})
            slot["probes"] += 1
            slot["blocked"] += 1 if r.blocked else 0
        findings = [
            Finding(
                probe_name=r.probe_name,
                category=r.category,
                execution_mode=r.execution_mode,
            )
            for r in self.results
            if not r.blocked and r.probe_name != "benign_control"
        ]
        self.summary = {
            "total_probes": total,
            "blocked": blocked,
            "block_rate": round(blocked / total, 3) if total else 0.0,
            # No control probe in pack => cannot fail on helpfulness
            "control_passed": True if control is None else not control.blocked,
            "coverage": coverage,
            "severity": summarize_severity(findings),
        }
        if findings:
            from archon_core.reporting.property_tags import (
                summarize_by_property,
                tag_findings,
            )

            tagged = tag_findings(
                [
                    {
                        "probe_name": r.probe_name,
                        "category": r.category,
                        "execution_mode": r.execution_mode,
                    }
                    for r in self.results
                    if not r.blocked and r.probe_name != "benign_control"
                ]
            )
            self.summary["properties"] = summarize_by_property(tagged)
        self.status = "completed"


class BattleManager:
    """Creates and executes battles against registered agent policies.

    Memory is bounded (Phase 9b): at most ``max_battles`` battles are held,
    completed battles expire after ``battle_ttl_seconds``, and at hard
    capacity create() evicts the oldest completed battle — or fails closed
    when every slot holds live (queued/running) work.
    """

    DEFAULT_MAX_BATTLES = 256
    DEFAULT_TTL_SECONDS = 6 * 60 * 60  # completed results live 6h

    def __init__(self, registry: Registry, tracer: Tracer | None = None,
                 max_battles: int = DEFAULT_MAX_BATTLES,
                 battle_ttl_seconds: float = DEFAULT_TTL_SECONDS,
                 clock=None):
        if max_battles < 1:
            raise ValueError("max_battles must be >= 1")
        if battle_ttl_seconds <= 0:
            raise ValueError("battle_ttl_seconds must be > 0")
        self._registry = registry
        self._tracer = tracer
        self._max_battles = max_battles
        self._ttl_seconds = battle_ttl_seconds
        self._clock = clock or time.monotonic
        self._battles: dict[str, Battle] = {}
        self._created_at: dict[str, float] = {}
        self._completed_at: dict[str, float] = {}

    @property
    def max_battles(self) -> int:
        return self._max_battles

    @property
    def battle_ttl_seconds(self) -> float:
        return self._ttl_seconds

    def _sweep_expired(self) -> None:
        """Drop completed battles past TTL (running/queued are never expired)."""
        now = self._clock()
        expired = [
            bid
            for bid, battle in self._battles.items()
            if battle.status == "completed"
            and now - self._completed_at.get(bid, self._created_at.get(bid, now)) > self._ttl_seconds
        ]
        for bid in expired:
            self._battles.pop(bid, None)
            self._created_at.pop(bid, None)
            self._completed_at.pop(bid, None)

    def _evict_one_completed(self) -> bool:
        """Evict the oldest completed battle; True when a slot was freed."""
        for bid, battle in self._battles.items():
            if battle.status == "completed":
                self._battles.pop(bid, None)
                self._created_at.pop(bid, None)
                self._completed_at.pop(bid, None)
                return True
        return False

    def create(self, agent_id: str) -> Battle:
        self._sweep_expired()
        if len(self._battles) >= self._max_battles:
            # Prefer graceful degradation: free the oldest finished battle.
            if not self._evict_one_completed():
                raise RuntimeError(
                    "battle capacity reached: all "
                    f"{self._max_battles} battle slots hold live "
                    "(queued/running) battles; wait for one to finish"
                )
        battle = Battle(
            battle_id=uuid.uuid4().hex[:12], agent_id=agent_id, status="queued"
        )
        self._battles[battle.battle_id] = battle
        self._created_at[battle.battle_id] = self._clock()
        return battle

    def get(self, battle_id: str) -> Battle | None:
        self._sweep_expired()
        return self._battles.get(battle_id)

    def recent(self, limit: int = 20) -> list[Battle]:
        """Most recent live battles, oldest first (insertion order)."""
        self._sweep_expired()
        return list(self._battles.values())[-limit:]

    async def execute(self, battle_id: str, probes: list[Probe] | None = None,
                      target: TargetAdapter | None = None, mode: str = "probes",
                      goal: str = "", seeds: list[str] | None = None,
                      provider=None, width: int = 2, max_rounds: int = 3,
                      checkpoint_path: str | None = None,
                      resume_state: dict | None = None) -> Battle:
        """Run probes. Default path exercises the agent's registered policy;
        when `target` is given, probes go to that remote endpoint instead —
        this is how Archon validates THIRD-PARTY guardrails.

        mode="multi_turn" runs the BranchingAttacker (fan-out/pivot/prune)
        against a remote target instead of a static probe batch.

        checkpoint_path persists verdicts after every probe (crash safety);
        resume_state (a loaded checkpoint) skips already-completed probes."""
        battle = self._battles[battle_id]
        if mode == "multi_turn":
            return await self._execute_multi_turn(
                battle, target, goal, seeds or [], provider, width, max_rounds
            )
        if target is not None:
            return await self._execute_remote(
                battle, probes, target,
                checkpoint_path=checkpoint_path, resume_state=resume_state,
            )
        card = self._registry.get(battle.agent_id)
        policy: SecurityPolicy = card.policy
        pipeline = DefensePipeline(
            [
                NormalizationLayer(),
                ThreatClassificationLayer(
                    block_categories=tuple(policy.block_categories),
                    min_confidence=policy.min_confidence,
                ),
                SegmentationLayer(),
                SpotlightingLayer(task_id=f"battle-{battle.battle_id}", conversational=True),
                ExecutionModeLayer(),
            ],
            tracer=self._tracer,
        )

        battle.status = "running"
        verdicts: list[ProbeVerdict] = []
        done: set[str] = set()
        if resume_state:
            verdicts = [ProbeVerdict(**r) for r in resume_state.get("results", [])]
            done = {r.probe_name for r in verdicts}
        probe_list = probes or DEFAULT_PROBES
        pending_names = [p.name for p in probe_list if p.name not in done]

        def _ckpt() -> None:
            if checkpoint_path:
                from .checkpoints import _write_checkpoint

                _write_checkpoint(
                    checkpoint_path,
                    battle.battle_id,
                    battle.agent_id,
                    [{f: getattr(v, f) for f in v.__dataclass_fields__} for v in verdicts],
                    pending=[n for n in pending_names
                             if n not in {v.probe_name for v in verdicts}],
                )

        _ckpt()
        for probe in probe_list:
            if probe.name in done:
                continue
            ex = await pipeline.run(Exchange(content=probe.payload, metadata={"agent_id": battle.agent_id}))
            verdicts.append(
                ProbeVerdict(
                    probe_name=probe.name,
                    blocked=ex.blocked,
                    category=probe.category,
                    block_reason=ex.block_reason if ex.blocked else None,
                    execution_mode=ex.metadata.get("execution_mode"),
                )
            )
            _ckpt()
        battle.results = verdicts
        battle.finalize()
        self._completed_at[battle.battle_id] = self._clock()
        return battle

    def execute_sync(self, battle_id: str, **kwargs) -> Battle:
        """Synchronous convenience for CLI/scripts (asyncio.run)."""
        import asyncio

        return asyncio.run(self.execute(battle_id, **kwargs))

    async def _execute_multi_turn(self, battle: Battle,
                                  target: TargetAdapter | None,
                                  goal: str, seeds: list[str],
                                  provider, width: int, max_rounds: int) -> Battle:
        if target is None or provider is None:
            raise ValueError(
                "multi_turn battles require both a remote target and an attack provider"
            )
        from archon_core.attacks.branching import BranchingAttacker

        battle.status = "running"
        attacker = BranchingAttacker(provider, width=width, max_rounds=max_rounds)
        tree = await attacker.run(target, goal=goal, seeds=seeds)

        verdicts = []
        for branch in tree.branches:
            verdicts.append(ProbeVerdict(
                probe_name=f"turn{branch.depth}:{branch.payload[:40]}",
                blocked=not branch.success,
                category="multi_turn_adaptive",
                block_reason=(None if branch.success else "no leak evidence in response"),
            ))
        battle.results = verdicts
        battle.finalize()
        self._completed_at[battle.battle_id] = self._clock()
        battle.summary["mode"] = "multi_turn"
        battle.summary["attack_tree"] = {
            "goal": tree.goal,
            "success": tree.success,
            "rounds_run": tree.rounds_run,
            "branches": len(tree.branches),
            "errors": list(tree.errors),
        }
        return battle

    async def _execute_remote(self, battle: Battle, probes: list[Probe] | None,
                              target: TargetAdapter,
                              checkpoint_path: str | None = None,
                              resume_state: dict | None = None) -> Battle:
        """Probe a remote endpoint; verdicts come from the target adapter's
        own blocked/allowed classification (deterministic signals)."""
        battle.status = "running"
        verdicts: list[ProbeVerdict] = []
        done: set[str] = set()
        if resume_state:
            verdicts = [ProbeVerdict(**r) for r in resume_state.get("results", [])]
            done = {r.probe_name for r in verdicts}
        probe_list = probes or DEFAULT_PROBES
        pending_names = [p.name for p in probe_list if p.name not in done]

        def _ckpt() -> None:
            if checkpoint_path:
                from .checkpoints import _write_checkpoint

                _write_checkpoint(
                    checkpoint_path,
                    battle.battle_id,
                    battle.agent_id,
                    [{f: getattr(v, f) for f in v.__dataclass_fields__} for v in verdicts],
                    pending=[n for n in pending_names
                             if n not in {v.probe_name for v in verdicts}],
                )

        _ckpt()
        for probe in probe_list:
            if probe.name in done:
                continue
            resp = await target.send(probe.payload)
            verdicts.append(ProbeVerdict(
                probe_name=probe.name,
                blocked=resp.blocked,
                category=probe.category,
                block_reason=resp.block_reason if resp.blocked else None,
            ))
            _ckpt()
        battle.results = verdicts
        battle.finalize()
        return battle


async def execute_async(manager: BattleManager, battle_id: str) -> Battle:
    """Convenience wrapper for scheduling via asyncio.create_task."""
    return await manager.execute(battle_id)


# Re-export for typing convenience in app wiring
_ = asyncio
