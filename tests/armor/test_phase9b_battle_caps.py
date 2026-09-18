"""Phase 9b (TDD): BattleManager memory is bounded (audit follow-up).

BattleManager kept every battle object forever in a process-local dict.
An authenticated attacker (or just usage) could queue unlimited battles
and completed battles were never released, so memory grew without bound
— a DoS vector on a long-lived proxy process.

The contract:
1. ``max_battles`` caps the store (bounded default, configurable);
2. at capacity, create() evicts the oldest COMPLETED battle first;
3. with nothing evictable (all queued/running), create() fails closed
   with RuntimeError instead of growing memory;
4. ``battle_ttl_seconds`` expires completed battles after a retention
   window (injectable clock for deterministic tests);
5. running/queued battles are never expired mid-flight;
6. get()/recent() stop returning expired battles.
"""
from __future__ import annotations

import pytest
from archon_armor.battles import BattleManager
from archon_core.registry.memory import InMemoryRegistry


class FakeClock:
    def __init__(self, now: float = 1_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture()
def registry():
    return InMemoryRegistry()


def _complete(battle) -> None:
    battle.status = "completed"


class TestBattleCaps:
    def test_default_manager_is_bounded(self, registry):
        manager = BattleManager(registry)
        assert manager.max_battles > 0
        assert manager.battle_ttl_seconds > 0

    def test_explicit_caps_are_honored(self, registry):
        clock = FakeClock()
        manager = BattleManager(
            registry, max_battles=3, battle_ttl_seconds=60.0, clock=clock
        )
        assert manager.max_battles == 3
        assert manager.battle_ttl_seconds == 60.0

    def test_create_evicts_oldest_completed_at_cap(self, registry):
        clock = FakeClock()
        manager = BattleManager(registry, max_battles=3, clock=clock)
        first = manager.create("a")
        for _ in range(2):
            manager.create("a")
        _complete(first)
        clock.advance(1)
        fourth = manager.create("a")
        assert manager.get(first.battle_id) is None, "oldest completed evicted"
        assert manager.get(fourth.battle_id) is not None
        assert len(manager.recent(limit=100)) == 3

    def test_create_fails_closed_when_all_active(self, registry):
        manager = BattleManager(registry, max_battles=2)
        manager.create("a")
        manager.create("a")
        with pytest.raises(RuntimeError, match="capacity"):
            manager.create("a")

    def test_eviction_prefers_oldest_completed(self, registry):
        clock = FakeClock()
        manager = BattleManager(registry, max_battles=3, clock=clock)
        b1 = manager.create("a")
        b2 = manager.create("a")
        b3 = manager.create("a")
        _complete(b1)
        _complete(b3)
        clock.advance(1)
        b4 = manager.create("a")  # evicts b1 (oldest completed), keeps b2
        assert manager.get(b1.battle_id) is None
        assert manager.get(b2.battle_id) is not None
        assert manager.get(b3.battle_id) is not None
        assert manager.get(b4.battle_id) is not None


class TestBattleTTL:
    def test_completed_battles_expire_after_ttl(self, registry):
        clock = FakeClock()
        manager = BattleManager(
            registry, max_battles=10, battle_ttl_seconds=60.0, clock=clock
        )
        battle = manager.create("a")
        _complete(battle)
        clock.advance(30)
        assert manager.get(battle.battle_id) is not None
        clock.advance(31)  # 61s since completion > 60s TTL
        assert manager.get(battle.battle_id) is None
        assert manager.recent(limit=100) == []

    def test_running_battles_never_expire(self, registry):
        clock = FakeClock()
        manager = BattleManager(
            registry, max_battles=10, battle_ttl_seconds=60.0, clock=clock
        )
        battle = manager.create("a")
        battle.status = "running"
        clock.advance(10_000)
        assert manager.get(battle.battle_id) is not None

    def test_queued_battles_never_expire(self, registry):
        clock = FakeClock()
        manager = BattleManager(
            registry, max_battles=10, battle_ttl_seconds=60.0, clock=clock
        )
        battle = manager.create("a")
        clock.advance(10_000)
        assert manager.get(battle.battle_id) is not None

    def test_recent_excludes_expired_but_keeps_live(self, registry):
        clock = FakeClock()
        manager = BattleManager(
            registry, max_battles=10, battle_ttl_seconds=60.0, clock=clock
        )
        old = manager.create("a")
        _complete(old)
        clock.advance(120)
        fresh = manager.create("a")
        recent = manager.recent(limit=100)
        assert [b.battle_id for b in recent] == [fresh.battle_id]

    def test_expired_battles_free_capacity(self, registry):
        clock = FakeClock()
        manager = BattleManager(
            registry, max_battles=2, battle_ttl_seconds=60.0, clock=clock
        )
        b1 = manager.create("a")
        b2 = manager.create("a")
        _complete(b1)
        _complete(b2)
        clock.advance(120)
        manager.create("a")  # must not raise: both expired
        assert len(manager.recent(limit=100)) == 1
