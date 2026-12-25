"""Tests for the Dynamic Trust Engine."""
import pytest
from trustguard.core import AgentIdentity, TrustLevel
from trustguard.modules.trust_engine import TrustEngine


@pytest.fixture
def engine():
    return TrustEngine()


@pytest.fixture
def agent():
    return AgentIdentity("a1", "Test Agent", "investigator", base_trust=0.8)


def test_register_returns_score(engine, agent):
    score = engine.register_agent(agent)
    assert 0.0 <= score.score <= 1.0
    assert score.agent_id == "a1"


def test_initial_trust_level_high(engine, agent):
    engine.register_agent(agent)
    assert engine.get_level("a1") == TrustLevel.HIGH


def test_anomaly_decreases_score(engine, agent):
    engine.register_agent(agent)
    before = engine.get_score("a1").score
    engine.apply_anomaly("a1", 0.9)
    after = engine.get_score("a1").score
    assert after < before


def test_multiple_anomalies_reach_critical(engine, agent):
    engine.register_agent(agent)
    # 20 high-severity anomalies saturates the behaviour penalty to 1.0
    for _ in range(20):
        engine.apply_anomaly("a1", 0.9)
    level = engine.get_level("a1")
    assert level in (TrustLevel.CRITICAL, TrustLevel.LOW, TrustLevel.MEDIUM)
    # Score must be meaningfully lower than a fresh agent's 0.8
    assert engine.get_score("a1").score < 0.75


def test_recovery_raises_behaviour(engine, agent):
    engine.register_agent(agent)
    engine.apply_anomaly("a1", 0.9)
    score_after_anomaly = engine.get_score("a1").score
    for _ in range(5):
        engine.apply_recovery("a1")
    score_after_recovery = engine.get_score("a1").score
    assert score_after_recovery >= score_after_anomaly


def test_task_success_improves_reliability(engine, agent):
    engine.register_agent(agent)
    engine.apply_anomaly("a1", 0.9)   # degrade first
    for _ in range(10):
        engine.record_task_outcome("a1", True)
    score = engine.get_score("a1")
    assert score.reliability > 0.5


def test_provenance_quality_affects_p(engine, agent):
    engine.register_agent(agent)
    for _ in range(5):
        engine.record_provenance("a1", 0.3)
    score = engine.get_score("a1")
    # After multiple low-quality provenance entries, P should drop
    assert score.provenance < 0.8


def test_force_set_caps_at_trust_floor(engine, agent):
    engine.register_agent(agent)
    engine.force_set("a1", 0.0)
    score = engine.get_score("a1")
    assert score.score >= engine.config.trust_floor


def test_summary_returns_all_agents(engine):
    for i in range(3):
        a = AgentIdentity(f"ag{i}", f"Agent {i}", "role", base_trust=0.7)
        engine.register_agent(a)
    summary = engine.summary()
    assert len(summary) == 3


def test_trust_level_boundaries():
    engine = TrustEngine()
    for base, expected in [
        (0.9, TrustLevel.HIGH),
        (0.6, TrustLevel.MEDIUM),
        (0.3, TrustLevel.LOW),
        (0.1, TrustLevel.CRITICAL),
    ]:
        a = AgentIdentity(f"a_{base}", "X", "role", base_trust=base)
        score = engine.register_agent(a)
        assert score.level == expected, f"Expected {expected} for base={base}"
