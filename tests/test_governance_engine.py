"""Tests for the Governance Engine."""
import pytest
from trustguard.core import TrustLevel
from trustguard.modules.governance_engine import (
    GovernanceEngine, DelegationRequest,
)


@pytest.fixture
def engine():
    return GovernanceEngine()


def test_high_trust_can_read_confidential(engine):
    decision = engine.check_permission("agent_a", "read_confidential", TrustLevel.HIGH)
    assert decision.allowed is True


def test_medium_trust_cannot_read_confidential(engine):
    decision = engine.check_permission("agent_b", "read_confidential", TrustLevel.MEDIUM)
    assert decision.allowed is False


def test_low_trust_can_read_public(engine):
    decision = engine.check_permission("agent_b", "read_public", TrustLevel.LOW)
    assert decision.allowed is True


def test_revoke_blocks_previously_allowed(engine):
    assert engine.check_permission("agent_a", "read_internal", TrustLevel.HIGH).allowed
    engine.revoke_permission("agent_a", "read_internal")
    assert not engine.check_permission("agent_a", "read_internal", TrustLevel.HIGH).allowed


def test_revoke_all_blocks_everything(engine):
    revoked = engine.revoke_all("agent_b")
    assert len(revoked) > 0
    for perm in revoked:
        assert not engine.check_permission("agent_b", perm, TrustLevel.HIGH).allowed


def test_delegation_approved_when_both_trusted(engine):
    req = DelegationRequest("agent_d", "agent_a", "read_internal", "investigation")
    decision = engine.request_delegation(req, TrustLevel.HIGH, TrustLevel.HIGH)
    assert decision.allowed is True


def test_delegation_denied_low_trust_delegator(engine):
    req = DelegationRequest("agent_b", "agent_a", "read_confidential", "")
    decision = engine.request_delegation(req, TrustLevel.LOW, TrustLevel.HIGH)
    assert decision.allowed is False


def test_effective_permissions_respects_trust_level(engine):
    perms_high   = engine.effective_permissions("agent_a", TrustLevel.HIGH)
    perms_medium = engine.effective_permissions("agent_a", TrustLevel.MEDIUM)
    # High trust should have at least as many permissions
    assert len(perms_high) >= len(perms_medium)


def test_unknown_permission_denied(engine):
    decision = engine.check_permission("agent_a", "fly_to_moon", TrustLevel.HIGH)
    assert decision.allowed is False
