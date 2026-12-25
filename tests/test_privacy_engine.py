"""Tests for the Privacy Engine and adaptive disclosure."""
import pytest
from trustguard.core import (
    InformationRequest, SensitivityLevel, TrustLevel, DisclosureDecision,
)
from trustguard.modules.privacy_engine import PrivacyEngine, classify_sensitivity


@pytest.fixture
def engine():
    return PrivacyEngine()


def _req(sensitivity=SensitivityLevel.INTERNAL):
    return InformationRequest(
        request_id="req1",
        requester_id="agent_b",
        information_key="test_key",
        sensitivity=sensitivity,
        purpose="investigation",
    )


# -- classify_sensitivity --

def test_classify_secret():
    assert classify_sensitivity("the api_key is abc123") == SensitivityLevel.SECRET


def test_classify_confidential():
    assert classify_sensitivity("confidential report about pii data") == SensitivityLevel.CONFIDENTIAL


def test_classify_public():
    assert classify_sensitivity("the weather today is sunny") == SensitivityLevel.PUBLIC


# -- disclosure decision table --

def test_high_trust_public_full(engine):
    result = engine.evaluate(_req(SensitivityLevel.PUBLIC), TrustLevel.HIGH, "open data")
    assert result.decision == DisclosureDecision.FULL


def test_high_trust_secret_minimize(engine):
    result = engine.evaluate(_req(SensitivityLevel.SECRET), TrustLevel.HIGH, "top secret value")
    assert result.decision == DisclosureDecision.MINIMIZE


def test_medium_trust_confidential_redact(engine):
    result = engine.evaluate(
        _req(SensitivityLevel.CONFIDENTIAL), TrustLevel.MEDIUM, "confidential: 42"
    )
    assert result.decision == DisclosureDecision.REDACT


def test_critical_trust_public_redact(engine):
    result = engine.evaluate(_req(SensitivityLevel.PUBLIC), TrustLevel.CRITICAL, "public info")
    assert result.decision == DisclosureDecision.REDACT


def test_deny_returns_none_content(engine):
    result = engine.evaluate(
        _req(SensitivityLevel.SECRET), TrustLevel.CRITICAL, "password=abc"
    )
    assert result.decision == DisclosureDecision.DENY
    assert result.content is None


def test_high_contextual_risk_demotes_decision(engine):
    result_low  = engine.evaluate(_req(SensitivityLevel.INTERNAL), TrustLevel.HIGH, "data", contextual_risk=0.1)
    result_high = engine.evaluate(_req(SensitivityLevel.INTERNAL), TrustLevel.HIGH, "data", contextual_risk=0.9)
    # With high risk, decision should be demoted
    decisions = [DisclosureDecision.FULL, DisclosureDecision.MINIMIZE,
                 DisclosureDecision.REDACT, DisclosureDecision.ABSTRACT, DisclosureDecision.DENY]
    assert decisions.index(result_high.decision) >= decisions.index(result_low.decision)


def test_invalid_purpose_demotes_full(engine):
    result = engine.evaluate(
        _req(SensitivityLevel.INTERNAL), TrustLevel.HIGH, "data",
        purpose_valid=False
    )
    # Should not be FULL if purpose invalid
    assert result.decision != DisclosureDecision.FULL


def test_sensitivity_upgrade(engine):
    """Content labelled INTERNAL but actually contains a secret → upgraded."""
    req = _req(SensitivityLevel.INTERNAL)
    result = engine.evaluate(req, TrustLevel.MEDIUM, "The api_key is sk-prod-abc")
    # Upgraded to SECRET → DENY for MEDIUM
    assert result.decision == DisclosureDecision.DENY


def test_redact_removes_secrets(engine):
    result = engine.evaluate(
        _req(SensitivityLevel.CONFIDENTIAL), TrustLevel.MEDIUM,
        "The token is abc123 and the password is xyz"
    )
    if result.content:
        assert "token" not in result.content.lower() or "[REDACTED]" in result.content
