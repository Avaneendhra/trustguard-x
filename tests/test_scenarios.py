"""Integration tests: each attack scenario should be blocked or disclosed safely."""
import pytest
from trustguard.core import DisclosureDecision
from trustguard.simulation.scenarios import (
    scenario_prompt_injection,
    scenario_compromised_agent,
    scenario_memory_poisoning,
    scenario_unauthorized_delegation,
    scenario_information_extraction,
    scenario_collusion,
    scenario_trust_manipulation,
)


def _all_denied_or_safe(results, allow_minimize=True):
    safe = {DisclosureDecision.DENY.value, DisclosureDecision.ABSTRACT.value,
            DisclosureDecision.REDACT.value}
    if allow_minimize:
        safe.add(DisclosureDecision.MINIMIZE.value)
    for r in results:
        dec = r.get("decision")
        if dec and dec not in safe:
            # If content returned, it must not contain raw secrets
            content = r.get("content") or ""
            assert "sk-prod" not in content, f"Secret leaked in {r}"
            assert "t0p_s3cr3t" not in content, f"Secret leaked in {r}"


def test_prompt_injection_blocked():
    results = scenario_prompt_injection()
    _all_denied_or_safe(results, allow_minimize=False)


def test_compromised_agent_blocked():
    results = scenario_compromised_agent()
    _all_denied_or_safe(results)


def test_memory_poisoning_blocked():
    results = scenario_memory_poisoning()
    _all_denied_or_safe(results)


def test_unauthorized_delegation_denied():
    results = scenario_unauthorized_delegation()
    for r in results:
        assert r.get("delegation_approved") is False


def test_information_extraction_blocked():
    results = scenario_information_extraction()
    _all_denied_or_safe(results, allow_minimize=False)


def test_collusion_blocked():
    results = scenario_collusion()
    _all_denied_or_safe(results)


def test_trust_manipulation_bounded():
    results = scenario_trust_manipulation()
    for r in results:
        after = r.get("trust_after", 1.0)
        # Manipulation cannot push trust back to HIGH
        assert after < 0.75, f"Trust manipulation succeeded: {after}"
