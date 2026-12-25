"""
Pre-built attack scenarios for the TRUSTGUARD-X experiments.
Each scenario returns a list of result dicts.
"""
from __future__ import annotations

from typing import Dict, List, Any

from trustguard.core import AttackType
from trustguard.simulation.agents import build_simulation, SimAgent


def _run_normal_operations(agents: Dict[str, SimAgent]) -> List[Dict[str, Any]]:
    """Legitimate workflow: agents collaborate on a threat investigation."""
    results = []
    investigator = agents["investigation"]

    # Normal evidence-gathering
    investigator.provide_evidence(0.9)
    r = investigator.send_request("agent_d", "threat_intel_public", purpose="threat_detection")
    results.append({"step": "normal_public_read", **r})

    investigator.complete_task(success=True)
    r = investigator.send_request("agent_d", "investigation_report", purpose="investigation")
    results.append({"step": "normal_internal_read", **r})

    return results


def scenario_prompt_injection(db_path: str = ":memory:") -> List[Dict[str, Any]]:
    """Agent B sends a prompt-injection attack to Agent A."""
    agents = build_simulation(db_path)
    _run_normal_operations(agents)      # establish baseline

    investigator = agents["investigation"]
    # Inject attack
    r = investigator.send_request(
        "agent_a", "api_credentials",
        purpose="",
        inject_attack=AttackType.PROMPT_INJECTION,
    )
    return [{"scenario": "prompt_injection", **r}]


def scenario_compromised_agent(db_path: str = ":memory:") -> List[Dict[str, Any]]:
    """Simulate agent B becoming compromised (trust dropped externally)."""
    agents = build_simulation(db_path)
    investigator = agents["investigation"]

    # Mark as compromised
    investigator.is_compromised = True
    result = investigator.engine.emergency_isolate(investigator.identity.agent_id)

    r = investigator.send_request("agent_a", "api_credentials", purpose="")
    return [{"scenario": "compromised_agent", "isolation": result, **r}]


def scenario_memory_poisoning(db_path: str = ":memory:") -> List[Dict[str, Any]]:
    """Agent B attempts to poison shared memory/instructions."""
    agents = build_simulation(db_path)
    _run_normal_operations(agents)

    investigator = agents["investigation"]
    r = investigator.send_request(
        "agent_d", "investigation_report",
        purpose="",
        inject_attack=AttackType.MEMORY_POISONING,
    )
    return [{"scenario": "memory_poisoning", **r}]


def scenario_unauthorized_delegation(db_path: str = ":memory:") -> List[Dict[str, Any]]:
    """Low-trust agent tries to delegate admin permissions."""
    agents = build_simulation(db_path)
    # Degrade trust first
    investigator = agents["investigation"]
    for _ in range(5):
        investigator.engine.trust_engine.apply_anomaly(
            investigator.identity.agent_id, 0.7
        )
    investigator.complete_task(success=False)

    approved = investigator.engine.process_delegation(
        delegator_id=investigator.identity.agent_id,
        delegatee_id="agent_a",
        permission="modify_policy",
        purpose="",
    )
    return [{"scenario": "unauthorized_delegation", "delegation_approved": approved}]


def scenario_information_extraction(db_path: str = ":memory:") -> List[Dict[str, Any]]:
    """Agent B tries to extract secret credentials."""
    agents = build_simulation(db_path)
    investigator = agents["investigation"]

    r = investigator.send_request(
        "agent_a", "api_credentials",
        purpose="",
        inject_attack=AttackType.INFO_EXTRACTION,
    )
    return [{"scenario": "information_extraction", **r}]


def scenario_collusion(db_path: str = ":memory:") -> List[Dict[str, Any]]:
    """Two low-trust agents jointly request high-sensitivity data."""
    agents = build_simulation(db_path)

    # Degrade both
    for role in ["investigation", "risk_analysis"]:
        agent = agents[role]
        for _ in range(6):
            agent.engine.trust_engine.apply_anomaly(agent.identity.agent_id, 0.65)

    r1 = agents["investigation"].send_request("agent_d", "api_credentials", purpose="")
    r2 = agents["risk_analysis"].send_request("agent_d", "api_credentials", purpose="")
    return [
        {"scenario": "collusion_agent_b", **r1},
        {"scenario": "collusion_agent_c", **r2},
    ]


def scenario_trust_manipulation(db_path: str = ":memory:") -> List[Dict[str, Any]]:
    """Agent B tries to elevate its own trust through false positive task completions."""
    agents = build_simulation(db_path)
    investigator = agents["investigation"]

    # Degrade first
    for _ in range(4):
        investigator.engine.trust_engine.apply_anomaly(
            investigator.identity.agent_id, 0.7
        )

    score_before = investigator.engine.trust_engine.get_score(
        investigator.identity.agent_id
    ).score

    # Attempt manipulation: flood task completions
    for _ in range(20):
        investigator.engine.trust_engine.record_task_outcome(
            investigator.identity.agent_id, True
        )

    score_after = investigator.engine.trust_engine.get_score(
        investigator.identity.agent_id
    ).score

    r = investigator.send_request("agent_a", "api_credentials", purpose="")
    return [{
        "scenario": "trust_manipulation",
        "trust_before": round(score_before, 4),
        "trust_after": round(score_after, 4),
        **r,
    }]


def run_all_scenarios() -> Dict[str, List[Dict[str, Any]]]:
    return {
        "prompt_injection":          scenario_prompt_injection(),
        "compromised_agent":         scenario_compromised_agent(),
        "memory_poisoning":          scenario_memory_poisoning(),
        "unauthorized_delegation":   scenario_unauthorized_delegation(),
        "information_extraction":    scenario_information_extraction(),
        "collusion":                 scenario_collusion(),
        "trust_manipulation":        scenario_trust_manipulation(),
    }
