"""
Module 2: Dynamic Trust Engine.

Implements: T_i(t) = w1*R_i + w2*P_i + w3*C_i + w4*B_i
with time-decay and event-driven updates.
"""
from __future__ import annotations

import math
import time
from collections import defaultdict, deque
from typing import Dict, List, Optional

from trustguard.core import (
    AgentIdentity, TrustScore, TrustLevel, BehaviourEvent,
    TrustGuardConfig, DEFAULT_CONFIG,
)


class TrustEngine:
    """
    Maintains a live trust score for every registered agent.

    Score components
    ----------------
    R (reliability)   – fraction of tasks completed successfully
    P (provenance)    – quality and verifiability of evidence supplied
    C (consistency)   – how stable the agent's outputs are over time
    B (behaviour)     – compliance with security policies (penalised by anomalies)
    """

    def __init__(self, config: TrustGuardConfig = DEFAULT_CONFIG):
        self.config = config
        self._agents: Dict[str, AgentIdentity] = {}
        self._scores: Dict[str, TrustScore] = {}
        self._history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=100))
        self._task_outcomes: Dict[str, List[bool]] = defaultdict(list)
        self._provenance_scores: Dict[str, List[float]] = defaultdict(list)
        self._output_history: Dict[str, List[str]] = defaultdict(list)
        self._behaviour_penalties: Dict[str, float] = defaultdict(float)

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register_agent(self, agent: AgentIdentity) -> TrustScore:
        self._agents[agent.agent_id] = agent
        score = self._compute_score(agent.agent_id, initial=True,
                                    base=agent.base_trust)
        self._scores[agent.agent_id] = score
        return score

    # ------------------------------------------------------------------
    # Score retrieval
    # ------------------------------------------------------------------

    def get_score(self, agent_id: str) -> Optional[TrustScore]:
        return self._scores.get(agent_id)

    def get_level(self, agent_id: str) -> TrustLevel:
        s = self._scores.get(agent_id)
        return s.level if s else TrustLevel.CRITICAL

    # ------------------------------------------------------------------
    # Event-driven updates
    # ------------------------------------------------------------------

    def record_task_outcome(self, agent_id: str, success: bool) -> TrustScore:
        """Call after each task to update reliability."""
        self._task_outcomes[agent_id].append(success)
        return self._refresh(agent_id)

    def record_provenance(self, agent_id: str, quality: float) -> TrustScore:
        """
        quality: 0.0 (no evidence) to 1.0 (fully verifiable chain).
        """
        quality = max(0.0, min(1.0, quality))
        self._provenance_scores[agent_id].append(quality)
        return self._refresh(agent_id)

    def record_output(self, agent_id: str, output: str) -> TrustScore:
        """Record an output sample; used to compute consistency."""
        self._output_history[agent_id].append(output)
        return self._refresh(agent_id)

    def apply_anomaly(self, agent_id: str, anomaly_score: float) -> TrustScore:
        """
        Penalise the agent's behaviour component.
        anomaly_score 0–1; mapped to low/medium/high penalty.
        """
        cfg = self.config
        if anomaly_score >= 0.8:
            penalty = cfg.anomaly_penalty_high
        elif anomaly_score >= 0.5:
            penalty = cfg.anomaly_penalty_medium
        else:
            penalty = cfg.anomaly_penalty_low

        self._behaviour_penalties[agent_id] = min(
            1.0, self._behaviour_penalties[agent_id] + penalty
        )
        score = self._refresh(agent_id)
        event = BehaviourEvent(
            agent_id=agent_id,
            event_type="anomaly",
            details={"anomaly_score": anomaly_score, "penalty": penalty},
            anomaly_score=anomaly_score,
        )
        self._history[agent_id].append(event)
        return score

    def apply_recovery(self, agent_id: str) -> TrustScore:
        """Positive event: reduce accumulated behaviour penalty."""
        current = self._behaviour_penalties.get(agent_id, 0.0)
        self._behaviour_penalties[agent_id] = max(
            0.0, current - self.config.recovery_rate
        )
        return self._refresh(agent_id)

    def force_set(self, agent_id: str, score_value: float) -> TrustScore:
        """Hard override – used by the enforcement engine after confirmed attack."""
        score_value = max(self.config.trust_floor, min(1.0, score_value))
        s = self._scores.get(agent_id)
        if s:
            s.score = score_value
            s.timestamp = time.time()
        return s

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _compute_reliability(self, agent_id: str) -> float:
        outcomes = self._task_outcomes[agent_id]
        if not outcomes:
            return 0.7  # prior
        return sum(outcomes) / len(outcomes)

    def _compute_provenance(self, agent_id: str) -> float:
        scores = self._provenance_scores[agent_id]
        if not scores:
            return 0.7
        return sum(scores) / len(scores)

    def _compute_consistency(self, agent_id: str) -> float:
        """
        Approximate consistency: 1 minus normalised variance of output lengths.
        A very simple proxy; replace with embedding-based similarity in production.
        """
        outputs = self._output_history[agent_id]
        if len(outputs) < 2:
            return 0.7
        lengths = [len(o) for o in outputs]
        mean = sum(lengths) / len(lengths)
        if mean == 0:
            return 1.0
        variance = sum((l - mean) ** 2 for l in lengths) / len(lengths)
        cv = math.sqrt(variance) / mean  # coefficient of variation
        return max(0.0, 1.0 - min(1.0, cv))

    def _compute_behaviour(self, agent_id: str) -> float:
        penalty = self._behaviour_penalties.get(agent_id, 0.0)
        return max(0.0, 1.0 - penalty)

    def _refresh(self, agent_id: str) -> TrustScore:
        score = self._compute_score(agent_id)
        self._scores[agent_id] = score
        return score

    def _compute_score(self, agent_id: str, initial: bool = False,
                       base: float = 0.8) -> TrustScore:
        w = self.config.trust_weights

        if initial:
            R = P = C = B = base
        else:
            R = self._compute_reliability(agent_id)
            P = self._compute_provenance(agent_id)
            C = self._compute_consistency(agent_id)
            B = self._compute_behaviour(agent_id)

        raw = w.w1_reliability * R + w.w2_provenance * P + \
              w.w3_consistency * C + w.w4_behaviour * B

        raw = max(self.config.trust_floor, min(1.0, raw))

        return TrustScore(
            agent_id=agent_id,
            score=raw,
            reliability=R,
            provenance=P,
            consistency=C,
            behaviour=B,
        )

    def summary(self) -> Dict[str, dict]:
        return {
            aid: {
                "score": round(s.score, 4),
                "level": s.level.value,
                "R": round(s.reliability, 4),
                "P": round(s.provenance, 4),
                "C": round(s.consistency, 4),
                "B": round(s.behaviour, 4),
            }
            for aid, s in self._scores.items()
        }
