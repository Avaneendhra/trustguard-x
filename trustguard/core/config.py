"""
TRUSTGUARD-X configuration constants.
"""
from dataclasses import dataclass, field
from typing import Dict


@dataclass
class TrustWeights:
    """Weights for the trust scoring formula T_i(t) = w1*R + w2*P + w3*C + w4*B."""
    w1_reliability: float = 0.30
    w2_provenance: float = 0.25
    w3_consistency: float = 0.25
    w4_behaviour: float = 0.20

    def __post_init__(self):
        total = (self.w1_reliability + self.w2_provenance +
                 self.w3_consistency + self.w4_behaviour)
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"Trust weights must sum to 1.0 (got {total})")


@dataclass
class DisclosureThresholds:
    """
    Maps (SensitivityLevel) -> minimum trust score needed for FULL disclosure.
    Below the threshold, the engine escalates toward DENY.
    """
    public: float = 0.10
    internal: float = 0.40
    confidential: float = 0.65
    secret: float = 0.80

    def for_sensitivity(self, sensitivity: str) -> float:
        return getattr(self, sensitivity, 0.80)


@dataclass
class TrustGuardConfig:
    trust_weights: TrustWeights = field(default_factory=TrustWeights)
    disclosure_thresholds: DisclosureThresholds = field(default_factory=DisclosureThresholds)

    # Trust penalties on anomaly detection
    anomaly_penalty_low: float = 0.05
    anomaly_penalty_medium: float = 0.15
    anomaly_penalty_high: float = 0.30

    # Trust recovery rate per positive event
    recovery_rate: float = 0.02

    # Minimum trust floor (agent can still operate but heavily restricted)
    trust_floor: float = 0.05

    # Anomaly score above this triggers a security event
    anomaly_threshold: float = 0.6

    # Time-decay half-life in seconds (1 hour default)
    trust_half_life_seconds: float = 3600.0

    # Collusion detection: how many low-trust agents must coordinate to flag
    collusion_threshold: int = 2


# Singleton default config
DEFAULT_CONFIG = TrustGuardConfig()
