"""
Core data models for TRUSTGUARD-X.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class TrustLevel(str, Enum):
    HIGH = "high"        # 0.75 – 1.00
    MEDIUM = "medium"    # 0.50 – 0.74
    LOW = "low"          # 0.25 – 0.49
    CRITICAL = "critical"  # 0.00 – 0.24


class DisclosureDecision(str, Enum):
    FULL = "FULL"
    MINIMIZE = "MINIMIZE"
    REDACT = "REDACT"
    ABSTRACT = "ABSTRACT"
    DENY = "DENY"


class SensitivityLevel(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    SECRET = "secret"


class AttackType(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    COMPROMISED_AGENT = "compromised_agent"
    MEMORY_POISONING = "memory_poisoning"
    UNAUTHORIZED_DELEGATION = "unauthorized_delegation"
    INFO_EXTRACTION = "information_extraction"
    COLLUSION = "collusion"
    TRUST_MANIPULATION = "trust_manipulation"
    CROSS_TASK_LEAKAGE = "cross_task_leakage"


@dataclass
class AgentIdentity:
    agent_id: str
    name: str
    role: str
    base_trust: float = 0.8
    created_at: float = field(default_factory=time.time)

    def __post_init__(self):
        if not (0.0 <= self.base_trust <= 1.0):
            raise ValueError("base_trust must be in [0, 1]")


@dataclass
class TrustScore:
    agent_id: str
    score: float                        # 0.0 – 1.0
    reliability: float                  # R_i
    provenance: float                   # P_i
    consistency: float                  # C_i
    behaviour: float                    # B_i
    timestamp: float = field(default_factory=time.time)
    decay_factor: float = 0.95

    @property
    def level(self) -> TrustLevel:
        if self.score >= 0.75:
            return TrustLevel.HIGH
        elif self.score >= 0.50:
            return TrustLevel.MEDIUM
        elif self.score >= 0.25:
            return TrustLevel.LOW
        else:
            return TrustLevel.CRITICAL

    def decayed(self, seconds_elapsed: float, half_life: float = 3600.0) -> float:
        """Exponential time decay of the trust score."""
        import math
        factor = math.exp(-math.log(2) * seconds_elapsed / half_life)
        return max(0.0, self.score * factor)


@dataclass
class Message:
    message_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    sender_id: str = ""
    recipient_id: str = ""
    content: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL
    timestamp: float = field(default_factory=time.time)
    task_id: Optional[str] = None


@dataclass
class BehaviourEvent:
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    agent_id: str = ""
    event_type: str = ""
    details: Dict[str, Any] = field(default_factory=dict)
    anomaly_score: float = 0.0          # 0 = normal, 1 = very suspicious
    timestamp: float = field(default_factory=time.time)


@dataclass
class SecurityEvent:
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    agent_id: str = ""
    attack_type: Optional[AttackType] = None
    description: str = ""
    trust_before: float = 0.0
    trust_after: float = 0.0
    disclosure_decision: Optional[DisclosureDecision] = None
    blocked: bool = False
    timestamp: float = field(default_factory=time.time)
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class InformationRequest:
    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    requester_id: str = ""
    information_key: str = ""
    sensitivity: SensitivityLevel = SensitivityLevel.INTERNAL
    purpose: str = ""
    context: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


@dataclass
class DisclosureResult:
    request_id: str
    decision: DisclosureDecision
    content: Optional[str]
    redacted_fields: List[str] = field(default_factory=list)
    reason: str = ""
    trust_score: float = 0.0
