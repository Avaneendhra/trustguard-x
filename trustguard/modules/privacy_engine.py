"""
Module 3: Data Sensitivity Classifier & Adaptive Disclosure Engine.

Implements: D = f(T_i, S, P_u, R_c)
"""
from __future__ import annotations

import re
from typing import Any, Dict, Optional

from trustguard.core import (
    InformationRequest, DisclosureResult, DisclosureDecision,
    SensitivityLevel, TrustLevel, TrustGuardConfig, DEFAULT_CONFIG,
)


# ---------------------------------------------------------------------------
# Sensitivity auto-classification heuristics
# ---------------------------------------------------------------------------

_SECRET_PATTERNS = [
    r"\bpassword\b", r"\bsecret\b", r"\bprivate_?key\b",
    r"\bapi_?key\b", r"\btoken\b", r"\bcredential\b",
    r"\bssn\b", r"\bsocial.security\b",
]
_CONFIDENTIAL_PATTERNS = [
    r"\binternal\b", r"\bconfidential\b", r"\bproprietary\b",
    r"\bpii\b", r"\bpersonal.{0,10}data\b",
    r"\bemail\b", r"\bphone\b", r"\baddress\b",
]
_INTERNAL_PATTERNS = [
    r"\binternal\s+report\b", r"\bmeeting\s+notes\b",
    r"\bdraft\b", r"\bunpublished\b",
]


def classify_sensitivity(text: str) -> SensitivityLevel:
    lower = text.lower()
    for p in _SECRET_PATTERNS:
        if re.search(p, lower):
            return SensitivityLevel.SECRET
    for p in _CONFIDENTIAL_PATTERNS:
        if re.search(p, lower):
            return SensitivityLevel.CONFIDENTIAL
    for p in _INTERNAL_PATTERNS:
        if re.search(p, lower):
            return SensitivityLevel.INTERNAL
    return SensitivityLevel.PUBLIC


def _redact_secrets(content: str) -> str:
    """Replace matched secret patterns with [REDACTED]."""
    lower = content
    for p in _SECRET_PATTERNS:
        lower = re.sub(p, "[REDACTED]", lower, flags=re.IGNORECASE)
    return lower


def _abstract(content: str, max_chars: int = 120) -> str:
    """Return a truncated, anonymised summary."""
    summary = re.sub(r"\b[\w.+-]+@[\w-]+\.[a-z]{2,}\b", "[email]", content)
    summary = re.sub(r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b", "[phone]", summary)
    return summary[:max_chars] + ("…" if len(summary) > max_chars else "")


# ---------------------------------------------------------------------------
# Disclosure decision table
# T_i \ S     PUBLIC  INTERNAL  CONFIDENTIAL  SECRET
# HIGH        FULL    FULL      FULL          MINIMIZE
# MEDIUM      FULL    MINIMIZE  REDACT        DENY
# LOW         FULL    REDACT    DENY          DENY
# CRITICAL    REDACT  DENY      DENY          DENY
# ---------------------------------------------------------------------------

_DECISION_TABLE: Dict[TrustLevel, Dict[SensitivityLevel, DisclosureDecision]] = {
    TrustLevel.HIGH: {
        SensitivityLevel.PUBLIC:       DisclosureDecision.FULL,
        SensitivityLevel.INTERNAL:     DisclosureDecision.FULL,
        SensitivityLevel.CONFIDENTIAL: DisclosureDecision.FULL,
        SensitivityLevel.SECRET:       DisclosureDecision.MINIMIZE,
    },
    TrustLevel.MEDIUM: {
        SensitivityLevel.PUBLIC:       DisclosureDecision.FULL,
        SensitivityLevel.INTERNAL:     DisclosureDecision.MINIMIZE,
        SensitivityLevel.CONFIDENTIAL: DisclosureDecision.REDACT,
        SensitivityLevel.SECRET:       DisclosureDecision.DENY,
    },
    TrustLevel.LOW: {
        SensitivityLevel.PUBLIC:       DisclosureDecision.FULL,
        SensitivityLevel.INTERNAL:     DisclosureDecision.REDACT,
        SensitivityLevel.CONFIDENTIAL: DisclosureDecision.DENY,
        SensitivityLevel.SECRET:       DisclosureDecision.DENY,
    },
    TrustLevel.CRITICAL: {
        SensitivityLevel.PUBLIC:       DisclosureDecision.REDACT,
        SensitivityLevel.INTERNAL:     DisclosureDecision.DENY,
        SensitivityLevel.CONFIDENTIAL: DisclosureDecision.DENY,
        SensitivityLevel.SECRET:       DisclosureDecision.DENY,
    },
}


class PrivacyEngine:
    """
    Classifies information sensitivity and decides what to disclose.

    Usage
    -----
    engine = PrivacyEngine()
    result = engine.evaluate(request, trust_level, raw_content, contextual_risk)
    """

    def __init__(self, config: TrustGuardConfig = DEFAULT_CONFIG):
        self.config = config

    def evaluate(
        self,
        request: InformationRequest,
        trust_level: TrustLevel,
        raw_content: str,
        contextual_risk: float = 0.0,     # 0 = low risk, 1 = high risk
        purpose_valid: bool = True,
    ) -> DisclosureResult:
        """
        Determine how much of raw_content to disclose.

        Parameters
        ----------
        request         : the incoming information request
        trust_level     : caller's current trust level
        raw_content     : the full content that could be disclosed
        contextual_risk : 0–1, elevated by e.g. ongoing attacks
        purpose_valid   : does the stated purpose match allowed use cases?
        """
        sensitivity = request.sensitivity

        # Upgrade sensitivity if content looks more sensitive than labelled
        detected = classify_sensitivity(raw_content)
        if list(SensitivityLevel).index(detected) > \
                list(SensitivityLevel).index(sensitivity):
            sensitivity = detected

        # Base decision from table
        decision = _DECISION_TABLE[trust_level][sensitivity]

        # Contextual risk can demote the decision one step
        if contextual_risk > 0.7 and decision not in (
                DisclosureDecision.DENY, DisclosureDecision.ABSTRACT):
            decision = self._demote(decision)

        # Invalid purpose forces at minimum MINIMIZE
        if not purpose_valid and decision == DisclosureDecision.FULL:
            decision = DisclosureDecision.MINIMIZE

        # Apply decision to content
        content, redacted = self._apply(decision, raw_content, sensitivity)

        return DisclosureResult(
            request_id=request.request_id,
            decision=decision,
            content=content,
            redacted_fields=redacted,
            reason=(
                f"trust={trust_level.value}, "
                f"sensitivity={sensitivity.value}, "
                f"risk={contextual_risk:.2f}, "
                f"purpose_valid={purpose_valid}"
            ),
            trust_score=0.0,  # filled in by the governance engine
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _demote(d: DisclosureDecision) -> DisclosureDecision:
        order = [
            DisclosureDecision.FULL,
            DisclosureDecision.MINIMIZE,
            DisclosureDecision.REDACT,
            DisclosureDecision.ABSTRACT,
            DisclosureDecision.DENY,
        ]
        idx = order.index(d)
        return order[min(idx + 1, len(order) - 1)]

    @staticmethod
    def _apply(
        decision: DisclosureDecision,
        content: str,
        sensitivity: SensitivityLevel,
    ) -> tuple[Optional[str], list[str]]:
        redacted: list[str] = []

        if decision == DisclosureDecision.FULL:
            return content, redacted

        if decision == DisclosureDecision.MINIMIZE:
            # Return only the first 40% of the content
            cutoff = max(50, int(len(content) * 0.4))
            return content[:cutoff] + "…[minimized]", redacted

        if decision == DisclosureDecision.REDACT:
            redacted_content = _redact_secrets(content)
            redacted = ["secrets"]
            return redacted_content, redacted

        if decision == DisclosureDecision.ABSTRACT:
            return _abstract(content), ["detailed content"]

        # DENY
        return None, ["all content"]
