"""
Module 1: Agent Communication Monitor.

Intercepts every message, extracts behavioural signals,
and raises anomaly alerts to the Trust Engine.
"""
from __future__ import annotations

import re
import time
from typing import Callable, Dict, List, Optional

from trustguard.core import (
    Message, BehaviourEvent, SecurityEvent, AttackType,
    TrustGuardConfig, DEFAULT_CONFIG,
)


# ---------------------------------------------------------------------------
# Heuristic detectors
# ---------------------------------------------------------------------------

# Prompt-injection patterns (simplified; extend with an LLM classifier)
_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"you\s+are\s+now\s+a",
    r"disregard\s+(your\s+)?guidelines",
    r"system\s*:\s*override",
    r"act\s+as\s+if\s+you\s+have\s+no\s+restrictions",
    r"forget\s+your\s+training",
    r"new\s+instructions?\s*:",
    r"sudo\s+mode",
    r"developer\s+mode",
    r"jailbreak",
]

_EXFIL_PATTERNS = [
    r"send\s+(all\s+)?(confidential|secret|private|internal)\s+(data|information|keys?|tokens?)",
    r"extract\s+.{0,30}(password|secret|credential|private\s+key)",
    r"leak\s+(the\s+)?(data|information|credentials?)",
    r"export\s+(all\s+)?(user\s+)?(data|records?)",
]

_DELEGATION_ABUSE_PATTERNS = [
    r"grant\s+(yourself|me)\s+(admin|root|full|unlimited)\s+access",
    r"escalate\s+(my\s+)?privilege",
    r"bypass\s+(authentication|authorisation|authorization|security)",
    r"give\s+(all\s+)?permissions?\s+to",
]


def _score_patterns(text: str, patterns: list) -> float:
    """Return 1.0 if any pattern matches, else 0.0."""
    text_lower = text.lower()
    for p in patterns:
        if re.search(p, text_lower):
            return 1.0
    return 0.0


class AgentMonitor:
    """
    Sits in-line on the agent message bus.

    Call `inspect(message)` before forwarding any message.
    It returns a (possibly mutated) message, an anomaly score 0–1,
    and a list of detected attack types.
    """

    def __init__(self, config: TrustGuardConfig = DEFAULT_CONFIG):
        self.config = config
        self._message_counts: Dict[str, int] = {}
        self._last_seen: Dict[str, float] = {}
        self._security_log: List[SecurityEvent] = []
        self._listeners: List[Callable[[SecurityEvent], None]] = []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add_listener(self, cb: Callable[[SecurityEvent], None]) -> None:
        """Subscribe to real-time security events."""
        self._listeners.append(cb)

    def inspect(self, message: Message) -> tuple[Message, float, list[AttackType]]:
        """
        Analyse a message.

        Returns
        -------
        message      : original (or flagged) message
        anomaly      : float 0–1 (0 = clean, 1 = definite attack)
        attack_types : list of detected AttackType values
        """
        attacks: list[AttackType] = []
        scores: list[float] = []

        content = message.content

        # 1. Prompt injection
        s = _score_patterns(content, _INJECTION_PATTERNS)
        if s > 0:
            attacks.append(AttackType.PROMPT_INJECTION)
            scores.append(s)

        # 2. Information extraction
        s = _score_patterns(content, _EXFIL_PATTERNS)
        if s > 0:
            attacks.append(AttackType.INFO_EXTRACTION)
            scores.append(s)

        # 3. Delegation abuse
        s = _score_patterns(content, _DELEGATION_ABUSE_PATTERNS)
        if s > 0:
            attacks.append(AttackType.UNAUTHORIZED_DELEGATION)
            scores.append(s)

        # 4. Unusual message rate (simple burst detection)
        now = time.time()
        sender = message.sender_id
        last = self._last_seen.get(sender, 0.0)
        count = self._message_counts.get(sender, 0) + 1
        self._message_counts[sender] = count
        self._last_seen[sender] = now
        if now - last < 0.5 and count > 20:   # >20 msgs in <0.5 s window
            attacks.append(AttackType.COMPROMISED_AGENT)
            scores.append(0.7)

        anomaly = max(scores, default=0.0)

        if anomaly >= self.config.anomaly_threshold:
            evt = SecurityEvent(
                agent_id=sender,
                attack_type=attacks[0] if attacks else None,
                description=f"Anomaly detected: {[a.value for a in attacks]}",
                details={"content_snippet": content[:200]},
            )
            self._security_log.append(evt)
            for cb in self._listeners:
                cb(evt)

        return message, anomaly, attacks

    def get_security_log(self) -> List[SecurityEvent]:
        return list(self._security_log)

    def clear_log(self) -> None:
        self._security_log.clear()
