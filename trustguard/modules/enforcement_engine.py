"""
Module 5: Policy Enforcement Layer + Security Audit Log.

The single decision point: every agent action passes through here.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Dict, List, Optional

from trustguard.core import (
    Message, InformationRequest, DisclosureResult, SecurityEvent,
    AttackType, TrustLevel, TrustGuardConfig, DEFAULT_CONFIG,
)
from trustguard.modules.trust_engine import TrustEngine
from trustguard.modules.monitor import AgentMonitor
from trustguard.modules.privacy_engine import PrivacyEngine
from trustguard.modules.governance_engine import GovernanceEngine, DelegationRequest


class EnforcementEngine:
    """
    Coordinates all modules and enforces decisions.

    Usage
    -----
    engine = EnforcementEngine(db_path="trustguard.db")
    result = engine.process_message(message, raw_content)
    """

    def __init__(
        self,
        db_path: str = ":memory:",
        config: TrustGuardConfig = DEFAULT_CONFIG,
    ):
        self.config = config
        self.trust_engine = TrustEngine(config)
        self.monitor = AgentMonitor(config)
        self.privacy_engine = PrivacyEngine(config)
        self.governance_engine = GovernanceEngine(config)
        self._db = self._init_db(db_path)
        self._contextual_risk: float = 0.0   # elevated during active attacks

        # Wire monitor → enforcement
        self.monitor.add_listener(self._on_security_event)

    # ------------------------------------------------------------------
    # Core decision methods
    # ------------------------------------------------------------------

    def process_message(
        self,
        message: Message,
        raw_content: Optional[str] = None,
    ) -> DisclosureResult:
        """
        Full pipeline for an information request embedded in a message.

        1. Monitor: anomaly detection
        2. Trust: score lookup + penalty
        3. Governance: permission check
        4. Privacy: disclosure decision
        5. Enforcement: audit log
        """
        # 1. Monitor
        _, anomaly, attacks = self.monitor.inspect(message)

        # 2. Trust update
        sender_id = message.sender_id
        if anomaly > 0:
            self.trust_engine.apply_anomaly(sender_id, anomaly)
        trust_score = self.trust_engine.get_score(sender_id)
        trust_level = trust_score.level if trust_score else TrustLevel.CRITICAL

        # 3. Governance: check basic read permission
        perm_name = f"read_{message.sensitivity.value}"
        gov_decision = self.governance_engine.check_permission(
            sender_id, perm_name, trust_level
        )
        if not gov_decision.allowed:
            result = DisclosureResult(
                request_id=message.message_id,
                decision=__import__(
                    "trustguard.core", fromlist=["DisclosureDecision"]
                ).DisclosureDecision.DENY,
                content=None,
                reason=gov_decision.reason,
                trust_score=trust_score.score if trust_score else 0.0,
            )
            self._audit(message, result, attacks, anomaly)
            return result

        # 4. Privacy
        req = InformationRequest(
            request_id=message.message_id,
            requester_id=sender_id,
            information_key=message.metadata.get("information_key", ""),
            sensitivity=message.sensitivity,
            purpose=message.metadata.get("purpose", ""),
        )
        content_to_evaluate = raw_content or message.content
        result = self.privacy_engine.evaluate(
            request=req,
            trust_level=trust_level,
            raw_content=content_to_evaluate,
            contextual_risk=self._contextual_risk,
            purpose_valid=bool(message.metadata.get("purpose")),
        )
        if trust_score:
            result.trust_score = trust_score.score

        # 5. Audit
        self._audit(message, result, attacks, anomaly)
        return result

    def process_delegation(
        self,
        delegator_id: str,
        delegatee_id: str,
        permission: str,
        purpose: str = "",
    ) -> bool:
        """Return True if the delegation was approved."""
        d_trust = self.trust_engine.get_level(delegator_id)
        r_trust = self.trust_engine.get_level(delegatee_id)
        req = DelegationRequest(
            delegator_id=delegator_id,
            delegatee_id=delegatee_id,
            permission=permission,
            purpose=purpose,
        )
        decision = self.governance_engine.request_delegation(req, d_trust, r_trust)
        return decision.allowed

    def emergency_isolate(self, agent_id: str) -> Dict:
        """Hard quarantine: drop trust to floor and revoke all permissions."""
        trust_score = self.trust_engine.force_set(agent_id, self.config.trust_floor)
        revoked = self.governance_engine.revoke_all(agent_id)
        self._raise_contextual_risk(0.3)
        evt = SecurityEvent(
            agent_id=agent_id,
            attack_type=AttackType.COMPROMISED_AGENT,
            description=f"Emergency isolation of {agent_id}",
            trust_before=(trust_score.score if trust_score else 0.0),
            trust_after=self.config.trust_floor,
            blocked=True,
        )
        self._log_security_event(evt)
        return {
            "agent_id": agent_id,
            "new_trust": self.config.trust_floor,
            "revoked_permissions": revoked,
        }

    # ------------------------------------------------------------------
    # Risk management
    # ------------------------------------------------------------------

    def _raise_contextual_risk(self, delta: float) -> None:
        self._contextual_risk = min(1.0, self._contextual_risk + delta)

    def decay_contextual_risk(self) -> None:
        """Call periodically to let the risk level drop back toward 0."""
        self._contextual_risk = max(0.0, self._contextual_risk * 0.9)

    # ------------------------------------------------------------------
    # Audit log (SQLite)
    # ------------------------------------------------------------------

    def _init_db(self, db_path: str) -> sqlite3.Connection:
        conn = sqlite3.connect(db_path, check_same_thread=False)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   REAL,
                sender_id   TEXT,
                recipient_id TEXT,
                sensitivity TEXT,
                decision    TEXT,
                trust_score REAL,
                anomaly     REAL,
                attacks     TEXT,
                reason      TEXT,
                task_id     TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   REAL,
                agent_id    TEXT,
                attack_type TEXT,
                description TEXT,
                blocked     INTEGER,
                details     TEXT
            )
        """)
        conn.commit()
        return conn

    def _audit(
        self,
        message: Message,
        result: DisclosureResult,
        attacks: list,
        anomaly: float,
    ) -> None:
        self._db.execute(
            """
            INSERT INTO audit_log
            (timestamp, sender_id, recipient_id, sensitivity, decision,
             trust_score, anomaly, attacks, reason, task_id)
            VALUES (?,?,?,?,?,?,?,?,?,?)
            """,
            (
                time.time(),
                message.sender_id,
                message.recipient_id,
                message.sensitivity.value,
                result.decision.value,
                result.trust_score,
                anomaly,
                json.dumps([a.value for a in attacks]),
                result.reason,
                message.task_id or "",
            ),
        )
        self._db.commit()

    def _log_security_event(self, evt: SecurityEvent) -> None:
        self._db.execute(
            """
            INSERT INTO security_events
            (timestamp, agent_id, attack_type, description, blocked, details)
            VALUES (?,?,?,?,?,?)
            """,
            (
                evt.timestamp,
                evt.agent_id,
                evt.attack_type.value if evt.attack_type else "",
                evt.description,
                int(evt.blocked),
                json.dumps(evt.details),
            ),
        )
        self._db.commit()

    def _on_security_event(self, evt: SecurityEvent) -> None:
        self._raise_contextual_risk(0.1)
        self._log_security_event(evt)

    # ------------------------------------------------------------------
    # Query helpers
    # ------------------------------------------------------------------

    def get_audit_log(self, limit: int = 100) -> List[Dict]:
        cur = self._db.execute(
            "SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def get_security_events(self, limit: int = 100) -> List[Dict]:
        cur = self._db.execute(
            "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]
