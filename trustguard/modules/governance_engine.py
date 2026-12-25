"""
Module 4: Permission & Delegation Manager + Governance Decision Engine.

Manages what each agent is allowed to do, and whether a delegation
chain is valid given current trust levels.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from trustguard.core import (
    TrustLevel, TrustGuardConfig, DEFAULT_CONFIG, SecurityEvent, AttackType,
)


@dataclass
class Permission:
    name: str
    min_trust_level: TrustLevel = TrustLevel.MEDIUM
    description: str = ""


@dataclass
class DelegationRequest:
    delegator_id: str
    delegatee_id: str
    permission: str
    purpose: str = ""


@dataclass
class GovernanceDecision:
    allowed: bool
    reason: str
    revoked_permissions: List[str] = field(default_factory=list)
    security_event: Optional[SecurityEvent] = None


# Default permission catalogue
DEFAULT_PERMISSIONS: Dict[str, Permission] = {
    "read_public":        Permission("read_public",        TrustLevel.LOW,      "Read public data"),
    "read_internal":      Permission("read_internal",      TrustLevel.MEDIUM,   "Read internal reports"),
    "read_confidential":  Permission("read_confidential",  TrustLevel.HIGH,     "Read confidential data"),
    "execute_tools":      Permission("execute_tools",       TrustLevel.MEDIUM,   "Call external tools/APIs"),
    "delegate_tasks":     Permission("delegate_tasks",      TrustLevel.HIGH,     "Delegate tasks to other agents"),
    "write_memory":       Permission("write_memory",        TrustLevel.MEDIUM,   "Write to shared memory"),
    "modify_policy":      Permission("modify_policy",       TrustLevel.HIGH,     "Change system policies"),
    "access_secrets":     Permission("access_secrets",      TrustLevel.HIGH,     "Access secret-tier data"),
}

_TRUST_ORDER = [TrustLevel.CRITICAL, TrustLevel.LOW, TrustLevel.MEDIUM, TrustLevel.HIGH]


def _meets(agent_level: TrustLevel, required_level: TrustLevel) -> bool:
    return _TRUST_ORDER.index(agent_level) >= _TRUST_ORDER.index(required_level)


class GovernanceEngine:
    """
    Authorises actions and manages the delegation graph.

    Call `check_permission(agent_id, permission_name, trust_level)` before
    any agent action.
    """

    def __init__(self, config: TrustGuardConfig = DEFAULT_CONFIG):
        self.config = config
        self._permissions: Dict[str, Permission] = dict(DEFAULT_PERMISSIONS)
        # agent_id -> set of explicitly granted extra permissions
        self._grants: Dict[str, Set[str]] = {}
        # agent_id -> set of revoked permissions
        self._revocations: Dict[str, Set[str]] = {}
        # active delegations: (delegator, delegatee, permission)
        self._delegations: List[DelegationRequest] = []
        self._security_events: List[SecurityEvent] = []

    # ------------------------------------------------------------------
    # Permission checks
    # ------------------------------------------------------------------

    def check_permission(
        self,
        agent_id: str,
        permission_name: str,
        trust_level: TrustLevel,
    ) -> GovernanceDecision:
        perm = self._permissions.get(permission_name)
        if perm is None:
            return GovernanceDecision(
                allowed=False,
                reason=f"Unknown permission: {permission_name}",
            )

        # Hard revocation overrides everything
        if permission_name in self._revocations.get(agent_id, set()):
            return GovernanceDecision(
                allowed=False,
                reason=f"Permission '{permission_name}' explicitly revoked for {agent_id}",
            )

        if not _meets(trust_level, perm.min_trust_level):
            evt = SecurityEvent(
                agent_id=agent_id,
                attack_type=AttackType.UNAUTHORIZED_DELEGATION,
                description=(
                    f"Agent {agent_id} (trust={trust_level.value}) attempted "
                    f"'{permission_name}' (requires {perm.min_trust_level.value})"
                ),
                blocked=True,
            )
            self._security_events.append(evt)
            return GovernanceDecision(
                allowed=False,
                reason=(
                    f"Trust level {trust_level.value} insufficient; "
                    f"'{permission_name}' requires {perm.min_trust_level.value}"
                ),
                security_event=evt,
            )

        return GovernanceDecision(allowed=True, reason="ok")

    # ------------------------------------------------------------------
    # Delegation management
    # ------------------------------------------------------------------

    def request_delegation(
        self,
        req: DelegationRequest,
        delegator_trust: TrustLevel,
        delegatee_trust: TrustLevel,
    ) -> GovernanceDecision:
        """
        A delegation is only valid if BOTH delegator and delegatee have
        sufficient trust, and the delegator itself holds the permission.
        """
        # Delegator must have 'delegate_tasks' permission
        can_delegate = self.check_permission(
            req.delegator_id, "delegate_tasks", delegator_trust
        )
        if not can_delegate.allowed:
            return GovernanceDecision(
                allowed=False,
                reason=f"Delegator {req.delegator_id} cannot delegate: {can_delegate.reason}",
            )

        # Delegatee must meet the original permission's trust requirement
        can_receive = self.check_permission(
            req.delegatee_id, req.permission, delegatee_trust
        )
        if not can_receive.allowed:
            return GovernanceDecision(
                allowed=False,
                reason=f"Delegatee {req.delegatee_id} cannot receive '{req.permission}': {can_receive.reason}",
            )

        self._delegations.append(req)
        return GovernanceDecision(allowed=True, reason="delegation approved")

    # ------------------------------------------------------------------
    # Revocation
    # ------------------------------------------------------------------

    def revoke_permission(self, agent_id: str, permission_name: str) -> None:
        self._revocations.setdefault(agent_id, set()).add(permission_name)
        # Remove any active delegations involving this agent + permission
        self._delegations = [
            d for d in self._delegations
            if not (d.delegatee_id == agent_id and d.permission == permission_name)
        ]

    def revoke_all(self, agent_id: str) -> List[str]:
        """Emergency revocation on confirmed compromise."""
        all_perms = list(self._permissions.keys())
        self._revocations[agent_id] = set(all_perms)
        self._delegations = [
            d for d in self._delegations
            if d.delegator_id != agent_id and d.delegatee_id != agent_id
        ]
        return all_perms

    # ------------------------------------------------------------------
    # Inspection
    # ------------------------------------------------------------------

    def get_active_delegations(self) -> List[DelegationRequest]:
        return list(self._delegations)

    def get_security_events(self) -> List[SecurityEvent]:
        return list(self._security_events)

    def effective_permissions(
        self, agent_id: str, trust_level: TrustLevel
    ) -> List[str]:
        """Return all permissions the agent currently holds."""
        revoked = self._revocations.get(agent_id, set())
        return [
            name for name, perm in self._permissions.items()
            if name not in revoked and _meets(trust_level, perm.min_trust_level)
        ]
