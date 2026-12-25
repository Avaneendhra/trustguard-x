"""
FastAPI Governance API for TRUSTGUARD-X.

Endpoints
---------
POST /agents/register          Register a new agent
GET  /agents/{id}/trust        Get current trust score
POST /agents/{id}/anomaly      Report anomaly (penalise trust)
POST /agents/{id}/isolate      Emergency isolation
POST /messages/process         Process a message / information request
POST /delegations              Request a delegation
GET  /audit                    Query audit log
GET  /security-events          Query security events
GET  /dashboard/summary        Live dashboard summary
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from trustguard.core import (
    AgentIdentity, Message, SensitivityLevel, TrustGuardConfig,
)
from trustguard.modules.enforcement_engine import EnforcementEngine

app = FastAPI(
    title="TRUSTGUARD-X Governance API",
    description="Trust-conditioned information-flow governance for multi-agent AI systems.",
    version="0.1.0",
)

# Single shared engine instance; in production, inject via DI
_engine = EnforcementEngine(db_path="trustguard.db")


# ---------------------------------------------------------------------------
# Request / response schemas
# ---------------------------------------------------------------------------

class RegisterAgentRequest(BaseModel):
    agent_id: str
    name: str
    role: str
    base_trust: float = Field(0.8, ge=0.0, le=1.0)


class ProcessMessageRequest(BaseModel):
    sender_id: str
    recipient_id: str
    content: str
    sensitivity: str = "internal"
    purpose: Optional[str] = None
    information_key: Optional[str] = None
    raw_content: Optional[str] = None
    task_id: Optional[str] = None


class AnomalyRequest(BaseModel):
    anomaly_score: float = Field(..., ge=0.0, le=1.0)


class DelegationRequest(BaseModel):
    delegator_id: str
    delegatee_id: str
    permission: str
    purpose: str = ""


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.post("/agents/register")
def register_agent(req: RegisterAgentRequest) -> Dict[str, Any]:
    identity = AgentIdentity(
        agent_id=req.agent_id,
        name=req.name,
        role=req.role,
        base_trust=req.base_trust,
    )
    score = _engine.trust_engine.register_agent(identity)
    return {
        "agent_id": req.agent_id,
        "trust_score": score.score,
        "trust_level": score.level.value,
    }


@app.get("/agents/{agent_id}/trust")
def get_trust(agent_id: str) -> Dict[str, Any]:
    score = _engine.trust_engine.get_score(agent_id)
    if not score:
        raise HTTPException(404, f"Agent {agent_id} not found")
    return {
        "agent_id": agent_id,
        "score":    round(score.score, 4),
        "level":    score.level.value,
        "R": round(score.reliability, 4),
        "P": round(score.provenance, 4),
        "C": round(score.consistency, 4),
        "B": round(score.behaviour, 4),
    }


@app.post("/agents/{agent_id}/anomaly")
def report_anomaly(agent_id: str, req: AnomalyRequest) -> Dict[str, Any]:
    score = _engine.trust_engine.apply_anomaly(agent_id, req.anomaly_score)
    return {"agent_id": agent_id, "new_score": round(score.score, 4), "level": score.level.value}


@app.post("/agents/{agent_id}/isolate")
def isolate_agent(agent_id: str) -> Dict[str, Any]:
    return _engine.emergency_isolate(agent_id)


@app.post("/messages/process")
def process_message(req: ProcessMessageRequest) -> Dict[str, Any]:
    try:
        sensitivity = SensitivityLevel(req.sensitivity)
    except ValueError:
        raise HTTPException(422, f"Unknown sensitivity level: {req.sensitivity}")

    msg = Message(
        sender_id=req.sender_id,
        recipient_id=req.recipient_id,
        content=req.content,
        sensitivity=sensitivity,
        metadata={
            "purpose": req.purpose or "",
            "information_key": req.information_key or "",
        },
        task_id=req.task_id,
    )
    result = _engine.process_message(msg, req.raw_content)
    return {
        "decision":    result.decision.value,
        "content":     result.content,
        "redacted":    result.redacted_fields,
        "trust_score": round(result.trust_score, 4),
        "reason":      result.reason,
    }


@app.post("/delegations")
def request_delegation(req: DelegationRequest) -> Dict[str, Any]:
    approved = _engine.process_delegation(
        delegator_id=req.delegator_id,
        delegatee_id=req.delegatee_id,
        permission=req.permission,
        purpose=req.purpose,
    )
    return {"approved": approved}


@app.get("/audit")
def get_audit(limit: int = 50) -> List[Dict[str, Any]]:
    return _engine.get_audit_log(limit=limit)


@app.get("/security-events")
def get_security_events(limit: int = 50) -> List[Dict[str, Any]]:
    return _engine.get_security_events(limit=limit)


@app.get("/dashboard/summary")
def dashboard_summary() -> Dict[str, Any]:
    trust_summary = _engine.trust_engine.summary()
    audit = _engine.get_audit_log(limit=20)
    events = _engine.get_security_events(limit=10)
    return {
        "agents":          trust_summary,
        "contextual_risk": round(_engine._contextual_risk, 4),
        "recent_audit":    audit,
        "recent_security_events": events,
    }
