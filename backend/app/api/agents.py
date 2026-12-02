import base64
import hashlib

from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.authorization_db import AuthorizationDecisionDB
from backend.app.models.agent_activity_db import AgentActivityDB
from backend.app.services.authorization_audit import derive_decision_status, normalize_datetime
from backend.app.models.agent_db import AgentDB
from backend.app.models.agent_timeline import AgentTimelineResponse
from backend.app.models.agent import (
    AgentRegistrationRequest,
    AgentRegistrationResponse,
    AgentChallengeResponse,
    AgentChallengeVerifyRequest,
    AgentVerificationResponse,
)
from backend.app.services.agent_authentication import (
    create_agent_challenge,
    verify_agent_challenge,
)


router = APIRouter(
    prefix="/agents",
    tags=["SENTINEL-X Agent Identity"]
)


def get_agent_or_404(agent_id: str, db: Session):
    agent = db.get(AgentDB, agent_id)

    if agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found"
        )

    return agent


def serialize_agent(agent: AgentDB):
    return {
        "agent_id": agent.agent_id,
        "agent_name": agent.agent_name,
        "agent_type": agent.agent_type,
        "owner_identity": agent.owner_identity,
        "key_fingerprint": agent.key_fingerprint,
        "status": agent.status,
        "created_at": agent.created_at,
    }


@router.post(
    "/",
    response_model=AgentRegistrationResponse,
    status_code=201
)
def register_agent(
    request: AgentRegistrationRequest,
    db: Session = Depends(get_db)
):
    try:
        public_key_bytes = base64.b64decode(
            request.public_key,
            validate=True
        )
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=422,
            detail="Invalid Base64 public key"
        )

    if len(public_key_bytes) != 32:
        raise HTTPException(
            status_code=422,
            detail="Ed25519 public key must be exactly 32 bytes"
        )

    fingerprint = hashlib.sha256(
        public_key_bytes
    ).hexdigest()

    agent = AgentDB(
        agent_id=str(uuid4()),
        agent_name=request.agent_name,
        agent_type=request.agent_type,
        owner_identity=request.owner_identity,
        public_key=request.public_key,
        key_fingerprint=fingerprint,
        status="ACTIVE",
        created_at=datetime.now(timezone.utc),
        revoked_at=None,
    )

    db.add(agent)

    try:
        db.commit()
        db.refresh(agent)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="An agent with this public key is already registered"
        )

    return serialize_agent(agent)


@router.get("/")
def list_agents(
    db: Session = Depends(get_db)
):
    agents = (
        db.query(AgentDB)
        .order_by(AgentDB.created_at.desc())
        .all()
    )

    return {
        "total": len(agents),
        "agents": [
            serialize_agent(agent)
            for agent in agents
        ]
    }


@router.get(
    "/{agent_id}",
    response_model=AgentRegistrationResponse
)
def get_agent(
    agent_id: str,
    db: Session = Depends(get_db)
):
    agent = get_agent_or_404(agent_id, db)

    return serialize_agent(agent)


@router.post(
    "/{agent_id}/challenge",
    response_model=AgentChallengeResponse
)
def issue_agent_challenge(
    agent_id: str,
    db: Session = Depends(get_db)
):
    try:
        challenge = create_agent_challenge(
            db,
            agent_id
        )
    except ValueError as exc:
        message = str(exc)

        if "not found" in message.lower():
            status_code = 404
        else:
            status_code = 403

        raise HTTPException(
            status_code=status_code,
            detail=message
        )

    return challenge


@router.post(
    "/{agent_id}/verify",
    response_model=AgentVerificationResponse
)
def authenticate_agent(
    agent_id: str,
    request: AgentChallengeVerifyRequest,
    db: Session = Depends(get_db)
):
    get_agent_or_404(agent_id, db)

    try:
        verify_agent_challenge(
            db=db,
            agent_id=agent_id,
            challenge_id=request.challenge_id,
            signature_b64=request.signature,
        )

    except ValueError as exc:
        message = str(exc)

        if "not active" in message.lower():
            status_code = 403
        else:
            status_code = 400

        raise HTTPException(
            status_code=status_code,
            detail=message
        )

    return {
        "authenticated": True,
        "agent_id": agent_id,
        "status": "VERIFIED",
        "message": "Agent identity successfully verified."
    }


@router.post("/{agent_id}/revoke")
def revoke_agent(
    agent_id: str,
    db: Session = Depends(get_db)
):
    agent = get_agent_or_404(agent_id, db)

    if agent.status != "REVOKED":
        agent.status = "REVOKED"
        agent.revoked_at = datetime.now(timezone.utc)

        db.commit()
        db.refresh(agent)

    return {
        "agent_id": agent.agent_id,
        "status": agent.status,
        "revoked_at": agent.revoked_at,
        "message": "Agent has been revoked."
    }


# --------------------------------------------------
# STAGE 4B: AGENT SECURITY TIMELINE
# --------------------------------------------------

@router.get("/{agent_id}/timeline", response_model=AgentTimelineResponse)
def get_agent_security_timeline(
    agent_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    get_agent_or_404(agent_id, db)

    decisions = (
        db.query(AuthorizationDecisionDB)
        .filter(AuthorizationDecisionDB.agent_id == agent_id)
        .all()
    )

    activities = (
        db.query(AgentActivityDB)
        .filter(AgentActivityDB.agent_id == agent_id)
        .all()
    )

    events = []

    for decision in decisions:
        events.append({
            "event_type": "AUTHORIZATION_DECISION",
            "event_id": decision.decision_id,
            "agent_id": decision.agent_id,
            "timestamp": decision.timestamp,
            "action": decision.action,
            "resource": decision.resource,
            "decision": decision.decision,
            "reason": decision.reason,
            "policy_id": decision.policy_id,
            "lifecycle_status": derive_decision_status(decision),
            "expires_at": decision.expires_at,
            "consumed_at": decision.consumed_at,
        })

    for activity in activities:
        events.append({
            "event_type": "AGENT_ACTIVITY",
            "event_id": activity.activity_id,
            "agent_id": activity.agent_id,
            "timestamp": activity.timestamp,
            "authorization_decision_id": activity.authorization_decision_id,
            "action": activity.action,
            "resource": activity.resource,
            "authorization_status": activity.authorization_status,
            "execution_status": activity.execution_status,
            "observed_effect": activity.observed_effect,
            "sha256_hash": activity.sha256_hash,
        })

    events.sort(
        key=lambda event: normalize_datetime(event["timestamp"]),
        reverse=True,
    )

    total = len(events)
    paginated_events = events[offset:offset + limit]

    return {
        "agent_id": agent_id,
        "total_events": total,
        "limit": limit,
        "offset": offset,
        "events": paginated_events,
    }
