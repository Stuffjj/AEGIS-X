
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.agent_db import AgentDB
from backend.app.models.authorization import (
    AuthorizationPolicyCreate,
    AuthorizationPolicyResponse,
    AuthorizationRequest,
    AuthorizationDecisionResponse,
)
from backend.app.models.authorization_db import (
    AuthorizationPolicyDB,
    AuthorizationDecisionDB,
)
from backend.app.services.authorization_engine import evaluate_authorization


router = APIRouter(
    prefix="/authorization",
    tags=["SENTINEL-X Authorization"],
)


# --------------------------------------------------
# CREATE AUTHORIZATION POLICY
# --------------------------------------------------

@router.post(
    "/policies",
    response_model=AuthorizationPolicyResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_authorization_policy(
    request: AuthorizationPolicyCreate,
    db: Session = Depends(get_db),
):
    if request.scope_type == "AGENT":
        agent = (
            db.query(AgentDB)
            .filter(AgentDB.agent_id == request.agent_id)
            .first()
        )

        if agent is None:
            raise HTTPException(
                status_code=404,
                detail="Agent not found.",
            )

    policy = AuthorizationPolicyDB(
        policy_id=str(uuid4()),
        policy_name=request.policy_name,
        scope_type=request.scope_type,
        agent_type=request.agent_type,
        agent_id=request.agent_id,
        action=request.action,
        resource=request.resource,
        effect=request.effect,
        enabled=request.enabled,
    )

    try:
        db.add(policy)
        db.commit()
        db.refresh(policy)
        return policy

    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Policy name already exists or policy data violates a database constraint.",
        )


# --------------------------------------------------
# LIST AUTHORIZATION POLICIES
# --------------------------------------------------

@router.get(
    "/policies",
    response_model=list[AuthorizationPolicyResponse],
)
def list_authorization_policies(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    return (
        db.query(AuthorizationPolicyDB)
        .order_by(AuthorizationPolicyDB.created_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


# --------------------------------------------------
# GET ONE AUTHORIZATION POLICY
# --------------------------------------------------

@router.get(
    "/policies/{policy_id}",
    response_model=AuthorizationPolicyResponse,
)
def get_authorization_policy(
    policy_id: str,
    db: Session = Depends(get_db),
):
    policy = (
        db.query(AuthorizationPolicyDB)
        .filter(AuthorizationPolicyDB.policy_id == policy_id)
        .first()
    )

    if policy is None:
        raise HTTPException(
            status_code=404,
            detail="Authorization policy not found.",
        )

    return policy


# --------------------------------------------------
# ENABLE OR DISABLE POLICY
# --------------------------------------------------

@router.patch("/policies/{policy_id}/status")
def update_authorization_policy_status(
    policy_id: str,
    enabled: bool,
    db: Session = Depends(get_db),
):
    policy = (
        db.query(AuthorizationPolicyDB)
        .filter(AuthorizationPolicyDB.policy_id == policy_id)
        .first()
    )

    if policy is None:
        raise HTTPException(
            status_code=404,
            detail="Authorization policy not found.",
        )

    policy.enabled = enabled
    db.commit()
    db.refresh(policy)

    return {
        "policy_id": policy.policy_id,
        "enabled": policy.enabled,
        "message": "Authorization policy status updated.",
    }


# --------------------------------------------------
# EVALUATE AUTHORIZATION REQUEST
# --------------------------------------------------

@router.post(
    "/evaluate",
    response_model=AuthorizationDecisionResponse,
)
def evaluate_authorization_request(
    request: AuthorizationRequest,
    db: Session = Depends(get_db),
):
    try:
        return evaluate_authorization(db, request)

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Authorization evaluation failed.",
        )


# --------------------------------------------------
# LIST AUTHORIZATION DECISION AUDIT RECORDS
# --------------------------------------------------

@router.get(
    "/decisions",
    response_model=list[AuthorizationDecisionResponse],
)
def list_authorization_decisions(
    agent_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(AuthorizationDecisionDB)

    if agent_id:
        query = query.filter(
            AuthorizationDecisionDB.agent_id == agent_id
        )

    return (
        query.order_by(AuthorizationDecisionDB.timestamp.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
