
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.models.agent_db import AgentDB
from backend.app.models.agent_activity_db import AgentActivityDB
from backend.app.models.agent_activity import (
    AgentActivityRequest,
    AgentActivityResponse,
    AgentActivityVerificationResponse,
)
from backend.app.services.agent_activity_storage import (
    submit_agent_activity,
    get_agent_activity,
    list_agent_activities,
    verify_agent_activity_integrity,
)


router = APIRouter(tags=["SENTINEL-X Agent Activity"])


def activity_to_response(record: AgentActivityDB):
    """Convert a database record into an API response."""

    return {
        "activity_id": record.activity_id,
        "agent_id": record.agent_id,
        "authorization_decision_id": record.authorization_decision_id,
        "action": record.action,
        "resource": record.resource,
        "authorization_status": record.authorization_status,
        "execution_status": record.execution_status,
        "observed_effect": record.observed_effect,
        "timestamp": record.timestamp,
        "sha256_hash": record.sha256_hash,
    }


@router.post(
    "/agents/{agent_id}/activities",
    response_model=AgentActivityResponse,
    status_code=201,
)
def create_activity(
    agent_id: str,
    activity: AgentActivityRequest,
    db: Session = Depends(get_db),
):
    agent = db.get(AgentDB, agent_id)

    if agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found.",
        )

    if agent.status != "ACTIVE":
        raise HTTPException(
            status_code=403,
            detail="Agent is not active.",
        )

    try:
        record = submit_agent_activity(
            db=db,
            agent_id=agent_id,
            activity=activity,
        )
        return activity_to_response(record)

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc


@router.get(
    "/agents/{agent_id}/activities",
    response_model=list[AgentActivityResponse],
)
def get_agent_activities(
    agent_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    agent = db.get(AgentDB, agent_id)

    if agent is None:
        raise HTTPException(
            status_code=404,
            detail="Agent not found.",
        )

    records = list_agent_activities(
        db=db,
        agent_id=agent_id,
        limit=limit,
        offset=offset,
    )

    return [activity_to_response(record) for record in records]


@router.get(
    "/activities/{activity_id}",
    response_model=AgentActivityResponse,
)
def get_activity(
    activity_id: str,
    db: Session = Depends(get_db),
):
    record = get_agent_activity(
        db=db,
        activity_id=activity_id,
    )

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Activity record not found.",
        )

    return activity_to_response(record)


@router.get(
    "/activities/{activity_id}/verify",
    response_model=AgentActivityVerificationResponse,
)
def verify_activity(
    activity_id: str,
    db: Session = Depends(get_db),
):
    record = get_agent_activity(
        db=db,
        activity_id=activity_id,
    )

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Activity record not found.",
        )

    is_valid = verify_agent_activity_integrity(
        db=db,
        activity_id=activity_id,
    )

    return {
        "activity_id": activity_id,
        "integrity_valid": is_valid,
        "status": "VERIFIED" if is_valid else "INTEGRITY_FAILURE",
    }
