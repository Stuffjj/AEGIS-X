
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.models.agent_db import AgentDB
from backend.app.models.agent_activity_db import AgentActivityDB
from backend.app.models.agent_activity import AgentActivityRequest

from backend.app.services.agent_activity import (
    verify_agent_activity_signature,
    calculate_agent_activity_hash,
    verify_stored_activity_hash,
)


MAX_ACTIVITY_AGE_SECONDS = 300
MAX_FUTURE_SKEW_SECONDS = 60


def utc_now():
    return datetime.now(timezone.utc)


def validate_activity_status(activity: AgentActivityRequest):
    """Ensure authorization and execution statuses are consistent."""

    if (
        activity.authorization_status != "AUTHORIZED"
        and activity.execution_status != "NOT_EXECUTED"
    ):
        raise ValueError(
            "Denied or pending actions must have NOT_EXECUTED status."
        )


def validate_activity_timestamp(activity: AgentActivityRequest):
    """Reject stale or excessively future-dated activity."""

    now = utc_now()
    submitted_at = activity.timestamp.astimezone(timezone.utc)

    oldest_allowed = now - timedelta(
        seconds=MAX_ACTIVITY_AGE_SECONDS
    )

    newest_allowed = now + timedelta(
        seconds=MAX_FUTURE_SKEW_SECONDS
    )

    if submitted_at < oldest_allowed:
        raise ValueError(
            "Activity timestamp is too old. Maximum age is 5 minutes."
        )

    if submitted_at > newest_allowed:
        raise ValueError(
            "Activity timestamp is too far in the future."
        )


def submit_agent_activity(
    db: Session,
    agent_id: str,
    activity: AgentActivityRequest,
) -> AgentActivityDB:
    """Verify and persist a signed agent activity."""

    agent = db.get(AgentDB, agent_id)

    if agent is None:
        raise ValueError("Agent not found.")

    if agent.status != "ACTIVE":
        raise ValueError("Agent is not active.")

    validate_activity_status(activity)
    validate_activity_timestamp(activity)

    signature_valid = verify_agent_activity_signature(
        agent_id=agent_id,
        activity=activity,
        public_key_b64=agent.public_key,
    )

    if not signature_valid:
        raise ValueError("Invalid agent activity signature.")

    activity_hash = calculate_agent_activity_hash(
        agent_id,
        activity,
    )

    record = AgentActivityDB(
        activity_id=str(uuid4()),
        agent_id=agent_id,
        action=activity.action,
        resource=activity.resource,
        authorization_status=activity.authorization_status,
        execution_status=activity.execution_status,
        observed_effect=activity.observed_effect,
        timestamp=activity.timestamp.astimezone(timezone.utc),
        request_signature=activity.signature,
        sha256_hash=activity_hash,
    )

    try:
        db.add(record)
        db.commit()
        db.refresh(record)

    except IntegrityError as exc:
        db.rollback()
        raise ValueError(
            "Duplicate activity submission detected."
        ) from exc

    except Exception:
        db.rollback()
        raise

    return record


def get_agent_activity(
    db: Session,
    activity_id: str,
):
    return db.get(AgentActivityDB, activity_id)


def list_agent_activities(
    db: Session,
    agent_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
):
    query = db.query(AgentActivityDB)

    if agent_id is not None:
        query = query.filter(
            AgentActivityDB.agent_id == agent_id
        )

    return (
        query
        .order_by(AgentActivityDB.timestamp.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )


def verify_agent_activity_integrity(
    db: Session,
    activity_id: str,
) -> bool:
    """Verify the integrity of a stored activity record."""

    record = get_agent_activity(
        db,
        activity_id,
    )

    if record is None:
        return False

    return verify_stored_activity_hash(record)
