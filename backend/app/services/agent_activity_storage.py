
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.models.agent_db import AgentDB
from backend.app.models.agent_activity_db import AgentActivityDB
from backend.app.models.agent_activity import AgentActivityRequest
from backend.app.models.authorization_db import AuthorizationDecisionDB

from backend.app.services.agent_activity import (
    verify_agent_activity_signature,
    calculate_agent_activity_hash,
    verify_stored_activity_hash,
)


MAX_ACTIVITY_AGE_SECONDS = 300
MAX_FUTURE_SKEW_SECONDS = 60


def utc_now():
    """Return the current timezone-aware UTC time."""
    return datetime.now(timezone.utc)


def normalize_datetime(value: datetime) -> datetime:
    """Normalize a datetime value to timezone-aware UTC."""

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def validate_activity_status(activity: AgentActivityRequest):
    """Only accept activity backed by an authorization ALLOW decision."""

    if activity.authorization_status != "AUTHORIZED":
        raise ValueError(
            "Activity requires an authorized action."
        )


def validate_activity_timestamp(activity: AgentActivityRequest):
    """Reject stale or excessively future-dated activity."""

    now = utc_now()
    submitted_at = normalize_datetime(activity.timestamp)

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


def validate_authorization_decision(
    db: Session,
    agent_id: str,
    activity: AgentActivityRequest,
) -> AuthorizationDecisionDB:
    """Validate the authorization decision linked to an activity."""

    decision_id = activity.authorization_decision_id

    if not decision_id:
        raise ValueError(
            "Authorization decision ID is required."
        )

    decision_record = db.get(
        AuthorizationDecisionDB,
        decision_id,
    )

    if decision_record is None:
        raise ValueError(
            "Authorization decision not found."
        )

    if decision_record.decision != "ALLOW":
        raise ValueError(
            "Authorization decision is not ALLOW."
        )

    if decision_record.agent_id != agent_id:
        raise ValueError(
            "Authorization decision belongs to another agent."
        )

    if decision_record.action != activity.action:
        raise ValueError(
            "Activity action does not match authorization decision."
        )

    if decision_record.resource != activity.resource:
        raise ValueError(
            "Activity resource does not match authorization decision."
        )

    if decision_record.consumed_at is not None:
        raise ValueError(
            "Authorization decision already consumed; it has already been consumed."
        )

    if decision_record.expires_at is None:
        raise ValueError(
            "Authorization decision has expired or is invalid."
        )

    expires_at = normalize_datetime(
        decision_record.expires_at
    )

    if expires_at <= utc_now():
        raise ValueError(
            "Authorization decision has expired."
        )

    return decision_record


def consume_authorization_decision(
    db: Session,
    agent_id: str,
    activity: AgentActivityRequest,
) -> None:
    """Atomically consume an authorization decision exactly once."""

    now = utc_now()

    result = db.execute(
        update(AuthorizationDecisionDB)
        .where(
            AuthorizationDecisionDB.decision_id
            == activity.authorization_decision_id,
            AuthorizationDecisionDB.agent_id == agent_id,
            AuthorizationDecisionDB.action == activity.action,
            AuthorizationDecisionDB.resource == activity.resource,
            AuthorizationDecisionDB.decision == "ALLOW",
            AuthorizationDecisionDB.consumed_at.is_(None),
            AuthorizationDecisionDB.expires_at > now,
        )
        .values(consumed_at=now)
        .execution_options(synchronize_session=False)
    )

    if result.rowcount != 1:
        raise ValueError(
            "Authorization decision already consumed or expired."
        )


def submit_agent_activity(
    db: Session,
    agent_id: str,
    activity: AgentActivityRequest,
) -> AgentActivityDB:
    """Verify authorization and signature, then persist agent activity."""

    agent = db.get(AgentDB, agent_id)

    if agent is None:
        raise ValueError("Agent not found.")

    if agent.status != "ACTIVE":
        raise ValueError("Agent is not active.")

    validate_activity_status(activity)
    validate_activity_timestamp(activity)

    validate_authorization_decision(
        db=db,
        agent_id=agent_id,
        activity=activity,
    )

    signature_valid = verify_agent_activity_signature(
        agent_id=agent_id,
        activity=activity,
        public_key_b64=agent.public_key,
    )

    if not signature_valid:
        raise ValueError(
            "Invalid agent activity signature."
        )

    activity_hash = calculate_agent_activity_hash(
        agent_id,
        activity,
    )

    try:
        # Consume the decision and save the activity in one transaction.
        consume_authorization_decision(
            db=db,
            agent_id=agent_id,
            activity=activity,
        )

        record = AgentActivityDB(
            activity_id=str(uuid4()),
            agent_id=agent_id,
            authorization_decision_id=activity.authorization_decision_id,
            action=activity.action,
            resource=activity.resource,
            authorization_status="AUTHORIZED",
            execution_status=activity.execution_status,
            observed_effect=activity.observed_effect,
            timestamp=normalize_datetime(activity.timestamp),
            request_signature=activity.signature,
            sha256_hash=activity_hash,
        )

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
    return db.get(
        AgentActivityDB,
        activity_id,
    )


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
