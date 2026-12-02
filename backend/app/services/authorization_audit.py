from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.app.models.authorization_db import AuthorizationDecisionDB
from backend.app.models.agent_activity_db import AgentActivityDB


def normalize_datetime(value: datetime | None):
    """Normalize database datetimes to UTC for consistent comparisons."""
    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def derive_decision_status(
    record: AuthorizationDecisionDB,
    now: datetime | None = None,
) -> str:
    """Derive the current lifecycle state without storing duplicate status."""

    if record.decision == "DENY":
        return "DENIED"

    if record.consumed_at is not None:
        return "ALLOWED_CONSUMED"

    if record.expires_at is None:
        return "LEGACY_UNTRACKED"

    current_time = normalize_datetime(now or datetime.now(timezone.utc))
    expiry_time = normalize_datetime(record.expires_at)

    if expiry_time <= current_time:
        return "ALLOWED_EXPIRED"

    return "ALLOWED_UNUSED"


def serialize_activity(record: AgentActivityDB | None):
    if record is None:
        return None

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


def serialize_audit_record(
    record: AuthorizationDecisionDB,
    activity: AgentActivityDB | None = None,
):
    return {
        "decision_id": record.decision_id,
        "agent_id": record.agent_id,
        "action": record.action,
        "resource": record.resource,
        "decision": record.decision,
        "reason": record.reason,
        "policy_id": record.policy_id,
        "timestamp": record.timestamp,
        "expires_at": record.expires_at,
        "consumed_at": record.consumed_at,
        "lifecycle_status": derive_decision_status(record),
        "linked_activity": serialize_activity(activity),
    }


def list_authorization_audit(
    db: Session,
    agent_id: str | None = None,
    decision: str | None = None,
    lifecycle_status: str | None = None,
    limit: int = 100,
    offset: int = 0,
):
    """List authorization decisions with derived status and activity links."""

    query = db.query(AuthorizationDecisionDB)

    if agent_id:
        query = query.filter(
            AuthorizationDecisionDB.agent_id == agent_id
        )

    if decision:
        query = query.filter(
            AuthorizationDecisionDB.decision == decision
        )

    records = (
        query.order_by(AuthorizationDecisionDB.timestamp.desc())
        .all()
    )

    now = datetime.now(timezone.utc)

    filtered_records = [
        record
        for record in records
        if (
            lifecycle_status is None
            or derive_decision_status(record, now) == lifecycle_status
        )
    ]

    total = len(filtered_records)
    page_records = filtered_records[offset:offset + limit]

    decision_ids = [record.decision_id for record in page_records]

    activities = []
    if decision_ids:
        activities = (
            db.query(AgentActivityDB)
            .filter(
                AgentActivityDB.authorization_decision_id.in_(decision_ids)
            )
            .all()
        )

    activity_by_decision = {
        activity.authorization_decision_id: activity
        for activity in activities
    }

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "audit_records": [
            serialize_audit_record(
                record,
                activity_by_decision.get(record.decision_id),
            )
            for record in page_records
        ],
    }


def get_authorization_audit_detail(
    db: Session,
    decision_id: str,
):
    """Get one authorization decision and its linked activity, if present."""

    record = db.get(AuthorizationDecisionDB, decision_id)

    if record is None:
        return None

    activity = (
        db.query(AgentActivityDB)
        .filter(
            AgentActivityDB.authorization_decision_id == decision_id
        )
        .first()
    )

    return serialize_audit_record(record, activity)
