from datetime import datetime
from typing import Literal

from pydantic import BaseModel


LifecycleStatus = Literal[
    "DENIED",
    "ALLOWED_CONSUMED",
    "ALLOWED_EXPIRED",
    "ALLOWED_UNUSED",
    "LEGACY_UNTRACKED",
]


class AgentActivityAuditItem(BaseModel):
    activity_id: str
    agent_id: str
    authorization_decision_id: str | None = None
    action: str
    resource: str
    authorization_status: str
    execution_status: str
    observed_effect: str | None = None
    timestamp: datetime
    sha256_hash: str


class AuthorizationAuditItem(BaseModel):
    decision_id: str
    agent_id: str
    action: str
    resource: str
    decision: Literal["ALLOW", "DENY"]
    reason: str
    policy_id: str | None = None
    timestamp: datetime
    expires_at: datetime | None = None
    consumed_at: datetime | None = None
    lifecycle_status: LifecycleStatus
    linked_activity: AgentActivityAuditItem | None = None


class AuthorizationAuditListResponse(BaseModel):
    total: int
    limit: int
    offset: int
    audit_records: list[AuthorizationAuditItem]
