from datetime import datetime
from typing import Literal

from pydantic import BaseModel


class AgentTimelineEvent(BaseModel):
    event_type: Literal[
        "AUTHORIZATION_DECISION",
        "AGENT_ACTIVITY",
    ]

    event_id: str
    agent_id: str
    timestamp: datetime

    action: str
    resource: str

    # Authorization decision fields
    decision: Literal["ALLOW", "DENY"] | None = None
    reason: str | None = None
    policy_id: str | None = None
    lifecycle_status: str | None = None
    expires_at: datetime | None = None
    consumed_at: datetime | None = None

    # Agent activity fields
    authorization_decision_id: str | None = None
    authorization_status: str | None = None
    execution_status: str | None = None
    observed_effect: str | None = None
    sha256_hash: str | None = None


class AgentTimelineResponse(BaseModel):
    agent_id: str
    total_events: int
    limit: int
    offset: int
    events: list[AgentTimelineEvent]
