from datetime import datetime
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)


class AgentActivityRequest(BaseModel):
    """Agent-signed action attestation submitted to AEGIS-X."""

    model_config = ConfigDict(extra="forbid")

    authorization_decision_id: str | None = Field(
        default=None,
        min_length=36,
        max_length=36,
    )

    action: str = Field(
        min_length=1,
        max_length=500,
    )

    resource: str = Field(
        min_length=1,
        max_length=500,
    )

    authorization_status: Literal[
        "AUTHORIZED",
        "DENIED",
        "PENDING",
    ]

    execution_status: Literal[
        "SUCCESS",
        "FAILED",
        "NOT_EXECUTED",
    ]

    observed_effect: str | None = Field(
        default=None,
        max_length=10000,
    )

    timestamp: datetime

    signature: str = Field(
        min_length=1,
        max_length=200,
    )

    @field_validator("authorization_decision_id")
    @classmethod
    def validate_decision_id(
        cls,
        value: str | None,
    ) -> str | None:
        if value is not None:
            value = value.strip()

            if not value:
                raise ValueError(
                    "Authorization decision ID cannot be empty."
                )

        return value

    @field_validator("action", "resource")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Field cannot be empty.")

        return value

    @field_validator("timestamp")
    @classmethod
    def validate_timezone_aware_timestamp(
        cls,
        value: datetime,
    ) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(
                "Timestamp must include a timezone."
            )

        return value


class AgentActivityResponse(BaseModel):
    """Stored agent activity record."""

    activity_id: str
    agent_id: str
    authorization_decision_id: str | None = None
    action: str
    resource: str
    authorization_status: str
    execution_status: str
    observed_effect: str | None
    timestamp: datetime
    sha256_hash: str


class AgentActivityVerificationResponse(BaseModel):
    """Activity record integrity verification result."""

    activity_id: str

    integrity_valid: bool

    status: Literal[
        "VERIFIED",
        "INTEGRITY_FAILURE",
    ]
