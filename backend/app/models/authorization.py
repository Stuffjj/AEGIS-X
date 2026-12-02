
from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class AuthorizationPolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_name: str = Field(min_length=1, max_length=150)
    scope_type: Literal["AGENT_TYPE", "AGENT"]

    agent_type: str | None = Field(default=None, max_length=100)
    agent_id: str | None = Field(default=None, max_length=36)

    action: str = Field(min_length=1, max_length=500)
    resource: str = Field(min_length=1, max_length=500)

    effect: Literal["ALLOW", "DENY"]
    enabled: bool = True

    @field_validator("policy_name", "action", "resource")
    @classmethod
    def strip_required_strings(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field cannot be empty.")
        return value

    @field_validator("agent_type", "agent_id")
    @classmethod
    def strip_optional_scope_values(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()
        if not value:
            raise ValueError("Scope value cannot be empty.")

        return value

    @model_validator(mode="after")
    def validate_scope(self):
        if self.scope_type == "AGENT_TYPE":
            if not self.agent_type or self.agent_id is not None:
                raise ValueError(
                    "AGENT_TYPE scope requires agent_type and forbids agent_id."
                )

        elif self.scope_type == "AGENT":
            if not self.agent_id or self.agent_type is not None:
                raise ValueError(
                    "AGENT scope requires agent_id and forbids agent_type."
                )

        return self


class AuthorizationPolicyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    policy_id: str
    policy_name: str
    scope_type: str
    agent_type: str | None
    agent_id: str | None
    action: str
    resource: str
    effect: str
    enabled: bool
    created_at: datetime


class AuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=36)
    action: str = Field(min_length=1, max_length=500)
    resource: str = Field(min_length=1, max_length=500)

    @field_validator("agent_id", "action", "resource")
    @classmethod
    def strip_request_strings(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field cannot be empty.")
        return value


class AuthorizationDecisionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    decision_id: str
    agent_id: str
    action: str
    resource: str
    decision: Literal["ALLOW", "DENY"]
    reason: str
    policy_id: str | None
    timestamp: datetime
