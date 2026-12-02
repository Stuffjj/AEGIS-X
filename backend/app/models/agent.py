
import base64
import binascii

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AgentRegistrationRequest(BaseModel):
    """Input required to register an agent."""

    model_config = ConfigDict(extra="forbid")

    agent_name: str = Field(min_length=2, max_length=150)
    agent_type: str = Field(min_length=2, max_length=100)
    owner_identity: str = Field(min_length=2, max_length=150)
    public_key: str = Field(min_length=1, max_length=200)

    @field_validator("public_key")
    @classmethod
    def validate_public_key(cls, value: str) -> str:
        try:
            decoded = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("Public key must be valid Base64.")

        if len(decoded) != 32:
            raise ValueError("Ed25519 public key must be exactly 32 bytes.")

        return value


class AgentRegistrationResponse(BaseModel):
    """Agent registration result."""

    agent_id: str
    agent_name: str
    agent_type: str
    owner_identity: str
    key_fingerprint: str
    status: str
    created_at: datetime


class AgentChallengeResponse(BaseModel):
    """Challenge issued to an agent."""

    challenge_id: str
    agent_id: str
    nonce: str
    message: str
    expires_at: datetime


class AgentChallengeVerifyRequest(BaseModel):
    """Signature submitted by an agent."""

    model_config = ConfigDict(extra="forbid")

    challenge_id: str = Field(min_length=36, max_length=36)
    signature: str = Field(min_length=1, max_length=200)

    @field_validator("signature")
    @classmethod
    def validate_signature(cls, value: str) -> str:
        try:
            decoded = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("Signature must be valid Base64.")

        if len(decoded) != 64:
            raise ValueError("Ed25519 signature must be exactly 64 bytes.")

        return value


class AgentVerificationResponse(BaseModel):
    """Agent authentication verification result."""

    authenticated: bool
    agent_id: str
    status: str
    message: str
