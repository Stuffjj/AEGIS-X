
import base64
import binascii
import hashlib
import secrets

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey
)

from sqlalchemy import update
from sqlalchemy.orm import Session

from backend.app.models.agent_db import AgentDB, AgentChallengeDB


CHALLENGE_EXPIRY_MINUTES = 5


def utc_now():
    return datetime.now(timezone.utc)


def build_agent_challenge_message(
    agent_id: str,
    challenge_id: str,
    nonce_hash: str
) -> bytes:
    """Build the exact message an agent must sign."""

    message = (
        "AEGIS-X-AGENT-AUTH-V1\n"
        f"{agent_id}\n"
        f"{challenge_id}\n"
        f"{nonce_hash}"
    )

    return message.encode("utf-8")


def create_agent_challenge(
    db: Session,
    agent_id: str
) -> dict:
    """Create a time-limited, one-time authentication challenge."""

    agent = db.get(AgentDB, agent_id)

    if agent is None:
        raise ValueError("Agent not found.")

    if agent.status != "ACTIVE":
        raise ValueError("Agent is not active.")

    nonce = secrets.token_urlsafe(32)

    challenge_id = str(uuid4())

    nonce_hash = hashlib.sha256(
        nonce.encode("utf-8")
    ).hexdigest()

    created_at = utc_now()

    expires_at = created_at + timedelta(
        minutes=CHALLENGE_EXPIRY_MINUTES
    )

    challenge = AgentChallengeDB(
        challenge_id=challenge_id,
        agent_id=agent_id,
        nonce_hash=nonce_hash,
        created_at=created_at,
        expires_at=expires_at,
        consumed=False
    )

    db.add(challenge)
    db.commit()
    db.refresh(challenge)

    message = build_agent_challenge_message(
        agent_id,
        challenge_id,
        nonce_hash
    )

    return {
        "challenge_id": challenge_id,
        "agent_id": agent_id,
        "nonce": nonce,
        "message": message.decode("utf-8"),
        "expires_at": expires_at
    }


def verify_agent_challenge(
    db: Session,
    agent_id: str,
    challenge_id: str,
    signature_b64: str
) -> bool:
    """Verify an agent's Ed25519 challenge signature."""

    agent = db.get(AgentDB, agent_id)

    if agent is None:
        raise ValueError("Agent not found.")

    if agent.status != "ACTIVE":
        raise ValueError("Agent is not active.")

    challenge = db.get(
        AgentChallengeDB,
        challenge_id
    )

    if challenge is None:
        raise ValueError("Challenge not found.")

    if challenge.agent_id != agent_id:
        raise ValueError("Challenge does not belong to this agent.")

    if challenge.consumed:
        raise ValueError("Challenge has already been used.")

    now = utc_now()
    expires_at = challenge.expires_at

    # SQLite may return a naive datetime.
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if now >= expires_at:
        raise ValueError("Challenge has expired.")

    try:
        public_key_bytes = base64.b64decode(
            agent.public_key,
            validate=True
        )

        signature_bytes = base64.b64decode(
            signature_b64,
            validate=True
        )

        public_key = Ed25519PublicKey.from_public_bytes(
            public_key_bytes
        )

        message = build_agent_challenge_message(
            agent_id,
            challenge_id,
            challenge.nonce_hash
        )

        public_key.verify(
            signature_bytes,
            message
        )

    except (
        InvalidSignature,
        ValueError,
        TypeError,
        binascii.Error
    ):
        raise ValueError("Invalid agent signature.")

    # Atomically consume the challenge to prevent replay.
    result = db.execute(
        update(AgentChallengeDB)
        .where(
            AgentChallengeDB.challenge_id == challenge_id,
            AgentChallengeDB.agent_id == agent_id,
            AgentChallengeDB.consumed.is_(False)
        )
        .values(consumed=True)
    )

    if result.rowcount != 1:
        db.rollback()
        raise ValueError("Challenge has already been used.")

    db.commit()

    return True
