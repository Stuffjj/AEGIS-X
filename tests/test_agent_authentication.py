
import base64
import hashlib

import pytest

from datetime import timedelta
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey
)

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.database import Base
from backend.app.core.signing import generate_key_pair
from backend.app.models.agent_db import AgentDB, AgentChallengeDB
from backend.app.services.agent_authentication import (
    create_agent_challenge,
    verify_agent_challenge,
    utc_now
)


@pytest.fixture
def db():
    """Create an isolated in-memory database for each test."""

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    Base.metadata.create_all(bind=engine)

    TestSession = sessionmaker(bind=engine)

    session = TestSession()

    yield session

    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def register_test_agent(db):
    """Register a test agent with an Ed25519 public key."""

    private_key_b64, public_key_b64 = generate_key_pair()

    public_key_bytes = base64.b64decode(
        public_key_b64,
        validate=True
    )

    agent_id = str(uuid4())

    agent = AgentDB(
        agent_id=agent_id,
        agent_name="Test Agent",
        agent_type="AI Assistant",
        owner_identity="AEGIS-X Test Lab",
        public_key=public_key_b64,
        key_fingerprint=hashlib.sha256(
            public_key_bytes
        ).hexdigest(),
        status="ACTIVE"
    )

    db.add(agent)
    db.commit()
    db.refresh(agent)

    return agent, private_key_b64


def sign_challenge(challenge, private_key_b64):
    """Sign the challenge message with the agent's private key."""

    private_bytes = base64.b64decode(
        private_key_b64,
        validate=True
    )

    private_key = Ed25519PrivateKey.from_private_bytes(
        private_bytes
    )

    signature = private_key.sign(
        challenge["message"].encode("utf-8")
    )

    return base64.b64encode(signature).decode("utf-8")


def test_valid_agent_authentication(db):

    agent, private_key = register_test_agent(db)

    challenge = create_agent_challenge(
        db,
        agent.agent_id
    )

    signature = sign_challenge(
        challenge,
        private_key
    )

    result = verify_agent_challenge(
        db,
        agent.agent_id,
        challenge["challenge_id"],
        signature
    )

    assert result is True

    stored_challenge = db.get(
        AgentChallengeDB,
        challenge["challenge_id"]
    )

    assert stored_challenge.consumed is True


def test_invalid_agent_signature(db):

    agent, _ = register_test_agent(db)

    challenge = create_agent_challenge(
        db,
        agent.agent_id
    )

    wrong_private_key, _ = generate_key_pair()

    signature = sign_challenge(
        challenge,
        wrong_private_key
    )

    with pytest.raises(
        ValueError,
        match="Invalid agent signature"
    ):
        verify_agent_challenge(
            db,
            agent.agent_id,
            challenge["challenge_id"],
            signature
        )

    stored_challenge = db.get(
        AgentChallengeDB,
        challenge["challenge_id"]
    )

    assert stored_challenge.consumed is False


def test_expired_agent_challenge(db):

    agent, private_key = register_test_agent(db)

    challenge = create_agent_challenge(
        db,
        agent.agent_id
    )

    stored_challenge = db.get(
        AgentChallengeDB,
        challenge["challenge_id"]
    )

    stored_challenge.expires_at = (
        utc_now() - timedelta(minutes=1)
    )

    db.commit()

    signature = sign_challenge(
        challenge,
        private_key
    )

    with pytest.raises(
        ValueError,
        match="Challenge has expired"
    ):
        verify_agent_challenge(
            db,
            agent.agent_id,
            challenge["challenge_id"],
            signature
        )


def test_revoked_agent_authentication_rejected(db):

    agent, _ = register_test_agent(db)

    agent.status = "REVOKED"
    db.commit()

    with pytest.raises(
        ValueError,
        match="Agent is not active"
    ):
        create_agent_challenge(
            db,
            agent.agent_id
        )


def test_agent_challenge_replay_rejected(db):

    agent, private_key = register_test_agent(db)

    challenge = create_agent_challenge(
        db,
        agent.agent_id
    )

    signature = sign_challenge(
        challenge,
        private_key
    )

    first_result = verify_agent_challenge(
        db,
        agent.agent_id,
        challenge["challenge_id"],
        signature
    )

    assert first_result is True

    with pytest.raises(
        ValueError,
        match="Challenge has already been used"
    ):
        verify_agent_challenge(
            db,
            agent.agent_id,
            challenge["challenge_id"],
            signature
        )
