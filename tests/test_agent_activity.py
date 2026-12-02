
import base64
import hashlib

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from backend.app.core.database import Base
from backend.app.models.agent_db import AgentDB, AgentChallengeDB
from backend.app.models.agent_activity_db import AgentActivityDB
from backend.app.models.agent_activity import AgentActivityRequest

from backend.app.services.agent_activity import (
    canonicalize_agent_activity,
)
from backend.app.services.agent_activity_storage import (
    submit_agent_activity,
    verify_agent_activity_integrity,
)


@pytest.fixture
def test_environment():
    """Create an isolated in-memory database and test agent."""

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    Base.metadata.create_all(bind=engine)

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    db = TestingSessionLocal()

    private_key = Ed25519PrivateKey.generate()

    public_key_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    public_key_b64 = base64.b64encode(
        public_key_bytes
    ).decode("utf-8")

    agent_id = str(uuid4())

    agent = AgentDB(
        agent_id=agent_id,
        agent_name="Test Security Agent",
        agent_type="Security Monitoring Agent",
        owner_identity="AEGIS-X-Test",
        public_key=public_key_b64,
        key_fingerprint=hashlib.sha256(
            public_key_bytes
        ).hexdigest(),
        status="ACTIVE",
    )

    db.add(agent)
    db.commit()

    yield {
        "db": db,
        "agent": agent,
        "agent_id": agent_id,
        "private_key": private_key,
    }

    db.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def create_signed_activity(
    agent_id,
    private_key,
    timestamp=None,
    authorization_status="AUTHORIZED",
    execution_status="SUCCESS",
):
    """Create an activity and sign its canonical representation."""

    if timestamp is None:
        timestamp = datetime.now(timezone.utc)

    unsigned_activity = AgentActivityRequest(
        action="READ_SECURITY_LOG",
        resource="system/security.log",
        authorization_status=authorization_status,
        execution_status=execution_status,
        observed_effect="Security log read successfully.",
        timestamp=timestamp,
        signature=base64.b64encode(
            b"\x00" * 64
        ).decode("utf-8"),
    )

    message = canonicalize_agent_activity(
        agent_id,
        unsigned_activity,
    ).encode("utf-8")

    signature = private_key.sign(message)

    signature_b64 = base64.b64encode(
        signature
    ).decode("utf-8")

    return unsigned_activity.model_copy(
        update={"signature": signature_b64}
    )


def test_valid_signed_activity_is_stored(test_environment):
    env = test_environment

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
    )

    record = submit_agent_activity(
        env["db"],
        env["agent_id"],
        activity,
    )

    assert record.activity_id is not None
    assert record.agent_id == env["agent_id"]
    assert record.action == "READ_SECURITY_LOG"
    assert record.execution_status == "SUCCESS"
    assert len(record.sha256_hash) == 64


def test_invalid_signature_is_rejected(test_environment):
    env = test_environment

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
    )

    invalid_activity = activity.model_copy(
        update={
            "signature": base64.b64encode(
                b"\x00" * 64
            ).decode("utf-8")
        }
    )

    with pytest.raises(
        ValueError,
        match="Invalid agent activity signature",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            invalid_activity,
        )


def test_revoked_agent_is_rejected(test_environment):
    env = test_environment

    env["agent"].status = "REVOKED"
    env["db"].commit()

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
    )

    with pytest.raises(
        ValueError,
        match="Agent is not active",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_expired_activity_timestamp_is_rejected(test_environment):
    env = test_environment

    old_timestamp = datetime.now(timezone.utc) - timedelta(
        minutes=10
    )

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        timestamp=old_timestamp,
    )

    with pytest.raises(
        ValueError,
        match="too old",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_future_activity_timestamp_is_rejected(test_environment):
    env = test_environment

    future_timestamp = datetime.now(timezone.utc) + timedelta(
        minutes=5
    )

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        timestamp=future_timestamp,
    )

    with pytest.raises(
        ValueError,
        match="future",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_duplicate_activity_submission_is_rejected(test_environment):
    env = test_environment

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
    )

    submit_agent_activity(
        env["db"],
        env["agent_id"],
        activity,
    )

    with pytest.raises(
        ValueError,
        match="Duplicate activity submission",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_unauthorized_action_cannot_be_marked_executed(test_environment):
    env = test_environment

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        authorization_status="DENIED",
        execution_status="SUCCESS",
    )

    with pytest.raises(
        ValueError,
        match="must have NOT_EXECUTED",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_tampered_activity_fails_integrity_check(test_environment):
    env = test_environment

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
    )

    record = submit_agent_activity(
        env["db"],
        env["agent_id"],
        activity,
    )

    assert verify_agent_activity_integrity(
        env["db"],
        record.activity_id,
    ) is True

    record.action = "MODIFIED_ACTION"
    env["db"].commit()

    assert verify_agent_activity_integrity(
        env["db"],
        record.activity_id,
    ) is False


def test_modified_signature_fails_integrity_check(test_environment):
    env = test_environment

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
    )

    record = submit_agent_activity(
        env["db"],
        env["agent_id"],
        activity,
    )

    record.request_signature = base64.b64encode(
        b"\x01" * 64
    ).decode("utf-8")

    env["db"].commit()

    assert verify_agent_activity_integrity(
        env["db"],
        record.activity_id,
    ) is False
