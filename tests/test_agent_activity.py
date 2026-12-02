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
from backend.app.models.authorization_db import (
    AuthorizationPolicyDB,
    AuthorizationDecisionDB,
)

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


def create_authorization_decision(
    db,
    agent_id,
    action="READ_SECURITY_LOG",
    resource="system/security.log",
    decision="ALLOW",
    expires_at=None,
    consumed_at=None,
):
    """Create an authorization decision for testing."""

    now = datetime.now(timezone.utc)

    if expires_at is None:
        expires_at = now + timedelta(minutes=5)

    decision_record = AuthorizationDecisionDB(
        decision_id=str(uuid4()),
        agent_id=agent_id,
        action=action,
        resource=resource,
        decision=decision,
        reason="Test authorization decision.",
        policy_id=None,
        timestamp=now,
        expires_at=expires_at,
        consumed_at=consumed_at,
    )

    db.add(decision_record)
    db.commit()
    db.refresh(decision_record)

    return decision_record


def create_signed_activity(
    agent_id,
    private_key,
    authorization_decision_id=None,
    timestamp=None,
    authorization_status="AUTHORIZED",
    execution_status="SUCCESS",
    action="READ_SECURITY_LOG",
    resource="system/security.log",
):
    """Create an activity and sign its canonical representation."""

    if timestamp is None:
        timestamp = datetime.now(timezone.utc)

    unsigned_activity = AgentActivityRequest(
        authorization_decision_id=authorization_decision_id,
        action=action,
        resource=resource,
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


def create_authorized_activity(env, **activity_options):
    """Create a matching ALLOW decision and signed activity."""

    decision = create_authorization_decision(
        db=env["db"],
        agent_id=env["agent_id"],
        action=activity_options.get(
            "action",
            "READ_SECURITY_LOG",
        ),
        resource=activity_options.get(
            "resource",
            "system/security.log",
        ),
    )

    activity = create_signed_activity(
        agent_id=env["agent_id"],
        private_key=env["private_key"],
        authorization_decision_id=decision.decision_id,
        **activity_options,
    )

    return decision, activity


# ---------------------------------------------------------
# Original Stage 2 tests updated for Stage 4 authorization
# ---------------------------------------------------------


def test_valid_signed_activity_is_stored(test_environment):
    env = test_environment

    decision, activity = create_authorized_activity(env)

    record = submit_agent_activity(
        env["db"],
        env["agent_id"],
        activity,
    )

    env["db"].refresh(decision)

    assert record.activity_id is not None
    assert record.agent_id == env["agent_id"]
    assert record.authorization_decision_id == decision.decision_id
    assert record.action == "READ_SECURITY_LOG"
    assert record.authorization_status == "AUTHORIZED"
    assert record.execution_status == "SUCCESS"
    assert len(record.sha256_hash) == 64
    assert decision.consumed_at is not None


def test_invalid_signature_is_rejected(test_environment):
    env = test_environment

    decision, activity = create_authorized_activity(env)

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

    env["db"].refresh(decision)
    assert decision.consumed_at is None


def test_revoked_agent_is_rejected(test_environment):
    env = test_environment

    decision, activity = create_authorized_activity(env)

    env["agent"].status = "REVOKED"
    env["db"].commit()

    with pytest.raises(
        ValueError,
        match="Agent is not active",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )

    env["db"].refresh(decision)
    assert decision.consumed_at is None


def test_expired_activity_timestamp_is_rejected(test_environment):
    env = test_environment

    decision, activity = create_authorized_activity(
        env,
        timestamp=datetime.now(timezone.utc) - timedelta(
            minutes=10
        ),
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

    env["db"].refresh(decision)
    assert decision.consumed_at is None


def test_future_activity_timestamp_is_rejected(test_environment):
    env = test_environment

    decision, activity = create_authorized_activity(
        env,
        timestamp=datetime.now(timezone.utc) + timedelta(
            minutes=5
        ),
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

    env["db"].refresh(decision)
    assert decision.consumed_at is None


def test_duplicate_activity_submission_is_rejected(test_environment):
    env = test_environment

    decision, activity = create_authorized_activity(env)

    record = submit_agent_activity(
        env["db"],
        env["agent_id"],
        activity,
    )

    with pytest.raises(
        ValueError,
        match="already consumed",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )

    assert record.activity_id is not None

    records = (
        env["db"].query(AgentActivityDB)
        .filter(
            AgentActivityDB.authorization_decision_id
            == decision.decision_id
        )
        .all()
    )

    assert len(records) == 1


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
        match="requires an authorized action",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_tampered_activity_fails_integrity_check(test_environment):
    env = test_environment

    decision, activity = create_authorized_activity(env)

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

    decision, activity = create_authorized_activity(env)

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


# ---------------------------------------------------------
# New Stage 4 authorization enforcement tests
# ---------------------------------------------------------


def test_activity_without_decision_id_is_rejected(test_environment):
    env = test_environment

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
    )

    with pytest.raises(
        ValueError,
        match="Authorization decision ID is required",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_deny_decision_cannot_authorize_activity(test_environment):
    env = test_environment

    decision = create_authorization_decision(
        db=env["db"],
        agent_id=env["agent_id"],
        decision="DENY",
    )

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        authorization_decision_id=decision.decision_id,
    )

    with pytest.raises(
        ValueError,
        match="not ALLOW",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )

    env["db"].refresh(decision)
    assert decision.consumed_at is None


def test_expired_authorization_decision_is_rejected(test_environment):
    env = test_environment

    expired_time = datetime.now(timezone.utc) - timedelta(
        minutes=1
    )

    decision = create_authorization_decision(
        db=env["db"],
        agent_id=env["agent_id"],
        expires_at=expired_time,
    )

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        authorization_decision_id=decision.decision_id,
    )

    with pytest.raises(
        ValueError,
        match="expired",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )

    env["db"].refresh(decision)
    assert decision.consumed_at is None


def test_decision_belonging_to_another_agent_is_rejected(test_environment):
    env = test_environment

    another_agent_id = str(uuid4())

    decision = create_authorization_decision(
        db=env["db"],
        agent_id=another_agent_id,
    )

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        authorization_decision_id=decision.decision_id,
    )

    with pytest.raises(
        ValueError,
        match="another agent",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )

    env["db"].refresh(decision)
    assert decision.consumed_at is None


def test_mismatched_action_is_rejected(test_environment):
    env = test_environment

    decision = create_authorization_decision(
        db=env["db"],
        agent_id=env["agent_id"],
        action="READ_SECURITY_LOG",
    )

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        authorization_decision_id=decision.decision_id,
        action="DELETE_SECURITY_LOG",
    )

    with pytest.raises(
        ValueError,
        match="action does not match",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_mismatched_resource_is_rejected(test_environment):
    env = test_environment

    decision = create_authorization_decision(
        db=env["db"],
        agent_id=env["agent_id"],
        resource="system/security.log",
    )

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        authorization_decision_id=decision.decision_id,
        resource="system/critical.log",
    )

    with pytest.raises(
        ValueError,
        match="resource does not match",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_consumed_authorization_decision_cannot_be_reused(test_environment):
    env = test_environment

    consumed_time = datetime.now(timezone.utc)

    decision = create_authorization_decision(
        db=env["db"],
        agent_id=env["agent_id"],
        consumed_at=consumed_time,
    )

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        authorization_decision_id=decision.decision_id,
    )

    with pytest.raises(
        ValueError,
        match="already been consumed",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            activity,
        )


def test_changing_decision_id_after_signing_invalidates_signature(
    test_environment,
):
    env = test_environment

    first_decision = create_authorization_decision(
        db=env["db"],
        agent_id=env["agent_id"],
    )

    second_decision = create_authorization_decision(
        db=env["db"],
        agent_id=env["agent_id"],
    )

    activity = create_signed_activity(
        env["agent_id"],
        env["private_key"],
        authorization_decision_id=first_decision.decision_id,
    )

    modified_activity = activity.model_copy(
        update={
            "authorization_decision_id": second_decision.decision_id
        }
    )

    with pytest.raises(
        ValueError,
        match="Invalid agent activity signature",
    ):
        submit_agent_activity(
            env["db"],
            env["agent_id"],
            modified_activity,
        )

    env["db"].refresh(first_decision)
    env["db"].refresh(second_decision)

    assert first_decision.consumed_at is None
    assert second_decision.consumed_at is None
