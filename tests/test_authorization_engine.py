
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.core.database import Base
from backend.app.models.agent_db import AgentDB
from backend.app.models.authorization import AuthorizationRequest
from backend.app.models.authorization_db import (
    AuthorizationDecisionDB,
    AuthorizationPolicyDB,
)
from backend.app.services.authorization_engine import evaluate_authorization


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
    )

    Base.metadata.create_all(bind=engine)

    session = TestingSessionLocal()

    yield session

    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def active_agent(db):
    agent = AgentDB(
        agent_id="agent-001",
        agent_name="Test Security Agent",
        agent_type="SECURITY_MONITOR",
        owner_identity="TEST-ADMIN",
        public_key="test-public-key",
        key_fingerprint="test-fingerprint-001",
        status="ACTIVE",
    )

    db.add(agent)
    db.commit()

    return agent


def add_policy(
    db,
    policy_id,
    name,
    scope_type,
    effect,
    agent_type=None,
    agent_id=None,
    enabled=True,
):
    policy = AuthorizationPolicyDB(
        policy_id=policy_id,
        policy_name=name,
        scope_type=scope_type,
        agent_type=agent_type,
        agent_id=agent_id,
        action="READ_LOGS",
        resource="WINDOWS_SECURITY_LOG",
        effect=effect,
        enabled=enabled,
    )

    db.add(policy)
    db.commit()

    return policy


def make_request(agent_id="agent-001"):
    return AuthorizationRequest(
        agent_id=agent_id,
        action="READ_LOGS",
        resource="WINDOWS_SECURITY_LOG",
    )


def test_agent_type_allow_policy(db, active_agent):
    add_policy(
        db,
        "policy-001",
        "Security Monitor Read Access",
        "AGENT_TYPE",
        "ALLOW",
        agent_type="SECURITY_MONITOR",
    )

    result = evaluate_authorization(db, make_request())

    assert result.decision == "ALLOW"
    assert result.policy_id == "policy-001"


def test_individual_agent_allow_policy(db, active_agent):
    add_policy(
        db,
        "policy-002",
        "Individual Agent Read Access",
        "AGENT",
        "ALLOW",
        agent_id="agent-001",
    )

    result = evaluate_authorization(db, make_request())

    assert result.decision == "ALLOW"
    assert result.policy_id == "policy-002"


def test_individual_deny_overrides_type_allow(db, active_agent):
    add_policy(
        db,
        "policy-003",
        "Type Read Allow",
        "AGENT_TYPE",
        "ALLOW",
        agent_type="SECURITY_MONITOR",
    )

    add_policy(
        db,
        "policy-004",
        "Individual Read Deny",
        "AGENT",
        "DENY",
        agent_id="agent-001",
    )

    result = evaluate_authorization(db, make_request())

    assert result.decision == "DENY"
    assert result.policy_id == "policy-004"


def test_type_deny_overrides_individual_allow(db, active_agent):
    add_policy(
        db,
        "policy-005",
        "Individual Read Allow",
        "AGENT",
        "ALLOW",
        agent_id="agent-001",
    )

    add_policy(
        db,
        "policy-006",
        "Type Read Deny",
        "AGENT_TYPE",
        "DENY",
        agent_type="SECURITY_MONITOR",
    )

    result = evaluate_authorization(db, make_request())

    assert result.decision == "DENY"
    assert result.policy_id == "policy-006"


def test_revoked_agent_is_denied(db, active_agent):
    active_agent.status = "REVOKED"
    db.commit()

    result = evaluate_authorization(db, make_request())

    assert result.decision == "DENY"
    assert "not active" in result.reason.lower()


def test_unknown_agent_is_denied(db):
    result = evaluate_authorization(
        db,
        make_request("unknown-agent"),
    )

    assert result.decision == "DENY"
    assert "not found" in result.reason.lower()


def test_no_matching_policy_defaults_to_deny(db, active_agent):
    result = evaluate_authorization(db, make_request())

    assert result.decision == "DENY"
    assert "default deny" in result.reason.lower()


def test_disabled_allow_policy_is_ignored(db, active_agent):
    add_policy(
        db,
        "policy-007",
        "Disabled Read Access",
        "AGENT_TYPE",
        "ALLOW",
        agent_type="SECURITY_MONITOR",
        enabled=False,
    )

    result = evaluate_authorization(db, make_request())

    assert result.decision == "DENY"
    assert "default deny" in result.reason.lower()


def test_authorization_decision_is_audited(db, active_agent):
    result = evaluate_authorization(db, make_request())

    stored = (
        db.query(AuthorizationDecisionDB)
        .filter(
            AuthorizationDecisionDB.decision_id == result.decision_id
        )
        .first()
    )

    assert stored is not None
    assert stored.agent_id == "agent-001"
    assert stored.action == "READ_LOGS"
    assert stored.resource == "WINDOWS_SECURITY_LOG"
    assert stored.decision == "DENY"
    assert stored.timestamp is not None
