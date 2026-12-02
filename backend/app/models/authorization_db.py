from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class AuthorizationPolicyDB(Base):
    """Authorization policy assigned to an agent type or individual agent."""

    __tablename__ = "authorization_policies"

    __table_args__ = (
        CheckConstraint(
            """
            (
                scope_type = 'AGENT_TYPE'
                AND agent_type IS NOT NULL
                AND agent_id IS NULL
            )
            OR
            (
                scope_type = 'AGENT'
                AND agent_id IS NOT NULL
                AND agent_type IS NULL
            )
            """,
            name="ck_authorization_policy_scope",
        ),
        CheckConstraint(
            "effect IN ('ALLOW', 'DENY')",
            name="ck_authorization_policy_effect",
        ),
    )

    policy_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        index=True,
    )

    policy_name: Mapped[str] = mapped_column(
        String(150),
        nullable=False,
        unique=True,
    )

    scope_type: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
    )

    agent_type: Mapped[str | None] = mapped_column(
        String(100),
        nullable=True,
        index=True,
    )

    agent_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("agents.agent_id"),
        nullable=True,
        index=True,
    )

    action: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )

    resource: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )

    effect: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
    )

    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
    )


class AuthorizationDecisionDB(Base):
    """Audit record of an authorization evaluation."""

    __tablename__ = "authorization_decisions"

    __table_args__ = (
        CheckConstraint(
            "decision IN ('ALLOW', 'DENY')",
            name="ck_authorization_decision_result",
        ),
    )

    decision_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        index=True,
    )

    # Intentionally no agent foreign key:
    # unknown agent requests must also be auditable.
    agent_id: Mapped[str] = mapped_column(
        String(36),
        nullable=False,
        index=True,
    )

    action: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )

    resource: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
    )

    decision: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
    )

    reason: Mapped[str] = mapped_column(
        Text,
        nullable=False,
    )

    policy_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("authorization_policies.policy_id"),
        nullable=True,
        index=True,
    )

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        index=True,
    )
