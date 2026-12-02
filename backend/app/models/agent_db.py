
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class AgentDB(Base):
    """Registered AI or automation agent identity."""

    __tablename__ = "agents"

    agent_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        index=True
    )

    agent_name: Mapped[str] = mapped_column(
        String(150),
        nullable=False
    )

    agent_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )

    owner_identity: Mapped[str] = mapped_column(
        String(150),
        nullable=False
    )

    public_key: Mapped[str] = mapped_column(
        String(200),
        nullable=False
    )

    key_fingerprint: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        index=True
    )

    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="ACTIVE"
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now
    )

    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )


class AgentChallengeDB(Base):
    """One-time challenge used to verify agent key possession."""

    __tablename__ = "agent_challenges"

    challenge_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True
    )

    agent_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("agents.agent_id"),
        nullable=False,
        index=True
    )

    nonce_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False
    )

    consumed: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False
    )
