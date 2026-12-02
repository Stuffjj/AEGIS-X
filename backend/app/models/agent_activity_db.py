from datetime import datetime

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.core.database import Base


class AgentActivityDB(Base):
    __tablename__ = "agent_activity_records"

    __table_args__ = (
        Index(
            "ix_agent_activity_sha256_hash",
            "sha256_hash",
            unique=True,
        ),
    )

    activity_id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
    )

    agent_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("agents.agent_id"),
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

    authorization_status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    execution_status: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    observed_effect: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    request_signature: Mapped[str] = mapped_column(
        String(200),
        nullable=False,
    )

    sha256_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    # Stage 4: links activity evidence to its authorization decision.
    # Nullable to preserve historical Stage 2 records.
    authorization_decision_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("authorization_decisions.decision_id"),
        nullable=True,
    )
