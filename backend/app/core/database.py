
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker


# --------------------------------------------------
# DATABASE CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[3]

DATABASE_URL = f"sqlite:///{PROJECT_ROOT / 'aegis_x.db'}"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False
)


# --------------------------------------------------
# SQLALCHEMY BASE
# --------------------------------------------------

class Base(DeclarativeBase):
    pass


# --------------------------------------------------
# DATABASE TABLE CREATION
# --------------------------------------------------

def create_tables():

    # Evidence model
    from backend.app.models.evidence_db import EvidenceDB

    # Incident models
    from backend.app.models.incident_db import (
        IncidentDB,
        IncidentEvidenceDB
    )

    # Evidence source and provenance models
    from backend.app.models.source_db import (
        EvidenceSourceDB,
        EvidenceProvenanceDB
    )

    # ID2E-CHECK correlation model
    from backend.app.models.correlation_db import (
        EvidenceCorrelationDB
    )

    # SENTINEL-X agent identity models
    from backend.app.models.agent_db import (
        AgentDB,
        AgentChallengeDB
    )

    # SENTINEL-X agent activity model
    from backend.app.models.agent_activity_db import (
        AgentActivityDB
    )
    # SENTINEL-X authorization policy and decision models
    from backend.app.models.authorization_db import (
        AuthorizationPolicyDB,
        AuthorizationDecisionDB
    )
    # Create all registered database tables
    Base.metadata.create_all(bind=engine)


# --------------------------------------------------
# DATABASE SESSION DEPENDENCY
# --------------------------------------------------

def get_db():

    db = SessionLocal()

    try:
        yield db

    finally:
        db.close()
