import base64
import binascii
import hashlib
import hmac
import json

from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PublicKey,
)

from backend.app.models.agent_activity import AgentActivityRequest


VERSION_V1 = "AEGIS-X-ACTION-ATTESTATION-V1"
VERSION_V2 = "AEGIS-X-ACTION-ATTESTATION-V2"

# Keep the original constant available for existing imports.
VERSION = VERSION_V1


def normalize_timestamp(value: datetime) -> datetime:
    """Normalize a timestamp to UTC."""

    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def build_canonical_payload(
    agent_id: str,
    action: str,
    resource: str,
    authorization_status: str,
    execution_status: str,
    observed_effect: str | None,
    timestamp: datetime,
    authorization_decision_id: str | None = None,
) -> str:
    """
    Build a deterministic payload for Ed25519 signing.

    V1 is retained for historical records without a decision ID.
    V2 includes the authorization decision ID.
    """

    activity = {
        "action": action,
        "resource": resource,
        "authorization_status": authorization_status,
        "execution_status": execution_status,
        "observed_effect": observed_effect,
        "timestamp": normalize_timestamp(timestamp).isoformat(),
    }

    if authorization_decision_id is None:
        version = VERSION_V1
    else:
        version = VERSION_V2
        activity["authorization_decision_id"] = (
            authorization_decision_id
        )

    payload = {
        "agent_id": agent_id,
        "activity": activity,
        "version": version,
    }

    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def canonicalize_agent_activity(
    agent_id: str,
    activity: AgentActivityRequest,
) -> str:
    """Create the canonical signed representation of an activity."""

    return build_canonical_payload(
        agent_id=agent_id,
        action=activity.action,
        resource=activity.resource,
        authorization_status=activity.authorization_status,
        execution_status=activity.execution_status,
        observed_effect=activity.observed_effect,
        timestamp=activity.timestamp,
        authorization_decision_id=(
            activity.authorization_decision_id
        ),
    )


def verify_agent_activity_signature(
    agent_id: str,
    activity: AgentActivityRequest,
    public_key_b64: str,
) -> bool:
    """Verify an agent's Ed25519 activity signature."""

    try:
        public_key_bytes = base64.b64decode(
            public_key_b64,
            validate=True,
        )

        signature_bytes = base64.b64decode(
            activity.signature,
            validate=True,
        )

        if len(public_key_bytes) != 32 or len(signature_bytes) != 64:
            return False

        public_key = Ed25519PublicKey.from_public_bytes(
            public_key_bytes,
        )

        message = canonicalize_agent_activity(
            agent_id,
            activity,
        ).encode("utf-8")

        public_key.verify(signature_bytes, message)

        return True

    except (
        InvalidSignature,
        ValueError,
        TypeError,
        binascii.Error,
    ):
        return False


def calculate_agent_activity_hash(
    agent_id: str,
    activity: AgentActivityRequest,
) -> str:
    """Hash the canonical signed activity."""

    canonical_data = canonicalize_agent_activity(
        agent_id,
        activity,
    )

    complete_record = (
        canonical_data + "\n" + activity.signature
    )

    return hashlib.sha256(
        complete_record.encode("utf-8"),
    ).hexdigest()


def calculate_stored_activity_hash(record) -> str:
    """
    Recalculate the hash from a stored database record.

    Historical records without an authorization decision ID
    continue to use V1. New linked records use V2.
    """

    decision_id = getattr(
        record,
        "authorization_decision_id",
        None,
    )

    canonical_data = build_canonical_payload(
        agent_id=record.agent_id,
        action=record.action,
        resource=record.resource,
        authorization_status=record.authorization_status,
        execution_status=record.execution_status,
        observed_effect=record.observed_effect,
        timestamp=record.timestamp,
        authorization_decision_id=decision_id,
    )

    complete_record = (
        canonical_data + "\n" + record.request_signature
    )

    return hashlib.sha256(
        complete_record.encode("utf-8"),
    ).hexdigest()


def verify_stored_activity_hash(record) -> bool:
    """Compare the recalculated hash with the stored hash."""

    current_hash = calculate_stored_activity_hash(record)

    return hmac.compare_digest(
        current_hash,
        record.sha256_hash,
    )
