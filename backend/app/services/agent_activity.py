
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


VERSION = "AEGIS-X-ACTION-ATTESTATION-V1"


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
) -> str:
    payload = {
        "agent_id": agent_id,
        "activity": {
            "action": action,
            "resource": resource,
            "authorization_status": authorization_status,
            "execution_status": execution_status,
            "observed_effect": observed_effect,
            "timestamp": normalize_timestamp(timestamp).isoformat(),
        },
        "version": VERSION,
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
    return build_canonical_payload(
        agent_id=agent_id,
        action=activity.action,
        resource=activity.resource,
        authorization_status=activity.authorization_status,
        execution_status=activity.execution_status,
        observed_effect=activity.observed_effect,
        timestamp=activity.timestamp,
    )


def verify_agent_activity_signature(
    agent_id: str,
    activity: AgentActivityRequest,
    public_key_b64: str,
) -> bool:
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
    """Recalculate the hash from a stored database record."""

    canonical_data = build_canonical_payload(
        agent_id=record.agent_id,
        action=record.action,
        resource=record.resource,
        authorization_status=record.authorization_status,
        execution_status=record.execution_status,
        observed_effect=record.observed_effect,
        timestamp=record.timestamp,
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
