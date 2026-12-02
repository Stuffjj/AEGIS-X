import base64
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.app.models.agent_activity import AgentActivityRequest
from backend.app.services.agent_activity import canonicalize_agent_activity

BASE_URL = "http://127.0.0.1:8000"
AGENT_ID = "5e64cac5-4cb4-45c1-b8b4-621af6b81d2d"
PRIVATE_KEY_FILE = Path("agent_live_test_private.key")


def api_request(path, method="GET", data=None):
    body = None if data is None else json.dumps(data).encode("utf-8")
    request = urllib.request.Request(
        BASE_URL + path,
        data=body,
        method=method,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request) as response:
            result = response.read().decode("utf-8")
            print(f"\nHTTP {response.status}")
            print(json.dumps(json.loads(result), indent=2))
            return json.loads(result)
    except Exception as error:
        if hasattr(error, "read"):
            print(f"\nHTTP {error.code}")
            print(error.read().decode("utf-8"))
        raise


def main():
    if not PRIVATE_KEY_FILE.exists():
        raise FileNotFoundError(f"Private key not found: {PRIVATE_KEY_FILE}")

    private_key = Ed25519PrivateKey.from_private_bytes(
        PRIVATE_KEY_FILE.read_bytes()
    )

    activity_data = {
        "action": "LOGIN_ATTEMPT_MONITORING",
        "resource": "Windows Security Event Log",
        "authorization_status": "AUTHORIZED",
        "execution_status": "SUCCESS",
        "observed_effect": "Test activity recorded by AEGIS-X live test agent.",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "signature": base64.b64encode(bytes(64)).decode("ascii"),
    }

    activity = AgentActivityRequest(**activity_data)
    canonical_payload = canonicalize_agent_activity(AGENT_ID, activity)
    signature = private_key.sign(canonical_payload.encode('utf-8'))

    activity_data["signature"] = base64.b64encode(signature).decode("ascii")

    print("\n1. Submitting signed activity...")
    created = api_request(
        f"/agents/{AGENT_ID}/activities",
        method="POST",
        data=activity_data,
    )

    activity_id = created["activity_id"]

    print("\n2. Retrieving activity...")
    api_request(f"/activities/{activity_id}")

    print("\n3. Verifying activity integrity...")
    api_request(f"/activities/{activity_id}/verify")

    print("\n4. Listing activities for this agent...")
    api_request(f"/agents/{AGENT_ID}/activities")

    print("\nLive activity test completed.")
    print("Activity ID:", activity_id)


if __name__ == "__main__":
    main()









