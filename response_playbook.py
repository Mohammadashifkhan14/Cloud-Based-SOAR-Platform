from audit_logger import log_event
import json
import sys
import ipaddress

from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
DECISION_DIR = BASE_DIR / "decisions"
RESPONSE_DIR = BASE_DIR / "responses"


def get_filename(ip):
    ip = str(ipaddress.ip_address(ip))
    return ip.replace(":", "_") + ".json"


def save_response(response):

    RESPONSE_DIR.mkdir(exist_ok=True)

    filename = RESPONSE_DIR / get_filename(response["ip"])

    with filename.open("w") as file:
        json.dump(response, file, indent=4)

    log_event("RESPONSE_UPDATED", response)

    return response




def create_response(decision):

    level = decision["risk_level"]

    playbooks = {
        "LOW": ("MONITOR", "MONITORING"),
        "MEDIUM": ("INVESTIGATE", "INVESTIGATION_REQUIRED"),
        "HIGH": (
            "MANUAL_APPROVAL_REQUIRED",
            "PENDING_APPROVAL"
        )
    }

    action, status = playbooks[level]

    return {
        "ip": decision["ip"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "risk_score": decision["risk_score"],
        "risk_level": level,
        "recommended_action": action,
        "status": status,
        "mode": "SIMULATION",
        "test_data": decision.get("test_data", False),
        "firewall_modified": False,
        "approved_by": None,
        "reviewed_at": None
    }


def process_response(ip):

    filename = get_filename(ip)
    decision_file = DECISION_DIR / filename
    response_file = RESPONSE_DIR / filename

    if response_file.exists():
        with response_file.open() as file:
            return json.load(file)

    if not decision_file.exists():
        raise ValueError("Decision report not found")

    with decision_file.open() as file:
        decision = json.load(file)

    response = create_response(decision)

    return save_response(response)


def review_response(ip, action, administrator):

    filename = RESPONSE_DIR / get_filename(ip)

    if not filename.exists():
        raise ValueError("Response report not found")

    with filename.open() as file:
        response = json.load(file)

    if response["status"] != "PENDING_APPROVAL":
        raise ValueError("Response is not pending approval")

    if action == "approve":
        response["status"] = "APPROVED_SIMULATION_ONLY"

    elif action == "reject":
        response["status"] = "REJECTED"

    else:
        raise ValueError("Invalid review action")

    response["approved_by"] = (
        administrator if action == "approve" else None
    )

    response["reviewed_by"] = administrator
    response["reviewed_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    response["firewall_modified"] = False

    return save_response(response)


if __name__ == "__main__":

    if len(sys.argv) < 2:
        print("Usage: python response_playbook.py IP")
        print("Or: python response_playbook.py IP approve admin")
        print("Or: python response_playbook.py IP reject admin")
        sys.exit(1)

    ip = sys.argv[1]

    try:
        if len(sys.argv) == 2:
            result = process_response(ip)

        elif len(sys.argv) == 4:
            result = review_response(
                ip, sys.argv[2], sys.argv[3]
            )

        else:
            raise ValueError("Invalid command arguments")

        print(json.dumps(result, indent=4))

    except (ValueError, KeyError, OSError) as error:
        print(f"Error: {error}")
        sys.exit(1)
