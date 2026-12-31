import json
import re
import sys
import logging
import fcntl
from pathlib import Path

from audit_logger import log_event, read_records

BASE_DIR = Path(__file__).resolve().parent
INCIDENT_DIR = BASE_DIR / "real_incidents"

INCIDENT_DIR.mkdir(mode=0o700, exist_ok=True)

AGENT_ID = "001"
TEST_SOURCE = "192.0.2.10"
TARGET_IP = "192.0.2.20"

STATES = {
    "100520": ("DETECTED", "REAL_THREAT_DETECTED", 1),
    "651": ("BLOCK_REPORTED", "REAL_IP_BLOCKED", 2),
    "652": ("UNBLOCK_REPORTED", "REAL_IP_UNBLOCKED", 3)
}


def process_real_response(alert, replay=False):

    rule_id = str(alert.get("rule", {}).get("id"))
    agent = alert.get("agent", {})
    data = alert.get("data", {})

    if rule_id not in STATES:
        return False

    if str(agent.get("id")) != AGENT_ID:
        return False

    if data.get("srcip") != TEST_SOURCE:
        return False

    if rule_id == "100520":
        original = alert
    else:
        expected_command = (
            "add" if rule_id == "651" else "delete"
        )

        if data.get("command") != expected_command:
            return False

        original = data.get("parameters", {}).get("alert", {})

    if str(original.get("rule", {}).get("id")) != "100520":
        return False

    if str(original.get("agent", {}).get("id")) != AGENT_ID:
        return False

    if original.get("data", {}).get("srcip") != TEST_SOURCE:
        return False

    incident_id = str(original.get("id", ""))
    event_id = str(alert.get("id", ""))

    if not re.fullmatch(r"\d+\.\d+", incident_id):
        return False

    if not re.fullmatch(r"\d+\.\d+", event_id):
        return False

    status, event_name, priority = STATES[rule_id]

    path = INCIDENT_DIR / f"{incident_id}.json"

    with (INCIDENT_DIR / ".lock").open("a") as lock:

        fcntl.flock(lock, fcntl.LOCK_EX)

        if path.exists():
            incident = json.loads(path.read_text())
        else:
            incident = {
                "incident_id": incident_id,
                "source_ip": TEST_SOURCE,
                "destination_ip": TARGET_IP,
                "agent_id": AGENT_ID,
                "agent_name": agent.get("name"),
                "attack_type": "Repeated SSH authentication failures",
                "risk_level": "HIGH",
                "risk_score": None,
                "risk_basis": "Wazuh rule severity",
                "wazuh_level": 12,
                "mode": "WAZUH_ACTIVE_RESPONSE",
                "status": "DETECTED",
                "state_priority": 0,
                "detected_at": original.get("timestamp"),
                "events": []
            }

        if any(
            event["event_id"] == event_id
            for event in incident["events"]
        ):
            return False

        details = {
            "incident_id": incident_id,
            "event_id": event_id,
            "ip": TEST_SOURCE,
            "source_ip": TEST_SOURCE,
            "destination_ip": TARGET_IP,
            "agent_id": AGENT_ID,
            "rule_id": rule_id,
            "risk_level": "HIGH",
            "status": status,
            "mode": "WAZUH_ACTIVE_RESPONSE",
            "event_timestamp": alert.get("timestamp"),
            "ingestion": "REPLAY" if replay else "LIVE",
            "evidence": "Wazuh active response telemetry"
        }

        existing = read_records()

        if not any(
            record.get("event") == event_name
            and record.get("details", {}).get("event_id") == event_id
            for record in existing
        ):
            log_event(event_name, details)

        incident["events"].append(details)

        if priority >= incident["state_priority"]:
            incident["status"] = status
            incident["state_priority"] = priority
            incident["updated_at"] = alert.get("timestamp")

        if rule_id == "651":
            incident["blocked_at"] = alert.get("timestamp")

        elif rule_id == "652":
            incident["unblocked_at"] = alert.get("timestamp")

        temporary = path.with_suffix(".tmp")

        temporary.write_text(
            json.dumps(incident, indent=4) + "\n"
        )

        temporary.replace(path)

        logging.info(
            "Real incident %s | IP: %s | Status: %s",
            incident_id,
            TEST_SOURCE,
            status
        )

        return True


if __name__ == "__main__":

    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s | %(message)s"
    )

    for line in sys.stdin:
        if line.strip():
            process_real_response(
                json.loads(line),
                replay=True
            )
