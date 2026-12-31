
import json
import sys
import time
import sqlite3
import logging
import ipaddress
from pathlib import Path

from threat_intel import collect_intelligence
from simulation_intel import collect_simulated_intelligence, FIXTURES
from decision_engine import process_ip
from response_playbook import process_response
from audit_logger import log_event
from real_response import process_real_response

BASE_DIR = Path(__file__).resolve().parent
AUTOMATION_DIR = BASE_DIR / "automation"

AUTOMATION_DIR.mkdir(exist_ok=True)

DB_FILE = AUTOMATION_DIR / "processed_alerts.db"
LOG_FILE = AUTOMATION_DIR / "engine.log"

RULE_ID = "100510"
SIMULATION_RULE_ID = "100511"
AGENT_ID = "001"
COOLDOWN = 900

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)

db = sqlite3.connect(DB_FILE)

db.execute("""
CREATE TABLE IF NOT EXISTS processed_alerts (
    alert_id TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    processed_at REAL NOT NULL,
    status TEXT NOT NULL
)
""")

db.commit()


def save_status(alert_id, ip, status):
    db.execute("""
        INSERT OR REPLACE INTO processed_alerts
        VALUES (?, ?, ?, ?)
    """, (alert_id, ip, time.time(), status))
    db.commit()


def already_processed(alert_id):
    result = db.execute("""
        SELECT 1 FROM processed_alerts
        WHERE alert_id = ?
    """, (alert_id,)).fetchone()

    return result is not None


def cooldown_active(ip):
    result = db.execute("""
        SELECT MAX(processed_at)
        FROM processed_alerts
        WHERE ip = ?
        AND status IN ('STARTED', 'SUCCESS', 'FAILED')
    """, (ip,)).fetchone()

    last_time = result[0]

    return (
        last_time is not None
        and time.time() - last_time < COOLDOWN
    )


def process_alert(alert):

    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    data = alert.get("data", {})

    rule_id = str(rule.get("id"))

    if rule_id in ("100520", "651", "652"):
        try:
            process_real_response(alert)
        except Exception:
            logging.exception("Real response tracking failed")
        return

    if rule_id not in (RULE_ID, SIMULATION_RULE_ID):
        return

    if str(agent.get("id")) != AGENT_ID:
        return

    if str(data.get("test_event")).lower() != "true":
        return

    alert_id = alert.get("id")
    ip = data.get("destination_ip")

    if not alert_id or not ip:
        return

    simulated = rule_id == SIMULATION_RULE_ID

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return

    if simulated:
        if data.get("event_type") != "soar_simulation_event":
            return

        if ip not in FIXTURES:
            return

        if data.get("scenario") != FIXTURES[ip][0]:
            return

    else:
        if data.get("event_type") != "soar_network_event":
            return

        if data.get("protocol") != "ICMP":
            return

        if not address.is_global or ip != "8.8.8.8":
            return

    if already_processed(alert_id):
        return

    if cooldown_active(ip):
        save_status(alert_id, ip, "COOLDOWN_SKIPPED")
        logging.info("Cooldown active for %s", ip)
        return

    save_status(alert_id, ip, "STARTED")

    context = {
        "alert_id": alert_id,
        "agent_id": AGENT_ID,
        "agent_name": agent.get("name"),
        "source_ip": data.get("source_ip"),
        "destination_ip": ip,
        "rule_id": rule_id,
        "test_data": simulated,
        "intelligence_source": (
            "SYNTHETIC_FIXTURE" if simulated else "LIVE_API"
        ),
        "alert_timestamp": alert.get("timestamp"),
        "test_event": True,
        "mode": "SIMULATION"
    }

    try:
        logging.info("New SOAR alert: %s", alert_id)
        logging.info("Detected destination IP: %s", ip)

        log_event("SOAR_ALERT_RECEIVED", context)

        # Stage 1: Threat intelligence
        logging.info("Collecting threat intelligence")

        if simulated:
            logging.info("Using synthetic threat intelligence")
            report = collect_simulated_intelligence(
                ip, data.get("scenario")
            )
        else:
            report = collect_intelligence(ip)

        if not isinstance(report, dict):
            raise RuntimeError("Invalid intelligence report")

        if report.get("complete") is not True:
            raise RuntimeError("Incomplete threat intelligence")

        log_event("SOAR_INTELLIGENCE_COMPLETED", context)

        # Stage 2: Risk assessment
        logging.info("Calculating risk score")

        process_ip(ip)

        decision_file = BASE_DIR / "decisions" / f"{ip}.json"

        with decision_file.open() as file:
            decision = json.load(file)

        logging.info(
            "Risk score: %s | Level: %s",
            decision.get("risk_score"),
            decision.get("risk_level")
        )

        log_event("SOAR_RISK_CALCULATED", {
            **context,
            "risk_score": decision.get("risk_score"),
            "risk_level": decision.get("risk_level"),
            "recommended_action": decision.get(
                "recommended_action"
            )
        })

        # Stage 3: Simulated response
        response_file = BASE_DIR / "responses" / f"{ip}.json"

        existing_response = response_file.exists()

        process_response(ip)

        with response_file.open() as file:
            response = json.load(file)

        if response.get("firewall_modified") is not False:
            raise RuntimeError("Unexpected response state")

        logging.info(
            "Response status: %s",
            response.get("status")
        )

        log_event("SOAR_PIPELINE_COMPLETED", {
            **context,
            "risk_score": decision.get("risk_score"),
            "risk_level": decision.get("risk_level"),
            "response_status": response.get("status"),
            "response_reused": existing_response,
            "firewall_modified": False
        })

        save_status(alert_id, ip, "SUCCESS")

        logging.info("SOAR pipeline completed successfully")

    except Exception as error:

        save_status(alert_id, ip, "FAILED")

        logging.error(
            "SOAR pipeline failed: %s",
            type(error).__name__
        )

        try:
            log_event("SOAR_PIPELINE_FAILED", {
                **context,
                "error_type": type(error).__name__
            })
        except Exception:
            logging.error("Unable to write failure audit event")


def main():

    logging.info("Automatic SOAR Engine Started")
    logging.info("Monitoring Wazuh rules 100510, 100511, 100520, 651, 652")
    logging.info("Monitoring Wazuh agent %s", AGENT_ID)
    logging.info("Mode: SIMULATION + WAZUH ACTIVE RESPONSE TRACKING")

    try:
        for line in sys.stdin:

            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue

            if isinstance(alert, dict):
                process_alert(alert)

    except KeyboardInterrupt:
        logging.info("SOAR Engine Stopped")

    finally:
        db.close()


if __name__ == "__main__":
    main()
