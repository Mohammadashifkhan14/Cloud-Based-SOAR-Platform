
import json
import sys
import ipaddress

from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
DECISION_DIR = BASE_DIR / "decisions"


def calculate_risk(report):

    vt = report["virustotal"]
    ab = report["abuseipdb"]

    if vt["status"] != "success" or ab["status"] != "success":
        raise ValueError("Incomplete threat intelligence data")

    malicious = vt["malicious"]
    suspicious = vt["suspicious"]
    harmless = vt["harmless"]
    undetected = vt["undetected"]

    total = malicious + suspicious + harmless + undetected

    if total <= 0:
        raise ValueError("No VirusTotal analysis available")

    vt_ratio = (malicious / total) * 100
    abuse_score = ab["abuseConfidenceScore"]

    if not 0 <= abuse_score <= 100:
        raise ValueError("Invalid AbuseIPDB score")

    risk_score = round(
        (vt_ratio * 0.60) + (abuse_score * 0.40), 2
    )

    if risk_score >= 70:
        risk_level = "HIGH"
        action = "MANUAL_APPROVAL_REQUIRED"

    elif risk_score >= 40:
        risk_level = "MEDIUM"
        action = "INVESTIGATE"

    else:
        risk_level = "LOW"
        action = "MONITOR"

    return {
        "ip": report["ip"],
        "test_data": report.get("test_data", False),
        "source": report.get("source", "LIVE_API"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "virustotal_ratio": round(vt_ratio, 2),
        "abuseipdb_score": abuse_score,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "recommended_action": action
    }


def process_ip(ip):

    ip = str(ipaddress.ip_address(ip))
    filename = ip.replace(":", "_") + ".json"

    report_file = REPORT_DIR / filename

    if not report_file.exists():
        print("Threat intelligence report not found")
        return

    with report_file.open() as file:
        report = json.load(file)

    result = calculate_risk(report)

    DECISION_DIR.mkdir(exist_ok=True)

    output_file = DECISION_DIR / filename

    with output_file.open("w") as file:
        json.dump(result, file, indent=4)

    print(json.dumps(result, indent=4))
    print(f"\nDecision saved: {output_file}")

    return result


if __name__ == "__main__":

    ip = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"

    process_ip(ip)
