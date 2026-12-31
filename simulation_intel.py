
import json
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"

FIXTURES = {
    "192.0.2.70": ("MEDIUM", 50, 60),
    "192.0.2.80": ("HIGH", 90, 95),
    "192.0.2.90": ("HIGH", 90, 95)
}


def collect_simulated_intelligence(ip, scenario):

    if ip not in FIXTURES:
        raise ValueError("Unapproved simulation IP")

    expected, malicious, abuse_score = FIXTURES[ip]

    if scenario != expected:
        raise ValueError("Invalid simulation scenario")

    report = {
        "ip": ip,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "SYNTHETIC_FIXTURE",
        "scenario": scenario,
        "test_data": True,
        "virustotal": {
            "ip": ip,
            "malicious": malicious,
            "suspicious": 0,
            "harmless": 100 - malicious,
            "undetected": 0,
            "status": "success"
        },
        "abuseipdb": {
            "ip": ip,
            "abuseConfidenceScore": abuse_score,
            "totalReports": 0,
            "countryCode": None,
            "isp": "Synthetic Test Data",
            "status": "success"
        },
        "complete": True
    }

    REPORT_DIR.mkdir(exist_ok=True)

    output = REPORT_DIR / f"{ip}.json"

    with output.open("w") as file:
        json.dump(report, file, indent=4)

    print(json.dumps(report, indent=4))
    print(f"Simulation report saved: {output}")

    return report
