import json
import sys
import ipaddress
import requests

from pathlib import Path
from datetime import datetime, timezone
from virustotal_check import check_virustotal
from abuseipdb_check import check_abuseipdb

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"


def collect_intelligence(ip):
    address = ipaddress.ip_address(ip)

    if not address.is_global:
        raise ValueError("Only public IP addresses are supported")

    ip = str(address)

    report = {
        "ip": ip,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    for name, checker in [
        ("virustotal", check_virustotal),
        ("abuseipdb", check_abuseipdb)
    ]:
        try:
            report[name] = checker(ip)

        except requests.HTTPError as error:
            report[name] = {
                "status": "error",
                "http_status": error.response.status_code
            }

        except requests.RequestException:
            report[name] = {
                "status": "error",
                "message": "API connection failed"
            }

    report["complete"] = all(
        report[name]["status"] == "success"
        for name in ["virustotal", "abuseipdb"]
    )

    REPORT_DIR.mkdir(exist_ok=True)

    filename = REPORT_DIR / f"{ip.replace(':', '_')}.json"

    with filename.open("w") as file:
        json.dump(report, file, indent=4)

    print(json.dumps(report, indent=4))
    print(f"\nReport saved: {filename}")

    return report


if __name__ == "__main__":
    ip = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
    collect_intelligence(ip)
