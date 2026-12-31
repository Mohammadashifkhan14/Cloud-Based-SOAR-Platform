import os
import requests
from dotenv import load_dotenv
from pathlib import Path

load_dotenv(Path(__file__).with_name(".env"))

API_KEY = os.getenv("ABUSEIPDB_API_KEY")


def check_abuseipdb(ip):
    url = "https://api.abuseipdb.com/api/v2/check"

    headers = {
        "Key": API_KEY,
        "Accept": "application/json"
    }

    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90
    }

    response = requests.get(
        url,
        headers=headers,
        params=params,
        timeout=30
    )

    response.raise_for_status()

    data = response.json()["data"]

    return {
        "ip": ip,
        "abuseConfidenceScore": data["abuseConfidenceScore"],
        "totalReports": data["totalReports"],
        "countryCode": data.get("countryCode"),
        "isp": data.get("isp"),
        "domain": data.get("domain"),
        "lastReportedAt": data.get("lastReportedAt"),
        "status": "success"
    }


if __name__ == "__main__":
    import json
    import sys

    ip = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
    print(json.dumps(check_abuseipdb(ip), indent=4))
