
import os
import requests
from dotenv import load_dotenv
from pathlib import Path

load_dotenv(Path(__file__).with_name(".env"))

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")


def check_virustotal(ip):
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"

    headers = {
        "x-apikey": API_KEY
    }

    response = requests.get(
        url, headers=headers, timeout=30
    )

    response.raise_for_status()

    attributes = response.json()["data"]["attributes"]
    stats = attributes["last_analysis_stats"]

    return {
        "ip": ip,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attributes.get("reputation"),
        "status": "success"
    }


if __name__ == "__main__":
    import json
    import sys

    ip = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
    print(json.dumps(check_virustotal(ip), indent=4))
