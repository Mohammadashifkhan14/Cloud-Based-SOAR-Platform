import subprocess
import json
import re
import ipaddress
import socket
from datetime import datetime, timezone

LOG_FILE = "/var/log/soar/network-events.json"
INTERFACE = "ens5"

command = [
    "tcpdump", "-i", INTERFACE,
    "-nn", "-l",
    "icmp and icmp[0] = 8 and dst host 8.8.8.8"
]

pattern = re.compile(
    r"IP (\d+\.\d+\.\d+\.\d+) > "
    r"(\d+\.\d+\.\d+\.\d+):"
)

print("SOAR Network Collector Started", flush=True)
print(f"Monitoring interface: {INTERFACE}", flush=True)

process = subprocess.Popen(
    command,
    stdout=subprocess.PIPE,
    text=True
)

try:
    for line in process.stdout:
        match = pattern.search(line)

        if not match:
            continue

        source_ip, destination_ip = match.groups()

        if not ipaddress.ip_address(destination_ip).is_global:
            continue

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "soar_network_event",
            "hostname": socket.gethostname(),
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": "ICMP",
            "interface": INTERFACE,
            "test_event": True,
            "description": "Controlled outbound ICMP test"
        }

        with open(LOG_FILE, "a") as log:
            log.write(json.dumps(event) + "\n")

        print(json.dumps(event, indent=4), flush=True)

finally:
    process.terminate()
    process.wait()
