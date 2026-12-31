
import os
import sys
import time
import json

ALERT_FILE = "/var/ossec/logs/alerts/alerts.json"
POLL_INTERVAL = 1


def monitor_alerts():

    print(
        "Wazuh Alert Reader Started",
        file=sys.stderr,
        flush=True
    )

    with open(ALERT_FILE, "r") as file:

        file.seek(0, os.SEEK_END)

        while True:

            position = file.tell()
            line = file.readline()

            if not line or not line.endswith("\n"):

                file.seek(position)

                try:
                    current = os.stat(ALERT_FILE)
                    opened = os.fstat(file.fileno())

                    if (
                        current.st_ino != opened.st_ino
                        or current.st_dev != opened.st_dev
                        or current.st_size < position
                    ):
                        print(
                            "Alert file rotated; reader restart required",
                            file=sys.stderr,
                            flush=True
                        )
                        return

                except FileNotFoundError:
                    pass

                time.sleep(POLL_INTERVAL)
                continue

            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                continue

            if not isinstance(alert, dict):
                continue

            rule = alert.get("rule", {})
            agent = alert.get("agent", {})

            if str(rule.get("id")) not in ("100510", "100511", "100520", "651", "652"):
                continue

            if str(agent.get("id")) != "001":
                continue

            print(
                "New Wazuh alert: " + str(alert.get("id")),
                file=sys.stderr,
                flush=True
            )

            print(json.dumps(alert), flush=True)


if __name__ == "__main__":

    try:
        monitor_alerts()
    except KeyboardInterrupt:
        pass
