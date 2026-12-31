
import json
import hashlib
import sys
import fcntl
import os

from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent
AUDIT_DIR = BASE_DIR / "audit"
AUDIT_FILE = AUDIT_DIR / "audit_log.jsonl"
RESPONSE_DIR = BASE_DIR / "responses"

GENESIS_HASH = "0" * 64


def calculate_hash(record):

    data = {
        key: value
        for key, value in record.items()
        if key != "hash"
    }

    encoded = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def verify_records(records):

    previous_hash = GENESIS_HASH

    for index, record in enumerate(records, 1):

        if record["id"] != index:
            return False, f"Invalid record ID at {index}"

        if record["previous_hash"] != previous_hash:
            return False, f"Broken chain at record {index}"

        if calculate_hash(record) != record["hash"]:
            return False, f"Hash mismatch at record {index}"

        previous_hash = record["hash"]

    return True, f"{len(records)} records verified"


def read_records(path=AUDIT_FILE):

    if not path.exists():
        return []

    with path.open() as file:
        fcntl.flock(file, fcntl.LOCK_SH)

        return [
            json.loads(line)
            for line in file
            if line.strip()
        ]


def log_event(event, details):

    AUDIT_DIR.mkdir(exist_ok=True, mode=0o700)

    fd = os.open(
        AUDIT_FILE,
        os.O_RDWR | os.O_CREAT | os.O_APPEND,
        0o600
    )

    with os.fdopen(fd, "a+") as file:

        fcntl.flock(file, fcntl.LOCK_EX)
        file.seek(0)

        records = [
            json.loads(line)
            for line in file
            if line.strip()
        ]

        valid, message = verify_records(records)

        if not valid:
            raise ValueError(message)

        previous_hash = (
            records[-1]["hash"]
            if records else GENESIS_HASH
        )

        record = {
            "id": len(records) + 1,
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "event": event,
            "details": details,
            "previous_hash": previous_hash
        }

        record["hash"] = calculate_hash(record)

        file.write(json.dumps(record) + "\n")
        file.flush()
        os.fsync(file.fileno())

    return record


def verify_chain(path=AUDIT_FILE):

    try:
        records = read_records(path)

        if not records:
            return False, "No audit records found"

        return verify_records(records)

    except (ValueError, KeyError, OSError, TypeError) as error:
        return False, str(error)


def import_responses():

    for filename in sorted(RESPONSE_DIR.glob("*.json")):

        with filename.open() as file:
            response = json.load(file)

        log_event("RESPONSE_SNAPSHOT_IMPORTED", response)

        print(
            "Imported:",
            response["ip"],
            response["status"]
        )


if __name__ == "__main__":

    command = sys.argv[1] if len(sys.argv) > 1 else "verify"

    if command == "import":
        import_responses()

    elif command == "verify":

        path = Path(sys.argv[2]) if len(sys.argv) > 2 else AUDIT_FILE

        valid, message = verify_chain(path)

        print("Audit Chain:", "VALID" if valid else "INVALID")
        print("Details:", message)

        sys.exit(0 if valid else 1)

    elif command == "show":

        for record in read_records():
            print(json.dumps(record, indent=4))

    else:
        print("Usage: audit_logger.py import|verify|show")
        sys.exit(1)
