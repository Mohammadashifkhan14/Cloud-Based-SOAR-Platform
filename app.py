
import json
import threading

from pathlib import Path
from flask import Flask, render_template, jsonify, request
from audit_logger import verify_chain, read_records
from response_playbook import review_response

app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
review_lock = threading.Lock()


def load_json_files(folder):

    records = []

    for path in sorted((BASE_DIR / folder).glob("*.json")):

        with path.open() as file:
            records.append(json.load(file))

    return records


@app.route("/")
def dashboard():
    return render_template("index.html")


@app.route("/api/threat-intel")
def threat_intel():
    return jsonify(load_json_files("reports"))


@app.route("/api/decisions")
def decisions():
    return jsonify(load_json_files("decisions"))


@app.route("/api/responses")
def responses():
    return jsonify(load_json_files("responses"))


@app.route("/api/audit")
def audit():
    return jsonify(read_records())


@app.route("/api/audit/verify")
def audit_verify():

    valid, message = verify_chain()

    return jsonify({
        "valid": valid,
        "status": "VALID" if valid else "INVALID",
        "details": message
    })


@app.route("/api/responses/<ip>/<action>", methods=["POST"])
def manage_response(ip, action):

    if action not in ("approve", "reject"):
        return jsonify({
            "error": "Invalid action"
        }), 400

    if request.headers.get("X-SOAR-Action") != "review":
        return jsonify({
            "error": "Invalid request"
        }), 403

    if not request.is_json:
        return jsonify({
            "error": "JSON required"
        }), 400

    try:

        with review_lock:
            result = review_response(
                ip, action, "local-ssh-operator"
            )

        return jsonify({
            "success": True,
            "response": result
        })

    except (ValueError, KeyError, OSError) as error:

        return jsonify({
            "success": False,
            "error": str(error)
        }), 400



@app.route("/api/real-incidents", methods=["GET"])
def real_incidents_api():

    import json
    from pathlib import Path
    from flask import jsonify

    directory = Path(__file__).resolve().parent / "real_incidents"

    incidents = []

    for file in directory.glob("*.json"):
        with file.open() as stream:
            incidents.append(json.load(stream))

    incidents.sort(
        key=lambda item: item.get("updated_at") or "",
        reverse=True
    )

    return jsonify(incidents)


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
