
function getAuditStatus(record) {
    const details = record.details ?? {};

    if (details.status) return details.status;
    if (details.response_status) return details.response_status;

    switch (record.event) {
        case "SOAR_ALERT_RECEIVED":
            return "ALERT RECEIVED";
        case "SOAR_INTELLIGENCE_COMPLETED":
            return "INTELLIGENCE COLLECTED";
        case "SOAR_RISK_CALCULATED":
            return details.risk_level ?? "RISK CALCULATED";
        case "SOAR_PIPELINE_COMPLETED":
            return "COMPLETED";
        case "SOAR_PIPELINE_FAILED":
            return "FAILED";
        default:
            return details.risk_level ?? "N/A";
    }
}



function renderResponses(responses) {

    const table = document.getElementById("response-table");

    table.replaceChildren();

    responses.forEach(r => {

        const tr = document.createElement("tr");

        const values = [
            r.ip,
            r.risk_level,
            r.status,
            r.mode,
            r.test_data ? "SIMULATED" : "LIVE API"
        ];

        values.forEach(value => {

            const td = document.createElement("td");

            td.textContent = value;

            if (["LOW", "MEDIUM", "HIGH"].includes(value)) {
                td.className = value.toLowerCase();
            }

            tr.appendChild(td);
        });

        const actionCell = document.createElement("td");

        if (r.status === "PENDING_APPROVAL") {

            const approve = document.createElement("button");

            approve.textContent = "Approve";
            approve.className = "approve-btn";

            approve.onclick = () =>
                reviewIncident(r.ip, "approve");

            const reject = document.createElement("button");

            reject.textContent = "Reject";
            reject.className = "reject-btn";

            reject.onclick = () =>
                reviewIncident(r.ip, "reject");

            actionCell.append(approve, reject);

        } else {

            actionCell.textContent = "No action required";
        }

        tr.appendChild(actionCell);
        table.appendChild(tr);
    });
}


async function reviewIncident(ip, action) {

    if (!confirm(`Confirm ${action} for ${ip}?`)) {
        return;
    }

    try {

        const response = await fetch(
            `/api/responses/${encodeURIComponent(ip)}/${action}`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-SOAR-Action": "review"
                },
                body: JSON.stringify({})
            }
        );

        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(result.error || "Action failed");
        }

        alert("Response updated successfully");

        await loadDashboard();

    } catch (error) {

        alert(error.message);
    }
}

async function getData(url) {

    const response = await fetch(url);

    if (!response.ok) {
        throw new Error("API failed: " + url);
    }

    return await response.json();
}


function renderTable(id, rows) {

    const table = document.getElementById(id);

    table.replaceChildren();

    rows.forEach(values => {

        const tr = document.createElement("tr");

        values.forEach(value => {

            const td = document.createElement("td");

            td.textContent = value ?? "N/A";

            if (["LOW", "MEDIUM", "HIGH"].includes(value)) {
                td.className = value.toLowerCase();
            }

            tr.appendChild(td);
        });

        table.appendChild(tr);
    });
}


async function verifyAudit() {

    try {

        const result = await getData("/api/audit/verify");

        const status = document.getElementById("audit-status");

        status.textContent = result.status;
        status.className = result.valid ? "low" : "high";

        document.getElementById("audit-details")
            .textContent = result.details;

    } catch (error) {

        document.getElementById("audit-status")
            .textContent = "ERROR";

        document.getElementById("error")
            .textContent = error.message;
    }
}


async function loadDashboard() {

    try {

        document.getElementById("error").textContent = "";

        const [intel, decisions, responses, audit] =
            await Promise.all([
                getData("/api/threat-intel"),
                getData("/api/decisions"),
                getData("/api/responses"),
                getData("/api/audit")
            ]);

        const low = decisions.filter(
            d => d.risk_level === "LOW"
        ).length;

        const medium = decisions.filter(
            d => d.risk_level === "MEDIUM"
        ).length;

        const high = decisions.filter(
            d => d.risk_level === "HIGH"
        ).length;

        document.getElementById("total")
            .textContent = decisions.length;

        document.getElementById("low").textContent = low;
        document.getElementById("medium").textContent = medium;
        document.getElementById("high").textContent = high;

        const total = decisions.length;

        if (total > 0) {

            const lowPercent = low / total * 100;

            const mediumEnd =
                (low + medium) / total * 100;

            document.getElementById("risk-chart")
                .style.background =
                `conic-gradient(
                    #4ade80 0% ${lowPercent}%,
                    #facc15 ${lowPercent}% ${mediumEnd}%,
                    #f87171 ${mediumEnd}% 100%
                )`;

        } else {

            document.getElementById("risk-chart")
                .style.background = "#334155";
        }

        renderTable("intel-table", intel.map(r => [
            r.ip,
            r.virustotal?.malicious,
            r.virustotal?.suspicious,
            r.abuseipdb?.abuseConfidenceScore,
            r.abuseipdb?.isp,
            r.complete ? "SUCCESS" : "INCOMPLETE"
        ]));

        renderTable("risk-table", decisions.map(r => [
            r.ip,
            r.risk_score,
            r.risk_level,
            r.recommended_action,
            r.test_data ? "SIMULATED" : "LIVE API"
        ]));

        renderResponses(responses);


        renderTable("audit-table", audit.map(r => [
            r.id,
            r.event,
            r.details?.ip ?? r.details?.destination_ip ?? "N/A",
            getAuditStatus(r),
            r.hash ?? "N/A"
        ]));

        await verifyAudit();

    } catch (error) {

        document.getElementById("error")
            .textContent = error.message;
    }
}


async function loadRealIncidents() {

    const error = document.getElementById("real-error");

    try {

        error.textContent = "";

        const incidents = await getData("/api/real-incidents");

        document.getElementById("real-total").textContent =
            incidents.length;

        document.getElementById("real-detected").textContent =
            incidents.filter(
                i => i.status === "DETECTED"
            ).length;

        document.getElementById("real-blocked").textContent =
            incidents.filter(
                i => i.status === "BLOCK_REPORTED"
            ).length;

        document.getElementById("real-unblocked").textContent =
            incidents.filter(
                i => i.status === "UNBLOCK_REPORTED"
            ).length;

        renderTable("real-incident-table", incidents.map(i => [
            i.source_ip,
            i.destination_ip,
            i.risk_level,
            i.status,
            i.detected_at,
            i.blocked_at ?? "-",
            i.unblocked_at ?? "-"
        ]));

    } catch (err) {

        error.textContent = err.message;

    }
}


loadDashboard();

setInterval(loadDashboard, 30000);


loadRealIncidents();

setInterval(loadRealIncidents, 30000);
