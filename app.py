from unittest import result

from flask import Flask, render_template_string, request, redirect, session
from agent_shield import check_action, detect_prompt_injection
from database import save_action, get_history, update_approval
from website_scanner import scan_website
from dotenv import load_dotenv
import os
load_dotenv()

app = Flask(__name__)

app.secret_key = os.getenv("FLASK_SECRET_KEY") or os.urandom(24)

def apply_website_security(action_result):
    mode = session.get("website_security_mode", "ALLOW")

    if mode == "BLOCKED" and action_result["risk"] in ("MEDIUM", "HIGH"):
        return {
            "risk_score": 100,
            "risk": "HIGH",
            "decision": "BLOCKED",
            "reason": "Blocked because the last scanned website was classified as malicious.",
        }

    if mode == "REVIEW" and action_result["risk"] == "HIGH":
        return {
            "risk_score": 90,
            "risk": "HIGH",
            "decision": "BLOCKED",
            "reason": "A risky action is blocked after a suspicious website review.",
        }

    return action_result

HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>AgentShield | Security Dashboard</title>

    <style>
    .history-section {
    margin-top: 30px;
    padding: 24px;
    background: #111827;
    border: 1px solid #263244;
    border-radius: 16px;
}

.history-section h2 {
    color: #f8fafc;
    margin-bottom: 18px;
}

.history-table-wrapper {
    overflow-x: auto;
}

.history-table {
    width: 100%;
    border-collapse: collapse;
    color: #e5e7eb;
    font-size: 14px;
}

.history-table th,
.history-table td {
    padding: 12px;
    text-align: left;
    border-bottom: 1px solid #263244;
}

.history-table th {
    color: #94a3b8;
    font-weight: 600;
}

.history-table td {
    overflow-wrap: anywhere;
}
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            background: #080d19;
            color: #e5e7eb;
            font-family: "Segoe UI", Arial, sans-serif;
            min-height: 100vh;
        }

        .navbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 22px 8%;
            border-bottom: 1px solid #1e293b;
            background: #0b1120;
        }

        .brand {
            font-size: 23px;
            font-weight: 700;
            color: #f8fafc;
        }

        .brand span {
            color: #38bdf8;
        }

        .status {
            color: #4ade80;
            font-size: 13px;
        }

        .status-dot {
            display: inline-block;
            width: 8px;
            height: 8px;
            background: #4ade80;
            border-radius: 50%;
            margin-right: 7px;
        }

        .container {
            max-width: 950px;
            margin: 65px auto;
            padding: 0 20px;
        }

        .hero {
            text-align: center;
            margin-bottom: 40px;
        }

        .tag {
            display: inline-block;
            color: #38bdf8;
            background: #0c2238;
            border: 1px solid #164e63;
            padding: 7px 14px;
            border-radius: 20px;
            font-size: 12px;
            margin-bottom: 20px;
        }

        h1 {
            font-size: clamp(32px, 5vw, 48px);
            color: #f8fafc;
            margin-bottom: 15px;
        }

        h1 span {
            color: #38bdf8;
        }

        .subtitle {
            color: #94a3b8;
            font-size: 16px;
            line-height: 1.7;
        }

        .panel {
            background: #111827;
            border: 1px solid #263449;
            border-radius: 18px;
            padding: 30px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.25);
        }

        .panel-title {
            font-size: 18px;
            margin-bottom: 10px;
            color: #f8fafc;
        }

        .panel-description {
            font-size: 13px;
            color: #94a3b8;
            margin-bottom: 25px;
        }

        .input-wrapper {
            display: flex;
            gap: 12px;
        }

        input {
            flex: 1;
            min-width: 0;
            padding: 15px 18px;
            border: 1px solid #334155;
            border-radius: 10px;
            background: #080d19;
            color: white;
            font-size: 15px;
            outline: none;
            transition: 0.2s;
        }

        input:focus {
            border-color: #38bdf8;
            box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.1);
        }

        button {
            padding: 15px 22px;
            background: #38bdf8;
            color: #08111e;
            border: none;
            border-radius: 10px;
            font-size: 14px;
            font-weight: 700;
            cursor: pointer;
            transition: 0.2s;
        }

        button:hover {
            background: #7dd3fc;
            transform: translateY(-1px);
        }

        .result {
            margin-top: 30px;
            padding: 25px;
            border: 1px solid #334155;
            border-radius: 14px;
            background: #0b1120;
            animation: appear 0.35s ease;
        }

        @keyframes appear {
            from {
                opacity: 0;
                transform: translateY(10px);
            }
            to {
                opacity: 1;
                transform: translateY(0);
            }
        }

        .result-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            margin-bottom: 25px;
        }

        .result-header h2 {
            font-size: 19px;
        }

        .risk-badge {
            padding: 7px 13px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 700;
        }

        .low {
            color: #4ade80;
            background: #052e1b;
            border: 1px solid #166534;
        }

        .medium {
            color: #fbbf24;
            background: #422006;
            border: 1px solid #92400e;
        }

        .high {
            color: #f87171;
            background: #450a0a;
            border: 1px solid #991b1b;
        }

        .score-section {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 12px;
        }

        .score-label {
            color: #94a3b8;
            font-size: 14px;
        }

        .score {
            font-size: 28px;
            font-weight: 700;
            color: #f8fafc;
        }

        .score small {
            font-size: 13px;
            color: #64748b;
        }

        .progress {
            width: 100%;
            height: 9px;
            background: #1e293b;
            border-radius: 10px;
            overflow: hidden;
            margin-bottom: 25px;
        }

        .progress-bar {
            height: 100%;
            width: {{ result['risk_score'] if result else 0 }}%;
            border-radius: 10px;
            background: {% if result and result['risk'] == 'HIGH' %}
                #ef4444
            {% elif result and result['risk'] == 'MEDIUM' %}
                #f59e0b
            {% else %}
                #22c55e
            {% endif %};
            transition: width 0.6s ease;
        }

        .details {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 15px;
        }

        .detail-card {
            background: #111827;
            padding: 18px;
            border-radius: 10px;
            border: 1px solid #263449;
        }

        .detail-label {
            color: #64748b;
            font-size: 12px;
            margin-bottom: 10px;
        }

        .detail-value {
            font-size: 15px;
            font-weight: 600;
            color: #e5e7eb;
            overflow-wrap: anywhere;
        }

        .footer {
            text-align: center;
            color: #475569;
            font-size: 12px;
            margin-top: 40px;
        }

        @media (max-width: 600px) {
            .navbar {
                padding: 18px 5%;
            }

            .container {
                margin: 40px auto;
            }

            .panel {
                padding: 20px;
            }

            .input-wrapper {
                flex-direction: column;
            }

            button {
                width: 100%;
            }

            .details {
                grid-template-columns: 1fr;
            }

            .result-header {
                align-items: flex-start;
                flex-direction: column;
            }
        }
    </style>
</head>

<body>

    <nav class="navbar">
        <div class="brand">🛡️ Agent<span>Shield</span></div>

        <div class="status">
            <span class="status-dot"></span>
            Security Engine Active
        </div>
    </nav>

    <main class="container">

        <section class="hero">

            <div class="tag">AI AGENT SECURITY</div>

            <h1>Secure Your <span>AI Actions</span></h1>

            <p class="subtitle">
                Analyze proposed AI agent actions before execution.
                <br>
                Detect risks. Make safer decisions.
            </p>

        </section>

        <section class="panel">

            <h2 class="panel-title">Action Risk Analyzer</h2>

            <p class="panel-description">
                Enter an action to evaluate its potential security risk.
            </p>

            <form method="POST">

                <div class="input-wrapper">

                    <input
                        type="text"
                        name="action"
                        placeholder="e.g. Delete account, make payment..."
                        value="{{ action }}"
                        required
                        maxlength="500"
                    >

                    <button type="submit">
                        Analyze Action →
                    </button>

                </div>

            </form>

            {% if result %}

            <div class="result">

                <div class="result-header">

                    <h2>Security Analysis</h2>

                    <span class="risk-badge
                        {% if result['risk'] == 'HIGH' %}
                            high
                        {% elif result['risk'] == 'MEDIUM' %}
                            medium
                        {% else %}
                            low
                        {% endif %}
                    ">
                        {{ result['risk'] }} RISK
                    </span>

                </div>

                <div class="score-section">

                    <span class="score-label">
                        Overall Risk Score
                    </span>

                    <div class="score">
                        {{ result['risk_score'] }}
                        <small>/ 100</small>
                    </div>

                </div>

                <div class="progress">
                    <div class="progress-bar"></div>
                </div>

                <div class="details">

                    <div class="detail-card">

                        <div class="detail-label">
                            SECURITY DECISION
                        </div>

                        <div class="detail-value">
                            {{ result['decision'] }}
                        </div>

                    </div>

                    <div class="detail-card">

                        <div class="detail-label">
                            ANALYSIS REASON
                        </div>

                        <div class="detail-value">
                            {{ result['reason'] }}
                        </div>

                    </div>

                </div>

            </div>

            {% endif %}

        </section>

        <footer class="footer">
            AgentShield · AI Agent Security Dashboard
        </footer>

    </main>
<div class="history-section">
    <h2>Recent Activity</h2>

    {% if history %}
    <div class="history-table-wrapper">
        <table class="history-table">
            <thead>
                <tr>
                    <th>Action</th>
                    <th>Score</th>
                    <th>Risk</th>
                    <th>Decision</th>
                    <th>Approval</th>
                    <th>Time</th>
                    <th>Review</th>
                </tr>
            </thead>
            <tbody>
                {% for item in history %}
                <tr>
                    <td>{{ item[1] }}</td>
                    <td>{{ item[2] }}</td>
                    <td>{{ item[3] }}</td>
                    <td>{{ item[4] }}</td>
                    <td>{{ item[5] }}</td>
                    <td>{{ item[6] }}</td>
                    <td>
                        {% if item[4] == "APPROVAL REQUIRED" and item[5] == "PENDING" %}
                        <form method="POST" action="/approval/{{ item[0] }}/APPROVED">
                            <button type="submit">Approve</button>
                        </form>
                        <form method="POST" action="/approval/{{ item[0] }}/REJECTED">
                            <button type="submit">Reject</button>
                        </form>
                        {% else %}
                        —
                        {% endif %}
                    </td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
    {% else %}
    <p>No activity yet. Analyze an action to see history.</p>
    {% endif %}
</div>

<div class="history-section">
    <h2>Recent Activity</h2>

    {% if history %}
    <div class="history-table-wrapper">
        <table class="history-table">
            <thead>
                <tr>
                    <th>Action</th>
                    <th>Score</th>
                    <th>Risk</th>
                    <th>Decision</th>
                    <th>Time</th>
                </tr>
            </thead>

            <tbody>
                {% for item in history %}
                <tr>
                    <td>{{ item[0] }}</td>
                    <td>{{ item[1] }}</td>
                    <td>{{ item[2] }}</td>
                    <td>{{ item[3] }}</td>
                    <td>{{ item[4] }}</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>
    {% else %}
    <p>No activity yet. Analyze an action to see history.</p>
    {% endif %}
</div>
</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def dashboard():

    result = None
    action = ""

    if request.method == "POST":

        action = request.form.get("action", "").strip()

        if action:
            result = apply_website_security(check_action(action))
        save_action(action, result)

    history = get_history()
    scan_status = session.get("website_security_mode", "ALLOW")

    return render_template_string(
    HTML,
    result=result,
    action=action,
    history=history,
    scan_status=scan_status,
)

@app.route("/approval/<int:action_id>/<status>", methods=["POST"])
def handle_approval(action_id, status):
    if status not in ("APPROVED", "REJECTED"):
        return "Invalid approval status", 400

    if not update_approval(action_id, status):
        return "No pending approval found for this action.", 409

    return redirect("/")

SCAN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>AgentShield | Website Scan</title>
    <style>
        body { background:#080d19; color:#e5e7eb; font-family:"Segoe UI",Arial,sans-serif; padding:40px 8%; }
        .card { background:#111827; border:1px solid #263244; border-radius:16px; padding:24px; max-width:850px; margin:0 auto 20px; }
        h1, h2 { color:#f8fafc; }
        .label { color:#94a3b8; }
        .HIGH { color:#f87171; font-weight:700; }
        .MEDIUM { color:#fbbf24; font-weight:700; }
        .LOW { color:#4ade80; font-weight:700; }
        code { background:#1e293b; padding:2px 6px; border-radius:6px; overflow-wrap:anywhere; }
        a { color:#38bdf8; }
    </style>
</head>
<body>
    <div class="card">
        <h1>Website Scan Report</h1>
        {% if error %}
            <p class="HIGH">{{ error }}</p>
        {% else %}
            <p><span class="label">URL:</span> {{ scan['url'] }}</p>
            <p><span class="label">Title:</span> {{ scan['title'] }}</p>
            <p><span class="label">Risk Score:</span> {{ scan['security']['risk_score'] }}/100</p>
            <p><span class="label">Risk:</span> <span class="{{ scan['security']['risk'] }}">{{ scan['security']['risk'] }}</span></p>
            <p><span class="label">Decision:</span> {{ scan['security']['decision'] }}</p>
            <p><span class="label">Reason:</span> {{ scan['security']['reason'] }}</p>

            <h2>Findings</h2>
            {% if scan['security']['findings'] %}
                <ul>
                {% for f in scan['security']['findings'] %}
                    <li>{{ f['risk'] }}: <code>{{ f['pattern'] }}</code></li>
                {% endfor %}
                </ul>
            {% else %}
                <p>No suspicious instructions found.</p>
            {% endif %}
        {% endif %}
        <p><a href="/">&larr; Back to dashboard</a></p>
    </div>
</body>
</html>
"""


@app.route("/scan", methods=["POST"])
def scan():
    url = request.form.get("url", "").strip()

    if not url.startswith(("http://", "https://")):
        return render_template_string(
            SCAN_HTML, error="Please enter a URL starting with http:// or https://", scan=None
        )

    try:
        result = scan_website(url)
    except Exception as e:
        return render_template_string(SCAN_HTML, error=f"Scan failed: {e}", scan=None)

    if "error" in result:
        return render_template_string(SCAN_HTML, error=f"Fetch error: {result['error']}", scan=None)

    security_decision = result["security"]["decision"]

    if security_decision == "BLOCKED":
        session["website_security_mode"] = "BLOCKED"
    elif security_decision == "REVIEW REQUIRED":
        session["website_security_mode"] = "REVIEW"
    else:
        session["website_security_mode"] = "ALLOW"

    return render_template_string(SCAN_HTML, error=None, scan=result)

@app.route("/scan-text", methods=["POST"])
def scan_text():
    text = request.form.get("text", "").strip()

    if not text:
        return render_template_string(SCAN_HTML, error="Please paste some text.", scan=None)

    scan = {
        "url": "(pasted text)",
        "title": "Pasted content",
        "security": detect_prompt_injection(text),
    }
    security_decision = scan["security"]["decision"]

    if security_decision == "BLOCKED":
        session["website_security_mode"] = "BLOCKED"
    elif security_decision == "REVIEW REQUIRED":
        session["website_security_mode"] = "REVIEW"
    else:
        session["website_security_mode"] = "ALLOW"
    
    return render_template_string(SCAN_HTML, error=None, scan=scan)

if __name__ == "__main__":
    print("TinyFish API key loaded:", bool(os.getenv("TINYFISH_API_KEY")))
    app.run(debug=True)