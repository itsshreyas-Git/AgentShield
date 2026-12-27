# AgentShield

AgentShield is a portfolio prototype that scans webpage content for known prompt-injection patterns and evaluates proposed AI-agent actions using configurable risk rules.

It combines TinyFish webpage fetching, a rule-based detector, a Flask dashboard, SQLite activity history, and an approval workflow.

> **Prototype limitation:** AgentShield currently evaluates simulated actions submitted through its dashboard. It does not intercept or control a real AI agent or execute external actions.

## Features

- Fetch webpage content through the TinyFish Fetch API.
- Detect known prompt-injection phrases and report findings.
- Classify proposed actions as `LOW / ALLOWED`, `MEDIUM / APPROVAL REQUIRED`, or `HIGH / BLOCKED`.
- Apply session-level dashboard blocking after a suspicious page scan.
- Record action history and approval status in SQLite.
- Approve or reject pending medium-risk actions.
- Run local tests for the session firewall.

## Requirements

- Python installed
- TinyFish API key
- Internet connection for website scans

## Setup

1. Clone the repository and open its folder in a terminal.
2. Create and activate a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1

   ## Screenshots

### Dashboard
![AgentShield dashboard](screenshots/dashboard.png)

### Malicious page detected
![Malicious page scan](screenshots/malicious-scan.png)

### Safe page scanned
![Safe page scan](screenshots/safe-scan.png)