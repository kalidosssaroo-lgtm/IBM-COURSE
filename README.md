# AI-Assisted Vulnerability Management System — Full Stack

## Problem statement
Organizations may have many security weaknesses across computers, servers and applications. Manually tracking findings can cause important issues to be missed or fixed late. This web application records findings, prioritizes risk, tracks remediation and exports reports.

## Frontend and backend
- Frontend: HTML, CSS and JavaScript (`templates/` and `static/`).
- Backend: Python Flask (`app.py`) with JSON API endpoints.
- Database: SQLite (`vulnerabilities.db`, created automatically).
- AI-style feature: explainable rule-based risk scoring. This is not a trained ML model, does not scan devices, and does not verify CVEs. Educational prototype only.

## Features
Dashboard cards, risk distribution, add/view/edit/delete findings, search, status filter, automatic risk score and recommendations, CSV export, SQLite persistence, responsive layout.

## Folder structure
```text
Vulnerability_Management_FullStack/
├── app.py
├── requirements.txt
├── README.md
├── ALGORITHM.txt
├── SAMPLE_OUTPUT.txt
├── templates/index.html
└── static/style.css
    static/script.js
```

## Run in VS Code on Windows
1. Download and extract the ZIP.
2. Open VS Code → File → Open Folder → choose the extracted folder.
3. Terminal → New Terminal.
4. Check Python: `python --version` (or `py --version`).
5. Optional virtual environment: `python -m venv venv`
6. Activate in PowerShell: `.\venv\Scripts\Activate.ps1` (or Command Prompt: `venv\\Scripts\\activate.bat`). You may skip this.
7. Install Flask: `python -m pip install -r requirements.txt`
8. Start backend: `python app.py`
9. Keep terminal running. Open Chrome/Edge and visit `http://127.0.0.1:5000`.
10. Add a finding in the dashboard.

## Sample input
Title: Outdated Apache Server
Asset: Web Server 01
Severity: Critical
Internet exposed: Yes
Known exploit: Yes
Status: Open
Discovered date: today's date

Expected score if discovered today: 100/100, Critical risk. Recommendation: Fix immediately; consider isolating the affected asset.

## Risk calculation
Base severity: Low 10, Medium 30, High 55, Critical 70.
Add 15 for internet exposure, 15 for known exploit, 5 if older than 7 days, or 10 if older than 30 days. Maximum 100.
Risk bands: Low 0–34, Medium 35–59, High 60–79, Critical 80–100.
This is an educational priority score, not a CVSS score.

## Backend API
GET `/api/vulnerabilities`; POST `/api/vulnerabilities`; PATCH `/api/vulnerabilities/<id>`; DELETE `/api/vulnerabilities/<id>`; GET `/api/stats`; GET `/export`.

## Common errors
- `python is not recognized`: install Python and enable Add Python to PATH; reopen terminal.
- `No module named flask`: run `python -m pip install -r requirements.txt`.
- `Address already in use`: another app uses port 5000; close it or change `app.run` port.
- Browser cannot connect: keep `python app.py` running and visit `http://127.0.0.1:5000`.
- PowerShell activation blocked: use Command Prompt activation or skip virtual environment.
- Date error: use YYYY-MM-DD.
- Required field error: complete all required fields.

## Aim and conclusion
To build a beginner-friendly full-stack vulnerability tracker with a browser frontend, Python backend, local database and explainable risk prioritization. It demonstrates the frontend-to-API-to-database workflow.
