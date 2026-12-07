# 🔐 API Security Monitoring Dashboard

<div align="center">

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-green)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-red)
![Machine Learning](https://img.shields.io/badge/AI-Threat%20Detection-orange)
![License](https://img.shields.io/badge/License-MIT-yellow)

### Real-Time API Threat Detection, Monitoring, and Security Analytics Platform

</div>

---
# 🛡️ Enterprise AI API Security Platform

> **Real-Time API Firewall, Multi-Vector Threat Intelligence, Explainable Risk Scoring & Automated SOC Console**

An industry-standard, production-ready **API Security Detection, Threat Intelligence, and Automated Response Platform** built with **FastAPI**, **Scikit-Learn**, **SQLAlchemy**, and **Streamlit**. It inspects live REST API traffic to defend against OWASP API Top 10 vulnerabilities, SQL Injection, XSS, Path Traversal, Command Injection, automated scanner bots, brute-force credential stuffing, and burst rate abuse—returning deterministic, human-explainable forensic decisions in real time.

---

## 🌟 Executive Key Capabilities

- **Multi-Vector Detection Pipeline**: Combines regex signature inspection, sliding-window behavioral analytics, and a standardized Scikit-Learn `IsolationForest` anomaly pipeline.
- **Explainable Risk Scoring (`0–100`)**: Consolidates multi-engine signals into deterministic severity tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) with confidence percentages and auditable forensic reasons.
- **Automated Policy Enforcement**: Enforces `ALLOW` (HTTP `200`), `MONITOR` (logged), `RATE_LIMIT` (HTTP `429`), and `BLOCK` (HTTP `403`) actions from configurable thresholds.
- **End-to-End Request Tracing (`X-Request-ID`)**: Generates and propagates unique request IDs (`REQ-XXXXXXXX`) across HTTP response headers, SQL audit tables, and the SOC console.
- **SQLAlchemy Enterprise Audit Ledger**: Persists full telemetry in SQLite (default) or PostgreSQL with indexed queries for rapid SOC filtering and aggregation.
- **Dark-Mode Streamlit SOC Console**: Live KPI metrics, multi-IP distributed attack simulator, real-time Plotly risk timeline, attacker IP threat matrix, forensic decision inspector, and 1-click **TXT / CSV / Executive PDF** audit exports.

---

## 📸 Visual Showcase & Live Demo (`Report Assets`)

> 🎥 **Full Video Walkthrough**: Watch [`Report Assets/api security-demo.mp4`](./Report%20Assets/api%20security-demo.mp4)
> 📄 **Sample Executive Audit Export**: View [`Report Assets/executive_security_report_20261207_085734.pdf`](./Report%20Assets/executive_security_report_20261207_085734.pdf)

### 1. Enterprise SOC Console & Multi-IP Attack Simulator
Real-time KPI cards, live backend health status, non-blocking 3-second telemetry streaming, configurable threshold gauge, and distributed botnet / mixed-load simulators.

![Enterprise SOC Console & Multi-IP Attack Simulator](./Report%20Assets/api%20security-screenshot-1.png)

### 2. Custom Multi-IP Payload Inspector & Real-Time Blocking
Test arbitrary `GET`, `POST`, `PUT`, and `DELETE` payloads with spoofed `X-Forwarded-For` client IPs and custom `User-Agent` headers directly against the FastAPI firewall.

![Custom Multi-IP Payload Inspector](./Report%20Assets/api%20security-screenshot-2.png)

### 3. Explainable Threat Decision Envelope (`HTTP 403`)
Every blocked request returns a structured JSON decision with Risk Score (`78/100`), Severity (`HIGH`), Confidence (`92%`), Attack Vector (`SQL_INJECTION`), Detection Sources, and exact forensic reasons.

![Explainable Firewall Decision Output](./Report%20Assets/api%20security-screenshot-3.png)

### 4. Live Telemetry & Threat Vector Breakdown
Chronological Plotly risk stream alongside a live traffic and attack vector distribution donut chart.

![Live Telemetry & Attack Share](./Report%20Assets/api%20security-screenshot-4.png)

### 5. Top Attacker IP Threat Matrix
Per-IP aggregation of total requests, threats intercepted, peak risk score, and primary attack vector across client subnets.

![Top Attacker IP Threat Matrix](./Report%20Assets/api%20security-screenshot-5.png)

### 6. Forensic Threat Decision Inspector
Deep-dive audit inspector for individual `X-Request-ID` events showing request metadata, policy assessment, confidence score, and violation evidence.

![Forensic Threat Decision Inspector](./Report%20Assets/api%20security-screenshot-6.png)

---

## 🏗️ Architecture & Detection Pipeline

```text
                          [ Incoming HTTP API Request ]
                                        │
                                        ▼
                   ┌─────────────────────────────────────────┐
                   │  FastAPI Security Middleware Layer      │
                   │  - Generate/Propagate X-Request-ID      │
                   │  - Extract Client IP, Headers & Body    │
                   └─────────────────────────────────────────┘
                                        │
                                        ▼
                   ┌─────────────────────────────────────────┐
                   │  Feature Extractor                      │
                   │  - Payload Decoding (unquote_plus)      │
                   │  - SQL/XSS/Traversal/CMD Indicators     │
                   └─────────────────────────────────────────┘
                                        │
                        ┌───────────────┴───────────────┐
                        ▼                               ▼
     ┌──────────────────────────────────┐   ┌───────────────────────────┐
     │ 1. Signature Detector            │   │ 2. Behavior Analytics     │
     │    - SQLi, XSS, Path Traversal   │   │    - Rate / Burst Abuse   │
     │    - Command Injection Rules     │   │    - Brute-Force Tracking │
     └──────────────────────────────────┘   │    - Scanner Bot Filter   │
                        │                   └───────────────────────────┘
                        ▼                               │
     ┌──────────────────────────────────┐               │
     │ 3. ML Anomaly Detector (SKLearn) │               │
     │    - StandardScaler +            │               │
     │      IsolationForest Pipeline    │               │
     └──────────────────────────────────┘               │
                        │                               │
                        └───────────────┬───────────────┘
                                        ▼
                   ┌─────────────────────────────────────────┐
                   │ 4. Correlation & Risk Engine            │
                   │    - Multi-Vector Weighting             │
                   │    - Risk Score Calculation (0-100)     │
                   │    - Severity & Evidence Consolidation  │
                   └─────────────────────────────────────────┘
                                        │
                                        ▼
                   ┌─────────────────────────────────────────┐
                   │ 5. Policy Engine                        │
                   │    - ALLOW      (Score < 30 -> 200)     │
                   │    - MONITOR    (30 <= Score < 60)      │
                   │    - BLOCK      (Score >= 60 -> 403)    │
                   │    - RATE_LIMIT (Rate Abuse -> 429)     │
                   └─────────────────────────────────────────┘
                                        │
                                        ▼
                   ┌─────────────────────────────────────────┐
                   │ 6. Audit Logging & SOC Telemetry        │
                   │    - SQLAlchemy Persistence             │
                   │    - Streamlit Dashboard & PDF/CSV/TXT  │
                   └─────────────────────────────────────────┘
```

---

## 📂 Project Directory Structure

```text
api-security-ai/
├── app/
│   ├── main.py                         # FastAPI Entrypoint & Security Middleware
│   ├── config.py                       # Pydantic v2 Settings Configuration
│   ├── database.py                     # SQLAlchemy Database Session & Engine
│   ├── api/
│   │   ├── routes_health.py            # System Status & Health Endpoint (/health)
│   │   ├── routes_stats.py             # Telemetry, Metrics & TXT/CSV Reports
│   │   ├── routes_events.py            # Security Audit Log Endpoints (/events)
│   │   └── routes_security.py          # Inspected Endpoints (/data, /login, /analyze, /test)
│   ├── models/
│   │   └── security_event.py           # SecurityEvent SQLAlchemy Entity
│   ├── repositories/
│   │   └── security_event_repository.py # Database Access & Aggregation Layer
│   ├── security/
│   │   ├── feature_extractor.py        # Request Feature & Payload Extraction
│   │   ├── signature_detector.py       # OWASP Regex Signature Engine
│   │   ├── behavior_detector.py        # Sliding-Window Rate, Brute-Force & Bot Detector
│   │   ├── anomaly_detector.py         # ML IsolationForest Pipeline Wrapper
│   │   ├── risk_engine.py              # Multi-Vector Risk Scoring Algorithm
│   │   ├── correlation_engine.py       # Evidence & Signal Aggregator
│   │   └── policy_engine.py            # Automated Policy Action Evaluator
│   └── services/
│       ├── detection_service.py        # Security Pipeline Orchestrator
│       ├── statistics_service.py       # Telemetry & Time-Series Service
│       ├── report_service.py           # TXT & CSV Audit Report Exporter
│       └── seed_service.py             # Database Table Initializer
├── dashboard/
│   └── dashboard.py                    # Alternate Streamlit SOC Entrypoint
├── dashboard.py                        # Primary Enterprise Streamlit SOC Console
├── .streamlit/
│   └── config.toml                     # Dark-Mode SOC Theme Configuration
├── reports/
│   └── pdf_generator.py                # ReportLab Executive PDF Exporter
├── Report Assets/                      # Demo Video, SOC Screenshots & Sample PDF Report
├── scripts/
│   └── security_test.py                # Local Defensive Attack Simulator
├── tests/                              # Pytest Verification Suite (19 Tests)
│   ├── conftest.py                     # Test State Isolation Fixture
│   ├── test_normal_request.py          # Valid Request Verification
│   ├── test_sql_injection.py           # SQLi Detection & Block Verification
│   ├── test_xss.py                     # XSS Detection & Block Verification
│   ├── test_bruteforce.py              # Brute-Force Threshold & Block Verification
│   ├── test_rate_abuse.py              # High-Frequency Rate Abuse Verification
│   ├── test_bot_detection.py           # Malicious Scanner Bot Verification
│   ├── test_risk_engine.py             # Risk Scoring Unit Tests
│   ├── test_policy_engine.py           # Policy Engine Unit Tests
│   ├── test_stats.py                   # Telemetry Endpoints Verification
│   └── test_verification.py            # End-to-End Integration & PDF Report Tests
├── train_model.py                      # IsolationForest Pipeline Trainer
├── model.pkl                           # Pre-trained ML Anomaly Pipeline
├── .env.example                        # Environment Variables Template
├── docker-compose.yml                  # Multi-Container Stack (FastAPI + Streamlit + Postgres)
├── Dockerfile                          # Production Container Spec
└── requirements.txt                    # Python 3.10–3.13 Dependencies
```

---

## ⚙️ Quickstart Installation & Local Setup

### 1. Prerequisites
- **Python 3.10+** (verified on Python 3.13)
- **Git**

### 2. Virtual Environment Setup & Installation
```powershell
# Create and activate virtual environment (Windows PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# On macOS / Linux:
# python -m venv .venv && source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

*(Optional)* Copy `.env.example` to `.env` to customize thresholds or database connection strings:
```powershell
Copy-Item .env.example .env
```

### 3. Run FastAPI Security Backend
```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
- **API Docs (Swagger UI)**: `http://127.0.0.1:8000/docs`
- **Health Check**: `http://127.0.0.1:8000/health`

### 4. Run Streamlit Security SOC Dashboard
```bash
streamlit run dashboard.py
```
- **SOC Dashboard**: `http://localhost:8501`

---

## 🐳 Docker Deployment

Launch the complete production stack (FastAPI backend, Streamlit SOC Console, and PostgreSQL database):
```bash
 ###Api key generation
 python -c "import secrets; print('SOC_API_KEY=soc_' + secrets.token_urlsafe(32)); print('AGENTIC_ATTESTATION_SECRET=' + secrets.token_hex(32))"
````
```bash
docker-compose up --build -d
```
- **Backend API**: `http://localhost:8000`
- **Streamlit SOC Console**: `http://localhost:8501`
- **PostgreSQL Database**: `localhost:5432`

---

## 🧪 Testing & Defensive Validation

### Run Automated Pytest Suite
```bash
python -m pytest -v
```
Expected result:
```text
======================== 19 passed, 1 warning in 5.95s ========================
```

### Run Local Attack Simulator
With the FastAPI backend running on `http://127.0.0.1:8000`:
```bash
python scripts/security_test.py
```
Validates:
1. Normal user traffic (`HTTP 200 ALLOW`)
2. SQL Injection payload (`HTTP 403 BLOCK`)
3. XSS payload (`HTTP 403 BLOCK`)
4. Path Traversal payload (`HTTP 403 BLOCK`)
5. Command Injection payload (`HTTP 403 BLOCK`)
6. Brute-force authentication attempts (`HTTP 401` → `HTTP 403 BLOCK`)
7. High-frequency rate abuse bursts (`HTTP 429 RATE_LIMIT`)

---

## 📜 Explainable Security Decision Output

When a malicious request is intercepted, the platform responds with HTTP `403` and an explainable forensic JSON envelope:

```json
{
  "error": "Blocked by AI Security Platform Policy",
  "request_id": "REQ-D3432E28",
  "threat_detected": true,
  "attack_type": "SQL_INJECTION",
  "action": "BLOCK",
  "confidence": "92%",
  "risk_score": 78,
  "severity": "HIGH",
  "reasons": [
    "SQL boolean authentication bypass pattern ('OR 1=1') detected",
    "SQL comment syntax detected in input"
  ],
  "detection_sources": [
    "Signature Engine"
  ],
  "policy_reason": "High/Critical risk score (78/100) triggered automated BLOCK policy."
}
```

---
---

# 👨‍💻 Author

### K. Kavibharathi

B.E. Computer Science and Engineering (Cyber Security)

AAA College of Engineering and Technology

Anna University

---

# ⭐ Support

If you found this project useful:

⭐ Star the repository

🍴 Fork the project

📢 Share with others

---

## 📄 License & Compliance

Developed for enterprise API security monitoring, threat intelligence, and automated OWASP API Top 10 defense by **@kavibharathi**.
