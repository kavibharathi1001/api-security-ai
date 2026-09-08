# 🛡️ Enterprise AI API Security Platform

An industry-standard, production-grade **API Security Detection, Threat Intelligence, and Automated Response Platform**. This platform protects modern REST APIs against OWASP API Top 10 vulnerabilities, automated bot abuse, brute-force credential stuffing, rate abuse, SQL Injection, XSS, Path Traversal, and Command Injection through a multi-layered evidence-backed correlation engine.

---

## 🌟 Executive Key Capabilities

- **Evidence-Based Threat Detection**: Replaces arbitrary model classifications with concrete, auditable forensic evidence and human-explainable threat reasons.
- **Multi-Vector Detection Pipeline**: Combines signature pattern detection, sliding-window behavioral analytics, and standardized ML IsolationForest anomaly scoring.
- **Explainable Threat Scoring (0–100)**: Normalizes risk vectors into clear severity tiers (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) with confidence metrics.
- **Configurable Automated Policy Engine**: Enforces policy actions (`ALLOW`, `MONITOR`, `BLOCK`) with deterministic risk threshold evaluation.
- **End-to-End Tracing (`X-Request-ID`)**: Generates unique tracing IDs for every incoming request, propagated across logs, security audit tables, and HTTP response headers.
- **SQLAlchemy Enterprise Ledger**: Persists complete security event metadata into SQLite or PostgreSQL with indexed queries for SOC analytics.
- **Real-Time SOC Console (Streamlit)**: Live telemetry charts, threat breakdown visualizers, forensic request inspector, and automated PDF/CSV/TXT executive audit reports.

---

## 🏗️ Architecture & Pipeline Overview

```
                          [ Incoming HTTP API Request ]
                                        │
                                        ▼
                   ┌─────────────────────────────────────────┐
                   │  FastAPI Security Middleware Layer      │
                   │  - Generate X-Request-ID (UUID)         │
                   │  - Extract Metadata & Request Body      │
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
     │ 1. Attack Signature Detector     │   │ 2. Behavior Analytics     │
     │    - OWASP Top 10 Rules          │   │    - Rate Abuse           │
     │    - Regex Signature Engines     │   │    - Brute-Force Tracking │
     └──────────────────────────────────┘   │    - Bot User-Agent Filter│
                        │                   └───────────────────────────┘
                        ▼                               │
     ┌──────────────────────────────────┐               │
     │ 3. ML Anomaly Detector (SKLearn) │               │
     │    - IsolationForest Model       │               │
     │    - Feature Array Standardization               │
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
                   │    - ALLOW (Score < 30)                 │
                   │    - MONITOR (30 <= Score < 60)         │
                   │    - BLOCK (Score >= 60 -> HTTP 403)    │
                   └─────────────────────────────────────────┘
                                        │
                                        ▼
                   ┌─────────────────────────────────────────┐
                   │ 6. Audit Logging & Telemetry            │
                   │    - DB Persistence (SecurityEvent)     │
                   │    - Real-Time Streamlit Dashboard      │
                   └─────────────────────────────────────────┘
```

---

## 📂 Project Directory Structure

```
api-security-ai/
├── app/
│   ├── main.py                     # FastAPI Entrypoint & Security Middleware
│   ├── config.py                   # Pydantic Settings Configuration
│   ├── database.py                 # SQLAlchemy Database Session & Engine
│   ├── api/
│   │   ├── routes_health.py        # System Status & Health Endpoints
│   │   ├── routes_stats.py         # Telemetry & Threat Metrics
│   │   ├── routes_events.py        # Security Audit Log Endpoints
│   │   └── routes_security.py      # Core Target Inspection Endpoints (/data, /login)
│   ├── models/
│   │   └── security_event.py       # SecurityEvent Database Entity
│   ├── repositories/
│   │   └── security_event_repository.py # Database Access Layer
│   ├── security/
│   │   ├── feature_extractor.py    # Request Feature Extraction
│   │   ├── signature_detector.py   # Pattern & Rule Engine
│   │   ├── behavior_detector.py    # Sliding Window & Rate Analytics
│   │   ├── anomaly_detector.py     # ML Model Wrapper
│   │   ├── risk_engine.py          # Risk Scoring Algorithm
│   │   ├── correlation_engine.py   # Multi-Vector Evidence Aggregator
│   │   └── policy_engine.py        # Enforcement Action Decision
│   └── services/
│       ├── detection_service.py    # Security Pipeline Orchestrator
│       ├── statistics_service.py   # Analytics & Metrics Generator
│       └── report_service.py       # TXT & CSV Report Exporter
├── dashboard/
│   └── dashboard.py                # Enterprise Streamlit SOC Console
├── reports/
│   └── pdf_generator.py            # ReportLab Executive PDF Exporter
├── scripts/
│   └── security_test.py            # Local Defensive Attack Simulator
├── tests/                          # Full Pytest Test Suite
│   ├── conftest.py                 # Automated Test State Isolator
│   ├── test_normal_request.py      # Valid Request Verification
│   ├── test_sql_injection.py       # SQLi Attack Verification
│   ├── test_xss.py                 # XSS Payload Verification
│   ├── test_bruteforce.py          # Brute-Force Behavior Verification
│   ├── test_rate_abuse.py          # Rapid Rate Abuse Verification
│   ├── test_bot_detection.py       # Bot User-Agent Verification
│   ├── test_risk_engine.py         # Risk Scoring Unit Tests
│   ├── test_policy_engine.py       # Policy Decision Unit Tests
│   └── test_stats.py               # Telemetry Endpoints Verification
├── models/
│   └── isolation_forest.joblib     # Pre-trained ML Anomaly Model
├── .env.example                    # Environment Variables Template
├── docker-compose.yml              # Container Orchestration Spec
├── Dockerfile                      # Production Application Container Spec
├── requirements.txt                # Enterprise Python Dependencies
└── README.md                       # Platform Documentation
```

---

## ⚙️ Quickstart Installation & Local Setup

### 1. Prerequisites
- Python 3.10+
- Git

### 2. Virtual Environment Setup & Installation
```bash
# Clone repository
git clone <repository_url>
cd api-security-ai

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 3. Run FastAPI Security Backend
```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
- API Documentation: `http://127.0.0.1:8000/docs`
- Health Endpoint: `http://127.0.0.1:8000/health`

### 4. Run Streamlit Security SOC Dashboard
```bash
streamlit run dashboard.py
```
- Dashboard Access: `http://localhost:8501`

---

## 🐳 Docker Deployment

To launch the complete platform with PostgreSQL database in production containers:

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
python -m pytest
```
Output:
```
========================= 9 passed, 80 warnings in 2.5s =========================
```

### Run Local Attack Simulator
Ensure FastAPI backend is running on `http://127.0.0.1:8000`, then execute:
```bash
python scripts/security_test.py
```
Simulates:
1. Normal user traffic (Expected: HTTP 200 `ALLOW`)
2. SQL Injection attempt (Expected: HTTP 403 `BLOCK`)
3. XSS injection payload (Expected: HTTP 403 `BLOCK`)
4. Path traversal attempt (Expected: HTTP 403 `BLOCK`)
5. Command injection attempt (Expected: HTTP 403 `BLOCK`)
6. Brute-force credential login attempts
7. Rate abuse burst requests

---

## 📜 Explainable Security Decision Output

When a malicious request is intercepted, the platform responds with HTTP 403 and an explainable JSON envelope:

```json
{
  "error": "Blocked by AI Security Platform Policy",
  "request_id": "REQ-7F91A2B4",
  "threat_detected": true,
  "attack_type": "SQL_INJECTION",
  "action": "BLOCK",
  "confidence": 0.95,
  "risk_score": 93.0,
  "severity": "CRITICAL",
  "reasons": [
    "High severity signature detected (SQL_INJECTION) with confidence 0.95",
    "SQL boolean authentication bypass pattern ('OR 1=1') detected",
    "Statistical traffic anomaly identified by ML IsolationForest (Score: -0.4200)"
  ],
  "detection_sources": [
    "Signature Engine",
    "ML Anomaly Detector"
  ],
  "policy_reason": "Risk score 93.00 exceeds threshold (60.0). Automated BLOCK policy applied."
}
```

---

## 📄 License & Compliance

Developed for enterprise cybersecurity monitoring and API threat protection. Designed in accordance with OWASP API Security guidelines and @kavibharathi1001.
