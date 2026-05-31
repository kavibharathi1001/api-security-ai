# 🔐 AI-Powered API Security Monitoring Dashboard

<div align="center">

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-green)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-red)
![Machine Learning](https://img.shields.io/badge/AI-Threat%20Detection-orange)
![License](https://img.shields.io/badge/License-MIT-yellow)

### Real-Time API Threat Detection, Monitoring, and Security Analytics Platform

</div>

---

# 📖 Project Overview

The **AI-Powered API Security Monitoring Dashboard** is a cybersecurity-focused web application designed to monitor API traffic, detect suspicious activities, classify attacks, and provide real-time security insights.

The system combines **FastAPI**, **Machine Learning**, and **Streamlit** to create a lightweight Security Operations Center (SOC)-style dashboard capable of identifying malicious API behavior such as:

* DDoS Attacks
* Bot Traffic
* Brute Force Attempts
* Suspicious Requests
* Unauthorized Access Attempts

The dashboard provides real-time analytics, attack classification, visual monitoring, and downloadable security reports for security teams and administrators.

---

# 🚀 Key Features

## 🔍 Real-Time API Monitoring

* Monitors incoming API traffic continuously
* Tracks request volume in real time
* Displays active traffic statistics
* Identifies abnormal request behavior

## 🤖 AI-Powered Threat Detection

Machine Learning model analyzes incoming requests and detects:

* Bot Attacks
* Brute Force Attacks
* DDoS Attacks
* Unknown Threat Patterns

## 🛡 Security Controls

* API Key Authentication
* Request Validation
* Threat Classification
* Automatic Request Blocking
* Suspicious Traffic Detection

## 📊 Interactive Dashboard

* Live Request Monitoring
* Attack Metrics
* Security Analytics
* Attack Distribution Visualization
* Real-Time Updates

## 📄 Report Generation

Generate downloadable:

* TXT Security Reports
* CSV Security Reports

Reports include:

* Request Statistics
* Attack Summary
* Threat Breakdown
* Security Status

---

# 🎯 Problem Statement

Modern APIs are frequently targeted by attackers using automated tools, bots, and brute-force techniques.

Traditional monitoring systems often fail to provide:

* Real-time visibility
* Instant attack detection
* Easy-to-understand analytics
* Automated reporting

This project addresses these challenges by implementing an AI-based security monitoring solution capable of identifying and visualizing suspicious activities in real time.

---

# 🏗 System Architecture

```text
                ┌───────────────────┐
                │ Incoming Requests │
                └─────────┬─────────┘
                          │
                          ▼
                ┌───────────────────┐
                │ FastAPI Backend   │
                │ Security Layer    │
                └─────────┬─────────┘
                          │
            ┌─────────────┼─────────────┐
            ▼             ▼             ▼
     Bot Detection   DDoS Detection   Brute Force Detection
            │             │             │
            └───────┬─────┴─────┬───────┘
                    ▼
          Machine Learning Engine
                    │
                    ▼
            Security Analytics
                    │
                    ▼
            Streamlit Dashboard
                    │
        ┌───────────┴───────────┐
        ▼                       ▼
   Visualization         Report Generation
```

---

# 🧠 Attack Detection Logic

The system uses rule-based and machine learning techniques.

### DDoS Detection

Detects unusually high request frequency from clients.

### Brute Force Detection

Detects repeated authentication attempts within short intervals.

### Bot Detection

Identifies automated traffic based on:

* User-Agent analysis
* Request patterns
* Repeated requests

### Unknown Threat Detection

Classifies suspicious requests that do not match predefined attack categories.

---

# 🛠 Technologies Used

| Technology   | Purpose            |
| ------------ | ------------------ |
| Python       | Core Development   |
| FastAPI      | Backend API        |
| Streamlit    | Dashboard UI       |
| Pandas       | Data Processing    |
| Requests     | API Communication  |
| Scikit-Learn | Machine Learning   |
| Joblib       | Model Loading      |
| Uvicorn      | ASGI Server        |
| Git          | Version Control    |
| GitHub       | Repository Hosting |

---

# 📦 Python Packages Used

```bash
fastapi
uvicorn
streamlit
streamlit-autorefresh
pandas
numpy
requests
scikit-learn
joblib
python-multipart
```

Install all dependencies:

```bash
pip install -r requirements.txt
```

---

# 💻 Development Tools

| Tool         | Purpose               |
| ------------ | --------------------- |
| VS Code      | Development           |
| GitHub       | Source Control        |
| Postman      | API Testing           |
| FastAPI Docs | API Validation        |
| Streamlit    | Dashboard Development |
| Uvicorn      | API Server            |

---

# 📂 Project Structure

```text
api-security-ai/
│
├── app/
│   ├── main.py
│   ├── middleware.py
│   ├── model.pkl
│
├── dashboard.py
├── test_api.py
├── requirements.txt
├── README.md
│
├── screenshots/
│   ├── dashboard.png
│   ├── live_monitoring.png
│   ├── attack_detection.png
│   ├── reports.png
│
└── .gitignore
```

---

# ⚙️ Installation Guide

## Clone Repository

```bash
git clone https://github.com/kavibharathi1001/api-security-ai.git
```

```bash
cd api-security-ai
```

---

## Install Dependencies

```bash
pip install -r requirements.txt
```

---

## Start Backend

```bash
uvicorn app.main:app --reload
```

Backend URL:

```text
http://127.0.0.1:8000
```

---

## Start Dashboard

```bash
streamlit run dashboard.py
```

Dashboard URL:

```text
http://localhost:8501
```

---

# 📊 Dashboard Description

The dashboard provides a centralized security monitoring interface.

### Dashboard Metrics

* Total Requests
* Total Attacks
* Blocked Requests
* Unique Clients

### Visual Components

* Live Request Monitoring Graph
* Attack Distribution Bar Chart
* Threat Statistics Cards
* Security Status Indicator

### Reporting Module

* Download TXT Security Report
* Download CSV Security Report

---

# 📷 Screenshots

## Dashboard Home

![Dashboard](screenshots/dashboard.png)

---<img width="1840" height="692" alt="Screenshot 2026-05-04 194740" src="https://github.com/user-attachments/assets/477b5c22-637e-40be-906e-ac74764b6f12" />

<img width="1892" height="747" alt="Screenshot 2026-05-31 125718" src="https://github.com/user-attachments/assets/e756ae4c-4525-4ccc-ad5e-36a8059f6766" />

## Live Request Monitoring

![Live Monitoring](screenshots/live_monitoring.png)

---
<img width="1885" height="836" alt="Screenshot 2026-05-31 131643" src="https://github.com/user-attachments/assets/56ab87e7-c9e6-4463-97f7-33d5a494ba32" />


## Attack Detection

![Attack Detection](screenshots/attack_detection.png)
<img width="1882" height="808" alt="Screenshot 2026-05-03 214117" src="https://github.com/user-attachments/assets/bf39c8a4-f8c1-4194-9b4b-a807fb1dfb76" />

---

## Report Generation

![Reports](screenshots/reports.png)
<img width="578" height="311" alt="Screenshot 2026-05-03 212501" src="https://github.com/user-attachments/assets/99dfdf6c-2c10-47df-be62-5a6d14ffd913" />
<img width="552" height="526" alt="Screenshot 2026-05-31 134338" src="https://github.com/user-attachments/assets/d43b8b29-201a-4dae-a781-101e5077283d" />
<img width="396" height="483" alt="Screenshot 2026-05-31 134442" src="https://github.com/user-attachments/assets/363ea66e-a6dc-47b0-92fe-94c333e33d34" />

---

# 📈 Sample Security Report

```text
AI API SECURITY REPORT

Total Requests     : 150
Total Attacks      : 25
Blocked Requests   : 20
Unique Clients     : 12

ATTACK BREAKDOWN

Bot Attacks        : 10
Brute Force        : 5
DDoS               : 8
Unknown            : 2

STATUS : SAFE
```

---

# 🔒 Security Features

✔ API Key Authentication

✔ Threat Detection

✔ Attack Classification

✔ Request Monitoring

✔ Security Analytics

✔ Automated Reporting

✔ Real-Time Visualization

✔ Attack Blocking

---

# 🎓 Academic Relevance

This project demonstrates practical implementation of:

* Cybersecurity Monitoring
* API Security
* Machine Learning Integration
* Threat Detection Systems
* Real-Time Analytics
* Dashboard Development
* Security Reporting

---

# 🚀 Future Enhancements

* JWT Authentication
* Email Alert Notifications
* Real-Time Threat Intelligence
* Geo-IP Tracking
* Docker Deployment
* Cloud Deployment (AWS/Azure)
* Advanced Machine Learning Models
* Role-Based Access Control (RBAC)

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

# 📜 License

@kavibharathi
