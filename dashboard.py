import json
import os
import random
import sys
from datetime import datetime, timezone

from dotenv import load_dotenv
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"), override=False)
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from reports.pdf_generator import PDFReportGenerator

st.set_page_config(
    page_title="AI API Security Operations Center (SOC)",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
    <style>
        .stApp {
            background-color: #0b0f19;
            color: #f1f5f9;
        }
        [data-testid="stHeader"] {
            background-color: rgba(11, 15, 25, 0.9);
            border-bottom: 1px solid #1e293b;
        }
        [data-testid="stSidebar"] {
            background-color: #111827;
            border-right: 1px solid #1e293b;
        }
        [data-testid="stSidebar"] * {
            color: #e2e8f0;
        }
        [data-testid="stMetric"] {
            background-color: #111827;
            border: 1px solid #1e293b;
            border-radius: 10px;
            padding: 14px 18px;
        }
        [data-testid="stMetricLabel"] p {
            color: #94a3b8 !important;
            font-size: 0.85rem !important;
            font-weight: 600 !important;
        }
        [data-testid="stMetricValue"] {
            color: #f8fafc !important;
            font-weight: 700 !important;
        }
        button[data-baseweb="tab"] {
            color: #cbd5e1 !important;
            font-weight: 600 !important;
            padding: 8px 12px !important;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            color: #60a5fa !important;
            border-bottom-color: #3b82f6 !important;
        }
        [data-baseweb="tab-list"] {
            gap: 4px;
            border-bottom: 1px solid #1e293b;
        }
        hr {
            border-color: #1e293b !important;
            margin: 1rem 0 !important;
        }
        .main-header {
            font-size: 2.1rem;
            font-weight: 800;
            background: linear-gradient(90deg, #3b82f6, #60a5fa, #93c5fd);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 0.2rem;
        }
        .status-badge-online {
            display: inline-block;
            background-color: rgba(34, 197, 94, 0.15);
            color: #4ade80 !important;
            padding: 4px 12px;
            border-radius: 9999px;
            border: 1px solid rgba(74, 222, 128, 0.35);
            font-weight: 600;
            font-size: 0.85rem;
        }
        .status-badge-offline {
            display: inline-block;
            background-color: rgba(239, 68, 68, 0.15);
            color: #f87171 !important;
            padding: 4px 12px;
            border-radius: 9999px;
            border: 1px solid rgba(248, 113, 113, 0.35);
            font-weight: 600;
            font-size: 0.85rem;
        }
        .stButton > button, .stDownloadButton > button {
            border-radius: 8px;
            font-weight: 600;
            border: 1px solid #334155;
            background-color: #1e293b;
            color: #f8fafc;
            transition: all 0.2s ease;
        }
        .stButton > button:hover, .stDownloadButton > button:hover {
            border-color: #3b82f6;
            background-color: #1e3a5f;
            transform: translateY(-1px);
        }
    </style>
""", unsafe_allow_html=True)

API_BASE = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")
DEFAULT_SOC_KEY = os.getenv("SOC_API_KEY", "")

SAMPLE_IPS = [
    "192.168.1.105", "45.33.21.90", "185.220.101.5", "103.25.40.12",
    "198.51.100.44", "203.0.113.195", "104.28.15.22", "192.0.2.14",
    "188.166.45.11", "172.67.180.99", "192.168.1.50", "10.0.0.88",
]


def _soc_headers(soc_key: str) -> dict:
    return {"X-SOC-API-Key": soc_key} if soc_key else {}


def fetch_api(endpoint: str, default=None, soc_key: str = ""):
    try:
        res = requests.get(f"{API_BASE}{endpoint}", headers=_soc_headers(soc_key), timeout=3)
        if res.status_code == 200:
            st.session_state["soc_auth_error"] = False
            content_type = res.headers.get("content-type", "")
            if "application/json" in content_type:
                return res.json()
            return res.text
        if res.status_code in (401, 403):
            st.session_state["soc_auth_error"] = True
    except Exception:
        pass
    return default


def send_sim_request(method: str, path: str, **kwargs):
    try:
        kwargs.setdefault("timeout", 5)
        res = requests.request(method, f"{API_BASE}{path}", **kwargs)
        try:
            body = res.json()
        except Exception:
            body = {"raw_response": res.text}
        return res.status_code, body, None
    except Exception as ex:
        return None, None, str(ex)


def render_sim_feedback(status_code, body, err, expect_block=False):
    if err:
        st.error(f"Request failed: {err}")
        return
    if status_code in (403, 429):
        st.error(f"Status {status_code} ({'RATE_LIMIT' if status_code == 429 else 'BLOCKED'}): {body}")
    elif expect_block:
        st.warning(f"Status {status_code}: {body}")
    else:
        st.success(f"Status {status_code}: {body}")


# Sidebar Controls
st.sidebar.title("🛡️ API Security Console")
st.sidebar.caption("Enterprise AI Threat Protection v3.1")
st.sidebar.markdown("---")

health_data = fetch_api("/health", {}) or {}
is_online = isinstance(health_data, dict) and health_data.get("status") == "healthy"
queue_info = health_data.get("audit_queue", {}) if isinstance(health_data, dict) else {}

if is_online:
    st.sidebar.markdown("<span class='status-badge-online'>● BACKEND ONLINE</span>", unsafe_allow_html=True)
    st.sidebar.caption(
        f"v{health_data.get('version', '3.1.0')} | DB: {health_data.get('database', 'connected')} | Env: {health_data.get('environment', 'development')}"
    )
    if isinstance(queue_info, dict) and queue_info:
        q_depth = queue_info.get("depth", 0)
        q_max = queue_info.get("maxsize", 2048)
        q_drop = queue_info.get("dropped", 0)
        q_mode = queue_info.get("mode", "async")
        st.sidebar.caption(f"Audit Queue ({q_mode}): {q_depth}/{q_max} | Dropped: {q_drop}")
        if q_drop > 0:
            st.sidebar.warning(f"⚠️ Audit queue dropped {q_drop} events!")
else:
    st.sidebar.markdown("<span class='status-badge-offline'>● BACKEND UNREACHABLE</span>", unsafe_allow_html=True)
    st.sidebar.error("Start backend: uvicorn app.main:app --port 8000")

st.sidebar.markdown("---")
st.sidebar.subheader("🔐 SOC Access")
soc_api_key = st.sidebar.text_input("SOC API Key (optional)", value=DEFAULT_SOC_KEY, type="password")
if st.session_state.get("soc_auth_error"):
    st.sidebar.error("🔒 SOC Auth Failed (401): Enter valid SOC_API_KEY matching backend .env")

st.sidebar.markdown("---")
st.sidebar.subheader("📡 Real-Time Auto-Stream")
auto_stream = st.sidebar.checkbox("Enable Live Telemetry Stream (3s)", value=False)

st.sidebar.markdown("---")
st.sidebar.subheader("⚙️ Defense Thresholds")
block_threshold = st.sidebar.slider("Alert / Gauge Threshold", min_value=30, max_value=90, value=60, step=5)

st.sidebar.markdown("---")
if st.sidebar.button("🔄 Sync Telemetry Now", width="stretch"):
    st.rerun()

# Header
st.markdown("<div class='main-header'>🛡️ Enterprise AI API Security Platform v3.1</div>", unsafe_allow_html=True)
st.markdown(
    "OWASP API Top 10 (2023) & NIST SP 800-228 detection, OpenAPI spec reconciliation, PII drift scanning, agentic boundary guard, and real-time SOC console."
)
st.markdown("---")


def render_live_dashboard():
    stats = fetch_api(
        "/stats",
        {
            "total_requests": 0, "threats_detected": 0, "blocked_requests": 0,
            "monitored_requests": 0, "unique_clients": 0, "attack_types": {},
        },
        soc_key=soc_api_key,
    )
    if not isinstance(stats, dict):
        stats = {
            "total_requests": 0, "threats_detected": 0, "blocked_requests": 0,
            "monitored_requests": 0, "unique_clients": 0, "attack_types": {},
        }
    recent_events = fetch_api("/events?limit=100", [], soc_key=soc_api_key)
    if not isinstance(recent_events, list):
        recent_events = []

    inventory_payload = fetch_api("/api/inventory", {"endpoints": []}, soc_key=soc_api_key)
    inventory_rows = inventory_payload.get("endpoints", []) if isinstance(inventory_payload, dict) else []

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Total Requests Processed", stats.get("total_requests", 0))
    m2.metric("Threats Intercepted 🚨", stats.get("threats_detected", 0))
    m3.metric("Blocked Requests ⛔", stats.get("blocked_requests", 0))
    m4.metric("Monitored Requests 👁️", stats.get("monitored_requests", 0))
    m5.metric("Unique Client IPs 🌐", stats.get("unique_clients", 0))

    st.markdown("---")

    tab_lab, tab_telemetry, tab_inventory, tab_events, tab_inspector, tab_reports = st.tabs([
        "🚀 Attack Simulator",
        "📈 Live Telemetry",
        "🧭 API Inventory & PII",
        "📋 Audit Log & IPs",
        "🔎 Decision Inspector",
        "📄 Reports & Export",
    ])

    # ==========================================
    # TAB 1: MULTI-IP ATTACK SIMULATOR & LAB
    # ==========================================
    with tab_lab:
        st.subheader("🌐 Multi-IP Distributed Attack Simulator")
        sim_col1, sim_col2 = st.columns([1, 1])

        with sim_col1:
            st.markdown("#### 🤖 Scenario 1: Distributed Botnet Attack (10 Distinct IPs)")
            if st.button("🔥 Launch Multi-IP Botnet Attack", width="stretch"):
                with st.spinner("Simulating distributed botnet attack across 10 IPs..."):
                    results = []
                    for ip in SAMPLE_IPS[:10]:
                        atk_choice = random.choice(["sqli", "xss", "traversal", "cmd", "bot"])
                        headers = {"User-Agent": "Mozilla/5.0", "x-forwarded-for": ip}
                        if atk_choice == "sqli":
                            sc, _, err = send_sim_request("GET", "/data", params={"id": "1' OR '1'='1' --"}, headers=headers)
                        elif atk_choice == "xss":
                            sc, _, err = send_sim_request("GET", "/data", params={"search": "<script>alert('xss')</script>"}, headers=headers)
                        elif atk_choice == "traversal":
                            sc, _, err = send_sim_request("GET", "/data", params={"file": "../../../../etc/passwd"}, headers=headers)
                        elif atk_choice == "cmd":
                            sc, _, err = send_sim_request("GET", "/data", params={"cmd": "cat /etc/passwd; id"}, headers=headers)
                        else:
                            sc, _, err = send_sim_request("GET", "/data", headers={"User-Agent": "sqlmap/1.5.2#stable", "x-forwarded-for": ip})
                        results.append((ip, sc if sc is not None else f"ERR: {err}", atk_choice.upper()))
                st.session_state["botnet_results"] = results

            if "botnet_results" in st.session_state:
                st.error("🚨 Multi-IP Botnet Attack Executed!")
                st.dataframe(pd.DataFrame(st.session_state["botnet_results"], columns=["Client IP", "HTTP Status", "Attack Type"]), width="stretch")

        with sim_col2:
            st.markdown("#### 👥 Scenario 2: Mixed Real-World Traffic Load (30 Requests)")
            if st.button("⚡ Run Mixed Load Simulation", width="stretch"):
                with st.spinner("Generating 30 mixed traffic requests..."):
                    blocked = 0
                    allowed = 0
                    errors = 0
                    for _ in range(30):
                        ip = random.choice(SAMPLE_IPS)
                        is_attack = random.random() < 0.35
                        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0)", "x-forwarded-for": ip}
                        if is_attack:
                            sc, _, err = send_sim_request("GET", "/data", params={"id": "1' OR '1'='1' --"}, headers=headers)
                        else:
                            sc, _, err = send_sim_request("GET", "/data", headers=headers)
                        if err or sc is None:
                            errors += 1
                        elif sc in (403, 429):
                            blocked += 1
                        else:
                            allowed += 1
                st.session_state["mixed_summary"] = (allowed, blocked, errors)

            if "mixed_summary" in st.session_state:
                allowed, blocked, errors = st.session_state["mixed_summary"]
                if errors:
                    st.warning(f"30 requests attempted -> {allowed} ALLOWED, {blocked} BLOCKED, {errors} FAILED.")
                else:
                    st.success(f"👥 Mixed Load Complete! 30 requests sent -> {allowed} ALLOWED, {blocked} BLOCKED across 12 IPs.")

        st.markdown("---")
        st.subheader("⚡ 1-Click Single Target & OWASP v3.0 Attack Simulator")

        b1, b2, b3, b4 = st.columns(4)
        with b1:
            if st.button("🚀 Normal Request", width="stretch"):
                sc, body, err = send_sim_request("GET", "/data", headers={"x-api-key": "user1-key", "User-Agent": "Mozilla/5.0"})
                render_sim_feedback(sc, body, err, expect_block=False)
            if st.button("💉 SQL Injection", width="stretch"):
                sc, body, err = send_sim_request("GET", "/data", params={"id": "1' OR '1'='1' --"}, headers={"User-Agent": "Mozilla/5.0"})
                render_sim_feedback(sc, body, err, expect_block=True)
            if st.button("👻 Shadow API Probe", width="stretch"):
                sc, body, err = send_sim_request("GET", "/internal/shadow-export", headers={"User-Agent": "Mozilla/5.0"})
                render_sim_feedback(sc, body, err, expect_block=False)

        with b2:
            if st.button("⚠️ XSS Injection", width="stretch"):
                sc, body, err = send_sim_request("GET", "/data", params={"search": "<script>alert('xss')</script>"}, headers={"User-Agent": "Mozilla/5.0"})
                render_sim_feedback(sc, body, err, expect_block=True)
            if st.button("📁 Path Traversal", width="stretch"):
                sc, body, err = send_sim_request("GET", "/data", params={"file": "../../../../etc/passwd"}, headers={"User-Agent": "Mozilla/5.0"})
                render_sim_feedback(sc, body, err, expect_block=True)
            if st.button("🧟 Zombie API Probe", width="stretch"):
                sc, body, err = send_sim_request("GET", "/api/v1/legacy", headers={"User-Agent": "Mozilla/5.0"})
                render_sim_feedback(sc, body, err, expect_block=False)

        with b3:
            if st.button("💻 Command Injection", width="stretch"):
                sc, body, err = send_sim_request("GET", "/data", params={"cmd": "cat /etc/passwd; id"}, headers={"User-Agent": "Mozilla/5.0"})
                render_sim_feedback(sc, body, err, expect_block=True)
            if st.button("🤖 Bot Crawler UA", width="stretch"):
                sc, body, err = send_sim_request("GET", "/data", headers={"User-Agent": "sqlmap/1.5.2#stable"})
                render_sim_feedback(sc, body, err, expect_block=True)
            if st.button("🛡️ Agentic Guard Bypass", width="stretch"):
                sc, body, err = send_sim_request(
                    "POST",
                    "/mcp/tools/execute",
                    headers={"User-Agent": "LangGraph-Agent/1.0", "X-Agent-Id": "agent-rogue-01", "X-Delegated-User": "alice"},
                )
                render_sim_feedback(sc, body, err, expect_block=True)
            if st.button("✅ Attested Agent Call", width="stretch"):
                asc, abody, aerr = send_sim_request(
                    "POST",
                    "/api/agentic/attest",
                    headers=_soc_headers(soc_api_key),
                    json={
                        "agent_id": "agent-verified-01",
                        "delegated_user": "alice",
                        "obligations": ["authz_verified", "dlp_scanned", "human_approved"],
                    },
                )
                if aerr or asc != 200 or not isinstance(abody, dict) or "token" not in abody:
                    render_sim_feedback(asc, abody, aerr, expect_block=False)
                else:
                    sc, body, err = send_sim_request(
                        "POST",
                        "/mcp/tools/execute",
                        headers={
                            "User-Agent": "LangGraph-Agent/1.0",
                            "X-Agent-Id": "agent-verified-01",
                            "X-Delegated-User": "alice",
                            "X-Obligation-Token": abody["token"],
                        },
                    )
                    render_sim_feedback(sc, body, err, expect_block=False)

        with b4:
            if st.button("⚡ Rate Abuse Burst", width="stretch"):
                bl = 0
                for _ in range(20):
                    sc, _, _ = send_sim_request("GET", "/data", headers={"User-Agent": "BurstTester/1.0"})
                    if sc in (403, 429):
                        bl += 1
                st.error(f"Burst 20 reqs -> {bl} THROTTLED/BLOCKED!")
            if st.button("🔐 Brute Force Login", width="stretch"):
                statuses = []
                for i in range(6):
                    sc, _, _ = send_sim_request("POST", "/login", data={"username": "admin", "password": f"wrong_{i}"})
                    statuses.append(sc)
                st.error(f"6 Login Attempts -> Statuses: {statuses}")
            if st.button("🔢 Object Enumeration (BOLA)", width="stretch"):
                statuses = []
                for uid in range(1, 18):
                    sc, _, _ = send_sim_request("GET", f"/users/{uid}", headers={"User-Agent": "Mozilla/5.0"})
                    statuses.append(sc)
                st.error(f"17 Object IDs Queried -> Last Status: {statuses[-1]}")

        st.markdown("---")
        st.subheader("🧪 Custom Multi-IP Payload Inspector")
        with st.form("custom_multi_ip_form"):
            c_ip, c_meth, c_end = st.columns([2, 1, 2])
            with c_ip:
                spoof_ip = st.text_input("Client IP (X-Forwarded-For)", value="198.51.100.77")
            with c_meth:
                req_method = st.selectbox("Method", ["GET", "POST", "PUT", "DELETE"])
            with c_end:
                req_endpoint = st.text_input("Endpoint Path", value="/data")

            custom_ua = st.text_input("User-Agent", value="Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
            custom_payload_str = st.text_area("Payload Query / Body", value="id=1' OR '1'='1' --")
            submit_payload = st.form_submit_button("🔍 Test Firewall & Inspect Decision", width="stretch")

        if submit_payload:
            normalized_ep = req_endpoint if req_endpoint.startswith("/") else f"/{req_endpoint}"
            hdrs = {"User-Agent": custom_ua, "x-forwarded-for": spoof_ip}
            if req_method in ("GET", "DELETE"):
                target = f"{normalized_ep}?{custom_payload_str}" if custom_payload_str.strip() else normalized_ep
                sc, res_data, err = send_sim_request(req_method, target, headers=hdrs)
            else:
                sc, res_data, err = send_sim_request(req_method, normalized_ep, data=custom_payload_str, headers=hdrs)

            if err:
                st.error(f"Request execution failed: {err}")
            else:
                if sc == 403:
                    st.error(f"🚨 **DECISION FOR IP `{spoof_ip}`: BLOCKED (HTTP 403)**")
                elif sc == 429:
                    st.warning(f"⚠️ **DECISION FOR IP `{spoof_ip}`: RATE LIMITED (HTTP 429)**")
                else:
                    st.success(f"✅ **DECISION FOR IP `{spoof_ip}`: ALLOWED (HTTP {sc})**")

                res_cols1, res_cols2 = st.columns(2)
                with res_cols1:
                    st.json(res_data)
                with res_cols2:
                    if isinstance(res_data, dict) and "risk_score" in res_data:
                        st.metric("Risk Score", f"{res_data.get('risk_score')}/100")
                        st.metric("Severity", res_data.get("severity", "LOW"))
                        st.metric("Attack Type", res_data.get("attack_type", "NORMAL"))

    # ==========================================
    # TAB 2: LIVE TELEMETRY & PLOTLY VISUALIZERS
    # ==========================================
    with tab_telemetry:
        col_v1, col_v2 = st.columns([1, 1])

        with col_v1:
            st.subheader("📊 Live Real-Time Risk Timeline")
            if recent_events:
                df_events = pd.DataFrame(recent_events)
                if "timestamp" in df_events.columns and "risk_score" in df_events.columns:
                    df_events["dt"] = pd.to_datetime(df_events["timestamp"], errors="coerce")
                    df_sorted = df_events.dropna(subset=["dt"]).sort_values(by="dt", ascending=True)
                    if not df_sorted.empty:
                        df_sorted["time_str"] = df_sorted["dt"].dt.strftime("%H:%M:%S")
                        hover_cols = [c for c in ["time_str", "ip_address", "endpoint", "action", "request_id"] if c in df_sorted.columns]
                        fig_timeline = px.line(
                            df_sorted,
                            x="dt",
                            y="risk_score",
                            color="attack_type" if "attack_type" in df_sorted.columns else None,
                            markers=True,
                            hover_data=hover_cols,
                            title="Real-Time Event Stream (Chronological)",
                            labels={"dt": "Live Time (HH:MM:SS)", "risk_score": "Risk Score (0-100)"},
                            template="plotly_dark",
                        )
                        fig_timeline.update_xaxes(tickformat="%H:%M:%S")
                        fig_timeline.update_layout(paper_bgcolor="#111827", plot_bgcolor="#111827")
                        st.plotly_chart(fig_timeline, width="stretch")
                    else:
                        st.info("No valid timestamps available yet.")
            else:
                st.info("Awaiting live telemetry...")

        with col_v2:
            st.subheader("🚨 Attack Type Share")
            attack_counts = {k: v for k, v in (stats.get("attack_types", {}) or {}).items() if v > 0}
            if attack_counts:
                df_atk = pd.DataFrame(list(attack_counts.items()), columns=["Attack Vector", "Count"])
                fig_pie = px.pie(
                    df_atk,
                    names="Attack Vector",
                    values="Count",
                    hole=0.4,
                    title="Traffic & Threat Vector Share",
                    template="plotly_dark",
                    color_discrete_sequence=px.colors.qualitative.Pastel,
                )
                fig_pie.update_layout(paper_bgcolor="#111827", plot_bgcolor="#111827")
                st.plotly_chart(fig_pie, width="stretch")
            else:
                st.info("No traffic events logged yet.")

        st.markdown("---")
        st.subheader("🌡️ System Peak Threat Gauge")
        max_risk = max([e.get("risk_score", 0) for e in recent_events]) if recent_events else 0
        fig_gauge = go.Figure(go.Indicator(
            mode="gauge+number",
            value=max_risk,
            title={"text": f"Peak Event Severity Score (Threshold: {block_threshold})"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "#ef4444" if max_risk >= block_threshold else "#3b82f6"},
                "steps": [
                    {"range": [0, 30], "color": "rgba(34, 197, 94, 0.2)"},
                    {"range": [30, block_threshold], "color": "rgba(234, 179, 8, 0.2)"},
                    {"range": [block_threshold, 100], "color": "rgba(239, 68, 68, 0.2)"},
                ],
                "threshold": {"line": {"color": "red", "width": 4}, "thickness": 0.75, "value": block_threshold},
            },
        ))
        fig_gauge.update_layout(paper_bgcolor="#111827", font={"color": "white"})
        st.plotly_chart(fig_gauge, width="stretch")

    # ==========================================
    # TAB 3: API INVENTORY, PII DRIFT & AGENTIC GUARD
    # ==========================================
    with tab_inventory:
        st.subheader("🧭 Live OpenAPI Inventory & PII Drift Monitor (OWASP API9 / API3)")
        inv_col1, inv_col2, inv_col3, inv_col4 = st.columns(4)
        declared_cnt = sum(1 for r in inventory_rows if r.get("status") == "DECLARED")
        shadow_cnt = sum(1 for r in inventory_rows if r.get("status") == "SHADOW_API")
        zombie_cnt = sum(1 for r in inventory_rows if r.get("status") == "ZOMBIE_API")
        pii_cnt = sum(1 for r in inventory_rows if r.get("pii_tags"))

        inv_col1.metric("Declared Endpoints", declared_cnt)
        inv_col2.metric("Shadow APIs (API9)", shadow_cnt)
        inv_col3.metric("Zombie APIs (API9)", zombie_cnt)
        inv_col4.metric("Endpoints w/ PII Drift", pii_cnt)

        if inventory_rows:
            df_inv = pd.DataFrame(inventory_rows)
            if "pii_tags" in df_inv.columns:
                df_inv["pii_tags"] = df_inv["pii_tags"].apply(lambda x: ", ".join(x) if isinstance(x, list) and x else "None")
            st.dataframe(df_inv, width="stretch")
        else:
            st.info("No live endpoint inventory recorded yet. Trigger traffic in Attack Simulator to populate.")

        st.markdown("---")
        st.subheader("🛡️ Agentic / MCP Effect-Boundary Blocks (OWASP API5:2023)")
        agent_blocks = [e for e in recent_events if e.get("attack_type") == "AGENT_OBLIGATION_BYPASS"]
        if agent_blocks:
            st.dataframe(
                pd.DataFrame(agent_blocks)[["timestamp", "request_id", "ip_address", "endpoint", "risk_score", "action", "evidence"]],
                width="stretch",
            )
        else:
            st.info("No Agentic Guard boundary violations logged yet.")

    # ==========================================
    # TAB 4: AUDIT LOG & TOP ATTACKER MATRIX
    # ==========================================
    with tab_events:
        st.subheader("🌐 Top Attacker IP Threat Matrix")
        if recent_events:
            df_log = pd.DataFrame(recent_events)
            if "ip_address" in df_log.columns and not df_log.empty:
                if "threat_detected" not in df_log.columns:
                    df_log["threat_detected"] = df_log["attack_type"].apply(lambda x: 1 if x != "NORMAL" else 0) if "attack_type" in df_log.columns else 0

                agg_dict = {"Total_Requests": ("id", "count")}
                if "threat_detected" in df_log.columns:
                    agg_dict["Threats_Intercepted"] = ("threat_detected", lambda x: int(sum(x)))
                if "risk_score" in df_log.columns:
                    agg_dict["Max_Risk"] = ("risk_score", "max")
                if "attack_type" in df_log.columns:
                    agg_dict["Primary_Attack"] = ("attack_type", lambda x: x.mode().iloc[0] if not x.mode().empty else "NORMAL")

                ip_summary = df_log.groupby("ip_address").agg(**agg_dict).reset_index().sort_values(by="Total_Requests", ascending=False)
                st.dataframe(ip_summary, width="stretch")

            st.markdown("---")
            st.subheader("📋 Security Audit Event Ledger")
            cols = ["id", "timestamp", "request_id", "ip_address", "endpoint", "attack_type", "risk_score", "severity", "action"]
            cols = [c for c in cols if c in df_log.columns]

            search_ip = st.text_input("Filter by Client IP or Request ID:", key="filter_multi_ip")
            filtered_df = df_log
            if search_ip:
                ip_match = df_log["ip_address"].astype(str).str.contains(search_ip, case=False, na=False, regex=False)
                req_match = df_log["request_id"].astype(str).str.contains(search_ip, case=False, na=False, regex=False)
                filtered_df = df_log[ip_match | req_match]

            st.dataframe(filtered_df[cols], width="stretch")
        else:
            st.info("No security audit logs available.")

    # ==========================================
    # TAB 5: EXPLAINABLE DECISION INSPECTOR
    # ==========================================
    with tab_inspector:
        st.subheader("🔎 Forensic Threat Decision Inspector")
        if recent_events:
            event_dict = {
                f"ID: {e['id']} | IP: {e['ip_address']} | Req: {e['request_id']} | Type: {e['attack_type']} | Risk: {e['risk_score']}": e
                for e in recent_events
            }
            selected_key = st.selectbox("Select Security Event:", list(event_dict.keys()), key="sel_inspector_multi")
            ev = event_dict[selected_key]

            c1, c2 = st.columns(2)
            with c1:
                st.markdown("#### 📌 Request Metadata")
                st.markdown(f"**Request ID:** `{ev.get('request_id')}`")
                st.markdown(f"**Timestamp:** `{ev.get('timestamp')}`")
                st.markdown(f"**Client IP:** `{ev.get('ip_address')}`")
                st.markdown(f"**Endpoint:** `{ev.get('method')} {ev.get('endpoint')}`")
                st.markdown(f"**User Agent:** `{ev.get('user_agent')}`")

            with c2:
                st.markdown("#### 🎯 Assessment & Decision")
                st.markdown(f"**Primary Attack:** `{ev.get('attack_type')}`")
                st.markdown(f"**Risk Score:** `{ev.get('risk_score')}/100`")
                st.markdown(f"**Severity Level:** `{ev.get('severity')}`")
                raw_conf = ev.get("confidence", 0)
                conf_pct = int(round(raw_conf * 100)) if isinstance(raw_conf, (int, float)) and raw_conf <= 1.0 else raw_conf
                st.markdown(f"**Confidence:** `{conf_pct}%`")
                st.markdown(f"**Policy Action:** **`{ev.get('action')}`**")
                sources = ev.get("detection_sources") or ev.get("detection_source") or []
                st.markdown(f"**Sources:** `{', '.join(sources) if sources else 'None'}`")

            st.markdown("---")
            st.markdown("#### 📜 Evidence & Forensic Audit Trail")
            evidence = ev.get("evidence", [])
            if evidence:
                for item in evidence:
                    st.warning(f"• {item}")
            else:
                st.success("No signature or behavioral violations recorded.")
        else:
            st.info("No events logged for inspection.")

    # ==========================================
    # TAB 6: REPORT GENERATOR & EXPORT (TXT, CSV, PDF, SARIF 2.1.0)
    # ==========================================
    with tab_reports:
        st.subheader("📄 Security Audit Report Exporter")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        rc1, rc2, rc3, rc4 = st.columns(4)

        with rc1:
            txt_data = fetch_api("/reports/txt", "Backend offline - unable to generate TXT report.", soc_key=soc_api_key)
            st.download_button(
                "📥 Download TXT Audit Report",
                data=str(txt_data),
                file_name=f"security_report_{stamp}.txt",
                mime="text/plain",
                width="stretch",
                disabled=not is_online,
            )

        with rc2:
            csv_data = fetch_api("/reports/csv", "id,timestamp\n", soc_key=soc_api_key)
            st.download_button(
                "📊 Download CSV Audit Events",
                data=str(csv_data),
                file_name=f"security_events_{stamp}.csv",
                mime="text/csv",
                width="stretch",
                disabled=not is_online,
            )

        with rc3:
            pdf_gen = PDFReportGenerator()
            pdf_bytes = pdf_gen.generate_pdf(stats, recent_events)
            st.download_button(
                "📑 Export Executive PDF Report",
                data=pdf_bytes,
                file_name=f"executive_security_report_{stamp}.pdf",
                mime="application/pdf",
                width="stretch",
            )

        with rc4:
            sarif_data = fetch_api("/reports/sarif", {"version": "2.1.0", "runs": []}, soc_key=soc_api_key)
            sarif_json = json.dumps(sarif_data, indent=2) if isinstance(sarif_data, dict) else str(sarif_data)
            st.download_button(
                "🛡️ Download SARIF 2.1.0",
                data=sarif_json,
                file_name=f"api_security_findings_{stamp}.sarif",
                mime="application/sarif+json",
                width="stretch",
                disabled=not is_online,
            )


if auto_stream:
    @st.fragment(run_every=3)
    def live_stream_fragment():
        render_live_dashboard()

    live_stream_fragment()
else:
    render_live_dashboard()
