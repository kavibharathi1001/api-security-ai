import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import time
import random
from datetime import datetime
from reports.pdf_generator import PDFReportGenerator

# 1. Page Configuration & Custom CSS
st.set_page_config(
    page_title="AI API Security Operations Center (SOC)",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
    <style>
        .stApp { background-color: #0b0f19; color: #e2e8f0; }
        .main-header {
            font-size: 2.2rem; font-weight: 800;
            background: linear-gradient(90deg, #3b82f6, #60a5fa, #93c5fd);
            -webkit-background-clip: text; -webkit-text-fill-color: transparent;
            margin-bottom: 0.2rem;
        }
        .status-badge-online {
            background-color: rgba(34, 197, 94, 0.15); color: #4ade80;
            padding: 4px 12px; border-radius: 9999px; border: 1px solid rgba(74, 222, 128, 0.3);
            font-weight: 600; font-size: 0.85rem;
        }
        .status-badge-offline {
            background-color: rgba(239, 68, 68, 0.15); color: #f87171;
            padding: 4px 12px; border-radius: 9999px; border: 1px solid rgba(248, 113, 113, 0.3);
            font-weight: 600; font-size: 0.85rem;
        }
        .stButton>button { border-radius: 6px; font-weight: 600; transition: all 0.2s ease; }
        .stButton>button:hover { transform: translateY(-1px); }
    </style>
""", unsafe_allow_html=True)

API_BASE = "http://127.0.0.1:8000"

def fetch_api(endpoint: str, default=None):
    try:
        res = requests.get(f"{API_BASE}{endpoint}", timeout=3)
        if res.status_code == 200:
            return res.json()
    except Exception:
        pass
    return default

# List of realistic distinct IP addresses for Multi-IP simulation
SAMPLE_IPS = [
    "192.168.1.105", "45.33.21.90", "185.220.101.5", "103.25.40.12",
    "198.51.100.44", "203.0.113.195", "104.28.15.22", "192.0.2.14",
    "188.166.45.11", "172.67.180.99", "192.168.1.50", "10.0.0.88"
]

# Sidebar Controls
st.sidebar.title("🛡️ API Security Console")
st.sidebar.caption("Enterprise AI Threat Protection v2.0")
st.sidebar.markdown("---")

health_data = fetch_api("/health", {})
is_online = health_data.get("status") == "healthy"

if is_online:
    st.sidebar.markdown("<span class='status-badge-online'>● BACKEND ONLINE</span>", unsafe_allow_html=True)
    st.sidebar.caption(f"DB: {health_data.get('database', 'connected')} | Env: {health_data.get('environment', 'production')}")
else:
    st.sidebar.markdown("<span class='status-badge-offline'>● BACKEND UNREACHABLE</span>", unsafe_allow_html=True)
    st.sidebar.error("Start backend: uvicorn app.main:app --port 8000")

st.sidebar.markdown("---")
st.sidebar.subheader("📡 Real-Time Auto-Stream")
auto_stream = st.sidebar.checkbox("Enable Live Telemetry Stream (3s)", value=False)

st.sidebar.markdown("---")
st.sidebar.subheader("⚙️ Defense Thresholds")
block_threshold = st.sidebar.slider("Block Risk Score Threshold", min_value=30, max_value=90, value=60, step=5)

st.sidebar.markdown("---")
if st.sidebar.button("🔄 Sync Telemetry Now", use_container_width=True):
    st.rerun()

# Header
st.markdown("<div class='main-header'>🛡️ Enterprise AI API Security Platform</div>", unsafe_allow_html=True)
st.markdown("Real-time telemetry, multi-vector threat detection, explainable risk scoring, and multi-IP attack laboratory.")
st.markdown("---")

# Fetch Stats & Events
stats = fetch_api("/stats", {
    "total_requests": 0, "threats_detected": 0, "blocked_requests": 0,
    "monitored_requests": 0, "unique_clients": 0, "attack_types": {}
})
recent_events = fetch_api("/events?limit=100", [])

# Top Metric Cards
m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Total Requests Processed", stats.get("total_requests", 0))
m2.metric("Threats Intercepted 🚨", stats.get("threats_detected", 0))
m3.metric("Blocked Requests ⛔", stats.get("blocked_requests", 0))
m4.metric("Monitored Requests 👁️", stats.get("monitored_requests", 0))
m5.metric("Unique Client IPs 🌐", stats.get("unique_clients", 0))

st.markdown("---")

# Main Tool Tabs
tab_lab, tab_telemetry, tab_events, tab_inspector, tab_reports = st.tabs([
    "🚀 Multi-IP Attack Simulator & Lab",
    "📈 Live Telemetry & Threat Visualizers",
    "📋 Security Audit Log & IP Matrix",
    "🔎 Explainable Decision Inspector",
    "📄 Report Generator & Export"
])

# ==========================================
# TAB 1: MULTI-IP ATTACK SIMULATOR & LAB
# ==========================================
with tab_lab:
    st.subheader("🌐 Multi-IP Distributed Attack Simulator")
    st.markdown("Simulate real-world traffic originating from multiple distinct client IP addresses across different subnets.")
    
    sim_col1, sim_col2 = st.columns([1, 1])
    
    with sim_col1:
        st.markdown("#### 🤖 Scenario 1: Distributed Botnet Attack (10 Distinct IPs)")
        st.markdown("Fires concurrent malicious requests from 10 distinct IP addresses (SQLi, XSS, Path Traversal, Cmd Injection).")
        if st.button("🔥 Launch Multi-IP Botnet Attack", use_container_width=True):
            with st.spinner("Simulating distributed botnet attack across 10 IPs..."):
                results = []
                for ip in SAMPLE_IPS[:10]:
                    atk_choice = random.choice(["sqli", "xss", "traversal", "cmd", "bot"])
                    headers = {"User-Agent": "Mozilla/5.0", "x-forwarded-for": ip}
                    if atk_choice == "sqli":
                        r = requests.get(f"{API_BASE}/data", params={"id": "1' OR '1'='1' --"}, headers=headers)
                    elif atk_choice == "xss":
                        r = requests.get(f"{API_BASE}/data", params={"search": "<script>alert('xss')</script>"}, headers=headers)
                    elif atk_choice == "traversal":
                        r = requests.get(f"{API_BASE}/data", params={"file": "../../../../etc/passwd"}, headers=headers)
                    elif atk_choice == "cmd":
                        r = requests.get(f"{API_BASE}/data", params={"cmd": "cat /etc/passwd; id"}, headers=headers)
                    else:
                        r = requests.get(f"{API_BASE}/data", headers={"User-Agent": "sqlmap/1.5.2#stable", "x-forwarded-for": ip})
                    results.append((ip, r.status_code, atk_choice.upper()))
            st.error("🚨 Multi-IP Botnet Attack Executed!")
            st.dataframe(pd.DataFrame(results, columns=["Client IP", "HTTP Status", "Attack Type"]), use_container_width=True)

    with sim_col2:
        st.markdown("#### 👥 Scenario 2: Mixed Real-World Traffic Load (30 Requests)")
        st.markdown("Simulates realistic production traffic with 70% normal user traffic and 30% attacker payloads across 12 distinct IPs.")
        if st.button("⚡ Run Mixed Load Simulation", use_container_width=True):
            with st.spinner("Generating 30 mixed traffic requests..."):
                blocked = 0
                allowed = 0
                for _ in range(30):
                    ip = random.choice(SAMPLE_IPS)
                    is_attack = random.random() < 0.35
                    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0)", "x-forwarded-for": ip}
                    if is_attack:
                        r = requests.get(f"{API_BASE}/data", params={"id": "1' OR '1'='1' --"}, headers=headers)
                    else:
                        r = requests.get(f"{API_BASE}/data", headers=headers)
                    if r.status_code == 403:
                        blocked += 1
                    else:
                        allowed += 1
            st.success(f"👥 Mixed Load Complete! 30 requests sent -> {allowed} ALLOWED, {blocked} BLOCKED across 12 IPs.")

    st.markdown("---")
    st.subheader("⚡ 1-Click Single Target Attack Simulator")
    
    b1, b2, b3, b4 = st.columns(4)
    with b1:
        if st.button("🚀 Normal Request", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", headers={"x-api-key": "user1-key", "User-Agent": "Mozilla/5.0"})
            st.success(f"Status {res.status_code}: {res.json()}")
        if st.button("💉 SQL Injection", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", params={"id": "1' OR '1'='1' --"}, headers={"User-Agent": "Mozilla/5.0"})
            st.error(f"Status {res.status_code} BLOCKED: {res.json()}")

    with b2:
        if st.button("⚠️ XSS Injection", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", params={"search": "<script>alert('xss')</script>"}, headers={"User-Agent": "Mozilla/5.0"})
            st.error(f"Status {res.status_code} BLOCKED: {res.json()}")
        if st.button("📁 Path Traversal", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", params={"file": "../../../../etc/passwd"}, headers={"User-Agent": "Mozilla/5.0"})
            st.error(f"Status {res.status_code} BLOCKED: {res.json()}")

    with b3:
        if st.button("💻 Command Injection", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", params={"cmd": "cat /etc/passwd; id"}, headers={"User-Agent": "Mozilla/5.0"})
            st.error(f"Status {res.status_code} BLOCKED: {res.json()}")
        if st.button("🤖 Bot Crawler UA", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", headers={"User-Agent": "sqlmap/1.5.2#stable"})
            st.error(f"Status {res.status_code} BLOCKED: {res.json()}")

    with b4:
        if st.button("⚡ Rate Abuse Burst", use_container_width=True):
            bl = 0
            for _ in range(20):
                sc = requests.get(f"{API_BASE}/data", headers={"User-Agent": "BurstTester/1.0"}).status_code
                if sc in [403, 429]:
                    bl += 1
            st.error(f"Burst 20 reqs -> {bl} THROTTLED/BLOCKED!")
        if st.button("🔐 Brute Force Login", use_container_width=True):
            for i in range(5):
                requests.post(f"{API_BASE}/login", data={"username": "admin", "password": f"wrong_{i}"})
            st.error("5 Failed Logins Logged!")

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
        
        submit_payload = st.form_submit_button("🔍 Test Firewall & Inspect Decision", use_container_width=True)

    if submit_payload:
        try:
            hdrs = {"User-Agent": custom_ua, "x-forwarded-for": spoof_ip}
            if req_method == "GET":
                res = requests.get(f"{API_BASE}{req_endpoint}?{custom_payload_str}", headers=hdrs)
            else:
                res = requests.post(f"{API_BASE}{req_endpoint}", data=custom_payload_str, headers=hdrs)
                
            res_data = res.json()
            if res.status_code == 403:
                st.error(f"🚨 **DECISION FOR IP `{spoof_ip}`: BLOCKED (HTTP 403)**")
            elif res.status_code == 429:
                st.warning(f"⚠️ **DECISION FOR IP `{spoof_ip}`: RATE LIMITED (HTTP 429)**")
            else:
                st.success(f"✅ **DECISION FOR IP `{spoof_ip}`: ALLOWED (HTTP {res.status_code})**")

            res_cols1, res_cols2 = st.columns(2)
            with res_cols1:
                st.json(res_data)
            with res_cols2:
                if "risk_score" in res_data:
                    st.metric("Risk Score", f"{res_data.get('risk_score')}/100")
                    st.metric("Severity", res_data.get('severity', 'NORMAL'))
                    st.metric("Attack Type", res_data.get('attack_type', 'NORMAL'))
        except Exception as ex:
            st.error(f"Request execution failed: {ex}")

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
                df_sorted["time_str"] = df_sorted["dt"].dt.strftime("%H:%M:%S")
                
                fig_timeline = px.line(
                    df_sorted,
                    x="dt",
                    y="risk_score",
                    color="attack_type",
                    markers=True,
                    hover_data=["time_str", "ip_address", "endpoint", "action", "request_id"],
                    title="Real-Time Event Stream (Chronological)",
                    labels={"dt": "Live Time (HH:MM:SS)", "risk_score": "Risk Score (0-100)"},
                    template="plotly_dark"
                )
                fig_timeline.update_xaxes(tickformat="%H:%M:%S")
                fig_timeline.update_layout(paper_bgcolor="#111827", plot_bgcolor="#111827")
                st.plotly_chart(fig_timeline, use_container_width=True)
        else:
            st.info("Awaiting live telemetry...")

    with col_v2:
        st.subheader("🚨 Attack Type Share")
        attack_counts = stats.get("attack_types", {})
        if attack_counts:
            df_atk = pd.DataFrame(list(attack_counts.items()), columns=["Attack Vector", "Count"])
            fig_pie = px.pie(
                df_atk,
                names="Attack Vector",
                values="Count",
                hole=0.4,
                title="Threat Vector Share",
                template="plotly_dark",
                color_discrete_sequence=px.colors.qualitative.Pastel
            )
            fig_pie.update_layout(paper_bgcolor="#111827", plot_bgcolor="#111827")
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.info("No threats logged.")

    st.markdown("---")
    st.subheader("🌡️ System Peak Threat Gauge")
    max_risk = max([e.get("risk_score", 0) for e in recent_events]) if recent_events else 0
    fig_gauge = go.Figure(go.Indicator(
        mode="gauge+number",
        value=max_risk,
        title={'text': "Peak Event Severity Score"},
        gauge={
            'axis': {'range': [0, 100]},
            'bar': {'color': "#ef4444" if max_risk >= 60 else "#3b82f6"},
            'steps': [
                {'range': [0, 30], 'color': "rgba(34, 197, 94, 0.2)"},
                {'range': [30, 60], 'color': "rgba(234, 179, 8, 0.2)"},
                {'range': [60, 100], 'color': "rgba(239, 68, 68, 0.2)"}
            ],
            'threshold': {'line': {'color': "red", 'width': 4}, 'thickness': 0.75, 'value': 60}
        }
    ))
    fig_gauge.update_layout(paper_bgcolor="#111827", font={"color": "white"})
    st.plotly_chart(fig_gauge, use_container_width=True)

# ==========================================
# TAB 3: AUDIT LOG & TOP ATTACKER MATRIX
# ==========================================
with tab_events:
    st.subheader("🌐 Top Attacker IP Threat Matrix")
    if recent_events:
        df_log = pd.DataFrame(recent_events)
        if "ip_address" in df_log.columns and not df_log.empty:
            if "threat_detected" not in df_log.columns:
                df_log["threat_detected"] = df_log["attack_type"].apply(lambda x: 1 if x != "NORMAL" else 0) if "attack_type" in df_log.columns else 0

            agg_dict = {
                "Total_Requests": ("id", "count")
            }
            if "threat_detected" in df_log.columns:
                agg_dict["Threats_Intercepted"] = ("threat_detected", lambda x: int(sum(x)))
            if "risk_score" in df_log.columns:
                agg_dict["Max_Risk"] = ("risk_score", "max")
            if "attack_type" in df_log.columns:
                agg_dict["Primary_Attack"] = ("attack_type", lambda x: x.mode()[0] if not x.empty else "NORMAL")

            ip_summary = df_log.groupby("ip_address").agg(**agg_dict).reset_index().sort_values(by="Total_Requests", ascending=False)
            st.dataframe(ip_summary, use_container_width=True)

    st.markdown("---")
    st.subheader("📋 Security Audit Event Ledger")
    if recent_events:
        cols = ["id", "timestamp", "request_id", "ip_address", "endpoint", "attack_type", "risk_score", "severity", "action"]
        cols = [c for c in cols if c in df_log.columns]
        
        search_ip = st.text_input("Filter by Client IP or Request ID:", key="filter_multi_ip")
        if search_ip:
            df_log = df_log[df_log["ip_address"].str.contains(search_ip, case=False, na=False) | df_log["request_id"].str.contains(search_ip, case=False, na=False)]
            
        st.dataframe(df_log[cols], use_container_width=True)
    else:
        st.info("No security audit logs available.")

# ==========================================
# TAB 4: EXPLAINABLE DECISION INSPECTOR
# ==========================================
with tab_inspector:
    st.subheader("🔎 Forensic Threat Decision Inspector")
    if recent_events:
        event_dict = {f"ID: {e['id']} | IP: {e['ip_address']} | Req: {e['request_id']} | Type: {e['attack_type']} | Risk: {e['risk_score']}": e for e in recent_events}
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
            st.markdown(f"**Confidence:** `{ev.get('confidence')}%`")
            st.markdown(f"**Policy Action:** **`{ev.get('action')}`**")
            st.markdown(f"**Sources:** `{', '.join(ev.get('detection_sources', ev.get('detection_source', [])))}`")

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
# TAB 5: REPORT GENERATOR & EXPORT
# ==========================================
with tab_reports:
    st.subheader("📄 Security Audit Report Exporter")
    rc1, rc2, rc3 = st.columns(3)
    with rc1:
        if st.button("📥 Download TXT Audit Report", use_container_width=True):
            txt = fetch_api("/reports/txt", "No report available")
            st.download_button("Confirm TXT Download", txt, file_name=f"security_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.txt", mime="text/plain")

    with rc2:
        if st.button("📊 Download CSV Audit Events", use_container_width=True):
            csv = fetch_api("/reports/csv", "id,timestamp\n")
            st.download_button("Confirm CSV Download", csv, file_name=f"security_events_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv", mime="text/csv")

    with rc3:
        if st.button("📑 Export Executive PDF Report", use_container_width=True):
            pdf_gen = PDFReportGenerator()
            pdf_bytes = pdf_gen.generate_pdf(stats, recent_events)
            st.download_button("Confirm PDF Download", pdf_bytes, file_name=f"executive_security_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf", mime="application/pdf")

# 6. Auto-Stream Polling
if auto_stream:
    time.sleep(3)
    st.rerun()