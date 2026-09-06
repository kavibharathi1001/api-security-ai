import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import time
from datetime import datetime
from reports.pdf_generator import PDFReportGenerator

# 1. Page Configuration & Modern Cybersecurity Glassmorphism CSS
st.set_page_config(
    page_title="AI API Security Operations Center (SOC)",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Enterprise Cybersecurity Theme
st.markdown("""
    <style>
        .stApp {
            background-color: #0b0f19;
            color: #e2e8f0;
        }
        .main-header {
            font-size: 2.2rem;
            font-weight: 800;
            background: linear-gradient(90deg, #3b82f6, #60a5fa, #93c5fd);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 0.2rem;
        }
        .status-badge-online {
            background-color: rgba(34, 197, 94, 0.15);
            color: #4ade80;
            padding: 4px 12px;
            border-radius: 9999px;
            border: 1px solid rgba(74, 222, 128, 0.3);
            font-weight: 600;
            font-size: 0.85rem;
        }
        .status-badge-offline {
            background-color: rgba(239, 68, 68, 0.15);
            color: #f87171;
            padding: 4px 12px;
            border-radius: 9999px;
            border: 1px solid rgba(248, 113, 113, 0.3);
            font-weight: 600;
            font-size: 0.85rem;
        }
        .soc-card {
            background: #111827;
            border: 1px solid #1f2937;
            border-radius: 10px;
            padding: 18px;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.3);
        }
        .stButton>button {
            border-radius: 6px;
            font-weight: 600;
            transition: all 0.2s ease-in-out;
        }
        .stButton>button:hover {
            transform: translateY(-1px);
            box-shadow: 0 4px 12px rgba(37, 99, 235, 0.4);
        }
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

def post_api(endpoint: str, payload: dict = None, headers: dict = None):
    try:
        res = requests.post(f"{API_BASE}{endpoint}", json=payload, headers=headers, timeout=5)
        return res.status_code, res.json()
    except Exception as e:
        return 500, {"error": str(e)}

# 2. Sidebar Navigation & Active Defense Controls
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
st.sidebar.subheader("⚙️ Defense Thresholds")
block_threshold = st.sidebar.slider("Block Risk Score Threshold", min_value=30, max_value=90, value=60, step=5)
st.sidebar.caption("Requests with risk score ≥ threshold trigger automated HTTP 403 BLOCK.")

st.sidebar.markdown("---")
st.sidebar.subheader("🔄 Control Refresh")
if st.sidebar.button("🔄 Sync Telemetry", use_container_width=True):
    st.rerun()

st.sidebar.markdown("---")
st.sidebar.info("💡 Interactive Tool: Use the **Attack Simulator & Payload Lab** tab to send live attack payloads directly to the firewall!")

# 3. Main Header
st.markdown("<div class='main-header'>🛡️ Enterprise AI API Security Platform</div>", unsafe_allow_html=True)
st.markdown("Real-time telemetry, multi-vector threat detection, explainable risk scoring, and interactive attack laboratory.")
st.markdown("---")

# Fetch Telemetry Stats & Audit Events
stats = fetch_api("/stats", {
    "total_requests": 0, "threats_detected": 0, "blocked_requests": 0,
    "monitored_requests": 0, "unique_clients": 0, "attack_types": {}
})
recent_events = fetch_api("/events?limit=100", [])

# 4. Top Executive Metrics
m1, m2, m3, m4, m5 = st.columns(5)
m1.metric("Total Requests Processed", stats.get("total_requests", 0))
m2.metric("Threats Intercepted 🚨", stats.get("threats_detected", 0))
m3.metric("Blocked Requests ⛔", stats.get("blocked_requests", 0))
m4.metric("Monitored Requests 👁️", stats.get("monitored_requests", 0))
m5.metric("Unique Client IPs 🌐", stats.get("unique_clients", 0))

st.markdown("---")

# 5. Main Workable Tool Tabs
tab_lab, tab_telemetry, tab_events, tab_inspector, tab_reports = st.tabs([
    "🚀 Interactive Attack Simulator & Payload Lab",
    "📈 Live Telemetry & Threat Visualizers",
    "📋 Security Audit Log",
    "🔎 Explainable Decision Inspector",
    "📄 Report Generator & Export"
])

# ==========================================
# TAB 1: INTERACTIVE ATTACK SIMULATOR & PAYLOAD LAB
# ==========================================
with tab_lab:
    st.subheader("⚡ Quick Attack Launcher (1-Click Simulation)")
    st.markdown("Launch live defensive attack payloads directly against the FastAPI firewall to verify detection and blocking behavior.")
    
    btn_col1, btn_col2, btn_col3, btn_col4 = st.columns(4)
    
    with btn_col1:
        if st.button("🚀 Send Normal Request", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", headers={"x-api-key": "user1-key", "User-Agent": "Mozilla/5.0"})
            if res.status_code == 200:
                st.success(f"✅ Status 200 ALLOWED: Request processed safely!\nResponse: {res.json()}")
            else:
                st.error(f"Status {res.status_code}: {res.json()}")

        if st.button("💉 SQL Injection Payload", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", params={"id": "1' OR '1'='1' --"}, headers={"User-Agent": "Mozilla/5.0"})
            if res.status_code == 403:
                st.error(f"🚨 Status 403 BLOCKED: SQL Injection Intercepted!\nPayload: 1' OR '1'='1' --\nResponse: {res.json()}")
            else:
                st.warning(f"Status {res.status_code}: {res.text}")

    with btn_col2:
        if st.button("⚠️ Inject XSS Payload", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", params={"search": "<script>alert('xss')</script>"}, headers={"User-Agent": "Mozilla/5.0"})
            if res.status_code == 403:
                st.error(f"🚨 Status 403 BLOCKED: XSS Attack Intercepted!\nPayload: <script>alert('xss')</script>\nResponse: {res.json()}")
            else:
                st.warning(f"Status {res.status_code}: {res.text}")

        if st.button("📁 Path Traversal Attack", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", params={"file": "../../../../etc/passwd"}, headers={"User-Agent": "Mozilla/5.0"})
            if res.status_code == 403:
                st.error(f"🚨 Status 403 BLOCKED: Path Traversal Intercepted!\nPayload: ../../../../etc/passwd\nResponse: {res.json()}")
            else:
                st.warning(f"Status {res.status_code}: {res.text}")

    with btn_col3:
        if st.button("💻 Command Injection Payload", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", params={"cmd": "cat /etc/passwd; id"}, headers={"User-Agent": "Mozilla/5.0"})
            if res.status_code == 403:
                st.error(f"🚨 Status 403 BLOCKED: Command Injection Intercepted!\nPayload: cat /etc/passwd; id\nResponse: {res.json()}")
            else:
                st.warning(f"Status {res.status_code}: {res.text}")

        if st.button("🤖 Simulate Bot Crawler", use_container_width=True):
            res = requests.get(f"{API_BASE}/data", headers={"User-Agent": "sqlmap/1.5.2#stable"})
            if res.status_code == 403:
                st.error(f"🚨 Status 403 BLOCKED: Bot Crawler UA Intercepted!\nUser-Agent: sqlmap/1.5.2#stable\nResponse: {res.json()}")
            else:
                st.warning(f"Status {res.status_code}: {res.text}")

    with btn_col4:
        if st.button("⚡ Rate Abuse Burst (20 reqs)", use_container_width=True):
            blocked = 0
            with st.spinner("Executing 20 rapid requests..."):
                for _ in range(20):
                    r = requests.get(f"{API_BASE}/data", headers={"User-Agent": "BurstTester/1.0"})
                    if r.status_code == 403:
                        blocked += 1
            st.error(f"⚡ Burst Completed: 20 rapid requests sent -> {blocked} requests BLOCKED for rate abuse!")

        if st.button("🔐 Brute Force Login Attack", use_container_width=True):
            with st.spinner("Simulating 5 failed login attempts..."):
                for i in range(5):
                    requests.post(f"{API_BASE}/login", data={"username": "admin", "password": f"wrong_{i}"})
            st.error("🔐 Brute Force Simulation Completed: 5 failed auth attempts logged!")

    st.markdown("---")
    st.subheader("🧪 Custom Interactive Payload Inspector")
    st.markdown("Construct any HTTP request payload to test firewall detection in real time.")
    
    with st.form("custom_payload_form"):
        col_p1, col_p2 = st.columns([1, 3])
        with col_p1:
            req_method = st.selectbox("HTTP Method", ["GET", "POST", "PUT", "DELETE"])
            req_endpoint = st.text_input("Endpoint Path", value="/data")
        with col_p2:
            custom_ua = st.text_input("User-Agent Header", value="Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
            custom_payload_str = st.text_area("Payload Query String / Body", value="id=1' OR '1'='1' --")
            
        submit_payload = st.form_submit_button("🔍 Inspect Payload & Test Firewall", use_container_width=True)

    if submit_payload:
        st.markdown("#### 📑 Firewall Inspection Results")
        try:
            if req_method == "GET":
                res = requests.get(f"{API_BASE}{req_endpoint}?{custom_payload_str}", headers={"User-Agent": custom_ua})
            else:
                res = requests.post(f"{API_BASE}{req_endpoint}", data=custom_payload_str, headers={"User-Agent": custom_ua})
                
            res_data = res.json()
            if res.status_code == 403:
                st.error(f"🚨 **FIREWALL DECISION: BLOCKED (HTTP 403)**")
            else:
                st.success(f"✅ **FIREWALL DECISION: ALLOWED (HTTP {res.status_code})**")

            res_cols1, res_cols2 = st.columns(2)
            with res_cols1:
                st.json(res_data)
            with res_cols2:
                if "risk_score" in res_data:
                    st.metric("Risk Score", f"{res_data.get('risk_score')}/100")
                    st.metric("Severity Level", res_data.get('severity', 'NORMAL'))
                    st.metric("Primary Attack Classification", res_data.get('attack_type', 'NORMAL'))
        except Exception as ex:
            st.error(f"Request execution failed: {ex}")

# ==========================================
# TAB 2: LIVE TELEMETRY & PLOTLY VISUALIZERS
# ==========================================
with tab_telemetry:
    col_v1, col_v2 = st.columns([1, 1])
    
    with col_v1:
        st.subheader("📊 System Risk Score Timeline")
        if recent_events:
            df_events = pd.DataFrame(recent_events)
            if "timestamp" in df_events.columns and "risk_score" in df_events.columns:
                df_events["time_str"] = df_events["timestamp"].apply(lambda x: str(x)[11:19] if len(str(x)) > 19 else str(x))
                df_sorted = df_events.iloc[::-1]
                
                fig_timeline = px.line(
                    df_sorted,
                    x="time_str",
                    y="risk_score",
                    color="attack_type",
                    markers=True,
                    title="Real-Time Event Risk Timeline",
                    labels={"time_str": "Timestamp (UTC)", "risk_score": "Risk Score (0-100)"},
                    template="plotly_dark"
                )
                fig_timeline.update_layout(paper_bgcolor="#111827", plot_bgcolor="#111827")
                st.plotly_chart(fig_timeline, use_container_width=True)
        else:
            st.info("Awaiting live telemetry...")

    with col_v2:
        st.subheader("🚨 Threat Distribution by Vector")
        attack_counts = stats.get("attack_types", {})
        if attack_counts:
            df_atk = pd.DataFrame(list(attack_counts.items()), columns=["Attack Vector", "Count"])
            fig_pie = px.pie(
                df_atk,
                names="Attack Vector",
                values="Count",
                hole=0.4,
                title="Attack Classification Share",
                template="plotly_dark",
                color_discrete_sequence=px.colors.qualitative.Pastel
            )
            fig_pie.update_layout(paper_bgcolor="#111827", plot_bgcolor="#111827")
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.info("No threats logged.")

    st.markdown("---")
    st.subheader("🌡️ Threat Level Gauge Meter")
    max_risk = max([e.get("risk_score", 0) for e in recent_events]) if recent_events else 0
    fig_gauge = go.Figure(go.Indicator(
        mode="gauge+number",
        value=max_risk,
        title={'text': "Peak Event Risk Severity"},
        gauge={
            'axis': {'range': [0, 100]},
            'bar': {'color': "#ef4444" if max_risk >= 60 else "#3b82f6"},
            'steps': [
                {'range': [0, 30], 'color': "rgba(34, 197, 94, 0.2)"},
                {'range': [30, 60], 'color': "rgba(234, 179, 8, 0.2)"},
                {'range': [60, 100], 'color': "rgba(239, 68, 68, 0.2)"}
            ],
            'threshold': {
                'line': {'color': "red", 'width': 4},
                'thickness': 0.75,
                'value': 60
            }
        }
    ))
    fig_gauge.update_layout(paper_bgcolor="#111827", font={"color": "white"})
    st.plotly_chart(fig_gauge, use_container_width=True)

# ==========================================
# TAB 3: SECURITY AUDIT LOG
# ==========================================
with tab_events:
    st.subheader("📋 Security Audit Trail & Event Table")
    if recent_events:
        df_log = pd.DataFrame(recent_events)
        cols = ["id", "timestamp", "request_id", "ip_address", "endpoint", "attack_type", "risk_score", "severity", "action"]
        cols = [c for c in cols if c in df_log.columns]
        
        # Interactive Filtering
        search_ip = st.text_input("Filter by Client IP or Request ID:", key="filter_audit_ip")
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
    st.markdown("Examine evidence, risk calculation weights, and policy decisions for any intercepted request.")
    
    if recent_events:
        event_dict = {f"ID: {e['id']} | Req: {e['request_id']} | Type: {e['attack_type']} | Risk: {e['risk_score']}": e for e in recent_events}
        selected_key = st.selectbox("Select Security Event:", list(event_dict.keys()), key="select_event_inspector")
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
            st.markdown("#### 🎯 Threat & Policy Assessment")
            st.markdown(f"**Primary Attack Type:** `{ev.get('attack_type')}`")
            st.markdown(f"**Risk Score:** `{ev.get('risk_score')}/100`")
            st.markdown(f"**Severity Level:** `{ev.get('severity')}`")
            st.markdown(f"**Confidence:** `{ev.get('confidence')}%`")
            st.markdown(f"**Policy Action:** **`{ev.get('action')}`**")
            st.markdown(f"**Detection Sources:** `{', '.join(ev.get('detection_sources', ev.get('detection_source', [])))}`")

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
    st.markdown("Export audit reports in TXT, CSV, or Executive PDF format.")
    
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