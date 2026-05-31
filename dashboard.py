import streamlit as st
import requests
import time
import pandas as pd

import io

st.set_page_config(page_title="API Security", layout="wide")
st.title("🔐 AI API Security Dashboard")

placeholder = st.empty()
chart_data = []

API_URL = "http://127.0.0.1:8000/stats"
HEADERS = {"x-api-key": "user1-key"}

while True:
    try:
        res = requests.get(API_URL, headers=HEADERS, timeout=2)
        stats = res.json()

        # ❌ API error handling
        if res.status_code != 200:
            st.error(stats.get("error", "Unknown API error"))
            time.sleep(2)
            continue

    except Exception as e:
        st.error("🚫 API not running: " + str(e))
        time.sleep(2)
        continue

    # ✅ Safe defaults
    total_requests = stats.get("total_requests", 0)
    attacks = stats.get("attacks", 0)
    blocked = stats.get("blocked", 0)
    unique_ips = stats.get("unique_ips", 0)

    attack_types = stats.get("attack_types", {
        "bot": 0,
        "brute_force": 0,
        "ddos": 0,
        "unknown": 0
    })

    # 📈 Line chart data
    chart_data.append(max(0, stats["total_requests"]))  # ✅ FIX
    if len(chart_data) > 20:
        chart_data.pop(0)

#new1 attack types
    attack_types = stats.get("attack_types", {
    "bot": 0,
    "brute_force": 0,
    "ddos": 0,
    "unknown": 0
    }) 

    # 📊 DataFrame for bar chart
    attack_df = pd.DataFrame(
        list(attack_types.items()),
        columns=["Attack Type", "Count"]
    )

    with placeholder.container():

        # 🔢 Top metrics
        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Total Requests", total_requests)
        col2.metric("Attacks", attacks)
        col3.metric("Blocked", blocked)
        col4.metric("Unique Clients", unique_ips)

        # 📈 Line chart
        st.line_chart(chart_data)

        # 🚨 Attack Types
        st.subheader("🚨 Attack Types")

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Bot 🤖", attack_types.get("bot", 0))
        col2.metric("Brute Force 🔑", attack_types.get("brute_force", 0))
        col3.metric("DDoS 🔴", attack_types.get("ddos", 0))
        col4.metric("Unknown ❓", attack_types.get("unknown", 0))

        # 📊 Bar chart
        st.bar_chart(attack_df.set_index("Attack Type"))

        



        # ----------------------------------
        # 📄 REPORT GENERATION (FINAL FIX)
        # ----------------------------------

        st.markdown("---")
        st.subheader("📄 Generate Security Report")

        report = f"""
        AI API SECURITY REPORT
        =====================

        Total Requests     : {total_requests}
        Total Attacks      : {attacks}
        Blocked Requests   : {blocked}
        Unique Clients     : {unique_ips}

        ---------------------------
        ATTACK BREAKDOWN
        ---------------------------
        Bot Attacks        : {attack_types.get('bot', 0)}
        Brute Force        : {attack_types.get('brute_force', 0)}
        DDoS               : {attack_types.get('ddos', 0)}
        Unknown            : {attack_types.get('unknown', 0)}

        ---------------------------
        STATUS
        ---------------------------
        {"CRITICAL 🚨" if attacks > 40 else "SAFE ✅"}
        """

        # ✅ FIX: use session_state to prevent duplicate creation
        if "report_buttons_created" not in st.session_state:

            st.download_button(
                label="📥 Download TXT Report",
                data=report,
                file_name="security_report.txt",
                mime="text/plain"
            )

            df = pd.DataFrame({
                "Metric": ["Total Requests", "Attacks", "Blocked", "Clients"],
                "Value": [total_requests, attacks, blocked, unique_ips]
            })

            st.download_button(
                label="📊 Download CSV Report",
                data=df.to_csv(index=False),
                file_name="security_report.csv",
                mime="text/csv"
            )

            # ✅ mark as created
            st.session_state.report_buttons_created = True


        time.sleep(1)






    