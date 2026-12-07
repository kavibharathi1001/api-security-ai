import os
import pandas as pd
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.repositories.security_event_repository import SecurityEventRepository

class ReportService:
    def __init__(self, db: Session):
        self.repo = SecurityEventRepository(db)

    def generate_txt_report(self) -> str:
        stats = self.repo.get_statistics()
        recent_events = self.repo.get_recent_events(limit=10)
        
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        
        report = f"""
===================================================================
                  AI API SECURITY PLATFORM REPORT
===================================================================
Generated At : {now_str}

1. EXECUTIVE SUMMARY
-------------------------------------------------------------------
Total Requests Processed : {stats['total_requests']}
Threats Detected         : {stats['threats_detected']}
Blocked Requests         : {stats['blocked_requests']}
Monitored Requests       : {stats['monitored_requests']}
Unique Clients (IPs)     : {stats['unique_clients']}

2. ATTACK TYPE DISTRIBUTION
-------------------------------------------------------------------
Bot Traffic              : {stats['attack_types'].get('BOT', 0)}
Brute Force              : {stats['attack_types'].get('BRUTE_FORCE', 0)}
Rate Abuse / DDoS        : {stats['attack_types'].get('RATE_ABUSE', 0)}
SQL Injection            : {stats['attack_types'].get('SQL_INJECTION', 0)}
XSS                      : {stats['attack_types'].get('XSS', 0)}
Path Traversal           : {stats['attack_types'].get('PATH_TRAVERSAL', 0)}
Command Injection        : {stats['attack_types'].get('COMMAND_INJECTION', 0)}
Unknown Anomaly          : {stats['attack_types'].get('UNKNOWN_ANOMALY', 0)}

3. RECENT SECURITY EVENTS
-------------------------------------------------------------------
"""
        for evt in recent_events:
            ts = evt.timestamp.strftime("%H:%M:%S") if evt.timestamp else "N/A"
            report += f"[{ts}] REQ: {evt.request_id} | IP: {evt.ip_address} | Endpoint: {evt.endpoint} | Type: {evt.attack_type} | Risk: {evt.risk_score} | Action: {evt.action}\n"
        
        report += "\n===================================================================\n"
        return report

    def generate_csv_report(self) -> str:
        recent_events = self.repo.get_recent_events(limit=500)
        data = [e.to_dict() for e in recent_events]
        if not data:
            return "id,timestamp,request_id,ip_address,endpoint,attack_type,risk_score,severity,action\n"
        df = pd.DataFrame(data)
        return df.to_csv(index=False)
