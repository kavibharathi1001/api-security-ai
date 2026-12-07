import time
from collections import defaultdict
from typing import Dict, Any, List
from app.config import settings

class BehaviorDetector:
    def __init__(self):
        # Sliding windows for client tracking
        self.ip_timestamps = defaultdict(list)
        self.ip_failed_logins = defaultdict(list)
        # Dedicated malicious security scanner signatures (excluding standard curl / requests)
        self.known_scanner_user_agents = [
            "sqlmap", "nikto", "gobuster", "dirbuster", "nmap", "scrapy", "masscan", "zgrab", "wpscan", "acunetix"
        ]

    def record_request(self, ip: str, is_failed_login: bool = False):
        now = time.time()
        self.ip_timestamps[ip].append(now)
        # Keep last 60 seconds
        self.ip_timestamps[ip] = [t for t in self.ip_timestamps[ip] if now - t < 60]
        
        if is_failed_login:
            self.ip_failed_logins[ip].append(now)
            self.ip_failed_logins[ip] = [t for t in self.ip_failed_logins[ip] if now - t < 300]

    def detect(self, extracted_features: Dict[str, Any]) -> Dict[str, Any]:
        ip = extracted_features["ip"]
        endpoint = extracted_features["endpoint"]
        user_agent = extracted_features["user_agent"].lower()
        
        now = time.time()
        timestamps = self.ip_timestamps.get(ip, [])
        failed_logins = self.ip_failed_logins.get(ip, [])
        
        req_per_minute = len([t for t in timestamps if now - t < 60])
        req_per_10sec = len([t for t in timestamps if now - t < 10])
        failed_logins_count = len(failed_logins)

        evidence_list = []
        behavior_type = None
        confidence = 0.0

        # 1. Brute Force Detection
        if failed_logins_count >= settings.BRUTE_FORCE_THRESHOLD:
            behavior_type = "BRUTE_FORCE"
            confidence = min(0.95, 0.65 + (failed_logins_count * 0.05))
            evidence_list.append(f"High login failure rate ({failed_logins_count} failed attempts on authentication endpoint)")

        # 2. Rate Abuse / DDoS-Like Traffic
        elif req_per_10sec >= settings.BURST_RATE_THRESHOLD or req_per_minute >= settings.REQUEST_RATE_THRESHOLD:
            behavior_type = "RATE_ABUSE"
            confidence = min(0.95, 0.60 + (req_per_minute * 0.01))
            evidence_list.append(f"Unusually high request frequency detected ({req_per_10sec} req/10s, {req_per_minute} req/min)")

        # 3. Security Scanner & Bot Traffic Detection (Strict security tool signatures or extreme burst)
        else:
            scanner_match = any(sig in user_agent for sig in self.known_scanner_user_agents)
            if scanner_match:
                behavior_type = "BOT"
                confidence = 0.90
                evidence_list.append(f"Malicious security scanner footprint detected in User-Agent ('{extracted_features['user_agent'][:40]}')")

        return {
            "detected": behavior_type is not None,
            "attack_type": behavior_type,
            "confidence": confidence,
            "evidence": evidence_list,
            "req_per_minute": req_per_minute,
            "req_per_10sec": req_per_10sec,
            "failed_logins_count": failed_logins_count
        }

