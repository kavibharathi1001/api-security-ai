import time
from collections import defaultdict
from typing import Dict, Any, List

class BehaviorDetector:
    def __init__(self):
        # Sliding windows for client tracking
        self.ip_timestamps = defaultdict(list)
        self.ip_failed_logins = defaultdict(list)
        self.known_bot_user_agents = [
            "python-requests", "curl/", "wget/", "gobuster", "dirbuster", "nikto", "sqlmap", "nmap", "scrapy"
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
        if "login" in endpoint.lower() and failed_logins_count >= 5:
            behavior_type = "BRUTE_FORCE"
            confidence = min(0.95, 0.60 + (failed_logins_count * 0.05))
            evidence_list.append(f"High login failure rate ({failed_logins_count} failed attempts on authentication endpoint)")

        # 2. Rate Abuse / DDoS-Like Traffic
        elif req_per_10sec >= 15 or req_per_minute >= 40:
            behavior_type = "RATE_ABUSE"
            confidence = min(0.95, 0.60 + (req_per_minute * 0.01))
            evidence_list.append(f"Unusually high request frequency detected ({req_per_10sec} req/10s, {req_per_minute} req/min)")

        # 3. Bot Traffic Detection (Evidence based, not UA alone)
        bot_ua_match = any(bot_sig in user_agent for bot_sig in self.known_bot_user_agents)
        missing_headers = "accept" not in extracted_features["headers"] and "user-agent" not in extracted_features["headers"]
        
        if bot_ua_match or (req_per_10sec > 8 and bot_ua_match) or missing_headers:
            if not behavior_type: # only if higher priority threat wasn't flagged
                behavior_type = "BOT"
                confidence = 0.78 if bot_ua_match else 0.85
            evidence_list.append(f"Automated tool footprint or automated request rate profile detected (UA: '{extracted_features['user_agent'][:30]}')")

        return {
            "detected": behavior_type is not None,
            "attack_type": behavior_type,
            "confidence": confidence,
            "evidence": evidence_list,
            "req_per_minute": req_per_minute,
            "req_per_10sec": req_per_10sec,
            "failed_logins_count": failed_logins_count
        }
