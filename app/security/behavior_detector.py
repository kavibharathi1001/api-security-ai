from typing import Any, Dict, Optional
from app.config import settings
from app.security.sliding_window_store import (
    InMemorySlidingWindowStore,
    SlidingWindowStore,
    build_sliding_window_store,
)


class BehaviorDetector:
    def __init__(self, store: Optional[SlidingWindowStore] = None):
        self.store: SlidingWindowStore = store or build_sliding_window_store(settings.REDIS_URL)
        # Preserve backward-compatible dict attributes for tests that clear sliding windows directly
        if isinstance(self.store, InMemorySlidingWindowStore):
            self.ip_timestamps = self.store.buckets
            self.ip_failed_logins = self.store.distinct_buckets
        else:
            self.ip_timestamps = {}
            self.ip_failed_logins = {}

        # Dedicated malicious security scanner signatures (excluding standard curl / requests)
        self.known_scanner_user_agents = [
            "sqlmap", "nikto", "gobuster", "dirbuster", "nmap", "scrapy", "masscan", "zgrab", "wpscan", "acunetix"
        ]

    def _actor_keys(self, ip: str, principal_id: Optional[str] = None):
        keys = [f"ip:{ip}"]
        if principal_id:
            keys.append(f"principal:{principal_id}")
        return keys

    def record_request(self, ip: str, is_failed_login: bool = False, principal_id: Optional[str] = None) -> None:
        for actor in self._actor_keys(ip, principal_id):
            self.store.record(f"req:{actor}", window_seconds=60)
            if is_failed_login:
                self.store.record(f"fail:{actor}", window_seconds=300)

    def record_object_access(
        self,
        ip: str,
        route_template: str,
        object_id: str,
        principal_id: Optional[str] = None,
    ) -> int:
        max_distinct = 0
        for actor in self._actor_keys(ip, principal_id):
            cnt = self.store.record_distinct(f"obj:{actor}:{route_template}", object_id, window_seconds=60)
            if cnt > max_distinct:
                max_distinct = cnt
        return max_distinct

    def get_rate_metrics(self, ip: str, principal_id: Optional[str] = None) -> Dict[str, int]:
        req_per_minute = 0
        req_per_10sec = 0
        failed_logins_count = 0
        for actor in self._actor_keys(ip, principal_id):
            req_per_minute = max(req_per_minute, self.store.count(f"req:{actor}", window_seconds=60))
            req_per_10sec = max(req_per_10sec, self.store.count(f"req:{actor}", window_seconds=10))
            failed_logins_count = max(failed_logins_count, self.store.count(f"fail:{actor}", window_seconds=300))
        return {
            "req_per_minute": req_per_minute,
            "req_per_10sec": req_per_10sec,
            "failed_logins_count": failed_logins_count,
        }

    def clear_state(self) -> None:
        self.store.clear()

    def detect(self, extracted_features: Dict[str, Any]) -> Dict[str, Any]:
        ip = extracted_features["ip"]
        principal_id = extracted_features.get("principal_id")
        user_agent = extracted_features["user_agent"].lower()
        distinct_object_ids = int(extracted_features.get("distinct_object_ids", 0))

        metrics = self.get_rate_metrics(ip, principal_id)
        req_per_minute = metrics["req_per_minute"]
        req_per_10sec = metrics["req_per_10sec"]
        failed_logins_count = metrics["failed_logins_count"]

        evidence_list = []
        behavior_type = None
        confidence = 0.0

        # 1. Brute Force Detection
        if failed_logins_count >= settings.BRUTE_FORCE_THRESHOLD:
            behavior_type = "BRUTE_FORCE"
            confidence = min(0.95, 0.65 + (failed_logins_count * 0.05))
            evidence_list.append(
                f"High login failure rate ({failed_logins_count} failed attempts on authentication endpoint)"
            )

        # 2. Object-ID Enumeration / BOLA Heuristic (OWASP API1:2023)
        elif distinct_object_ids > settings.OBJECT_ENUM_THRESHOLD:
            behavior_type = "OBJECT_ENUMERATION"
            confidence = min(0.95, 0.86 + ((distinct_object_ids - settings.OBJECT_ENUM_THRESHOLD) * 0.02))
            evidence_list.append(
                f"OWASP API1:2023 Object-ID enumeration detected ({distinct_object_ids} distinct IDs accessed in 60s)"
            )

        # 3. Rate Abuse / DDoS-Like Traffic (allow object-enumeration window on distinct IDs to be classified accurately)
        elif (
            req_per_10sec >= (settings.OBJECT_ENUM_THRESHOLD + 2 if distinct_object_ids > 1 else settings.BURST_RATE_THRESHOLD)
            or req_per_minute >= settings.REQUEST_RATE_THRESHOLD
        ):
            behavior_type = "RATE_ABUSE"
            confidence = min(0.95, 0.60 + (req_per_minute * 0.01))
            evidence_list.append(
                f"Unusually high request frequency detected ({req_per_10sec} req/10s, {req_per_minute} req/min)"
            )

        # 4. Security Scanner & Bot Traffic Detection
        else:
            scanner_match = any(sig in user_agent for sig in self.known_scanner_user_agents)
            if scanner_match:
                behavior_type = "BOT"
                confidence = 0.90
                evidence_list.append(
                    f"Malicious security scanner footprint detected in User-Agent ('{extracted_features['user_agent'][:40]}')"
                )

        return {
            "detected": behavior_type is not None,
            "attack_type": behavior_type,
            "confidence": confidence,
            "evidence": evidence_list,
            "req_per_minute": req_per_minute,
            "req_per_10sec": req_per_10sec,
            "failed_logins_count": failed_logins_count,
            "distinct_object_ids": distinct_object_ids,
        }
