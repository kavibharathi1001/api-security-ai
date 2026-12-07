import queue
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx
from app.config import settings


class AlertService:
    """Non-blocking SIEM / webhook dispatcher for HIGH and CRITICAL security incidents."""

    def __init__(self, maxsize: int = 512):
        self._queue: queue.Queue = queue.Queue(maxsize=maxsize)
        self._worker = threading.Thread(target=self._run, name="siem-alert-worker", daemon=True)
        self._worker.start()

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            try:
                webhook_url, payload = item
                httpx.post(webhook_url, json=payload, timeout=3.0)
            except Exception as exc:
                print(f"⚠️ SIEM webhook dispatch failed: {exc}")
            finally:
                self._queue.task_done()

    def dispatch_if_needed(self, event_record: Dict[str, Any], webhook_url: Optional[str] = None) -> bool:
        target_url = webhook_url if webhook_url is not None else settings.ALERT_WEBHOOK_URL
        if not target_url:
            return False

        severity = str(event_record.get("severity", "LOW")).upper()
        if severity not in ("HIGH", "CRITICAL"):
            return False

        payload = {
            "platform": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "request_id": event_record.get("request_id"),
            "ip_address": event_record.get("ip_address"),
            "endpoint": event_record.get("endpoint"),
            "method": event_record.get("method"),
            "attack_type": event_record.get("attack_type"),
            "risk_score": event_record.get("risk_score"),
            "severity": severity,
            "action": event_record.get("action"),
            "detection_sources": event_record.get("detection_source", []),
            "reasons": event_record.get("evidence", []),
        }

        try:
            self._queue.put_nowait((target_url, payload))
            return True
        except queue.Full:
            return False


alert_service = AlertService()
