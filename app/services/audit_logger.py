import queue
import threading
import time
from typing import Any, Dict, Optional

from app.config import settings
from app.database import SessionLocal
from app.repositories.security_event_repository import SecurityEventRepository


class AsyncAuditLogger:
    """Bounded background queue with overflow telemetry for non-blocking SecurityEvent persistence."""

    def __init__(self, maxsize: int = 2048):
        self._lock = threading.Lock()
        self._queue: queue.Queue = queue.Queue(maxsize=maxsize)
        self.enqueued_count: int = 0
        self.written_count: int = 0
        self.dropped_count: int = 0
        self._worker = threading.Thread(target=self._run, name="audit-logger-worker", daemon=True)
        self._worker.start()

    def _run(self) -> None:
        while True:
            event_record = self._queue.get()
            try:
                self._persist_sync(event_record)
            except Exception as exc:
                print(f"⚠️ Background audit log write failed: {exc}")
            finally:
                self._queue.task_done()

    def _persist_sync(self, event_record: Dict[str, Any]) -> Optional[int]:
        db = SessionLocal()
        try:
            repo = SecurityEventRepository(db)
            saved = repo.create_event(event_record)
            with self._lock:
                self.written_count += 1
            return saved.id
        finally:
            db.close()

    def record_sync_write(self) -> None:
        with self._lock:
            self.written_count += 1

    def enqueue(self, event_record: Dict[str, Any]) -> bool:
        """Enqueue event for async persistence without blocking the event loop."""
        try:
            self._queue.put_nowait(dict(event_record))
            with self._lock:
                self.enqueued_count += 1
            return True
        except queue.Full:
            with self._lock:
                self.dropped_count += 1
            print("⚠️ Audit queue full; dropping telemetry event to protect API latency.")
            return False

    def get_telemetry(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "depth": self._queue.qsize(),
                "maxsize": self._queue.maxsize,
                "enqueued": self.enqueued_count,
                "written": self.written_count,
                "dropped": self.dropped_count,
                "mode": "sync" if settings.SYNC_AUDIT_LOGGING else "async",
            }

    def flush(self, timeout: float = 2.0) -> None:
        """Wait briefly for pending audit records to finish writing."""
        start = time.time()
        while not self._queue.empty() and (time.time() - start) < timeout:
            time.sleep(0.02)


audit_logger = AsyncAuditLogger()
