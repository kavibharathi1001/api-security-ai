import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections import defaultdict
from typing import Dict, List, Optional, Tuple


class SlidingWindowStore(ABC):
    """Abstract sliding-window counter, distinct-cardinality, and TTL key-value backend."""

    @abstractmethod
    def record(self, key: str, window_seconds: int, now: Optional[float] = None) -> int:
        """Record an event timestamp for key and return the active count within window_seconds."""

    @abstractmethod
    def count(self, key: str, window_seconds: int, now: Optional[float] = None) -> int:
        """Return the active event count for key within window_seconds."""

    @abstractmethod
    def record_distinct(self, key: str, value: str, window_seconds: int, now: Optional[float] = None) -> int:
        """Record a distinct value for key within window_seconds and return distinct cardinality."""

    @abstractmethod
    def count_distinct(self, key: str, window_seconds: int, now: Optional[float] = None) -> int:
        """Return distinct cardinality for key within window_seconds."""

    @abstractmethod
    def set_value(self, key: str, value: str, ttl_seconds: int, now: Optional[float] = None) -> None:
        """Store a string value with TTL expiration."""

    @abstractmethod
    def get_value(self, key: str, now: Optional[float] = None) -> Optional[str]:
        """Retrieve a stored string value if not expired."""

    @abstractmethod
    def clear(self) -> None:
        """Clear all stored sliding-window and ledger entries."""


class InMemorySlidingWindowStore(SlidingWindowStore):
    """Thread-safe in-memory sliding-window store for local dev and isolated unit tests."""

    def __init__(self):
        self._lock = threading.Lock()
        self.buckets: Dict[str, List[float]] = defaultdict(list)
        self.distinct_buckets: Dict[str, Dict[str, float]] = defaultdict(dict)
        self.kv_store: Dict[str, Tuple[str, float]] = {}

    def record(self, key: str, window_seconds: int, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        cutoff = ts - window_seconds
        with self._lock:
            entries = [t for t in self.buckets[key] if t > cutoff]
            entries.append(ts)
            self.buckets[key] = entries
            return len(entries)

    def count(self, key: str, window_seconds: int, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        cutoff = ts - window_seconds
        with self._lock:
            entries = [t for t in self.buckets.get(key, []) if t > cutoff]
            if key in self.buckets:
                self.buckets[key] = entries
            return len(entries)

    def record_distinct(self, key: str, value: str, window_seconds: int, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        cutoff = ts - window_seconds
        with self._lock:
            bucket = {v: t for v, t in self.distinct_buckets[key].items() if t > cutoff}
            bucket[str(value)] = ts
            self.distinct_buckets[key] = bucket
            return len(bucket)

    def count_distinct(self, key: str, window_seconds: int, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        cutoff = ts - window_seconds
        with self._lock:
            bucket = {v: t for v, t in self.distinct_buckets.get(key, {}).items() if t > cutoff}
            if key in self.distinct_buckets:
                self.distinct_buckets[key] = bucket
            return len(bucket)

    def set_value(self, key: str, value: str, ttl_seconds: int, now: Optional[float] = None) -> None:
        ts = now if now is not None else time.time()
        expires_at = ts + max(1, int(ttl_seconds))
        with self._lock:
            self.kv_store[key] = (value, expires_at)

    def get_value(self, key: str, now: Optional[float] = None) -> Optional[str]:
        ts = now if now is not None else time.time()
        with self._lock:
            item = self.kv_store.get(key)
            if item is None:
                return None
            val, expires_at = item
            if ts > expires_at:
                del self.kv_store[key]
                return None
            return val

    def clear(self) -> None:
        with self._lock:
            self.buckets.clear()
            self.distinct_buckets.clear()
            self.kv_store.clear()


class RedisSlidingWindowStore(SlidingWindowStore):
    """Redis sorted-set sliding-window store for multi-worker horizontal scaling."""

    def __init__(self, redis_url: str, key_prefix: str = "apisec:sw:"):
        import redis  # lazy import so redis package is only needed when REDIS_URL is used

        self.client = redis.from_url(redis_url, decode_responses=True)
        self.client.ping()
        self.key_prefix = key_prefix

    def _rkey(self, key: str) -> str:
        return f"{self.key_prefix}{key}"

    def record(self, key: str, window_seconds: int, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        cutoff = ts - window_seconds
        rkey = self._rkey(key)
        member = f"{ts}:{uuid.uuid4().hex[:8]}"
        pipe = self.client.pipeline()
        pipe.zremrangebyscore(rkey, "-inf", cutoff)
        pipe.zadd(rkey, {member: ts})
        pipe.zcard(rkey)
        pipe.expire(rkey, max(1, int(window_seconds) + 5))
        results = pipe.execute()
        return int(results[2])

    def count(self, key: str, window_seconds: int, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        cutoff = ts - window_seconds
        rkey = self._rkey(key)
        pipe = self.client.pipeline()
        pipe.zremrangebyscore(rkey, "-inf", cutoff)
        pipe.zcard(rkey)
        results = pipe.execute()
        return int(results[1])

    def record_distinct(self, key: str, value: str, window_seconds: int, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        cutoff = ts - window_seconds
        rkey = self._rkey(f"distinct:{key}")
        pipe = self.client.pipeline()
        pipe.zremrangebyscore(rkey, "-inf", cutoff)
        pipe.zadd(rkey, {str(value): ts})
        pipe.zcard(rkey)
        pipe.expire(rkey, max(1, int(window_seconds) + 5))
        results = pipe.execute()
        return int(results[2])

    def count_distinct(self, key: str, window_seconds: int, now: Optional[float] = None) -> int:
        ts = now if now is not None else time.time()
        cutoff = ts - window_seconds
        rkey = self._rkey(f"distinct:{key}")
        pipe = self.client.pipeline()
        pipe.zremrangebyscore(rkey, "-inf", cutoff)
        pipe.zcard(rkey)
        results = pipe.execute()
        return int(results[1])

    def set_value(self, key: str, value: str, ttl_seconds: int, now: Optional[float] = None) -> None:
        self.client.setex(self._rkey(f"kv:{key}"), max(1, int(ttl_seconds)), value)

    def get_value(self, key: str, now: Optional[float] = None) -> Optional[str]:
        return self.client.get(self._rkey(f"kv:{key}"))

    def clear(self) -> None:
        cursor = 0
        pattern = f"{self.key_prefix}*"
        while True:
            cursor, keys = self.client.scan(cursor=cursor, match=pattern, count=200)
            if keys:
                self.client.delete(*keys)
            if cursor == 0:
                break


def build_sliding_window_store(redis_url: Optional[str] = None) -> SlidingWindowStore:
    """Create a Redis store when REDIS_URL is configured and reachable; otherwise fall back to memory."""
    if redis_url:
        try:
            return RedisSlidingWindowStore(redis_url)
        except Exception as exc:
            print(f"⚠️ Redis unavailable ({exc}); falling back to in-memory sliding window store.")
    return InMemorySlidingWindowStore()
