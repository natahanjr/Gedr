"""
Rate limiter for FastAPI endpoints.

Uses a sliding-window counter per client key.  State is kept in memory
by default; for multi-worker deployments set ``CCI_RATE_LIMIT_STATE_DIR``
to a shared directory so timestamps are persisted to disk and visible
across workers/processes on the same host.

When CCI_TRUST_PROXY=true the first X-Forwarded-For hop is trusted
(use only behind a reverse proxy you control). When false (the
default) only the raw socket peer is used, preventing clients from
spoofing their identity by setting the XFF header themselves.
"""
import json
import os
import time
import threading
from collections import defaultdict
from pathlib import Path


_lock = threading.Lock()
_window: float = float(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
_store: dict[str, list[float]] = defaultdict(list)
_last_cleanup: float = time.monotonic()
_CLEANUP_INTERVAL: float = 300  # evict stale keys every 5 minutes

# Optional file-backed state dir for multi-worker deployments.
# When set, rate-limit timestamps are persisted to disk so they are
# shared across workers/processes on the same host.
_STATE_DIR = os.getenv("CCI_RATE_LIMIT_STATE_DIR")
_STATE_PATH: Path | None = Path(_STATE_DIR) if _STATE_DIR else None


def _state_file(key: str) -> Path | None:
    if _STATE_PATH is None:
        return None
    safe = "".join(c if c.isalnum() or c in "-_:" else "_" for c in key)
    return _STATE_PATH / f"rl_{safe}.json"


def _load_state(key: str) -> list[float]:
    sf = _state_file(key)
    if sf is None:
        return list(_store[key])
    try:
        return json.loads(sf.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return []


def _save_state(key: str, times: list[float]) -> None:
    sf = _state_file(key)
    if sf is None:
        _store[key] = times
        return
    try:
        sf.write_text(json.dumps(times), encoding="utf-8")
    except OSError:
        pass


def _key(request) -> str:
    """Best-effort client identifier.

    When the deployment is behind a trusted reverse proxy (env
    CCI_TRUST_PROXY=true), the first hop in X-Forwarded-For is used.
    Otherwise the raw socket peer is used, so a client cannot bypass
    per-IP limits by sending a forged XFF header.
    """
    trust_proxy = os.getenv("CCI_TRUST_PROXY", "false").lower() in (
        "1", "true", "yes", "on",
    )
    if trust_proxy:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _maybe_cleanup():
    """Evict keys where all timestamps have expired."""
    global _last_cleanup
    now = time.monotonic()
    if now - _last_cleanup < _CLEANUP_INTERVAL:
        return
    _last_cleanup = now
    with _lock:
        expired = [
            key for key, times in _store.items()
            if not any(now - t < _window for t in times)
        ]
        for key in expired:
            del _store[key]
            sf = _state_file(key)
            if sf is not None:
                try:
                    sf.unlink(missing_ok=True)
                except OSError:
                    pass


def check(limit: int, request) -> tuple[bool, dict]:
    """Return (allowed, info).

    ``limit`` is max requests per ``_window`` seconds.
    """
    _maybe_cleanup()
    now = time.monotonic()
    key = f"{limit}:{_key(request)}"
    with _lock:
        times = _load_state(key)
        times = [t for t in times if now - t < _window]
        if len(times) >= limit:
            oldest = times[0]
            retry_after = max(1, _window - (now - oldest))
            _save_state(key, times)
            return False, {"retry_after": round(retry_after, 1)}
        times.append(now)
        _save_state(key, times)
        return True, {"remaining": limit - len(times)}