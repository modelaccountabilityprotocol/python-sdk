"""ULIDs for MAP 0.2 ``record_id`` (SPEC-0.2-draft §2): 48-bit millisecond time + 80 random bits,
Crockford base32, 26 characters. Monotonic within one process: a second id in the same millisecond
increments the random part, so ids sort in write order.

Uses ``time.time_ns`` and ``os.urandom`` only, never ``time.time`` or ``uuid``, so writing 0.2 records
does not disturb code (or tests) that patch those.
"""

from __future__ import annotations

import os
import threading
import time

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_lock = threading.Lock()
_last = (0, 0)


def _encode(n: int, length: int) -> str:
    out = []
    for _ in range(length):
        out.append(_ALPHABET[n & 31])
        n >>= 5
    return "".join(reversed(out))


def new_ulid(ms: int | None = None) -> str:
    """A new ULID. ``ms`` overrides the clock (tests)."""
    global _last
    with _lock:
        t = time.time_ns() // 1_000_000 if ms is None else ms
        last_t, last_r = _last
        if t <= last_t:
            t, r = last_t, last_r + 1
        else:
            r = int.from_bytes(os.urandom(10), "big") >> 1  # leave headroom for increments
        _last = (t, r)
    return _encode(t, 10) + _encode(r, 16)


__all__ = ["new_ulid"]
