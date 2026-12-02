"""JCS (RFC 8785): the canonical JSON form that MAP signs and hashes (decided Dec 2, 2026).

Started from ``map_validate.digest.jcs`` in map-spec, with numbers serialized as ECMAScript does
(RFC 8785 §3.2.2.3): plain decimal from 1e-6 up to 1e21, exponent form outside that range. Python's
``repr`` switches to exponents at different points (1e-05, 1e+16), which would make a Python
signer and a browser verifier disagree on the same mandate.

Covers what mandates and records contain: objects, arrays, strings, booleans, null, integers and
finite floats. Keys are sorted by UTF-16 code units; strings are emitted as UTF-8, escaping only
what JSON requires.
"""

from __future__ import annotations

import math
from typing import Any

_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _str(s: str) -> str:
    out = []
    for ch in s:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _num(x: int | float) -> str:
    if isinstance(x, bool):
        raise TypeError("bool is not a number")
    if isinstance(x, int):
        if abs(x) >= 2**53:
            raise ValueError("JCS: integers beyond 2**53 lose precision in ECMAScript")
        return str(x)
    if not math.isfinite(x):
        raise ValueError("JCS forbids NaN and Infinity")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    # Shortest round-trip digits and decimal exponent, then the ECMAScript Number::toString layout.
    mant, _, exp = repr(abs(x)).partition("e")
    int_part, _, frac = mant.partition(".")
    digits = (int_part + frac).lstrip("0")
    lead_zeros = len(int_part + frac) - len((int_part + frac).lstrip("0"))
    n = len(int_part) + (int(exp) if exp else 0) - lead_zeros  # value = 0.digits * 10**n
    digits = digits.rstrip("0") or "0"
    k = len(digits)
    if k <= n <= 21:
        s = digits + "0" * (n - k)
    elif 0 < n <= 21:
        s = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        s = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        s = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e > 0 else "-") + str(abs(e))
    return sign + s


def jcs(value: Any) -> str:
    """The JCS text of ``value``."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _num(value)
    if isinstance(value, str):
        return _str(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise TypeError("JCS: object keys must be strings")
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_str(k) + ":" + jcs(value[k]) for k in keys) + "}"
    raise TypeError(f"JCS: unsupported type {type(value).__name__}")


def jcs_bytes(value: Any) -> bytes:
    """The UTF-8 bytes that are signed or hashed."""
    return jcs(value).encode("utf-8")


__all__ = ["jcs", "jcs_bytes"]
