"""RFC 8785 (JCS) canonicalizer for the pack's rfc8785-vectors.json only.

Not a profile verifier. Implements:
- UTF-16 code-unit object key order (RFC 8785 §3.2.3)
- ES6 NumberToString for numbers (RFC 8785 §3.2.2.3 / ECMA-262)
- JSON string escaping (RFC 8785 §3.2.2.2)
- No Unicode normalization, no insignificant whitespace
"""

from __future__ import annotations

import json
import math
from typing import Any


def utf16_code_units(s: str) -> list[int]:
    units: list[int] = []
    for ch in s:
        cp = ord(ch)
        if cp > 0xFFFF:
            cp -= 0x10000
            units.append(0xD800 + (cp >> 10))
            units.append(0xDC00 + (cp & 0x3FF))
        else:
            units.append(cp)
    return units


def escape_string(s: str) -> str:
    out: list[str] = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _parse_python_float_repr(r: str) -> tuple[str, int]:
    """Parse abs(repr(float)) into (digits, n) for ES6 NumberToString.

    value = int(digits) * 10^(n - k) where k = len(digits).
    """
    r = r.lower()
    if r.endswith(".0"):
        r = r[:-2]

    if "e" in r:
        mant, exp_s = r.split("e")
        exp = int(exp_s)
        if "." in mant:
            a, b = mant.split(".")
            digits = a + b
        else:
            digits = mant
        # Normalized scientific: d[.ddd] * 10^exp  =>  n = exp + 1
        n = exp + 1
        return digits, n

    if "." in r:
        whole, frac = r.split(".")
        if whole in ("", "0"):
            stripped = frac.lstrip("0")
            leading = len(frac) - len(stripped)
            digits = stripped.rstrip("0") or "0"
            n = -leading
            return digits, n
        digits = (whole + frac).rstrip("0")
        n = len(whole)
        return digits, n

    digits = r
    n = len(digits)
    return digits, n


def es6_number_to_string(num: float) -> str:
    if math.isnan(num) or math.isinf(num):
        raise ValueError("NaN and Infinity are not allowed in JSON")
    if num == 0.0:
        return "0"

    sign = "-" if num < 0 else ""
    abs_n = -num if num < 0 else num
    r = repr(abs_n)
    digits, n = _parse_python_float_repr(r)
    k = len(digits)

    if 1 <= n <= 21 and k <= n:
        # k digits followed by n-k zeros; no decimal point
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        # first n digits, decimal point, remaining k-n digits
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        # "0." + (-n) zeros + k digits
        body = "0." + ("0" * (-n)) + digits
    else:
        # exponent form; exponent = n-1
        exp = n - 1
        exp_s = "+" + str(exp) if exp > 0 else str(exp)
        if k == 1:
            body = digits + "e" + exp_s
        else:
            body = digits[0] + "." + digits[1:] + "e" + exp_s

    return sign + body


def canonicalize(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return es6_number_to_string(float(value))
    if isinstance(value, str):
        return escape_string(value)
    if isinstance(value, list):
        return "[" + ",".join(canonicalize(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=utf16_code_units)
        parts = [escape_string(k) + ":" + canonicalize(value[k]) for k in keys]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"unsupported type: {type(value)!r}")


def canonicalize_bytes(value: Any) -> bytes:
    return canonicalize(value).encode("utf-8")


def canonicalize_json_text(text: str) -> bytes:
    return canonicalize_bytes(json.loads(text))


if __name__ == "__main__":
    import pathlib
    import sys

    vec_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(
        "pack/privileged-mcp-action-v0/canonicalization/rfc8785-vectors.json"
    )
    data = json.loads(vec_path.read_text(encoding="utf-8"))
    passed = 0
    failed = 0
    results = []
    for name, entry in data.items():
        if name.startswith("_"):
            continue
        if not isinstance(entry, dict) or "input" not in entry:
            continue
        got = canonicalize_json_text(entry["input"])
        expected = entry["expected"].encode("utf-8")
        ok = got == expected
        if ok:
            passed += 1
            status = "PASS"
        else:
            failed += 1
            status = "FAIL"
        results.append((name, status, got, expected, entry.get("pins", "")))
        print(f"{status}  {name}")
        if not ok:
            print(f"       got:      {got!r}")
            print(f"       expected: {expected!r}")
            print(f"       pins:     {entry.get('pins', '')}")
    print(f"\n{passed} passed, {failed} failed, {passed + failed} total")
    sys.exit(0 if failed == 0 else 1)
