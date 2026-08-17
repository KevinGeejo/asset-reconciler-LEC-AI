"""Small shared helpers: canonical serialisation, hashing, time, display safety.

Nothing in this module ever interprets fetched content. `display_safe` in
particular exists because a hostile record can carry ANSI escapes or bidi
overrides that would otherwise let *data* redraw the operator's terminal.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from datetime import datetime, timedelta, timezone
from typing import Any

# Marker injected by the JSON loader when a payload repeats a key. Kept on the
# record so the scanner can treat it as evidence rather than a parsing detail.
DUP_KEY_MARKER = "__duplicate_keys__"

# --- time ------------------------------------------------------------------


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp defensively. Returns None on anything odd."""
    if not isinstance(value, str) or len(value) > 40:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def age(dt: datetime, reference: datetime | None = None) -> timedelta:
    return (reference or now()) - dt


# --- hashing / canonical json ---------------------------------------------


def canonical_json(obj: Any) -> str:
    """Deterministic JSON used for hashing. Sorted keys, no incidental spacing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def digest(obj: Any) -> str:
    return sha256(canonical_json(obj))


# --- display safety --------------------------------------------------------

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_ZERO_WIDTH = "".join(
    chr(c) for c in (0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF)
)
_BIDI = "".join(chr(c) for c in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069))


def strip_invisibles(text: str) -> str:
    out = []
    for ch in text:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:  # unicode tag block (instruction smuggling)
            continue
        if ch in _ZERO_WIDTH or ch in _BIDI:
            continue
        if unicodedata.category(ch) == "Cf":
            continue
        out.append(ch)
    return "".join(out)


def display_safe(value: Any, limit: int = 160) -> str:
    """Render untrusted content inert for a terminal/log line.

    Strips ANSI control sequences, invisible/bidi characters and newlines so a
    quarantined payload cannot forge log lines or repaint the screen.
    """
    text = value if isinstance(value, str) else canonical_json(value)
    text = _ANSI_RE.sub("", text)
    text = strip_invisibles(text)
    text = "".join(ch if ch.isprintable() or ch == " " else f"\\x{ord(ch):02x}" for ch in text)
    text = text.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


# --- geo -------------------------------------------------------------------


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


# --- misc ------------------------------------------------------------------

_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)")


def semver_tuple(value: str) -> tuple[int, int, int] | None:
    m = _SEMVER_RE.match(value or "")
    if not m:
        return None
    return tuple(int(g) for g in m.groups())  # type: ignore[return-value]


def dotted_get(obj: Any, path: str) -> tuple[bool, Any]:
    """Read `a.b.c` out of nested dicts without evaluating anything.

    Returns (found, value). Only dict traversal is supported on purpose: no
    index expressions, no callables, no attribute access.
    """
    cur = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return False, None
        cur = cur[part]
    return True, cur
