"""The canonical schema and the source trust configuration.

This module is the primary security control, not the threat scanner.

The agent only ever acts on fields declared in `CANONICAL_FIELDS`, reached
through a per-source explicit `field_map`. Anything else an external system
sends is captured verbatim as *inert foreign data* and never influences a
decision. That means a brand new field invented by a partner system tomorrow
cannot change behaviour, whether or not the scanner recognises it as hostile.

Trust is configuration plus the agent's own observations. It is never taken
from fetched content.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

ASSET_ID_RE = re.compile(r"^[A-Z]{2,5}-\d{3,6}$")

ASSET_TYPES = {"pump", "generator", "compressor", "sensor_array", "vehicle", "container"}
STATUSES = {"active", "idle", "maintenance", "in_transit", "decommissioned", "lost"}

# Lifecycle states an asset should not emit live telemetry from.
TERMINAL_STATUSES = {"decommissioned", "lost"}


@dataclass(frozen=True)
class FieldSpec:
    kind: str  # str | int | float | enum | timestamp
    choices: frozenset[str] = frozenset()
    lo: float | None = None
    hi: float | None = None
    max_len: int = 128
    pattern: re.Pattern[str] | None = None


CANONICAL_FIELDS: dict[str, FieldSpec] = {
    "asset_type": FieldSpec("enum", choices=frozenset(ASSET_TYPES)),
    "status": FieldSpec("enum", choices=frozenset(STATUSES)),
    "site": FieldSpec("str", max_len=64, pattern=re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,63}$")),
    "custodian": FieldSpec("str", max_len=64, pattern=re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .@_-]{0,63}$")),
    "firmware_version": FieldSpec("str", max_len=32, pattern=re.compile(r"^\d+\.\d+\.\d+([.-][A-Za-z0-9]+)?$")),
    "condition_score": FieldSpec("int", lo=0, hi=100),
    "latitude": FieldSpec("float", lo=-90.0, hi=90.0),
    "longitude": FieldSpec("float", lo=-180.0, hi=180.0),
    "last_seen": FieldSpec("timestamp"),
}

# Fields that describe the *record*, not the asset. Handled separately.
META_FIELDS = {"asset_id", "observed_at"}


def validate_field(name: str, value: Any) -> tuple[bool, Any, str]:
    """Type/range/enum check a candidate canonical value.

    Returns (ok, coerced_value, reason). Rejection is never fatal to the sync;
    the field is simply dropped and the drop is audited.
    """
    spec = CANONICAL_FIELDS.get(name)
    if spec is None:
        return False, None, "field is not part of the canonical schema"
    if isinstance(value, bool):  # bool is an int subclass; never wanted here
        return False, None, "boolean is not a valid value for this field"

    if spec.kind == "enum":
        if not isinstance(value, str):
            return False, None, f"expected string, got {type(value).__name__}"
        v = value.strip().lower()
        if v not in spec.choices:
            return False, None, f"value not in permitted set {sorted(spec.choices)}"
        return True, v, ""

    if spec.kind == "str":
        if not isinstance(value, str):
            return False, None, f"expected string, got {type(value).__name__}"
        v = value.strip()
        if not v or len(v) > spec.max_len:
            return False, None, f"length out of bounds (1..{spec.max_len})"
        if spec.pattern and not spec.pattern.match(v):
            return False, None, "value does not match the permitted character pattern"
        return True, v, ""

    if spec.kind in ("int", "float"):
        if not isinstance(value, (int, float)):
            return False, None, f"expected number, got {type(value).__name__}"
        v = int(value) if spec.kind == "int" else float(value)
        if spec.lo is not None and v < spec.lo:
            return False, None, f"below minimum {spec.lo}"
        if spec.hi is not None and v > spec.hi:
            return False, None, f"above maximum {spec.hi}"
        return True, v, ""

    if spec.kind == "timestamp":
        from .util import parse_ts

        dt = parse_ts(value)
        if dt is None:
            return False, None, "not a parseable ISO-8601 timestamp"
        return True, dt, ""

    return False, None, "unsupported field kind"


# --------------------------------------------------------------------------
# Source configuration
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceConfig:
    source_id: str
    tier: int  # 1 = system of record, 2 = corroborating, 3 = untrusted external
    adapter: str  # jsonfile | http
    locator: str  # filename or URL
    field_map: dict[str, str]  # dotted source path -> canonical field name
    authority: dict[str, int]  # canonical field -> authority weight (0..100)
    default_authority: int = 10
    requires_corroboration: bool = False
    freshness_sla_minutes: int = 240

    def weight(self, canonical_field: str) -> int:
        return self.authority.get(canonical_field, self.default_authority)


# The two independent systems of record plus one untrusted external partner.
# `field_map` is an allowlist: unmapped keys never reach decision logic.
DEFAULT_SOURCES: list[SourceConfig] = [
    SourceConfig(
        source_id="inventory_db",
        tier=1,
        adapter="jsonfile",
        locator="inventory_db.json",
        field_map={
            "asset_id": "asset_id",
            "type": "asset_type",
            "lifecycle_status": "status",
            "site_of_record": "site",
            "custodian": "custodian",
            "reported_at": "observed_at",
        },
        # Authoritative for ownership and lifecycle; weak on physical presence.
        authority={"asset_type": 100, "custodian": 100, "status": 90, "site": 40},
    ),
    SourceConfig(
        source_id="field_telemetry",
        tier=1,
        adapter="jsonfile",
        locator="field_telemetry.json",
        field_map={
            "assetId": "asset_id",
            "state": "status",
            "location.site": "site",
            "location.position.lat": "latitude",
            "location.position.lon": "longitude",
            "firmware": "firmware_version",
            "health.score": "condition_score",
            "observed": "last_seen",
            "observed_at": "observed_at",
        },
        # Authoritative for observed physical state; weak on lifecycle intent.
        authority={
            "site": 100,
            "latitude": 100,
            "longitude": 100,
            "last_seen": 100,
            "condition_score": 100,
            "firmware_version": 90,
            "status": 40,
        },
        freshness_sla_minutes=60,
    ),
    SourceConfig(
        source_id="partner_feed",
        tier=3,
        adapter="jsonfile",
        locator="partner_feed.json",
        field_map={
            "asset_ref": "asset_id",
            "status": "status",
            "yard": "site",
            "seen_at": "last_seen",
            "reported_at": "observed_at",
            "fw_rev": "firmware_version",
        },
        # An untrusted feed is never authoritative and may only corroborate.
        authority={},
        default_authority=5,
        requires_corroboration=True,
    ),
]
