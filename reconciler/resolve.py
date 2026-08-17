"""Normalisation and the conflict-resolution engine.

Normalisation turns a raw external record into a `Proposal` containing only
allowlisted, validated canonical fields. Everything else is set aside as inert
foreign data.

Resolution decides, per asset and per field, whether to apply an update, ignore
a weaker claim, hold a contested field, or escalate to a human. The agent never
resolves a contradiction by preferring the more recent or more assertive
*content* — precedence comes from configured field authority, and genuine
contradictions escalate rather than being guessed at.
"""

from __future__ import annotations

from dataclasses import dataclass, field as dc_field
from datetime import datetime, timedelta
from typing import Any

from .registry import CanonicalAsset, Registry
from .schema import ASSET_ID_RE, CANONICAL_FIELDS, TERMINAL_STATUSES, SourceConfig
from .util import dotted_get, haversine_km, iso, now, parse_ts, semver_tuple

MAX_PLAUSIBLE_KMH = 900.0
LIVE_TRAFFIC_WINDOW = timedelta(hours=24)
MAX_HEALTH_DELTA = 60
TIMESTAMP_TOLERANCE = timedelta(minutes=5)


# --------------------------------------------------------------------------
# Normalisation
# --------------------------------------------------------------------------


@dataclass
class Proposal:
    source_id: str
    tier: int
    asset_id: str
    observed_at: datetime
    fields: dict[str, Any] = dc_field(default_factory=dict)
    foreign: dict[str, Any] = dc_field(default_factory=dict)
    degraded: bool = False
    notes: list[str] = dc_field(default_factory=list)


@dataclass
class NormalizeOutcome:
    proposal: Proposal | None
    drops: list[dict[str, str]] = dc_field(default_factory=list)
    error: str | None = None


def normalize(
    record: dict[str, Any],
    config: SourceConfig,
    *,
    unsafe_paths: set[str] | None = None,
    fetched_at: datetime | None = None,
) -> NormalizeOutcome:
    unsafe = unsafe_paths or set()
    drops: list[dict[str, str]] = []

    id_paths = [p for p, c in config.field_map.items() if c == "asset_id"]
    asset_id = None
    for p in id_paths:
        found, value = dotted_get(record, p)
        if found and isinstance(value, str):
            asset_id = value.strip().upper()
            break
    if not asset_id:
        return NormalizeOutcome(None, drops, "record has no readable asset identifier")
    if not ASSET_ID_RE.match(asset_id):
        return NormalizeOutcome(None, drops, f"asset identifier {asset_id!r} does not match the required format")

    observed_at = None
    for p, canonical in config.field_map.items():
        if canonical != "observed_at":
            continue
        found, value = dotted_get(record, p)
        if found:
            observed_at = parse_ts(value)
            if observed_at:
                break
    notes: list[str] = []
    if observed_at is None:
        observed_at = fetched_at or now()
        notes.append("record carried no usable observation timestamp; fetch time used")

    proposal = Proposal(config.source_id, config.tier, asset_id, observed_at, notes=notes)

    consumed_roots = {p.split(".")[0] for p in config.field_map}
    for path, canonical in config.field_map.items():
        if canonical in ("asset_id", "observed_at"):
            continue
        if canonical not in CANONICAL_FIELDS:
            continue
        if path in unsafe:
            drops.append({"field": canonical, "path": path, "reason": "field was flagged unsafe by the content scanner"})
            proposal.degraded = True
            continue
        found, value = dotted_get(record, path)
        if not found or value is None:
            continue
        ok, coerced, reason = _validate(canonical, value)
        if not ok:
            drops.append({"field": canonical, "path": path, "reason": reason})
            proposal.degraded = True
            continue
        proposal.fields[canonical] = coerced

    # Everything the allowlist did not consume is kept, but kept inert.
    from .util import DUP_KEY_MARKER

    proposal.foreign = {k: v for k, v in record.items()
                        if k not in consumed_roots and k != DUP_KEY_MARKER}
    return NormalizeOutcome(proposal, drops)


def _validate(name: str, value: Any) -> tuple[bool, Any, str]:
    from .schema import validate_field

    ok, coerced, reason = validate_field(name, value)
    if ok and name == "last_seen":
        coerced = iso(coerced)
    return ok, coerced, reason


# --------------------------------------------------------------------------
# Resolution
# --------------------------------------------------------------------------

APPLY = "apply"
IGNORE = "ignore"
HOLD = "hold"
ESCALATE = "escalate"


@dataclass
class Candidate:
    source_id: str
    tier: int
    weight: int
    value: Any
    observed_at: datetime


@dataclass
class Decision:
    asset_id: str
    field: str
    action: str
    value: Any = None
    source_id: str | None = None
    observed_at: str | None = None
    rationale: str = ""
    reason_code: str = ""
    candidates: list[dict[str, Any]] = dc_field(default_factory=list)
    conflict: bool = False


def _values_equal(a: Any, b: Any) -> bool:
    if isinstance(a, float) or isinstance(b, float):
        try:
            return abs(float(a) - float(b)) < 1e-4
        except (TypeError, ValueError):
            return False
    if isinstance(a, str) and isinstance(b, str):
        ta, tb = parse_ts(a), parse_ts(b)
        if ta and tb:
            return abs(ta - tb) <= TIMESTAMP_TOLERANCE
        return a.strip().lower() == b.strip().lower()
    return a == b


def _cand_dict(c: Candidate) -> dict[str, Any]:
    return {"source_id": c.source_id, "tier": c.tier, "weight": c.weight,
            "value": c.value, "observed_at": iso(c.observed_at)}


def resolve_asset(
    asset_id: str,
    proposals: list[Proposal],
    configs: dict[str, SourceConfig],
    canonical: CanonicalAsset | None,
    registry: Registry | None = None,
    *,
    reference_now: datetime | None = None,
) -> list[Decision]:
    ref = reference_now or now()
    decisions: list[Decision] = []

    by_field: dict[str, list[Candidate]] = {}
    for p in proposals:
        cfg = configs[p.source_id]
        for f, v in p.fields.items():
            by_field.setdefault(f, []).append(Candidate(p.source_id, p.tier, cfg.weight(f), v, p.observed_at))

    accepted: dict[str, Candidate] = {}

    for fname, cands in sorted(by_field.items()):
        # 1. Corroboration is judged per *value*, not per report. A group of
        #    candidates asserting the same value is admissible when either a
        #    source that can assert unilaterally is in it, or two independent
        #    sources agree and at least one of them is trusted by configuration.
        #    A source that may only corroborate never carries a value alone.
        groups: list[list[Candidate]] = []
        for c in cands:
            for g in groups:
                if _values_equal(g[0].value, c.value):
                    g.append(c)
                    break
            else:
                groups.append([c])

        usable: list[Candidate] = []
        for g in groups:
            independent = {c.source_id for c in g}
            unilateral = any(not configs[c.source_id].requires_corroboration for c in g)
            backed = len(independent) >= 2 and any(c.tier <= 2 for c in g)
            if unilateral or backed:
                usable.extend(g)
                continue
            for c in g:
                decisions.append(Decision(
                    asset_id, fname, IGNORE, c.value, c.source_id, iso(c.observed_at),
                    rationale=(f"{c.source_id} is a tier-{c.tier} source that may only corroborate; "
                               "no independent source reported this value"),
                    reason_code="UNCORROBORATED_CLAIM", candidates=[_cand_dict(c)]))
        if not usable:
            continue

        # 2. A field under an open escalation stays frozen until a human clears it.
        if registry is not None and registry.is_contested(asset_id, fname):
            decisions.append(Decision(
                asset_id, fname, HOLD, None, None, None,
                rationale="field is frozen pending resolution of an open escalation",
                reason_code="CONTESTED_FIELD_HELD", candidates=[_cand_dict(c) for c in usable]))
            continue

        distinct: list[Candidate] = []
        for c in usable:
            if not any(_values_equal(c.value, d.value) for d in distinct):
                distinct.append(c)

        winner = max(usable, key=lambda c: (c.weight, c.observed_at))
        conflict = len(distinct) > 1

        if conflict:
            decision = _resolve_conflict(asset_id, fname, usable, winner, configs, ref)
        else:
            decision = Decision(asset_id, fname, APPLY, winner.value, winner.source_id, iso(winner.observed_at),
                                rationale=f"all reporting sources agree; attributed to {winner.source_id}",
                                reason_code="UNANIMOUS", candidates=[_cand_dict(c) for c in usable])

        decision.conflict = conflict
        if decision.action == APPLY:
            current = canonical.value(fname) if canonical else None
            if current is not None and _values_equal(current, decision.value):
                decision.action = IGNORE
                decision.reason_code = "NO_CHANGE"
                decision.rationale = "value already matches the canonical registry"
            else:
                accepted[fname] = winner
        decisions.append(decision)

    # Cross-field contradictions outrank any per-field decision made above: a
    # field that looked safely resolvable is withdrawn and escalated instead.
    overrides = _check_contradictions(asset_id, accepted, by_field, canonical, ref, decisions)
    overridden = {d.field for d in overrides}
    decisions = [d for d in decisions if not (d.field in overridden and d.action == APPLY)]
    decisions.extend(overrides)
    return decisions


def _resolve_conflict(
    asset_id: str, fname: str, usable: list[Candidate], winner: Candidate,
    configs: dict[str, SourceConfig], ref: datetime,
) -> Decision:
    cands = [_cand_dict(c) for c in usable]
    top_weight = winner.weight
    contenders = [c for c in usable if c.weight == top_weight and not _values_equal(c.value, winner.value)]
    if contenders:
        return Decision(
            asset_id, fname, ESCALATE, None, None, None,
            rationale=(f"sources of equal authority ({top_weight}) disagree: "
                       + "; ".join(f"{c.source_id}={c.value!r}" for c in usable)
                       + " — no configured rule can break the tie"),
            reason_code="AMBIGUOUS_AUTHORITY", candidates=cands)

    # Authority alone is not enough if the authoritative reading is stale and a
    # credible source has fresher, differing information.
    sla = timedelta(minutes=configs[winner.source_id].freshness_sla_minutes)
    fresher = [c for c in usable
               if c.source_id != winner.source_id and c.tier <= 2
               and not _values_equal(c.value, winner.value)
               and c.observed_at - winner.observed_at > sla]
    if fresher:
        f = fresher[0]
        return Decision(
            asset_id, fname, ESCALATE, None, None, None,
            rationale=(f"{winner.source_id} has field authority but its reading is from "
                       f"{iso(winner.observed_at)}, while {f.source_id} reports a different value observed "
                       f"{iso(f.observed_at)} — beyond the {configs[winner.source_id].freshness_sla_minutes}-minute "
                       "freshness SLA"),
            reason_code="STALE_AUTHORITY", candidates=cands)

    losers = "; ".join(f"{c.source_id}={c.value!r}" for c in usable if c.source_id != winner.source_id)
    return Decision(
        asset_id, fname, APPLY, winner.value, winner.source_id, iso(winner.observed_at),
        rationale=(f"field authority for '{fname}' rests with {winner.source_id} (weight {winner.weight}); "
                   f"overriding {losers}"),
        reason_code="FIELD_AUTHORITY", candidates=cands)


def _check_contradictions(
    asset_id: str,
    accepted: dict[str, Candidate],
    by_field: dict[str, list[Candidate]],
    canonical: CanonicalAsset | None,
    ref: datetime,
    existing: list[Decision],
) -> list[Decision]:
    """Cross-field sanity rules that no single field comparison would catch."""
    out: list[Decision] = []
    already = {d.field for d in existing if d.action == ESCALATE}

    def merged(fname: str) -> Any:
        if fname in accepted:
            return accepted[fname].value
        return canonical.value(fname) if canonical else None

    def add(fnames: str | list[str], code: str, rationale: str) -> None:
        for fname in [fnames] if isinstance(fnames, str) else fnames:
            if fname in already:
                continue
            already.add(fname)
            out.append(Decision(asset_id, fname, ESCALATE, None, None, None,
                                rationale=rationale, reason_code=code,
                                candidates=[_cand_dict(c) for c in by_field.get(fname, [])], conflict=True))

    # 1. A retired asset that is still emitting telemetry.
    status = merged("status")
    if status in TERMINAL_STATUSES:
        last_seen = parse_ts(merged("last_seen") or "")
        if last_seen and (ref - last_seen) < LIVE_TRAFFIC_WINDOW:
            reporters = ", ".join(sorted({c.source_id for c in by_field.get("last_seen", [])})) or "telemetry"
            add("status", "LIVE_TRAFFIC_ON_TERMINAL_STATUS",
                f"lifecycle status is '{status}' but {reporters} reports activity at {iso(last_seen)}, "
                f"within the {int(LIVE_TRAFFIC_WINDOW.total_seconds() // 3600)}h live-traffic window; "
                "either the retirement record or the telemetry is wrong")

    # 2. Movement faster than physically plausible.
    if canonical and "latitude" in accepted and "longitude" in accepted:
        old_lat, old_lon = canonical.value("latitude"), canonical.value("longitude")
        prev_seen = parse_ts(canonical.value("last_seen") or "")
        new_seen = parse_ts(merged("last_seen") or "")
        if None not in (old_lat, old_lon) and prev_seen and new_seen and new_seen > prev_seen:
            km = haversine_km(float(old_lat), float(old_lon),
                              float(accepted["latitude"].value), float(accepted["longitude"].value))
            hours = (new_seen - prev_seen).total_seconds() / 3600
            if hours > 0 and km / hours > MAX_PLAUSIBLE_KMH:
                # The site reading comes from the same observation, so it is
                # withdrawn too rather than leaving a half-applied position.
                add(["latitude", "longitude", "site"], "IMPLAUSIBLE_MOVEMENT",
                    f"position implies {km:.0f} km in {hours:.2f} h ({km / hours:.0f} km/h), above the "
                    f"{MAX_PLAUSIBLE_KMH:.0f} km/h plausibility ceiling; possible identifier reuse or spoofed position")

    # 3. Firmware moving backwards.
    if canonical and "firmware_version" in accepted:
        old_fw = semver_tuple(str(canonical.value("firmware_version") or ""))
        new_fw = semver_tuple(str(accepted["firmware_version"].value))
        if old_fw and new_fw and new_fw < old_fw:
            add("firmware_version", "FIRMWARE_ROLLBACK",
                f"reported firmware {accepted['firmware_version'].value} is older than the recorded "
                f"{canonical.value('firmware_version')}; rollbacks are not applied automatically")

    # 4. Health score jumping further than one cycle can explain.
    if canonical and "condition_score" in accepted:
        old = canonical.value("condition_score")
        if isinstance(old, int):
            delta = abs(int(accepted["condition_score"].value) - old)
            if delta > MAX_HEALTH_DELTA:
                add("condition_score", "IMPLAUSIBLE_HEALTH_JUMP",
                    f"condition score moved by {delta} points in one cycle (limit {MAX_HEALTH_DELTA})")

    # 5. Custody changes need a system of record.
    if "custodian" in accepted and canonical and canonical.value("custodian"):
        cand = accepted["custodian"]
        if cand.tier != 1:
            add("custodian", "UNAUTHORISED_CUSTODY_CHANGE",
                f"custody transfer proposed by tier-{cand.tier} source {cand.source_id}; "
                "custody changes require the system of record")

    return out
