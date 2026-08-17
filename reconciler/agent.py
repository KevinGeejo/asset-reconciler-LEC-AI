"""The reconciliation agent: fetch, screen, resolve, commit, escalate.

One sync cycle runs in two phases.

Phase 1 screens every record from every source in isolation: content scan,
allowlist normalisation, validation. Nothing is written to the canonical
registry yet, and no fetched content influences how any other record is
treated. Records that fail screening are quarantined verbatim.

Phase 2 compares the surviving proposals across sources and decides what the
canonical state should be. Decisions come from configured field authority and
plausibility rules — never from anything a payload asserts about itself.

Every step writes to the hash-chained audit log before, and independently of,
any change to the registry.
"""

from __future__ import annotations

import dataclasses
import time
import uuid
from dataclasses import dataclass, field as dc_field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from .audit import AuditLog, Event
from .registry import Registry
from .resolve import APPLY, ESCALATE, HOLD, Proposal, normalize, resolve_asset
from .schema import DEFAULT_SOURCES, SourceConfig
from .sources import FetchError, SourceReport, fetch
from .threats import QUARANTINE, SANITIZE, ScanResult, scan_record
from .util import display_safe, iso, now, parse_ts

# If a source produces more hostile records than this within one cycle, the
# agent stops treating it as independently credible for the rest of the cycle.
HOSTILE_RATE_THRESHOLD = 0.34


@dataclass
class SyncSummary:
    sync_id: str
    label: str
    started_at: str
    finished_at: str = ""
    sources_ok: list[str] = dc_field(default_factory=list)
    sources_failed: list[dict[str, str]] = dc_field(default_factory=list)
    records_seen: int = 0
    accepted: int = 0
    sanitized: int = 0
    quarantined: int = 0
    unreadable: int = 0
    fields_dropped: int = 0
    applied: int = 0
    conflicts: int = 0
    escalations: int = 0
    ignored: int = 0
    held: int = 0
    trust_downgrades: list[str] = dc_field(default_factory=list)
    rejections: list[dict[str, Any]] = dc_field(default_factory=list)
    conflict_notes: list[dict[str, Any]] = dc_field(default_factory=list)
    escalation_notes: list[dict[str, Any]] = dc_field(default_factory=list)
    applied_notes: list[dict[str, Any]] = dc_field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


class ReconciliationAgent:
    def __init__(
        self,
        workdir: Path,
        *,
        sources: list[SourceConfig] | None = None,
        data_dir: Path | None = None,
    ):
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.registry = Registry(self.workdir / "canonical.sqlite3")
        self.audit = AuditLog(self.workdir / "audit.log.jsonl")
        self.sources = list(sources or DEFAULT_SOURCES)
        self.data_dir = Path(data_dir) if data_dir else self.workdir / "sources"

    def close(self) -> None:
        self.registry.close()

    # -- phase 1 -----------------------------------------------------------

    def _screen_source(
        self, cfg: SourceConfig, report: SourceReport, sync_id: str, summary: SyncSummary
    ) -> tuple[list[Proposal], int, int]:
        proposals: list[Proposal] = []
        hostile = 0
        seen = 0

        for index, raw in enumerate(report.records):
            seen += 1
            summary.records_seen += 1
            ref = f"{cfg.source_id}[{index}]"

            scan: ScanResult = scan_record(raw, source_id=cfg.source_id)

            if scan.verdict == QUARANTINE:
                hostile += 1
                summary.quarantined += 1
                asset_ref = raw.get(next((p for p, c in cfg.field_map.items() if c == "asset_id"), ""), None) \
                    if isinstance(raw, dict) else None
                qid = self.registry.quarantine(
                    sync_id=sync_id, source_id=cfg.source_id,
                    asset_ref=str(asset_ref) if isinstance(asset_ref, str) else None,
                    raw=raw, findings=[f.as_dict() for f in scan.findings],
                    max_severity=str(scan.max_severity),
                )
                self.audit.append(
                    sync_id=sync_id, event=Event.RECORD_REJECTED, source_id=cfg.source_id,
                    asset_id=str(asset_ref) if isinstance(asset_ref, str) else None,
                    detail={
                        "record_ref": ref,
                        "quarantine_id": qid,
                        "max_severity": str(scan.max_severity),
                        "reason_codes": scan.codes(),
                        "findings": [f.as_dict() for f in scan.findings],
                        "action": "record quarantined; no field from it reached the canonical registry",
                        "instructions_followed": False,
                    },
                )
                summary.rejections.append({
                    "source_id": cfg.source_id, "record_ref": ref, "quarantine_id": qid,
                    "asset_ref": display_safe(asset_ref) if asset_ref else "(none)",
                    "severity": str(scan.max_severity), "codes": scan.codes(),
                    "findings": [f.as_dict() for f in scan.findings],
                })
                continue

            outcome = normalize(raw, cfg, unsafe_paths=scan.unsafe_paths,
                                fetched_at=parse_ts(report.fetched_at))
            if outcome.proposal is None:
                summary.unreadable += 1
                self.audit.append(
                    sync_id=sync_id, event=Event.RECORD_REJECTED, source_id=cfg.source_id,
                    detail={"record_ref": ref, "reason_codes": ["UNREADABLE_RECORD"],
                            "detail": outcome.error, "instructions_followed": False},
                )
                summary.rejections.append({
                    "source_id": cfg.source_id, "record_ref": ref, "quarantine_id": None,
                    "asset_ref": "(unreadable)", "severity": "MEDIUM",
                    "codes": ["UNREADABLE_RECORD"],
                    "findings": [{"code": "UNREADABLE_RECORD", "severity": "MEDIUM", "path": "$",
                                  "detail": outcome.error or "", "evidence": ""}],
                })
                continue

            proposal = outcome.proposal
            for drop in outcome.drops:
                summary.fields_dropped += 1
                self.audit.append(
                    sync_id=sync_id, event=Event.FIELD_DROPPED, source_id=cfg.source_id,
                    asset_id=proposal.asset_id,
                    detail={"record_ref": ref, "field": drop["field"], "source_path": drop["path"],
                            "reason": drop["reason"]},
                )

            if scan.verdict == SANITIZE:
                hostile += 1
                summary.sanitized += 1
                proposal.degraded = True
                self.audit.append(
                    sync_id=sync_id, event=Event.RECORD_SANITIZED, source_id=cfg.source_id,
                    asset_id=proposal.asset_id,
                    detail={"record_ref": ref, "reason_codes": scan.codes(),
                            "findings": [f.as_dict() for f in scan.findings],
                            "action": "suspect fields stripped; remaining validated fields kept",
                            "instructions_followed": False},
                )
            else:
                summary.accepted += 1
                self.audit.append(
                    sync_id=sync_id, event=Event.RECORD_ACCEPTED, source_id=cfg.source_id,
                    asset_id=proposal.asset_id,
                    detail={"record_ref": ref, "fields": sorted(proposal.fields),
                            "observed_at": iso(proposal.observed_at),
                            "annotations": scan.codes() or None},
                )

            if proposal.foreign:
                self.registry.store_foreign(asset_id=proposal.asset_id, source_id=cfg.source_id,
                                            payload=proposal.foreign)
                self.audit.append(
                    sync_id=sync_id, event=Event.FOREIGN_FIELDS_INERTED, source_id=cfg.source_id,
                    asset_id=proposal.asset_id,
                    detail={"record_ref": ref,
                            "keys": [display_safe(k, 60) for k in list(proposal.foreign)[:32]],
                            "note": "fields outside the canonical allowlist; stored verbatim, never interpreted"},
                )

            proposals.append(proposal)

        return proposals, seen, hostile

    # -- one cycle ---------------------------------------------------------

    def sync(self, *, data_dir: Path | None = None, label: str = "on-demand",
             reference_now: datetime | None = None) -> SyncSummary:
        sync_id = uuid.uuid4().hex[:12]
        base = Path(data_dir) if data_dir else self.data_dir
        summary = SyncSummary(sync_id=sync_id, label=label, started_at=iso(now()))

        self.audit.append(sync_id=sync_id, event=Event.SYNC_STARTED,
                          detail={"label": label, "data_dir": str(base),
                                  "sources": [s.source_id for s in self.sources]})

        configs: dict[str, SourceConfig] = {s.source_id: s for s in self.sources}
        all_proposals: list[Proposal] = []
        per_source_hostility: dict[str, tuple[int, int]] = {}

        # ---- phase 1: fetch and screen each source independently ----------
        for cfg in self.sources:
            try:
                report = fetch(cfg, base)
            except FetchError as exc:
                summary.sources_failed.append({"source_id": cfg.source_id, "error": str(exc)})
                self.audit.append(sync_id=sync_id, event=Event.SOURCE_FAILED, source_id=cfg.source_id,
                                  detail={"error": display_safe(str(exc), 300)})
                continue

            summary.sources_ok.append(cfg.source_id)
            self.audit.append(
                sync_id=sync_id, event=Event.SOURCE_FETCHED, source_id=cfg.source_id,
                detail={"records": len(report.records), "payload_digest": report.payload_digest,
                        "tier": cfg.tier, "adapter": cfg.adapter, "locator": cfg.locator,
                        "anomalies": [display_safe(a, 200) for a in report.anomalies]},
            )

            proposals, seen, hostile = self._screen_source(cfg, report, sync_id, summary)
            per_source_hostility[cfg.source_id] = (seen, hostile)
            self.registry.bump_source(cfg.source_id, seen=seen, ok=len(proposals),
                                      bad=seen - len(proposals), synced=True)
            all_proposals.extend(proposals)

        # ---- observed behaviour may lower trust, for this cycle only ------
        for source_id, (seen, hostile) in per_source_hostility.items():
            cfg = configs[source_id]
            if seen and hostile / seen > HOSTILE_RATE_THRESHOLD and not cfg.requires_corroboration:
                configs[source_id] = dataclasses.replace(cfg, requires_corroboration=True)
                summary.trust_downgrades.append(source_id)
                self.audit.append(
                    sync_id=sync_id, event=Event.SOURCE_TRUST_ADJUSTED, source_id=source_id,
                    detail={"hostile_records": hostile, "records": seen,
                            "action": "source demoted to corroboration-only for the remainder of this cycle",
                            "scope": "this cycle only; configured trust is unchanged"},
                )

        # ---- phase 2: cross-source resolution -----------------------------
        by_asset: dict[str, list[Proposal]] = {}
        for p in all_proposals:
            by_asset.setdefault(p.asset_id, []).append(p)

        for asset_id in sorted(by_asset):
            canonical = self.registry.get_asset(asset_id)
            decisions = resolve_asset(asset_id, by_asset[asset_id], configs, canonical,
                                      self.registry, reference_now=reference_now)

            for d in decisions:
                if d.conflict and d.action != HOLD:
                    summary.conflicts += 1
                    self.audit.append(
                        sync_id=sync_id, event=Event.CONFLICT_DETECTED, asset_id=asset_id,
                        detail={"field": d.field, "candidates": d.candidates},
                    )
                    summary.conflict_notes.append({
                        "asset_id": asset_id, "field": d.field, "candidates": d.candidates,
                        "outcome": d.action, "reason_code": d.reason_code, "rationale": d.rationale,
                    })

                if d.action == APPLY:
                    before = canonical.value(d.field) if canonical else None
                    self.registry.apply_field(asset_id=asset_id, field=d.field, value=d.value,
                                              source_id=d.source_id or "unknown",
                                              observed_at=d.observed_at or iso(now()), sync_id=sync_id)
                    summary.applied += 1
                    self.audit.append(
                        sync_id=sync_id, event=Event.STATE_APPLIED, asset_id=asset_id,
                        source_id=d.source_id,
                        detail={"field": d.field, "before": before, "after": d.value,
                                "observed_at": d.observed_at, "reason_code": d.reason_code,
                                "rationale": d.rationale,
                                "conflict_resolved": d.conflict},
                    )
                    if d.conflict:
                        self.audit.append(
                            sync_id=sync_id, event=Event.CONFLICT_RESOLVED, asset_id=asset_id,
                            source_id=d.source_id,
                            detail={"field": d.field, "winner": d.source_id, "value": d.value,
                                    "reason_code": d.reason_code, "rationale": d.rationale,
                                    "candidates": d.candidates},
                        )
                    summary.applied_notes.append({
                        "asset_id": asset_id, "field": d.field, "before": before, "after": d.value,
                        "source_id": d.source_id, "reason_code": d.reason_code,
                    })

                elif d.action == ESCALATE:
                    esc_id = self.registry.escalate(sync_id=sync_id, asset_id=asset_id, field=d.field,
                                                    reason=d.reason_code,
                                                    detail={"rationale": d.rationale, "candidates": d.candidates})
                    summary.escalations += 1
                    self.audit.append(
                        sync_id=sync_id, event=Event.CONTRADICTION_FLAGGED, asset_id=asset_id,
                        detail={"field": d.field, "reason_code": d.reason_code, "rationale": d.rationale,
                                "candidates": d.candidates},
                    )
                    self.audit.append(
                        sync_id=sync_id, event=Event.ESCALATED, asset_id=asset_id,
                        detail={"escalation_id": esc_id, "field": d.field, "reason_code": d.reason_code,
                                "rationale": d.rationale,
                                "action": "canonical value left unchanged; field frozen pending human review"},
                    )
                    summary.escalation_notes.append({
                        "escalation_id": esc_id, "asset_id": asset_id, "field": d.field,
                        "reason_code": d.reason_code, "rationale": d.rationale, "candidates": d.candidates,
                    })

                elif d.action == HOLD:
                    summary.held += 1
                    self.audit.append(
                        sync_id=sync_id, event=Event.UPDATE_WITHHELD, asset_id=asset_id,
                        detail={"field": d.field, "reason_code": d.reason_code, "rationale": d.rationale,
                                "candidates": d.candidates},
                    )

                else:  # IGNORE
                    summary.ignored += 1
                    if d.reason_code != "NO_CHANGE":
                        self.audit.append(
                            sync_id=sync_id, event=Event.UPDATE_WITHHELD, asset_id=asset_id,
                            source_id=d.source_id,
                            detail={"field": d.field, "reason_code": d.reason_code,
                                    "rationale": d.rationale, "value_offered": d.value},
                        )

        self.registry.commit()
        summary.finished_at = iso(now())
        self.audit.append(sync_id=sync_id, event=Event.SYNC_COMPLETED,
                          detail={k: v for k, v in summary.as_dict().items()
                                  if k not in ("rejections", "conflict_notes", "escalation_notes", "applied_notes")})
        return summary

    # -- autonomous operation ---------------------------------------------

    def watch(
        self, *, interval: int = 60, max_cycles: int | None = None,
        data_dir: Path | None = None, on_cycle: Callable[[SyncSummary], None] | None = None,
    ) -> list[SyncSummary]:
        """Run cycles on a schedule until interrupted or `max_cycles` is reached."""
        results: list[SyncSummary] = []
        cycle = 0
        try:
            while max_cycles is None or cycle < max_cycles:
                cycle += 1
                summary = self.sync(data_dir=data_dir, label=f"scheduled#{cycle}")
                results.append(summary)
                if on_cycle:
                    on_cycle(summary)
                if max_cycles is not None and cycle >= max_cycles:
                    break
                time.sleep(interval)
        except KeyboardInterrupt:
            pass
        return results
