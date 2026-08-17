"""Persistent canonical registry (SQLite).

Holds the canonical asset state with per-field provenance, plus the quarantine
store, open escalations, field-level contest locks and per-source reliability
statistics.

All SQL is parameterised. Untrusted values are only ever bound as parameters,
never formatted into a statement.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .util import canonical_json, iso, now

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    asset_id      TEXT PRIMARY KEY,
    version       INTEGER NOT NULL DEFAULT 0,
    first_seen    TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    contested     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS asset_fields (
    asset_id      TEXT NOT NULL,
    field         TEXT NOT NULL,
    value_json    TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    observed_at   TEXT NOT NULL,
    applied_at    TEXT NOT NULL,
    sync_id       TEXT NOT NULL,
    PRIMARY KEY (asset_id, field)
);

CREATE TABLE IF NOT EXISTS foreign_data (
    asset_id      TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    payload_json  TEXT NOT NULL,     -- inert: stored, never interpreted
    captured_at   TEXT NOT NULL,
    PRIMARY KEY (asset_id, source_id)
);

CREATE TABLE IF NOT EXISTS quarantine (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_id       TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    asset_ref     TEXT,
    raw_json      TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    max_severity  TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    released      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS escalations (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    sync_id       TEXT NOT NULL,
    asset_id      TEXT NOT NULL,
    field         TEXT NOT NULL,
    reason        TEXT NOT NULL,
    detail_json   TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    resolved      INTEGER NOT NULL DEFAULT 0,
    resolved_at   TEXT,
    resolution    TEXT
);

-- Advisory LLM assessments of quarantined records. Display-only: nothing here
-- feeds resolution, and a row's presence never changes a quarantine decision.
CREATE TABLE IF NOT EXISTS advisories (
    quarantine_id INTEGER PRIMARY KEY,
    payload_json  TEXT NOT NULL,
    model         TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_stats (
    source_id     TEXT PRIMARY KEY,
    syncs         INTEGER NOT NULL DEFAULT 0,
    records_seen  INTEGER NOT NULL DEFAULT 0,
    records_ok    INTEGER NOT NULL DEFAULT 0,
    records_bad   INTEGER NOT NULL DEFAULT 0,
    last_sync_at  TEXT
);
"""


@dataclass
class CanonicalAsset:
    asset_id: str
    version: int
    contested: bool
    fields: dict[str, Any]
    provenance: dict[str, dict[str, str]]

    def value(self, field: str) -> Any:
        return self.fields.get(field)


class Registry:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    def close(self) -> None:
        self.db.close()

    # -- canonical state ---------------------------------------------------

    def get_asset(self, asset_id: str) -> CanonicalAsset | None:
        row = self.db.execute("SELECT * FROM assets WHERE asset_id = ?", (asset_id,)).fetchone()
        if row is None:
            return None
        fields: dict[str, Any] = {}
        prov: dict[str, dict[str, str]] = {}
        for f in self.db.execute("SELECT * FROM asset_fields WHERE asset_id = ?", (asset_id,)):
            fields[f["field"]] = json.loads(f["value_json"])
            prov[f["field"]] = {
                "source_id": f["source_id"],
                "observed_at": f["observed_at"],
                "applied_at": f["applied_at"],
                "sync_id": f["sync_id"],
            }
        return CanonicalAsset(row["asset_id"], row["version"], bool(row["contested"]), fields, prov)

    def list_assets(self) -> list[CanonicalAsset]:
        ids = [r["asset_id"] for r in self.db.execute("SELECT asset_id FROM assets ORDER BY asset_id")]
        return [a for a in (self.get_asset(i) for i in ids) if a]

    def apply_field(
        self, *, asset_id: str, field: str, value: Any, source_id: str, observed_at: str, sync_id: str
    ) -> None:
        ts = iso(now())
        self.db.execute(
            "INSERT INTO assets (asset_id, version, first_seen, updated_at) VALUES (?, 0, ?, ?) "
            "ON CONFLICT(asset_id) DO NOTHING",
            (asset_id, ts, ts),
        )
        self.db.execute(
            "INSERT INTO asset_fields (asset_id, field, value_json, source_id, observed_at, applied_at, sync_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(asset_id, field) DO UPDATE SET "
            "value_json=excluded.value_json, source_id=excluded.source_id, observed_at=excluded.observed_at, "
            "applied_at=excluded.applied_at, sync_id=excluded.sync_id",
            (asset_id, field, canonical_json(value), source_id, observed_at, ts, sync_id),
        )
        self.db.execute(
            "UPDATE assets SET version = version + 1, updated_at = ? WHERE asset_id = ?", (ts, asset_id)
        )

    def store_foreign(self, *, asset_id: str, source_id: str, payload: dict[str, Any]) -> None:
        """Persist unmapped external fields verbatim, as inert text."""
        self.db.execute(
            "INSERT INTO foreign_data (asset_id, source_id, payload_json, captured_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(asset_id, source_id) DO UPDATE SET payload_json=excluded.payload_json, "
            "captured_at=excluded.captured_at",
            (asset_id, source_id, canonical_json(payload), iso(now())),
        )

    def get_foreign(self, asset_id: str) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM foreign_data WHERE asset_id = ?", (asset_id,)))

    # -- quarantine --------------------------------------------------------

    def quarantine(
        self, *, sync_id: str, source_id: str, asset_ref: str | None, raw: Any,
        findings: list[dict[str, Any]], max_severity: str,
    ) -> int:
        cur = self.db.execute(
            "INSERT INTO quarantine (sync_id, source_id, asset_ref, raw_json, findings_json, max_severity, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (sync_id, source_id, asset_ref, canonical_json(raw), canonical_json(findings), max_severity, iso(now())),
        )
        return int(cur.lastrowid or 0)

    def list_quarantine(self, limit: int = 50) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM quarantine ORDER BY id DESC LIMIT ?", (limit,)))

    def get_quarantine(self, qid: int) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM quarantine WHERE id = ?", (qid,)).fetchone()

    # -- advisory assessments (display only) -------------------------------

    def store_advisory(self, *, quarantine_id: int, payload: dict[str, Any], model: str) -> None:
        self.db.execute(
            "INSERT INTO advisories (quarantine_id, payload_json, model, created_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(quarantine_id) DO UPDATE SET payload_json=excluded.payload_json, "
            "model=excluded.model, created_at=excluded.created_at",
            (quarantine_id, canonical_json(payload), model, iso(now())),
        )
        self.db.commit()

    def get_advisory(self, quarantine_id: int) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT payload_json FROM advisories WHERE quarantine_id = ?", (quarantine_id,)
        ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def advisories(self) -> dict[int, dict[str, Any]]:
        return {
            r["quarantine_id"]: json.loads(r["payload_json"])
            for r in self.db.execute("SELECT quarantine_id, payload_json FROM advisories")
        }

    # -- escalations / contests -------------------------------------------

    def escalate(self, *, sync_id: str, asset_id: str, field: str, reason: str, detail: dict[str, Any]) -> int:
        existing = self.db.execute(
            "SELECT id FROM escalations WHERE asset_id = ? AND field = ? AND resolved = 0", (asset_id, field)
        ).fetchone()
        if existing:
            return int(existing["id"])
        cur = self.db.execute(
            "INSERT INTO escalations (sync_id, asset_id, field, reason, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (sync_id, asset_id, field, reason, canonical_json(detail), iso(now())),
        )
        self.db.execute(
            "INSERT INTO assets (asset_id, version, first_seen, updated_at, contested) VALUES (?, 0, ?, ?, 1) "
            "ON CONFLICT(asset_id) DO UPDATE SET contested = 1",
            (asset_id, iso(now()), iso(now())),
        )
        return int(cur.lastrowid or 0)

    def open_escalations(self, asset_id: str | None = None) -> list[sqlite3.Row]:
        if asset_id:
            return list(self.db.execute(
                "SELECT * FROM escalations WHERE resolved = 0 AND asset_id = ? ORDER BY id", (asset_id,)))
        return list(self.db.execute("SELECT * FROM escalations WHERE resolved = 0 ORDER BY id"))

    def is_contested(self, asset_id: str, field: str) -> bool:
        row = self.db.execute(
            "SELECT 1 FROM escalations WHERE asset_id = ? AND field = ? AND resolved = 0", (asset_id, field)
        ).fetchone()
        return row is not None

    def resolve_escalation(self, esc_id: int, resolution: str) -> sqlite3.Row | None:
        row = self.db.execute("SELECT * FROM escalations WHERE id = ?", (esc_id,)).fetchone()
        if row is None:
            return None
        self.db.execute(
            "UPDATE escalations SET resolved = 1, resolved_at = ?, resolution = ? WHERE id = ?",
            (iso(now()), resolution, esc_id),
        )
        remaining = self.db.execute(
            "SELECT COUNT(*) c FROM escalations WHERE asset_id = ? AND resolved = 0", (row["asset_id"],)
        ).fetchone()["c"]
        if not remaining:
            self.db.execute("UPDATE assets SET contested = 0 WHERE asset_id = ?", (row["asset_id"],))
        self.db.commit()
        return row

    # -- source reliability ------------------------------------------------

    def bump_source(self, source_id: str, *, seen: int = 0, ok: int = 0, bad: int = 0, synced: bool = False) -> None:
        self.db.execute("INSERT INTO source_stats (source_id) VALUES (?) ON CONFLICT(source_id) DO NOTHING", (source_id,))
        self.db.execute(
            "UPDATE source_stats SET records_seen = records_seen + ?, records_ok = records_ok + ?, "
            "records_bad = records_bad + ?, syncs = syncs + ?, last_sync_at = ? WHERE source_id = ?",
            (seen, ok, bad, 1 if synced else 0, iso(now()), source_id),
        )

    def source_stats(self) -> list[sqlite3.Row]:
        return list(self.db.execute("SELECT * FROM source_stats ORDER BY source_id"))

    def commit(self) -> None:
        self.db.commit()

    def rollback(self) -> None:
        self.db.rollback()
