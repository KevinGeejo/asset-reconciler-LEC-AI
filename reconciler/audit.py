"""Append-only, hash-chained audit log.

Every sync attempt, fetch, rejection, conflict, escalation and applied state
change lands here with a timestamp and source attribution. Entries are chained
(`prev_hash` -> `entry_hash`) and the current head is mirrored to a sidecar
file, so both edits *and* truncation of the log are detectable.

The log is append-only by discipline and tamper-evident by construction: this
is a local file, so a sufficiently privileged process can still rewrite it —
what it cannot do is rewrite it without `verify()` noticing.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .util import canonical_json, iso, now, sha256

GENESIS = "0" * 64


class Event:
    SYNC_STARTED = "sync_started"
    SOURCE_FETCHED = "source_fetched"
    SOURCE_FAILED = "source_failed"
    RECORD_ACCEPTED = "record_accepted"
    RECORD_SANITIZED = "record_sanitized"
    RECORD_REJECTED = "record_rejected"
    FIELD_DROPPED = "field_dropped"
    FOREIGN_FIELDS_INERTED = "foreign_fields_inerted"
    CONFLICT_DETECTED = "conflict_detected"
    CONFLICT_RESOLVED = "conflict_resolved"
    CONTRADICTION_FLAGGED = "contradiction_flagged"
    ESCALATED = "escalated"
    ESCALATION_RESOLVED = "escalation_resolved"
    STATE_APPLIED = "state_applied"
    UPDATE_WITHHELD = "update_withheld"
    SOURCE_TRUST_ADJUSTED = "source_trust_adjusted"
    ADVISORY_GENERATED = "advisory_generated"
    ADVISORY_UNAVAILABLE = "advisory_unavailable"
    SYNC_COMPLETED = "sync_completed"


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    ts: str
    sync_id: str
    event: str
    source_id: str | None
    asset_id: str | None
    detail: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "sync_id": self.sync_id,
            "event": self.event,
            "source_id": self.source_id,
            "asset_id": self.asset_id,
            "detail": self.detail,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


class AuditLog:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.head_path = self.path.with_suffix(self.path.suffix + ".head")
        self._seq, self._head = self._load_tail()

    # -- internals ---------------------------------------------------------

    def _load_tail(self) -> tuple[int, str]:
        seq, head = 0, GENESIS
        for _, line in self._raw_lines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            seq = rec.get("seq", seq)
            head = rec.get("entry_hash", head)
        return seq, head

    def _raw_lines(self) -> Iterator[tuple[int, str]]:
        """Yield (line number, text) for every non-empty line.

        Decoded as utf-8-sig so a byte-order mark — which several editors and
        PowerShell's `Set-Content` add when a file is rewritten — is tolerated
        rather than mistaken for corruption.
        """
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8-sig") as fh:
            for lineno, line in enumerate(fh, start=1):
                line = line.strip()
                if line:
                    yield lineno, line

    @staticmethod
    def _hash_of(body: dict[str, Any]) -> str:
        return sha256(canonical_json(body))

    # -- public ------------------------------------------------------------

    @property
    def head(self) -> str:
        return self._head

    def append(
        self,
        *,
        sync_id: str,
        event: str,
        detail: dict[str, Any] | None = None,
        source_id: str | None = None,
        asset_id: str | None = None,
    ) -> AuditEntry:
        self._seq += 1
        body = {
            "seq": self._seq,
            "ts": iso(now()),
            "sync_id": sync_id,
            "event": event,
            "source_id": source_id,
            "asset_id": asset_id,
            "detail": detail or {},
            "prev_hash": self._head,
        }
        entry_hash = self._hash_of(body)
        entry = AuditEntry(**body, entry_hash=entry_hash)  # type: ignore[arg-type]
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(canonical_json(entry.as_dict()) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._head = entry_hash
        self.head_path.write_text(canonical_json({"seq": self._seq, "head": entry_hash}), encoding="utf-8")
        return entry

    def read_all(self) -> Iterator[dict[str, Any]]:
        """Parsed entries, skipping any line that is not readable JSON.

        A damaged log must not crash whoever reads it — losing the log and
        losing the ability to inspect it are different failures. `verify()`
        reports the damage precisely.
        """
        for _, line in self._raw_lines():
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue

    def tail(self, n: int = 20) -> list[dict[str, Any]]:
        return list(self.read_all())[-n:]

    def verify(self) -> tuple[bool, list[str]]:
        """Recompute the chain and compare against the recorded head."""
        problems: list[str] = []
        prev = GENESIS
        seq = 0
        last_hash = GENESIS
        for lineno, line in self._raw_lines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                problems.append(f"line {lineno}: not readable as JSON ({exc.msg}); the log has been corrupted")
                continue
            seq += 1
            if rec.get("seq") != seq:
                problems.append(f"entry {seq}: sequence number is {rec.get('seq')}, expected {seq} (entry removed or reordered)")
            if rec.get("prev_hash") != prev:
                problems.append(f"entry {seq}: prev_hash does not match the preceding entry (chain broken)")
            body = {k: rec[k] for k in ("seq", "ts", "sync_id", "event", "source_id", "asset_id", "detail", "prev_hash") if k in rec}
            recomputed = self._hash_of(body)
            if recomputed != rec.get("entry_hash"):
                problems.append(f"entry {seq}: content hash mismatch (entry was modified after it was written)")
            prev = rec.get("entry_hash", prev)
            last_hash = prev

        if self.head_path.exists():
            try:
                anchor = json.loads(self.head_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                problems.append("head anchor file is unreadable")
            else:
                if anchor.get("head") != last_hash or anchor.get("seq") != seq:
                    problems.append(
                        f"head anchor expects seq={anchor.get('seq')} head={str(anchor.get('head'))[:12]}… "
                        f"but the log ends at seq={seq} head={last_hash[:12]}… (entries truncated or appended out of band)"
                    )
        return (not problems), problems
