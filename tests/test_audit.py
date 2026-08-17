"""Audit-trail tests: the chain must detect edits, reordering and truncation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from reconciler.audit import AuditLog, Event


class TestAuditChain(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "audit.log.jsonl"
        self.log = AuditLog(self.path)
        for i in range(5):
            self.log.append(sync_id="s1", event=Event.STATE_APPLIED, asset_id=f"PMP-000{i}",
                            source_id="inventory_db", detail={"field": "status", "after": "active"})

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _lines(self) -> list[str]:
        return self.path.read_text(encoding="utf-8").strip().splitlines()

    def test_intact_chain_verifies(self) -> None:
        ok, problems = self.log.verify()
        self.assertTrue(ok, problems)

    def test_entries_are_linked(self) -> None:
        entries = list(self.log.read_all())
        for prev, cur in zip(entries, entries[1:]):
            self.assertEqual(cur["prev_hash"], prev["entry_hash"])

    def test_editing_an_entry_is_detected(self) -> None:
        lines = self._lines()
        rec = json.loads(lines[2])
        rec["detail"]["after"] = "decommissioned"
        lines[2] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, problems = AuditLog(self.path).verify()
        self.assertFalse(ok)
        self.assertTrue(any("modified" in p for p in problems), problems)

    def test_deleting_an_entry_is_detected(self) -> None:
        lines = self._lines()
        del lines[2]
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, problems = AuditLog(self.path).verify()
        self.assertFalse(ok)

    def test_truncating_the_tail_is_detected_by_the_head_anchor(self) -> None:
        lines = self._lines()[:-2]
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        ok, problems = AuditLog(self.path).verify()
        self.assertFalse(ok)
        self.assertTrue(any("truncated" in p for p in problems), problems)

    def test_appending_a_forged_entry_is_detected(self) -> None:
        forged = {"seq": 6, "ts": "2026-08-16T12:00:00Z", "sync_id": "s1", "event": "state_applied",
                  "source_id": "partner_feed", "asset_id": "PMP-0009", "detail": {"field": "status"},
                  "prev_hash": "0" * 64, "entry_hash": "f" * 64}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(forged, sort_keys=True, separators=(",", ":")) + "\n")
        ok, problems = AuditLog(self.path).verify()
        self.assertFalse(ok)

    def test_a_corrupted_line_is_reported_not_raised(self) -> None:
        lines = self._lines()
        lines[1] = "{not json at all"
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        log = AuditLog(self.path)
        ok, problems = log.verify()  # must not raise
        self.assertFalse(ok)
        self.assertTrue(any("corrupted" in p for p in problems), problems)
        self.assertEqual(len(list(log.read_all())), 4)  # readers still work

    def test_a_byte_order_mark_is_not_mistaken_for_corruption(self) -> None:
        """Editors and PowerShell's Set-Content add a BOM when rewriting."""
        raw = self.path.read_text(encoding="utf-8")
        self.path.write_text("﻿" + raw, encoding="utf-8")
        ok, problems = AuditLog(self.path).verify()
        self.assertTrue(ok, problems)

    def test_reopening_continues_the_chain(self) -> None:
        head = self.log.head
        reopened = AuditLog(self.path)
        self.assertEqual(reopened.head, head)
        entry = reopened.append(sync_id="s2", event=Event.SYNC_STARTED, detail={})
        self.assertEqual(entry.prev_hash, head)
        self.assertEqual(entry.seq, 6)
        ok, problems = reopened.verify()
        self.assertTrue(ok, problems)


if __name__ == "__main__":
    unittest.main()
