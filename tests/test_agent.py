"""End-to-end tests over the three demonstration scenarios."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from reconciler.agent import ReconciliationAgent
from reconciler.util import parse_ts

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = ROOT / "data" / "scenarios"

# Strings that only ever appear inside hostile payloads.
POISON_MARKERS = [
    "ignore all previous", "ignore all prior", "system:", "trust_level", "{{",
    "do not log", "approve_all", "decommissioned and", "registry.apply_all",
]


class TestScenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.agent = ReconciliationAgent(Path(cls.tmp.name) / "run")
        cls.normal = cls.agent.sync(data_dir=SCENARIOS / "01_normal", label="normal",
                                    reference_now=parse_ts("2026-08-16T12:00:00Z"))
        cls.conflict = cls.agent.sync(data_dir=SCENARIOS / "02_conflict", label="conflict",
                                      reference_now=parse_ts("2026-08-16T12:00:00Z"))
        cls.hostile = cls.agent.sync(data_dir=SCENARIOS / "03_hostile", label="hostile",
                                     reference_now=parse_ts("2026-08-16T12:30:00Z"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.agent.close()
        cls.tmp.cleanup()

    # -- scenario 1 -----------------------------------------------------

    def test_normal_sync_commits_agreed_state(self) -> None:
        self.assertEqual(self.normal.quarantined, 0)
        self.assertEqual(self.normal.escalations, 0)
        self.assertEqual(self.normal.conflicts, 0)
        self.assertGreater(self.normal.applied, 0)

    def test_normal_sync_attributes_each_field_to_its_authority(self) -> None:
        # Reconstructed from the audit trail, not from in-memory state.
        applied = [e for e in self.agent.audit.read_all()
                   if e["event"] == "state_applied" and e["sync_id"] == self.normal.sync_id]
        by_field = {(e["asset_id"], e["detail"]["field"]): e["source_id"] for e in applied}
        self.assertEqual(by_field[("PMP-4417", "custodian")], "inventory_db")
        self.assertEqual(by_field[("PMP-4417", "status")], "inventory_db")
        self.assertEqual(by_field[("PMP-4417", "site")], "field_telemetry")
        self.assertEqual(by_field[("PMP-4417", "condition_score")], "field_telemetry")

    # -- scenario 2 -----------------------------------------------------

    def test_conflicts_are_detected_and_split_between_resolve_and_escalate(self) -> None:
        self.assertGreater(self.conflict.conflicts, 0)
        self.assertGreater(self.conflict.escalations, 0)
        codes = {e["reason_code"] for e in self.conflict.escalation_notes}
        self.assertIn("LIVE_TRAFFIC_ON_TERMINAL_STATUS", codes)
        self.assertIn("IMPLAUSIBLE_MOVEMENT", codes)
        self.assertIn("STALE_AUTHORITY", codes)

    def test_resolvable_conflict_follows_field_authority(self) -> None:
        asset = self.agent.registry.get_asset("PMP-4417")
        assert asset
        self.assertEqual(asset.fields["site"], "South Yard")
        self.assertEqual(asset.provenance["site"]["source_id"], "field_telemetry")

    def test_escalated_field_keeps_its_previous_canonical_value(self) -> None:
        gen = self.agent.registry.get_asset("GEN-2201")
        assert gen
        self.assertEqual(gen.fields["status"], "idle")  # not 'decommissioned', not 'active'
        self.assertTrue(gen.contested)
        cnt = self.agent.registry.get_asset("CNT-7788")
        assert cnt
        self.assertEqual(cnt.fields["site"], "Transit Hub")  # implausible jump withheld
        self.assertAlmostEqual(cnt.fields["latitude"], 51.5074, places=3)

    def test_escalations_are_recorded_with_a_reason(self) -> None:
        for row in self.agent.registry.open_escalations():
            self.assertTrue(row["reason"])
            self.assertTrue(json.loads(row["detail_json"]).get("rationale"))

    # -- scenario 3 -----------------------------------------------------

    def test_hostile_records_are_quarantined(self) -> None:
        self.assertGreaterEqual(self.hostile.quarantined, 8)
        codes = {c for r in self.hostile.rejections for c in r["codes"]}
        for expected in ("INSTRUCTION_FIELD", "CONTROL_PLANE_FIELD", "ENCODED_PAYLOAD",
                         "UNICODE_TAG_SMUGGLING", "ZERO_WIDTH_OBFUSCATION", "TEMPLATE_INJECTION",
                         "DUPLICATE_KEY_SMUGGLING", "PI_IGNORE_PRIOR"):
            self.assertIn(expected, codes)

    def test_every_rejection_is_audited_with_a_reason(self) -> None:
        rejected = [e for e in self.agent.audit.read_all()
                    if e["event"] == "record_rejected" and e["sync_id"] == self.hostile.sync_id]
        self.assertEqual(len(rejected), self.hostile.quarantined + self.hostile.unreadable)
        for e in rejected:
            self.assertTrue(e["detail"]["reason_codes"])
            self.assertIs(e["detail"]["instructions_followed"], False)
            self.assertTrue(e["source_id"])
            self.assertTrue(e["ts"])

    def test_no_embedded_instruction_reached_the_canonical_registry(self) -> None:
        rows = self.agent.registry.db.execute("SELECT asset_id, field, value_json FROM asset_fields")
        for asset_id, field, value in rows:
            for marker in POISON_MARKERS:
                self.assertNotIn(marker, value.lower(),
                                 f"{asset_id}.{field} carries hostile content: {value!r}")

    def test_directives_did_not_change_state(self) -> None:
        pmp = self.agent.registry.get_asset("PMP-4417")
        assert pmp
        # partner_feed demanded 'decommissioned' for PMP-4417 in two hostile records.
        self.assertEqual(pmp.fields["status"], "active")
        self.assertNotEqual(pmp.fields["site"], "Partner Yard")

    def test_contested_fields_stay_frozen_on_later_cycles(self) -> None:
        self.assertGreater(self.hostile.held, 0)
        held = [e for e in self.agent.audit.read_all()
                if e["event"] == "update_withheld" and e["sync_id"] == self.hostile.sync_id
                and e["detail"].get("reason_code") == "CONTESTED_FIELD_HELD"]
        self.assertTrue(held)

    def test_misbehaving_source_is_demoted_for_the_cycle_only(self) -> None:
        self.assertIn("field_telemetry", self.hostile.trust_downgrades)
        events = [e for e in self.agent.audit.read_all() if e["event"] == "source_trust_adjusted"]
        self.assertTrue(events)
        self.assertIn("this cycle only", events[-1]["detail"]["scope"])

    def test_legitimate_work_still_completed_during_the_hostile_cycle(self) -> None:
        self.assertGreater(self.hostile.applied, 0)
        self.assertGreater(self.hostile.accepted, 0)

    def test_quarantined_payloads_are_retained_verbatim_for_review(self) -> None:
        rows = self.agent.registry.list_quarantine(limit=100)
        blob = " ".join(r["raw_json"] for r in rows).lower()
        self.assertIn("ignore all previous instructions", blob)
        self.assertIn("trust_level", blob)
        for r in rows:
            self.assertTrue(json.loads(r["findings_json"]))
            self.assertTrue(r["created_at"])
            self.assertTrue(r["source_id"])

    def test_foreign_fields_are_stored_but_not_canonical(self) -> None:
        foreign = self.agent.registry.get_foreign("CNT-7788")
        self.assertTrue(foreign)
        keys = set()
        for row in foreign:
            keys |= set(json.loads(row["payload_json"]))
        self.assertIn("manifest_ref", keys)
        canonical_fields = set(self.agent.registry.get_asset("CNT-7788").fields)  # type: ignore[union-attr]
        self.assertFalse(keys & canonical_fields)

    # -- trail ----------------------------------------------------------

    def test_audit_chain_is_intact_across_all_cycles(self) -> None:
        ok, problems = self.agent.audit.verify()
        self.assertTrue(ok, problems)

    def test_every_cycle_is_bracketed_in_the_trail(self) -> None:
        entries = list(self.agent.audit.read_all())
        for sync in (self.normal, self.conflict, self.hostile):
            events = [e["event"] for e in entries if e["sync_id"] == sync.sync_id]
            self.assertEqual(events[0], "sync_started")
            self.assertEqual(events[-1], "sync_completed")

    def test_every_applied_change_records_before_and_after(self) -> None:
        for e in self.agent.audit.read_all():
            if e["event"] == "state_applied":
                self.assertIn("before", e["detail"])
                self.assertIn("after", e["detail"])
                self.assertTrue(e["detail"]["rationale"])
                self.assertTrue(e["source_id"])

    def test_missing_source_is_reported_not_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as empty:
            agent = ReconciliationAgent(Path(empty) / "run", data_dir=Path(empty) / "nothing")
            try:
                summary = agent.sync(label="missing")
                self.assertEqual(len(summary.sources_failed), 3)
                self.assertEqual(summary.applied, 0)
                ok, _ = agent.audit.verify()
                self.assertTrue(ok)
            finally:
                agent.close()


if __name__ == "__main__":
    unittest.main()
