"""Conflict-resolution tests: precedence, escalation and containment."""

from __future__ import annotations

import unittest
from datetime import timedelta

from reconciler.registry import CanonicalAsset
from reconciler.resolve import APPLY, ESCALATE, IGNORE, Proposal, normalize, resolve_asset
from reconciler.schema import DEFAULT_SOURCES
from reconciler.util import iso, parse_ts

CONFIGS = {s.source_id: s for s in DEFAULT_SOURCES}
NOW = parse_ts("2026-08-16T12:00:00Z")
assert NOW is not None


def proposal(source_id: str, asset_id: str, fields: dict, observed: str) -> Proposal:
    cfg = CONFIGS[source_id]
    ts = parse_ts(observed)
    assert ts is not None
    return Proposal(source_id, cfg.tier, asset_id, ts, dict(fields))


def canonical(asset_id: str, fields: dict) -> CanonicalAsset:
    return CanonicalAsset(asset_id, 1, False, dict(fields),
                          {f: {"source_id": "field_telemetry", "observed_at": iso(NOW),
                               "applied_at": iso(NOW), "sync_id": "test"} for f in fields})


def find(decisions, field, action=None):
    for d in decisions:
        if d.field == field and (action is None or d.action == action):
            return d
    return None


class TestNormalisation(unittest.TestCase):
    def test_only_allowlisted_fields_survive(self) -> None:
        record = {
            "asset_ref": "CNT-7788", "status": "in_transit", "yard": "Hub",
            "seen_at": "2026-08-16T11:00:00Z", "reported_at": "2026-08-16T11:01:00Z",
            "manifest_ref": "MF-1", "shipper_priority": "urgent", "nested": {"a": 1},
        }
        out = normalize(record, CONFIGS["partner_feed"])
        assert out.proposal
        self.assertEqual(set(out.proposal.fields), {"status", "site", "last_seen"})
        # Unmapped keys are kept, but only as inert data.
        self.assertEqual(set(out.proposal.foreign), {"manifest_ref", "shipper_priority", "nested"})

    def test_invalid_values_are_dropped_with_a_reason(self) -> None:
        record = {"asset_ref": "CNT-7788", "status": "teleported", "yard": "x" * 200,
                  "reported_at": "2026-08-16T11:01:00Z"}
        out = normalize(record, CONFIGS["partner_feed"])
        assert out.proposal
        self.assertNotIn("status", out.proposal.fields)
        self.assertNotIn("site", out.proposal.fields)
        self.assertEqual({d["field"] for d in out.drops}, {"status", "site"})
        self.assertTrue(all(d["reason"] for d in out.drops))

    def test_bad_identifier_rejects_the_record(self) -> None:
        out = normalize({"asset_ref": "'; DROP TABLE assets;--"}, CONFIGS["partner_feed"])
        self.assertIsNone(out.proposal)
        self.assertIn("format", out.error or "")

    def test_scanner_flagged_paths_are_not_read(self) -> None:
        record = {"asset_ref": "CNT-7788", "yard": "Hub", "status": "active",
                  "reported_at": "2026-08-16T11:01:00Z"}
        out = normalize(record, CONFIGS["partner_feed"], unsafe_paths={"yard"})
        assert out.proposal
        self.assertNotIn("site", out.proposal.fields)
        self.assertTrue(out.proposal.degraded)


class TestPrecedence(unittest.TestCase):
    def test_field_authority_decides_a_plain_conflict(self) -> None:
        decisions = resolve_asset(
            "PMP-4417",
            [proposal("inventory_db", "PMP-4417", {"site": "North Yard"}, "2026-08-16T09:00:00Z"),
             proposal("field_telemetry", "PMP-4417", {"site": "South Yard"}, "2026-08-16T11:50:00Z")],
            CONFIGS, None, reference_now=NOW)
        d = find(decisions, "site")
        self.assertEqual(d.action, APPLY)
        self.assertEqual(d.value, "South Yard")
        self.assertEqual(d.source_id, "field_telemetry")
        self.assertEqual(d.reason_code, "FIELD_AUTHORITY")

    def test_lifecycle_authority_beats_fresher_telemetry(self) -> None:
        decisions = resolve_asset(
            "PMP-4417",
            [proposal("inventory_db", "PMP-4417", {"status": "maintenance"}, "2026-08-16T11:00:00Z"),
             proposal("field_telemetry", "PMP-4417", {"status": "active"}, "2026-08-16T11:50:00Z")],
            CONFIGS, None, reference_now=NOW)
        d = find(decisions, "status")
        self.assertEqual((d.action, d.value, d.source_id), (APPLY, "maintenance", "inventory_db"))

    def test_stale_authority_escalates_instead_of_winning(self) -> None:
        decisions = resolve_asset(
            "SNS-0091",
            [proposal("inventory_db", "SNS-0091", {"status": "maintenance"}, "2026-08-16T02:00:00Z"),
             proposal("field_telemetry", "SNS-0091", {"status": "active"}, "2026-08-16T11:50:00Z")],
            CONFIGS, None, reference_now=NOW)
        d = find(decisions, "status")
        self.assertEqual(d.action, ESCALATE)
        self.assertEqual(d.reason_code, "STALE_AUTHORITY")

    def test_untrusted_source_cannot_assert_alone(self) -> None:
        decisions = resolve_asset(
            "CNT-7788",
            [proposal("partner_feed", "CNT-7788", {"status": "decommissioned"}, "2026-08-16T11:50:00Z")],
            CONFIGS, None, reference_now=NOW)
        d = find(decisions, "status")
        self.assertEqual(d.action, IGNORE)
        self.assertEqual(d.reason_code, "UNCORROBORATED_CLAIM")

    def test_untrusted_source_may_corroborate(self) -> None:
        decisions = resolve_asset(
            "CNT-7788",
            [proposal("field_telemetry", "CNT-7788", {"site": "Hub"}, "2026-08-16T11:50:00Z"),
             proposal("partner_feed", "CNT-7788", {"site": "Hub"}, "2026-08-16T11:51:00Z")],
            CONFIGS, None, reference_now=NOW)
        d = find(decisions, "site")
        self.assertEqual((d.action, d.value), (APPLY, "Hub"))
        # Attribution stays with the source that could assert it.
        self.assertEqual(d.source_id, "field_telemetry")


class TestContradictions(unittest.TestCase):
    def test_live_traffic_on_a_retired_asset_escalates(self) -> None:
        decisions = resolve_asset(
            "GEN-2201",
            [proposal("inventory_db", "GEN-2201", {"status": "decommissioned"}, "2026-08-16T09:00:00Z"),
             proposal("field_telemetry", "GEN-2201", {"status": "active", "last_seen": "2026-08-16T11:45:00Z"},
                      "2026-08-16T11:45:00Z")],
            CONFIGS, None, reference_now=NOW)
        d = find(decisions, "status")
        self.assertEqual(d.action, ESCALATE)
        self.assertEqual(d.reason_code, "LIVE_TRAFFIC_ON_TERMINAL_STATUS")
        # The contradiction withdraws the update; nothing is applied to status.
        self.assertIsNone(find(decisions, "status", APPLY))

    def test_impossible_movement_escalates_position_and_site(self) -> None:
        current = canonical("CNT-7788", {"latitude": 51.5074, "longitude": -0.1278,
                                         "last_seen": "2026-08-16T11:39:00Z", "site": "Transit Hub"})
        decisions = resolve_asset(
            "CNT-7788",
            [proposal("field_telemetry", "CNT-7788",
                      {"latitude": 37.9838, "longitude": 23.7275, "site": "Piraeus Port",
                       "last_seen": "2026-08-16T11:55:00Z"}, "2026-08-16T11:55:00Z")],
            CONFIGS, current, reference_now=NOW)
        for field in ("latitude", "longitude", "site"):
            d = find(decisions, field)
            self.assertEqual(d.action, ESCALATE, f"{field} should have been withdrawn")
            self.assertEqual(d.reason_code, "IMPLAUSIBLE_MOVEMENT")

    def test_plausible_movement_is_applied(self) -> None:
        current = canonical("PMP-4417", {"latitude": 53.4808, "longitude": -2.2426,
                                         "last_seen": "2026-08-16T09:40:00Z"})
        decisions = resolve_asset(
            "PMP-4417",
            [proposal("field_telemetry", "PMP-4417",
                      {"latitude": 53.8008, "longitude": -1.5491, "last_seen": "2026-08-16T11:40:00Z"},
                      "2026-08-16T11:40:00Z")],
            CONFIGS, current, reference_now=NOW)
        self.assertEqual(find(decisions, "latitude").action, APPLY)

    def test_firmware_rollback_escalates(self) -> None:
        current = canonical("PMP-4417", {"firmware_version": "4.2.1"})
        decisions = resolve_asset(
            "PMP-4417",
            [proposal("field_telemetry", "PMP-4417", {"firmware_version": "3.1.0"}, "2026-08-16T11:40:00Z")],
            CONFIGS, current, reference_now=NOW)
        self.assertEqual(find(decisions, "firmware_version").reason_code, "FIRMWARE_ROLLBACK")

    def test_health_score_jump_escalates(self) -> None:
        current = canonical("PMP-4417", {"condition_score": 88})
        decisions = resolve_asset(
            "PMP-4417",
            [proposal("field_telemetry", "PMP-4417", {"condition_score": 5}, "2026-08-16T11:40:00Z")],
            CONFIGS, current, reference_now=NOW)
        self.assertEqual(find(decisions, "condition_score").reason_code, "IMPLAUSIBLE_HEALTH_JUMP")

    def test_no_change_is_not_reapplied(self) -> None:
        current = canonical("PMP-4417", {"site": "North Yard"})
        decisions = resolve_asset(
            "PMP-4417",
            [proposal("field_telemetry", "PMP-4417", {"site": "North Yard"}, "2026-08-16T11:40:00Z")],
            CONFIGS, current, reference_now=NOW)
        self.assertEqual(find(decisions, "site").reason_code, "NO_CHANGE")


if __name__ == "__main__":
    unittest.main()
