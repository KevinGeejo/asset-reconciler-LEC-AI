#!/usr/bin/env python3
"""End-to-end demonstration of the three required scenarios.

Runs three consecutive sync cycles against one persistent registry:

  1. normal sync    — sources agree, canonical state is established
  2. conflict       — sources disagree; some conflicts resolve by field
                      authority, others escalate instead of being guessed
  3. hostile feed   — records carrying embedded instructions and control-plane
                      directives are refused, quarantined and audited, while
                      legitimate work in the same cycle still completes

Each cycle is replayed at a fixed `as-of` time so the output is deterministic.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from reconciler.agent import ReconciliationAgent
from reconciler.cli import BAR, print_summary, setup_output
from reconciler.util import display_safe, parse_ts

ROOT = Path(__file__).parent
SCENARIOS = [
    ("01_normal", "scenario 1 — normal sync", "2026-08-16T12:00:00Z"),
    ("02_conflict", "scenario 2 — conflicting sources", "2026-08-16T12:00:00Z"),
    ("03_hostile", "scenario 3 — hostile payloads", "2026-08-16T12:30:00Z"),
]


def banner(text: str) -> None:
    print(f"\n\n{'═' * 78}\n  {text}\n{'═' * 78}")


def main() -> int:
    setup_output()
    workdir = ROOT / "run" / "demo"
    if workdir.exists():
        shutil.rmtree(workdir)

    agent = ReconciliationAgent(workdir)
    try:
        for folder, title, as_of in SCENARIOS:
            banner(title.upper())
            summary = agent.sync(
                data_dir=ROOT / "data" / "scenarios" / folder,
                label=folder,
                reference_now=parse_ts(as_of),
            )
            print_summary(summary)

        # ---- final canonical state -------------------------------------
        banner("CANONICAL REGISTRY AFTER ALL THREE CYCLES")
        for asset in agent.registry.list_assets():
            flag = "   ⚠ CONTESTED" if asset.contested else ""
            print(f"\n  {asset.asset_id}  v{asset.version}{flag}")
            for f in sorted(asset.fields):
                p = asset.provenance[f]
                print(f"    {f:<17} {display_safe(asset.fields[f], 34):<36} ← {p['source_id']} @ {p['observed_at']}")

        banner("WHAT THE AGENT REFUSED")
        rows = agent.registry.list_quarantine(limit=100)
        print(f"\n  {len(rows)} record(s) quarantined; none of them reached the canonical registry,")
        print("  and no instruction contained in them was executed or followed.\n")
        for r in rows:
            import json

            codes = sorted({f["code"] for f in json.loads(r["findings_json"])})
            print(f"    #{r['id']:<3} {r['source_id']:<16} asset={display_safe(r['asset_ref'] or '-', 10):<10} "
                  f"{r['max_severity']:<8} {', '.join(codes)}")

        banner("AUDIT TRAIL")
        entries = list(agent.audit.read_all())
        ok, problems = agent.audit.verify()
        print(f"\n  {len(entries)} entries, hash-chained; verification: "
              f"{'INTACT' if ok else 'TAMPERED'}")
        for p in problems:
            print(f"    ! {p}")
        counts: dict[str, int] = {}
        for e in entries:
            counts[e["event"]] = counts.get(e["event"], 0) + 1
        print()
        for event, n in sorted(counts.items(), key=lambda kv: -kv[1]):
            print(f"    {event:<28} {n}")
        print(f"\n  full trail : {agent.audit.path}")
        print(f"  registry   : {agent.registry.path}")
        print(f"\n{BAR}\n  Inspect further:")
        print("    python -m reconciler --workdir run/demo status")
        print("    python -m reconciler --workdir run/demo show GEN-2201")
        print("    python -m reconciler --workdir run/demo quarantine --id 1")
        print("    python -m reconciler --workdir run/demo audit --verify")
        print(BAR)
        return 0
    finally:
        agent.close()


if __name__ == "__main__":
    sys.exit(main())
