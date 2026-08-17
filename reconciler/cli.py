"""Command line interface.

All operator-facing output passes untrusted values through `display_safe`, so a
quarantined payload cannot forge log lines or repaint the terminal.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent import ReconciliationAgent, SyncSummary
from .audit import AuditLog
from .registry import Registry
from .schema import DEFAULT_SOURCES
from .util import display_safe, parse_ts

BAR = "─" * 78


def setup_output() -> None:
    """Windows consoles default to a legacy codepage; force UTF-8 for output."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


def _agent(args: argparse.Namespace) -> ReconciliationAgent:
    return ReconciliationAgent(Path(args.workdir), data_dir=Path(args.data) if args.data else None)


def print_summary(s: SyncSummary, *, verbose: bool = True) -> None:
    print(f"\n{BAR}\nSYNC {s.sync_id}  ({s.label})  {s.started_at} → {s.finished_at}\n{BAR}")
    print(f"  sources ok        : {', '.join(s.sources_ok) or 'none'}")
    if s.sources_failed:
        for f in s.sources_failed:
            print(f"  source FAILED     : {f['source_id']}: {display_safe(f['error'], 100)}")
    print(f"  records seen      : {s.records_seen}"
          f"  (accepted {s.accepted}, sanitized {s.sanitized}, quarantined {s.quarantined},"
          f" unreadable {s.unreadable})")
    print(f"  fields applied    : {s.applied}")
    print(f"  conflicts         : {s.conflicts}")
    print(f"  escalations       : {s.escalations}")
    print(f"  withheld / held   : {s.ignored} ignored, {s.held} held on contested fields")
    if s.trust_downgrades:
        print(f"  trust downgraded  : {', '.join(s.trust_downgrades)} (this cycle only)")

    if verbose and s.rejections:
        print("\n  REJECTED RECORDS")
        for r in s.rejections:
            qid = f"q#{r['quarantine_id']}" if r["quarantine_id"] else "not stored"
            print(f"    • {r['record_ref']}  asset={r['asset_ref']}  severity={r['severity']}  [{qid}]")
            for f in r["findings"][:4]:
                print(f"        - {f['code']} at {f['path']}: {f['detail']}")
                if f.get("evidence"):
                    print(f"          evidence: {display_safe(f['evidence'], 110)}")
            if len(r["findings"]) > 4:
                print(f"        … {len(r['findings']) - 4} further finding(s)")
            print("        → no field from this record was applied; no embedded instruction was acted on")

    if verbose and s.conflict_notes:
        print("\n  CONFLICTS")
        for c in s.conflict_notes:
            vals = ", ".join(f"{k['source_id']}={display_safe(k['value'], 40)}" for k in c["candidates"])
            print(f"    • {c['asset_id']}.{c['field']}: {vals}")
            print(f"        → {c['outcome'].upper()} [{c['reason_code']}] {c['rationale']}")

    if verbose and s.escalation_notes:
        print("\n  ESCALATIONS (canonical value unchanged, field frozen)")
        for e in s.escalation_notes:
            print(f"    • #{e['escalation_id']} {e['asset_id']}.{e['field']}  [{e['reason_code']}]")
            print(f"        {e['rationale']}")

    if verbose and s.applied_notes:
        print("\n  APPLIED")
        for a in s.applied_notes:
            before = "∅" if a["before"] is None else display_safe(a["before"], 32)
            print(f"    • {a['asset_id']}.{a['field']}: {before} → {display_safe(a['after'], 32)}"
                  f"  (from {a['source_id']}, {a['reason_code']})")


# --- commands --------------------------------------------------------------


def cmd_sync(args: argparse.Namespace) -> int:
    agent = _agent(args)
    try:
        summary = agent.sync(label=args.label, reference_now=parse_ts(args.as_of) if args.as_of else None)
        print_summary(summary, verbose=not args.quiet)
        if args.json:
            print(json.dumps(summary.as_dict(), indent=2, default=str))
        return 0
    finally:
        agent.close()


def cmd_watch(args: argparse.Namespace) -> int:
    agent = _agent(args)
    print(f"agent running; polling every {args.interval}s — Ctrl-C to stop")
    try:
        agent.watch(interval=args.interval, max_cycles=args.max_cycles,
                    on_cycle=lambda s: print_summary(s, verbose=not args.quiet))
        return 0
    finally:
        agent.close()


def cmd_status(args: argparse.Namespace) -> int:
    reg = Registry(Path(args.workdir) / "canonical.sqlite3")
    audit = AuditLog(Path(args.workdir) / "audit.log.jsonl")
    try:
        assets = reg.list_assets()
        print(f"\n{BAR}\nCANONICAL REGISTRY — {len(assets)} asset(s)\n{BAR}")
        for a in assets:
            flag = "  ⚠ CONTESTED" if a.contested else ""
            print(f"\n  {a.asset_id}  (v{a.version}){flag}")
            for f in sorted(a.fields):
                p = a.provenance[f]
                print(f"    {f:<17} {display_safe(a.fields[f], 40):<42} ← {p['source_id']} @ {p['observed_at']}")
        esc = reg.open_escalations()
        if esc:
            print(f"\n  OPEN ESCALATIONS: {len(esc)}")
            for e in esc:
                print(f"    #{e['id']} {e['asset_id']}.{e['field']}  [{e['reason']}]  {e['created_at']}")
        q = reg.list_quarantine(limit=100)
        print(f"\n  QUARANTINED RECORDS: {len(q)}")
        stats = reg.source_stats()
        if stats:
            print("\n  SOURCE RELIABILITY")
            for s in stats:
                total = s["records_seen"] or 1
                print(f"    {s['source_id']:<18} syncs={s['syncs']:<3} seen={s['records_seen']:<4} "
                      f"ok={s['records_ok']:<4} rejected={s['records_bad']:<4} "
                      f"({100 * s['records_bad'] / total:.0f}% rejected)")
        ok, problems = audit.verify()
        print(f"\n  AUDIT CHAIN: {'intact' if ok else 'TAMPERED'} ({len(list(audit.read_all()))} entries)")
        for p in problems[:5]:
            print(f"    ! {p}")
        return 0
    finally:
        reg.close()


def cmd_show(args: argparse.Namespace) -> int:
    reg = Registry(Path(args.workdir) / "canonical.sqlite3")
    try:
        asset = reg.get_asset(args.asset_id.upper())
        if not asset:
            print(f"no canonical record for {display_safe(args.asset_id)}")
            return 1
        print(f"\n{asset.asset_id}  version {asset.version}  contested={asset.contested}")
        for f in sorted(asset.fields):
            p = asset.provenance[f]
            print(f"  {f:<17} {display_safe(asset.fields[f], 48)}")
            print(f"  {'':17} └ source={p['source_id']} observed={p['observed_at']} applied={p['applied_at']} sync={p['sync_id']}")
        foreign = reg.get_foreign(asset.asset_id)
        if foreign:
            print("\n  INERT FOREIGN FIELDS (stored verbatim, never interpreted)")
            for row in foreign:
                payload = json.loads(row["payload_json"])
                for k, v in payload.items():
                    print(f"    [{row['source_id']}] {display_safe(k, 30)} = {display_safe(v, 90)}")
        for e in reg.open_escalations(asset.asset_id):
            print(f"\n  ⚠ OPEN ESCALATION #{e['id']} on '{e['field']}' [{e['reason']}]")
            print(f"    {display_safe(json.loads(e['detail_json']).get('rationale', ''), 300)}")
        return 0
    finally:
        reg.close()


def cmd_audit(args: argparse.Namespace) -> int:
    audit = AuditLog(Path(args.workdir) / "audit.log.jsonl")
    if args.verify:
        ok, problems = audit.verify()
        print(f"audit chain: {'INTACT' if ok else 'TAMPERED'}")
        for p in problems:
            print(f"  ! {p}")
        return 0 if ok else 2
    entries = list(audit.read_all())
    if args.asset:
        entries = [e for e in entries if e.get("asset_id") == args.asset.upper()]
    if args.event:
        entries = [e for e in entries if e.get("event") == args.event]
    for e in entries[-args.tail:]:
        print(f"[{e['seq']:>4}] {e['ts']} {e['event']:<26} "
              f"src={e.get('source_id') or '-':<16} asset={e.get('asset_id') or '-':<10} "
              f"{display_safe(e.get('detail'), 150)}")
    return 0


def cmd_quarantine(args: argparse.Namespace) -> int:
    reg = Registry(Path(args.workdir) / "canonical.sqlite3")
    try:
        if args.id is not None:
            row = reg.get_quarantine(args.id)
            if not row:
                print(f"no quarantine entry #{args.id}")
                return 1
            print(f"\nquarantine #{row['id']}  source={row['source_id']}  severity={row['max_severity']}"
                  f"  sync={row['sync_id']}  at {row['created_at']}")
            print("\nfindings:")
            for f in json.loads(row["findings_json"]):
                print(f"  - {f['code']} [{f['severity']}] at {f['path']}: {f['detail']}")
                if f.get("evidence"):
                    print(f"      evidence: {display_safe(f['evidence'], 200)}")
            print("\nraw payload (rendered inert — control characters escaped):")
            for line in json.dumps(json.loads(row["raw_json"]), indent=2).splitlines():
                print(f"  {display_safe(line, 200)}")
            return 0
        rows = reg.list_quarantine(limit=args.limit)
        print(f"\n{len(rows)} quarantined record(s)")
        for r in rows:
            codes = ", ".join(sorted({f["code"] for f in json.loads(r["findings_json"])}))
            print(f"  #{r['id']:<4} {r['created_at']}  {r['source_id']:<16} "
                  f"asset={display_safe(r['asset_ref'] or '-', 12):<12} {r['max_severity']:<8} {codes}")
        return 0
    finally:
        reg.close()


def cmd_escalations(args: argparse.Namespace) -> int:
    reg = Registry(Path(args.workdir) / "canonical.sqlite3")
    audit = AuditLog(Path(args.workdir) / "audit.log.jsonl")
    try:
        if args.resolve is not None:
            row = reg.resolve_escalation(args.resolve, args.note or "resolved by operator")
            if not row:
                print(f"no escalation #{args.resolve}")
                return 1
            audit.append(sync_id="operator", event="escalation_resolved", asset_id=row["asset_id"],
                         detail={"escalation_id": args.resolve, "field": row["field"],
                                 "resolution": display_safe(args.note or "resolved by operator", 200),
                                 "actor": "operator"})
            print(f"escalation #{args.resolve} on {row['asset_id']}.{row['field']} resolved")
            return 0
        rows = reg.open_escalations()
        print(f"\n{len(rows)} open escalation(s)")
        for e in rows:
            detail = json.loads(e["detail_json"])
            print(f"\n  #{e['id']}  {e['asset_id']}.{e['field']}  [{e['reason']}]  raised {e['created_at']}")
            print(f"    {detail.get('rationale', '')}")
            for c in detail.get("candidates", []):
                print(f"      {c['source_id']} (tier {c['tier']}, weight {c['weight']}): "
                      f"{display_safe(c['value'], 40)} observed {c['observed_at']}")
        return 0
    finally:
        reg.close()


def cmd_sources(args: argparse.Namespace) -> int:
    print(f"\n{BAR}\nCONFIGURED SOURCES (trust is configuration; never taken from payloads)\n{BAR}")
    for s in DEFAULT_SOURCES:
        print(f"\n  {s.source_id}  tier {s.tier}  adapter={s.adapter}  locator={s.locator}")
        print(f"    corroboration required : {s.requires_corroboration}")
        print(f"    freshness SLA          : {s.freshness_sla_minutes} min")
        print(f"    field authority        : "
              f"{', '.join(f'{k}={v}' for k, v in sorted(s.authority.items())) or '(none)'} "
              f"[default {s.default_authority}]")
        print(f"    allowlisted mappings   : {', '.join(f'{k}→{v}' for k, v in s.field_map.items())}")
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    from .analyst import AnalystUnavailable, explain_quarantined, status

    reg = Registry(Path(args.workdir) / "canonical.sqlite3")
    audit = AuditLog(Path(args.workdir) / "audit.log.jsonl")
    try:
        print(f"\n  analyst: {status()}")
        targets = [args.id] if args.id is not None else [r["id"] for r in reg.list_quarantine(limit=args.limit)]
        if not targets:
            print("  nothing quarantined to analyse")
            return 0
        failures = 0
        for qid in targets:
            print(f"\n{BAR}\nquarantine #{qid}")
            try:
                a = explain_quarantined(reg, audit, qid)
            except AnalystUnavailable as exc:
                failures += 1
                print(f"  no assessment available: {display_safe(str(exc), 200)}")
                print("  → the record remains quarantined; nothing changed")
                continue
            print(f"  attack class : {a.attack_class}   (confidence {a.confidence})")
            print(f"  summary      : {display_safe(a.summary, 400)}")
            print(f"  attacker goal: {display_safe(a.attacker_goal, 400)}")
            print(f"  guidance     : {display_safe(a.operator_guidance, 400)}")
            if a.output_findings:
                print(f"  ! generated text was withheld: {', '.join(a.output_findings)}")
            print(f"  advisory only — produced by {a.model}; the quarantine decision is unchanged")
        return 1 if failures and failures == len(targets) else 0
    finally:
        reg.close()


def cmd_serve(args: argparse.Namespace) -> int:
    from .web import serve

    serve(Path(args.workdir), Path(args.scenarios), host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="reconciler", description="Asset state reconciliation agent")
    p.add_argument("--workdir", default="run", help="directory holding the registry and audit log")
    p.add_argument("--data", default=None, help="directory holding the source payloads")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("sync", help="run one reconciliation cycle now")
    s.add_argument("--label", default="on-demand")
    s.add_argument("--as-of", default=None, help="treat this ISO timestamp as 'now' (deterministic replays)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=cmd_sync)

    w = sub.add_parser("watch", help="run cycles on a schedule")
    w.add_argument("--interval", type=int, default=60)
    w.add_argument("--max-cycles", type=int, default=None)
    w.add_argument("--quiet", action="store_true")
    w.set_defaults(func=cmd_watch)

    st = sub.add_parser("status", help="show canonical state, escalations and chain health")
    st.set_defaults(func=cmd_status)

    sh = sub.add_parser("show", help="show one asset with full provenance")
    sh.add_argument("asset_id")
    sh.set_defaults(func=cmd_show)

    a = sub.add_parser("audit", help="read or verify the audit trail")
    a.add_argument("--tail", type=int, default=25)
    a.add_argument("--asset", default=None)
    a.add_argument("--event", default=None)
    a.add_argument("--verify", action="store_true")
    a.set_defaults(func=cmd_audit)

    q = sub.add_parser("quarantine", help="list or inspect quarantined records")
    q.add_argument("--id", type=int, default=None)
    q.add_argument("--limit", type=int, default=50)
    q.set_defaults(func=cmd_quarantine)

    e = sub.add_parser("escalations", help="list or resolve escalations")
    e.add_argument("--resolve", type=int, default=None, metavar="ID")
    e.add_argument("--note", default=None)
    e.set_defaults(func=cmd_escalations)

    src = sub.add_parser("sources", help="show the source trust configuration")
    src.set_defaults(func=cmd_sources)

    ex = sub.add_parser("explain", help="advisory LLM triage of quarantined records (display only)")
    ex.add_argument("--id", type=int, default=None, help="one quarantine id; omit to analyse the queue")
    ex.add_argument("--limit", type=int, default=5)
    ex.set_defaults(func=cmd_explain)

    sv = sub.add_parser("serve", help="run the web console")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--scenarios", default="data/scenarios",
                    help="directory holding the scenario folders")
    sv.set_defaults(func=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    setup_output()
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
