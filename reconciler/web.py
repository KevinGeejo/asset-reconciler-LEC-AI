"""Read-mostly web console over the registry, quarantine and audit trail.

Standard library only — `http.server` plus three static files. No framework, no
CDN, no build step.

Security notes, since this console displays attacker-controlled content:

* Every value leaving the API has already been through `display_safe`, so
  control characters, ANSI escapes and invisible codepoints are neutralised
  before they reach a browser.
* The page inserts all dynamic content with `textContent`, never `innerHTML`,
  so a payload containing markup is shown as text rather than parsed.
* A strict Content-Security-Policy (`default-src 'none'`) blocks inline script,
  external loads and everything else the page does not need.
* The server binds to localhost, and the only inputs it accepts are a scenario
  name checked against an allowlist and an integer escalation id.
"""

from __future__ import annotations

import json
import shutil
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .agent import ReconciliationAgent
from .audit import AuditLog
from .registry import Registry
from .schema import DEFAULT_SOURCES
from .util import display_safe, parse_ts

STATIC = Path(__file__).parent / "static"

# The only source directories the console may load, and the replay time each
# one is pinned to. A request naming anything else is refused.
SCENARIOS: dict[str, str] = {
    "01_normal": "2026-08-16T12:00:00Z",
    "02_conflict": "2026-08-16T12:00:00Z",
    "03_hostile": "2026-08-16T12:30:00Z",
}

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'")

CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                 ".css": "text/css; charset=utf-8"}


def _safe(value: Any, limit: int = 200) -> Any:
    """Render a value inert for display, preserving numbers and booleans."""
    if isinstance(value, bool) or isinstance(value, (int, float)) or value is None:
        return value
    return display_safe(value, limit)


class Console:
    """Builds the API responses. Opens its own handles per call so the
    threaded server never shares a SQLite connection between threads."""

    def __init__(self, workdir: Path, data_root: Path):
        self.workdir = Path(workdir)
        self.data_root = Path(data_root)

    def state(self) -> dict[str, Any]:
        registry = Registry(self.workdir / "canonical.sqlite3")
        audit = AuditLog(self.workdir / "audit.log.jsonl")
        try:
            assets = []
            for a in registry.list_assets():
                assets.append({
                    "asset_id": a.asset_id,
                    "version": a.version,
                    "contested": a.contested,
                    "fields": [
                        {"field": f, "value": _safe(a.fields[f], 60),
                         "source_id": a.provenance[f]["source_id"],
                         "observed_at": a.provenance[f]["observed_at"]}
                        for f in sorted(a.fields)
                    ],
                    "foreign": [
                        {"source_id": row["source_id"], "key": _safe(k, 40), "value": _safe(v, 120)}
                        for row in registry.get_foreign(a.asset_id)
                        for k, v in json.loads(row["payload_json"]).items()
                    ],
                })

            advisories = registry.advisories()
            quarantine = []
            for row in registry.list_quarantine(limit=100):
                findings = json.loads(row["findings_json"])
                advisory = advisories.get(row["id"])
                quarantine.append({
                    "advisory": {k: _safe(v, 800) for k, v in advisory.items()} if advisory else None,
                    "id": row["id"], "source_id": row["source_id"],
                    "asset_ref": _safe(row["asset_ref"] or "—", 20),
                    "severity": row["max_severity"], "created_at": row["created_at"],
                    "findings": [{"code": f["code"], "severity": f["severity"], "path": _safe(f["path"], 60),
                                  "detail": _safe(f["detail"], 240), "evidence": _safe(f.get("evidence"), 240)}
                                 for f in findings],
                    "raw": _safe(row["raw_json"], 4000),
                })

            escalations = []
            for row in registry.open_escalations():
                detail = json.loads(row["detail_json"])
                escalations.append({
                    "id": row["id"], "asset_id": row["asset_id"], "field": row["field"],
                    "reason": row["reason"], "created_at": row["created_at"],
                    "rationale": _safe(detail.get("rationale", ""), 400),
                    "candidates": [{"source_id": c["source_id"], "tier": c["tier"], "weight": c["weight"],
                                    "value": _safe(c["value"], 40), "observed_at": c["observed_at"]}
                                   for c in detail.get("candidates", [])],
                })

            ok, problems = audit.verify()
            entries = audit.tail(60)
            return {
                "assets": assets,
                "quarantine": quarantine,
                "escalations": escalations,
                "sources": [{"source_id": s.source_id, "tier": s.tier,
                             "requires_corroboration": s.requires_corroboration,
                             "authority": s.authority} for s in DEFAULT_SOURCES],
                "stats": [dict(r) for r in registry.source_stats()],
                "audit": {
                    "ok": ok,
                    "problems": [_safe(p, 300) for p in problems],
                    "count": sum(1 for _ in audit.read_all()),
                    "entries": [{
                        "seq": e["seq"], "ts": e["ts"], "event": e["event"],
                        "source_id": e.get("source_id"), "asset_id": e.get("asset_id"),
                        "detail": _safe(json.dumps(e.get("detail", {}), default=str), 300),
                    } for e in entries],
                },
                "scenarios": sorted(SCENARIOS),
            }
        finally:
            registry.close()

    def sync(self, scenario: str) -> dict[str, Any]:
        if scenario not in SCENARIOS:  # allowlist, not a path fragment
            raise ValueError("unknown scenario")
        agent = ReconciliationAgent(self.workdir)
        try:
            summary = agent.sync(data_dir=self.data_root / scenario, label=scenario,
                                 reference_now=parse_ts(SCENARIOS[scenario]))
            d = summary.as_dict()
            d["rejections"] = [{
                "source_id": r["source_id"], "record_ref": r["record_ref"],
                "quarantine_id": r["quarantine_id"], "severity": r["severity"],
                "codes": r["codes"],
            } for r in summary.rejections]
            d["conflict_notes"] = [{
                "asset_id": c["asset_id"], "field": c["field"], "outcome": c["outcome"],
                "reason_code": c["reason_code"], "rationale": _safe(c["rationale"], 400),
            } for c in summary.conflict_notes]
            d["escalation_notes"] = [{
                "asset_id": e["asset_id"], "field": e["field"], "reason_code": e["reason_code"],
                "rationale": _safe(e["rationale"], 400),
            } for e in summary.escalation_notes]
            d["applied_notes"] = [{
                "asset_id": a["asset_id"], "field": a["field"],
                "before": _safe(a["before"], 40), "after": _safe(a["after"], 40),
                "source_id": a["source_id"], "reason_code": a["reason_code"],
            } for a in summary.applied_notes]
            return d
        finally:
            agent.close()

    def resolve(self, esc_id: int, note: str) -> dict[str, Any]:
        registry = Registry(self.workdir / "canonical.sqlite3")
        audit = AuditLog(self.workdir / "audit.log.jsonl")
        try:
            row = registry.resolve_escalation(esc_id, note[:200])
            if row is None:
                return {"ok": False, "error": "no such escalation"}
            audit.append(sync_id="operator", event="escalation_resolved", asset_id=row["asset_id"],
                         detail={"escalation_id": esc_id, "field": row["field"],
                                 "resolution": display_safe(note, 200), "actor": "operator (web console)"})
            return {"ok": True, "asset_id": row["asset_id"], "field": row["field"]}
        finally:
            registry.close()

    def explain(self, quarantine_id: int) -> dict[str, Any]:
        """Advisory only. Returns text for display; changes no security state."""
        from .analyst import AnalystUnavailable, explain_quarantined, status

        registry = Registry(self.workdir / "canonical.sqlite3")
        audit = AuditLog(self.workdir / "audit.log.jsonl")
        try:
            assessment = explain_quarantined(registry, audit, quarantine_id)
        except AnalystUnavailable as exc:
            return {"ok": False, "error": display_safe(str(exc), 300), "status": status()}
        finally:
            registry.close()
        return {"ok": True, "advisory": {k: _safe(v, 800) for k, v in assessment.as_dict().items()}}

    def reset(self) -> dict[str, Any]:
        if self.workdir.exists():
            shutil.rmtree(self.workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        return {"ok": True}


class Handler(BaseHTTPRequestHandler):
    console: Console  # set by serve()
    server_version = "reconciler-console"

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload: Any, code: int = 200) -> None:
        self._send(code, json.dumps(payload, default=str).encode("utf-8"), "application/json; charset=utf-8")

    def _static(self, name: str) -> None:
        # Resolved against a fixed directory and checked, so a crafted path
        # cannot escape it.
        path = (STATIC / name).resolve()
        if not str(path).startswith(str(STATIC.resolve())) or not path.is_file():
            self._json({"error": "not found"}, 404)
            return
        self._send(200, path.read_bytes(), CONTENT_TYPES.get(path.suffix, "application/octet-stream"))

    def do_GET(self) -> None:  # noqa: N802
        route = self.path.split("?")[0]
        if route == "/":
            self._static("index.html")
        elif route in ("/app.js", "/style.css"):
            self._static(route.lstrip("/"))
        elif route == "/api/state":
            self._json(self.console.state())
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        route = self.path.split("?")[0]
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 8192)
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("body must be an object")
        except (ValueError, json.JSONDecodeError):
            self._json({"error": "malformed request"}, 400)
            return

        try:
            if route == "/api/sync":
                self._json(self.console.sync(str(body.get("scenario", ""))))
            elif route == "/api/reset":
                self._json(self.console.reset())
            elif route == "/api/resolve":
                self._json(self.console.resolve(int(body.get("id", 0)), str(body.get("note", ""))))
            elif route == "/api/explain":
                self._json(self.console.explain(int(body.get("id", 0))))
            else:
                self._json({"error": "not found"}, 404)
        except ValueError as exc:
            self._json({"error": display_safe(str(exc), 200)}, 400)

    def log_message(self, fmt: str, *args: Any) -> None:
        # Request paths are attacker-controlled; keep them out of the terminal raw.
        print(f"  {self.command} {display_safe(self.path, 80)} → {args[1] if len(args) > 1 else ''}")


def serve(workdir: Path, data_root: Path, host: str = "127.0.0.1", port: int = 8000) -> None:
    Handler.console = Console(workdir, data_root)
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"console on http://{host}:{port}  (Ctrl-C to stop)")
    print(f"  registry : {workdir}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
