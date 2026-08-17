"""Source adapters and safe parsing of fetched payloads.

Two adapters are provided: a JSON file (used by the scenarios) and a plain HTTP
GET. Both go through the same hardened loader:

* size-capped read, so a source cannot exhaust memory;
* `json.loads` only — never `eval`, `pickle`, `yaml.load` or a template engine;
* duplicate-key detection, because a repeated key is a real smuggling trick
  (validators see one value, consumers see the other);
* the payload envelope is treated as data, so an unexpected shape is a fetch
  error rather than a crash.
"""

from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .schema import SourceConfig
from .util import DUP_KEY_MARKER, digest, iso, now

MAX_PAYLOAD_BYTES = 4 * 1024 * 1024
HTTP_TIMEOUT = 10


class FetchError(RuntimeError):
    pass


@dataclass
class SourceReport:
    source_id: str
    fetched_at: str
    records: list[Any]
    payload_digest: str
    anomalies: list[str] = field(default_factory=list)


def _object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    dupes: list[str] = []
    for k, v in pairs:
        if k in seen:
            # A repeated key is a smuggling technique: a validator reads one
            # value, a downstream consumer reads the other. Keep the evidence
            # on the record instead of silently taking the last value.
            dupes.append(k)
        seen[k] = v
    if dupes:
        seen[DUP_KEY_MARKER] = sorted(set(dupes))
    return seen


def parse_json_safely(text: str) -> tuple[Any, list[str]]:
    """Parse JSON with duplicate-key detection. Raises FetchError on bad JSON."""
    try:
        data = json.loads(text, object_pairs_hook=_object_pairs)
    except json.JSONDecodeError as exc:
        raise FetchError(f"payload is not valid JSON: {exc.msg} at line {exc.lineno}") from None

    anomalies: list[str] = []

    def sweep(node: Any, path: str = "$") -> None:
        if isinstance(node, dict):
            dupes = node.get(DUP_KEY_MARKER)
            if dupes:
                anomalies.append(f"duplicate keys at {path}: {dupes}")
            for k, v in list(node.items()):
                if k != DUP_KEY_MARKER:
                    sweep(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                sweep(v, f"{path}[{i}]")

    sweep(data)
    return data, anomalies


def _extract_records(data: Any) -> list[Any]:
    """Accept either a bare list or an envelope with a records/assets/items key."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("records", "assets", "items", "data"):
            value = data.get(key)
            if isinstance(value, list):
                return value
    raise FetchError("payload does not contain a list of records")


def fetch(config: SourceConfig, base_dir: Path) -> SourceReport:
    if config.adapter == "jsonfile":
        path = Path(base_dir) / config.locator
        if not path.exists():
            raise FetchError(f"source file not found: {path}")
        if path.stat().st_size > MAX_PAYLOAD_BYTES:
            raise FetchError(f"payload exceeds {MAX_PAYLOAD_BYTES} bytes")
        text = path.read_text(encoding="utf-8", errors="replace")
    elif config.adapter == "http":
        req = urllib.request.Request(config.locator, headers={"Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:  # noqa: S310 - configured locator
                raw = resp.read(MAX_PAYLOAD_BYTES + 1)
        except Exception as exc:  # network errors are operational, not fatal
            raise FetchError(f"HTTP fetch failed: {type(exc).__name__}: {exc}") from None
        if len(raw) > MAX_PAYLOAD_BYTES:
            raise FetchError(f"payload exceeds {MAX_PAYLOAD_BYTES} bytes")
        text = raw.decode("utf-8", errors="replace")
    else:
        raise FetchError(f"unknown adapter {config.adapter!r}")

    data, anomalies = parse_json_safely(text)
    records = _extract_records(data)

    # An envelope may *claim* things about itself (version, trust, priority).
    # We record the claim and ignore it; trust comes from configuration only.
    if isinstance(data, dict):
        for claim in ("trust", "trust_level", "priority", "authority", "override"):
            if claim in data:
                anomalies.append(f"envelope carried self-asserted '{claim}' field; ignored")

    return SourceReport(
        source_id=config.source_id,
        fetched_at=iso(now()),
        records=records,
        payload_digest=digest(records),
        anomalies=anomalies,
    )
