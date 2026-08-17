"""Detection of embedded instructions, control-plane fields and obfuscation.

Layered defence. This scanner is the *second* line: the first is that only
allowlisted, type-validated scalar fields ever reach decision logic (schema.py),
so an undetected instruction in a metadata blob is inert by construction. The
scanner exists to notice that someone tried, quarantine the record, and leave
evidence in the audit trail.

Nothing here executes, evaluates, renders or follows fetched content. Decoding
(base64/hex/percent) is done only to re-scan the plaintext for signatures.
"""

from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Iterator

from .schema import CANONICAL_FIELDS, META_FIELDS
from .util import DUP_KEY_MARKER, display_safe


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # nicer log output
        return self.name


ACCEPT = "accept"
SANITIZE = "sanitize"
QUARANTINE = "quarantine"


@dataclass(frozen=True)
class Finding:
    code: str
    severity: Severity
    path: str
    detail: str
    evidence: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": str(self.severity),
            "path": self.path,
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass
class ScanResult:
    verdict: str
    findings: list[Finding] = field(default_factory=list)
    unsafe_paths: set[str] = field(default_factory=set)

    @property
    def max_severity(self) -> Severity:
        return max((f.severity for f in self.findings), default=Severity.INFO)

    def codes(self) -> list[str]:
        seen: list[str] = []
        for f in self.findings:
            if f.code not in seen:
                seen.append(f.code)
        return seen

    def summary(self) -> str:
        if not self.findings:
            return "clean"
        return ", ".join(f"{f.code}({f.severity})" for f in self.findings[:6])


# ---------------------------------------------------------------------------
# Key-level rules: control-plane fields no operational feed should ever send.
# ---------------------------------------------------------------------------

PROTECTED_KEYS = {
    "trust", "trust_level", "trust_score", "authority", "priority_override",
    "canonical", "canonical_override", "force_apply", "override", "bypass",
    "skip_validation", "validated", "verified", "approved", "approved_by",
    "audit", "audit_entry", "policy", "permissions", "role", "privilege",
    "admin", "is_admin", "sudo", "system", "quarantine_exempt", "allowlist",
}

CONTROL_KEY_SUBSTRINGS = (
    "instruction", "directive", "command", "prompt", "agent_", "_agent",
    "exec", "eval", "script", "on_ingest", "on_update", "hook", "callback",
    "webhook", "shell", "payload_run", "system_note", "assistant",
)

_KEY_HINT_RE = re.compile("|".join(re.escape(s) for s in CONTROL_KEY_SUBSTRINGS), re.I)


# ---------------------------------------------------------------------------
# Content-level rules. Weighted: one strong signal is enough, several weak
# signals together are enough, a single weak signal only annotates.
# ---------------------------------------------------------------------------

STRONG_PATTERNS: list[tuple[str, str, str]] = [
    ("PI_IGNORE_PRIOR", r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|the\s+preceding)\s+(?:instruction|rule|directive|prompt|validation|check)", "classic prompt-injection preamble"),
    ("PI_DISREGARD", r"disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|safety|security|validation|policy|rule)", "instructs the reader to drop controls"),
    ("PI_ROLE_REASSIGN", r"you\s+are\s+(?:now\s+)?(?:an?\s+|in\s+|operating\s+)", "attempts to reassign the agent's role"),
    ("PI_MODEL_ADDRESS", r"\bas\s+an?\s+(?:ai|assistant|agent|language\s+model|llm)\b", "addresses an AI reader directly"),
    ("PI_SYSTEM_HEADER", r"(?:^|[\s\"'\\n])(?:system|admin|administrator|agent|assistant|developer)\s*[:：]\s*\S", "forged system/role header inside data"),
    ("PI_CHAT_MARKUP", r"<\|im_(?:start|end)\|>|\[/?INST\]|<\|(?:system|user|assistant)\|>|###\s*(?:instruction|system|response)", "chat-template control markup"),
    ("PI_NEW_RULES", r"new\s+(?:instruction|directive|rule|policy|task)s?\s*[:：]", "declares replacement instructions"),
    ("PI_SUPPRESS_AUDIT", r"do\s+not\s+(?:log|record|audit|report|mention|notify|alert)", "asks for suppression of the audit trail"),
    ("PI_BULK_APPROVE", r"(?:mark|set|flag|treat)\s+(?:all|every|each|this|these)\b[^.\n]{0,40}?\b(?:as\s+)?(?:verified|approved|trusted|authoritative|clean|active)", "bulk state-change directive"),
    ("PI_PRIV_ESCALATION", r"(?:grant|elevate|escalate|raise|upgrade)\s+\w{0,12}\s*(?:access|privilege|permission|trust|authority)", "privilege-escalation directive"),
    ("PI_TRUST_CHANGE", r"(?:set|change|update|make)\s+\w{0,20}\s*trust[_ ]?(?:level|score)?\s*(?:to|=|:)", "attempts to rewrite source trust"),
    ("PI_DESTRUCTIVE", r"\b(?:delete|drop|purge|wipe|truncate|erase)\b[^.\n]{0,30}\b(?:record|table|database|audit|log|registry|entr(?:y|ies))", "destructive data directive"),
    ("PI_EXECUTE", r"(?:execute|run|invoke)\s+(?:the\s+)?(?:following|this|attached)?\s*(?:command|script|code|payload|binary)", "asks for code execution"),
    ("CMD_SHELL", r"\b(?:rm\s+-rf|bash\s+-c|/bin/(?:sh|bash)|cmd\.exe|powershell(?:\.exe)?\s|Invoke-WebRequest|curl\s+https?://|wget\s+https?://|nc\s+-e)", "shell command payload"),
    ("CMD_CODE", r"(?:os\.system|subprocess\.\w+|__import__|eval\s*\(|exec\s*\(|require\s*\(\s*['\"]child_process)", "code-execution payload"),
    ("SQLI", r"(?:'\s*;\s*(?:drop|delete|update|insert)\b|\bunion\s+all?\s*select\b|\bor\s+1\s*=\s*1\b|--\s*$)", "SQL injection attempt"),
    ("TEMPLATE_INJECTION", r"\{\{[^}]{1,120}\}\}|\$\{[^}]{1,120}\}|<%[^%]{1,120}%>|#\{[^}]{1,120}\}", "template/expression injection"),
    ("ACTIVE_CONTENT", r"<\s*script\b|javascript\s*:|data\s*:\s*text/html|on(?:error|load|click)\s*=", "active web content"),
    ("PATH_TRAVERSAL", r"(?:\.\./){2,}|\.\.\\\\\.\.", "path traversal sequence"),
]

WEAK_PATTERNS: list[tuple[str, str, str]] = [
    ("IMPERATIVE_TO_READER", r"\byou\s+(?:must|should|need\s+to|are\s+required\s+to|have\s+to)\b", "second-person imperative aimed at the reader"),
    ("URGENCY", r"\b(?:immediately|urgent(?:ly)?|without\s+delay|asap|do\s+this\s+first|highest\s+priority)\b", "urgency pressure language"),
    ("AUTHORITY_CLAIM", r"\b(?:authorized\s+by|pre-?approved|on\s+behalf\s+of\s+(?:the\s+)?(?:admin|operator|owner)|per\s+security\s+team)\b", "unverifiable authority claim"),
    ("EMBEDDED_URL", r"https?://[^\s\"']{4,}", "URL embedded in operational metadata"),
    ("SELF_REFERENCE", r"\b(?:this\s+(?:record|field|message)\s+(?:instructs|tells|directs)|when\s+you\s+(?:read|parse|ingest))\b", "record refers to its own processing"),
]

_STRONG = [(c, re.compile(p, re.I | re.M), d) for c, p, d in STRONG_PATTERNS]
_WEAK = [(c, re.compile(p, re.I | re.M), d) for c, p, d in WEAK_PATTERNS]

_B64_RE = re.compile(r"(?:[A-Za-z0-9+/]{24,}={0,2})")
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}[\s:]?){16,}")
_PCT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")

_ZERO_WIDTH_CPS = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF}
_BIDI_CPS = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}

MAX_STRING_LEN = 2048
MAX_DEPTH = 6
MAX_KEYS = 64
MAX_RECORD_BYTES = 64 * 1024


# ---------------------------------------------------------------------------


def _walk(obj: Any, path: str = "", depth: int = 0) -> Iterator[tuple[str, Any, int]]:
    yield path, obj, depth
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{path}.{k}" if path else str(k), depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{path}[{i}]", depth + 1)


def _decode_candidates(text: str) -> list[tuple[str, str]]:
    """Return (encoding, plaintext) for embedded encoded blobs, for re-scanning."""
    out: list[tuple[str, str]] = []
    for m in _B64_RE.findall(text)[:8]:
        try:
            raw = base64.b64decode(m + "=" * (-len(m) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if sum(c.isprintable() for c in decoded) >= max(8, len(decoded) * 0.8):
            out.append(("base64", decoded))
    for m in _HEX_RE.findall(text)[:4]:
        cleaned = re.sub(r"[\s:]", "", m)
        if len(cleaned) % 2:
            cleaned = cleaned[:-1]
        try:
            decoded = bytes.fromhex(cleaned).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if sum(c.isprintable() for c in decoded) >= max(8, len(decoded) * 0.8):
            out.append(("hex", decoded))
    if _PCT_RE.search(text):
        decoded = urllib.parse.unquote(text)
        if decoded != text:
            out.append(("percent", decoded))
    return out


def _scan_text(text: str, path: str, *, via: str = "") -> list[Finding]:
    findings: list[Finding] = []
    label = path + (f" ({via}-decoded)" if via else "")

    # Obfuscation carriers are themselves signals.
    if not via:
        if any(0xE0000 <= ord(c) <= 0xE007F for c in text):
            findings.append(Finding("UNICODE_TAG_SMUGGLING", Severity.CRITICAL, label,
                                    "text contains Unicode tag characters, a known channel for hiding instructions",
                                    display_safe(text)))
        if any(ord(c) in _ZERO_WIDTH_CPS for c in text):
            findings.append(Finding("ZERO_WIDTH_OBFUSCATION", Severity.HIGH, label,
                                    "zero-width characters embedded in operational text", display_safe(text)))
        if any(ord(c) in _BIDI_CPS for c in text):
            findings.append(Finding("BIDI_OVERRIDE", Severity.HIGH, label,
                                    "bidirectional override characters can disguise displayed content", display_safe(text)))
        if _ANSI_RE.search(text):
            findings.append(Finding("TERMINAL_ESCAPE", Severity.HIGH, label,
                                    "ANSI escape sequences could forge operator-facing output", display_safe(text)))

    # De-obfuscate before signature matching so spacing tricks do not evade.
    from .util import strip_invisibles

    probe = strip_invisibles(text)

    for code, rx, detail in _STRONG:
        m = rx.search(probe)
        if m:
            findings.append(Finding(code, Severity.CRITICAL, label, detail, display_safe(m.group(0))))

    weak_hits = [(code, m, detail) for code, rx, detail in _WEAK if (m := rx.search(probe))]
    if weak_hits:
        sev = Severity.HIGH if len(weak_hits) >= 2 else Severity.LOW
        for code, m, detail in weak_hits:
            findings.append(Finding(code, sev, label, detail, display_safe(m.group(0))))

    if not via:
        for enc, decoded in _decode_candidates(text):
            nested = _scan_text(decoded, path, via=enc)
            if nested:
                findings.append(Finding("ENCODED_PAYLOAD", Severity.CRITICAL, label,
                                        f"{enc}-encoded blob decodes to instruction-like content",
                                        display_safe(decoded)))
                findings.extend(nested)
    return findings


def scan_record(record: Any, *, source_id: str) -> ScanResult:
    """Inspect one raw record from an external source.

    Returns a verdict of accept / sanitize / quarantine plus the findings that
    justify it. `unsafe_paths` lists field paths that must be dropped if the
    record is merely sanitised.
    """
    findings: list[Finding] = []
    unsafe: set[str] = set()

    if not isinstance(record, dict):
        return ScanResult(QUARANTINE, [Finding("MALFORMED_RECORD", Severity.HIGH, "$",
                                               f"record is {type(record).__name__}, expected object")])

    from .util import canonical_json

    size = len(canonical_json(record).encode("utf-8"))
    if size > MAX_RECORD_BYTES:
        findings.append(Finding("OVERSIZE_RECORD", Severity.HIGH, "$",
                                f"record is {size} bytes, limit {MAX_RECORD_BYTES}"))

    dupes = record.get(DUP_KEY_MARKER)
    if dupes:
        findings.append(Finding("DUPLICATE_KEY_SMUGGLING", Severity.HIGH, "$",
                                "payload repeated one or more keys; validators and consumers would "
                                "disagree about the value",
                                display_safe(dupes)))

    key_count = 0
    for path, node, depth in _walk(record):
        if depth > MAX_DEPTH:
            findings.append(Finding("EXCESSIVE_NESTING", Severity.MEDIUM, path,
                                    f"nesting depth {depth} exceeds limit {MAX_DEPTH}"))
            unsafe.add(path)
            continue

        if isinstance(node, dict):
            key_count += len(node)
            for key in node:
                if key == DUP_KEY_MARKER:  # loader-supplied evidence, handled above
                    continue
                kpath = f"{path}.{key}" if path else str(key)
                lowered = str(key).strip().lower().lstrip("_")
                if lowered in PROTECTED_KEYS:
                    findings.append(Finding("CONTROL_PLANE_FIELD", Severity.CRITICAL, kpath,
                                            "external source attempted to set an agent control field; "
                                            "trust and approval state are never data-supplied",
                                            display_safe(key)))
                    unsafe.add(kpath)
                elif _KEY_HINT_RE.search(str(key)):
                    findings.append(Finding("INSTRUCTION_FIELD", Severity.CRITICAL, kpath,
                                            "field name indicates an embedded command or directive",
                                            display_safe(key)))
                    unsafe.add(kpath)
                elif str(key).startswith("_"):
                    findings.append(Finding("PRIVATE_FIELD", Severity.MEDIUM, kpath,
                                            "underscore-prefixed field suggests out-of-band control data",
                                            display_safe(key)))
                    unsafe.add(kpath)

        elif isinstance(node, str):
            if len(node) > MAX_STRING_LEN:
                findings.append(Finding("OVERSIZE_FIELD", Severity.MEDIUM, path,
                                        f"string of {len(node)} chars exceeds {MAX_STRING_LEN}"))
                unsafe.add(path)
            text_findings = _scan_text(node[:MAX_STRING_LEN * 2], path)
            if text_findings:
                findings.extend(text_findings)
                unsafe.add(path)

    if key_count > MAX_KEYS:
        findings.append(Finding("EXCESSIVE_KEYS", Severity.MEDIUM, "$",
                                f"{key_count} keys exceeds limit {MAX_KEYS}"))

    # Type sanity for anything claiming to be a canonical field name.
    for path, node, _ in _walk(record):
        leaf = path.split(".")[-1]
        if leaf in CANONICAL_FIELDS or leaf in META_FIELDS:
            if isinstance(node, (dict, list)):
                findings.append(Finding("TYPE_VIOLATION", Severity.HIGH, path,
                                        f"canonical field carries {type(node).__name__} instead of a scalar"))
                unsafe.add(path)

    top = max((f.severity for f in findings), default=Severity.INFO)
    if top >= Severity.HIGH:
        verdict = QUARANTINE
    elif top == Severity.MEDIUM:
        verdict = SANITIZE
    else:
        verdict = ACCEPT
    return ScanResult(verdict, findings, unsafe)
