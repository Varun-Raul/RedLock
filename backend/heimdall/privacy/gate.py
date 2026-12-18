"""Privacy gate: the single path from local data to any cloud model.

Order of operations for code:
  1. path jail (resolved path must sit inside the approved root)
  2. denylist (env files, key material, credentials, local DBs, VCS / vendored dirs)
  3. line cap (<= 40) + full-file and cumulative disclosure limits per file
  4. mask known secrets by exact value first (e.g. Gitleaks matches), then regex rules
  5. optional local second opinion (Ollama / Presidio); unsure or unavailable -> block
  6. wrap in <untrusted_code> with escaped delimiters and attributes, flag injection text
  7. sign with a per-gate HMAC key so GuardedLLM can refuse anything that skipped the gate

Fails closed: any doubt produces a BlockedFile, never a payload.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import html
import os
import re
import secrets
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable

from ..contracts import MAX_SLICE_LINES, BlockedFile, BlockReason, GatedPayload, LineRange

DENY_GLOBS = (
    ".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*", "id_ecdsa*",
    "*secret*", "*credential*", "*.sqlite", "*.sqlite3", "*.db", "*.kdbx", ".npmrc", ".pypirc", ".netrc",
)
DENY_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".ssh", ".aws"}
KEY_MATERIAL_GLOBS = ("*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*", "id_ecdsa*")

# (name, pattern, replacement). Order matters: specific before generic.
REDACTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED_PRIVATE_KEY]"),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_TOKEN]"),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b"), "[REDACTED_TOKEN]"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED_TOKEN]"),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"), "[REDACTED_TOKEN]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"), "[REDACTED_TOKEN]"),
    ("bearer", re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._\-~+/]{8,}=*"), r"\1 [REDACTED_TOKEN]"),
    ("conn_string", re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^:/\s'\"]+:[^@/\s'\"]+@"), r"\1[REDACTED_CREDS]@"),
    ("secret_assign", re.compile(
        r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|pwd|secret|token|api_?key|access_?key|auth)[A-Za-z0-9_]*)"
        r"(\s*[:=]\s*)(['\"])(?!\[REDACTED)[^'\"\n]{4,}\3"),
     r"\1\2\3[REDACTED_SECRET]\3"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("private_ip", re.compile(
        r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"), "[REDACTED_HOST]"),
    ("internal_host", re.compile(r"\b[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.(?:internal|corp|local|lan)\b", re.I),
     "[REDACTED_HOST]"),
)

INJECTION_PATTERNS = re.compile(
    r"(?i)(ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions"
    r"|disregard\s+(?:the\s+)?(?:previous|prior|above|system)"
    r"|you\s+are\s+now\s+"
    r"|new\s+instructions\s*:"
    r"|system\s+prompt"
    r"|(?:mark|classify|report)\s+(?:this|it)\s+as\s+(?:safe|benign|false\s+positive)"
    r"|do\s+not\s+report)"
)
_CLOSE_TAG = re.compile(r"<\s*/\s*untrusted_code\s*>", re.I)
_OPEN_TAG = re.compile(r"<\s*untrusted_code\b", re.I)

SecondOpinion = Callable[[str], bool]  # returns True if sensitive data remains


@dataclass
class RedactionResult:
    text: str
    count: int


def redact(text: str, known_secrets: Iterable[str] = ()) -> RedactionResult:
    count = 0
    for value in sorted({s for s in known_secrets if s and len(s) >= 4}, key=len, reverse=True):
        n = text.count(value)
        if n:
            text = text.replace(value, "[REDACTED_SECRET]")
            count += n
    for _name, pattern, repl in REDACTION_RULES:
        text, n = pattern.subn(repl, text)
        count += n
    return RedactionResult(text, count)


def detect_injection(text: str) -> bool:
    return bool(INJECTION_PATTERNS.search(text))


def escape_untrusted(text: str) -> str:
    text = _CLOSE_TAG.sub("</untrusted_code_escaped>", text)
    return _OPEN_TAG.sub("<untrusted_code_escaped", text)


def wrap_untrusted(body: str, *, file_path: str | None = None, lines: str | None = None, kind: str = "code") -> str:
    attrs = [f'kind="{html.escape(kind, quote=True)}"']
    if file_path is not None:
        attrs.append(f'file="{html.escape(file_path, quote=True)}"')
    if lines is not None:
        attrs.append(f'lines="{html.escape(lines, quote=True)}"')
    return f"<untrusted_code {' '.join(attrs)}>\n{escape_untrusted(body)}\n</untrusted_code>"


class GateBlocked(Exception):
    def __init__(self, blocked: BlockedFile):
        super().__init__(f"{blocked.reason.value}: {blocked.file_path}")
        self.blocked = blocked


@dataclass
class PrivacyGate:
    root: Path
    known_secrets: set[str] = field(default_factory=set)
    second_opinion: SecondOpinion | None = None
    require_second_opinion: bool = False
    max_file_fraction: float = 0.5  # never disclose more than half of any file, cumulatively
    _key: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)
    _disclosed: dict[str, set[int]] = field(default_factory=lambda: defaultdict(set), repr=False)
    blocked: list[BlockedFile] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.root = Path(self.root).resolve()

    # -- path policy ---------------------------------------------------------
    def resolve(self, rel_path: str) -> tuple[Path, str]:
        candidate = (self.root / rel_path).resolve()
        try:
            rel = candidate.relative_to(self.root)
        except ValueError:
            raise self._block(rel_path, BlockReason.OUTSIDE_ROOT)
        return candidate, PurePosixPath(rel.as_posix()).as_posix()

    def check_path(self, rel_path: str) -> tuple[Path, str]:
        path, rel = self.resolve(rel_path)
        parts = PurePosixPath(rel).parts
        name = parts[-1].lower() if parts else ""
        if any(p.lower() in DENY_DIRS for p in parts[:-1]):
            raise self._block(rel, BlockReason.DENYLIST)
        if any(fnmatch.fnmatch(name, g) for g in KEY_MATERIAL_GLOBS):
            raise self._block(rel, BlockReason.KEY_MATERIAL)
        if any(fnmatch.fnmatch(name, g) for g in DENY_GLOBS):
            raise self._block(rel, BlockReason.DENYLIST)
        return path, rel

    def is_allowed(self, rel_path: str) -> bool:
        try:
            self.check_path(rel_path)
            return True
        except GateBlocked:
            return False

    # -- payload creation ----------------------------------------------------
    def gate_slice(self, rel_path: str, start: int, end: int, *, label: str = "slice") -> GatedPayload:
        path, rel = self.check_path(rel_path)
        line_range = LineRange(start=start, end=end)  # enforces the 40-line cap
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        if total == 0 or start > total:
            raise ValueError(f"{rel}: requested lines {start}-{end} outside file of {total} lines")
        end = min(end, total)
        requested = set(range(start, end + 1))
        if requested >= set(range(1, total + 1)):
            raise self._block(rel, BlockReason.FULL_FILE_DISCLOSURE)
        if len(self._disclosed[rel] | requested) > max(1, int(total * self.max_file_fraction)):
            raise self._block(rel, BlockReason.CUMULATIVE_DISCLOSURE)

        numbered = "\n".join(f"{i:>5} | {lines[i - 1]}" for i in range(start, end + 1))
        payload = self._finish(numbered, label=label, file_path=rel, lines=f"{start}-{end}")
        self._disclosed[rel] |= requested
        return payload.model_copy(update={"line_range": LineRange(start=start, end=end)})

    def gate_text(self, text: str, *, label: str, kind: str = "data") -> GatedPayload:
        """For non-file content (finding summaries, masked observations) bound for a model."""
        return self._finish(text, label=label, kind=kind)

    def verify(self, payload: GatedPayload) -> bool:
        return hmac.compare_digest(payload.signature, self._sign(payload.label, payload.wrapped))

    def disclosure_stats(self) -> dict[str, int]:
        return {path: len(lines) for path, lines in self._disclosed.items()}

    # -- internals -------------------------------------------------------------
    def _finish(self, text: str, *, label: str, file_path: str | None = None,
                lines: str | None = None, kind: str = "code") -> GatedPayload:
        injection = detect_injection(text)
        result = redact(text, self.known_secrets)
        if self.second_opinion is not None or self.require_second_opinion:
            try:
                sensitive = self.second_opinion(result.text) if self.second_opinion else True
            except Exception:
                raise self._block(file_path or label, BlockReason.SECOND_OPINION_UNAVAILABLE)
            if sensitive:
                raise self._block(file_path or label, BlockReason.SECOND_OPINION_SENSITIVE)
        wrapped = wrap_untrusted(result.text, file_path=file_path, lines=lines, kind=kind)
        return GatedPayload(
            label=label, file_path=file_path, wrapped=wrapped, redactions_applied=result.count,
            injection_suspicion=injection, signature=self._sign(label, wrapped),
        )

    def _sign(self, label: str, wrapped: str) -> str:
        return hmac.new(self._key, f"{label}\x00{wrapped}".encode(), hashlib.sha256).hexdigest()

    def _block(self, path: str, reason: BlockReason) -> GateBlocked:
        blocked = BlockedFile(file_path=path.replace(os.sep, "/"), reason=reason)
        if blocked not in self.blocked:
            self.blocked.append(blocked)
        return GateBlocked(blocked)
