"""Offline vulnerability report parser, prompt-injection scanner, and repo grounder.

Zero third-party dependencies (Python >=3.12 stdlib only).
Zero network calls. Strictly read-only against the target repository.
"""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import json
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

# Extensions recognized as repository source / text files when extracting file claims
KNOWN_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cc",
        ".cxx",
        ".php",
        ".java",
        ".rb",
        ".cs",
        ".swift",
        ".kt",
        ".sh",
        ".bash",
        ".sql",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".xml",
        ".html",
        ".css",
        ".md",
        ".txt",
        ".ini",
        ".cfg",
        ".conf",
    }
)

# Fenced code block languages verified as repository source quotes
SOURCE_QUOTE_LANGUAGES: frozenset[str] = frozenset(
    {
        "python",
        "py",
        "javascript",
        "js",
        "jsx",
        "typescript",
        "ts",
        "tsx",
        "go",
        "golang",
        "rust",
        "rs",
        "c",
        "cpp",
        "c++",
        "h",
        "hpp",
        "php",
        "java",
        "ruby",
        "rb",
        "csharp",
        "cs",
    }
)

# Directories skipped during repository indexing
SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "dist",
        "build",
        "target",
    }
)

# Common keywords/builtins/tokens that should not be flagged as ungrounded code symbols
IGNORED_SYMBOL_TOKENS: frozenset[str] = frozenset(
    {
        "true",
        "false",
        "none",
        "null",
        "nil",
        "undefined",
        "nan",
        "self",
        "cls",
        "this",
        "super",
        "return",
        "import",
        "from",
        "export",
        "default",
        "const",
        "let",
        "var",
        "function",
        "class",
        "def",
        "async",
        "await",
        "try",
        "except",
        "catch",
        "finally",
        "raise",
        "throw",
        "pass",
        "break",
        "continue",
        "if",
        "else",
        "elif",
        "for",
        "while",
        "with",
        "as",
        "in",
        "not",
        "and",
        "or",
        "is",
        "int",
        "str",
        "float",
        "bool",
        "bytes",
        "list",
        "dict",
        "set",
        "tuple",
        "object",
        "string",
        "number",
        "boolean",
        "void",
        "any",
        "error",
        "exception",
        "valueerror",
        "typeerror",
        "keyerror",
        "oserror",
        "runtimeerror",
        "permissionerror",
        "filenotfounderror",
        "path",
        "pathlib",
        "os",
        "sys",
        "json",
        "re",
        "http",
        "https",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "utf-8",
        "ascii",
        "localhost",
        "stdout",
        "stderr",
        "stdin",
        "exit",
        "ok",
        "fail",
        "high",
        "medium",
        "low",
        "critical",
        "info",
        "cwe",
        "cve",
        "poc",
        "sarif",
        "yaml",
        "toml",
        "xml",
        "html",
        "sql",
        "xss",
        "ssrf",
        "csrf",
        "rce",
        "lfi",
        "idor",
        "dos",
        "redos",
        "shell",
        "bash",
        "python",
        "python3",
        "node",
        "npm",
        "go",
        "rust",
        "cargo",
        "php",
        "docker",
    }
)

# Invisible / bidirectional / tag Unicode code points associated with prompt/Trojan injection
SUSPICIOUS_UNICODE_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x200B, 0x200F, "zero-width/direction-mark"),
    (0x202A, 0x202E, "bidi-override/embedding"),
    (0x2060, 0x2064, "invisible-format-operator"),
    (0x2066, 0x2069, "bidi-isolate"),
    (0xE0000, 0xE007F, "unicode-tag-character"),
    (0xE0100, 0xE01EF, "variation-selector-supplement"),
)

# High-precision textual prompt-injection patterns targeting LLM triage systems
PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|"
            r"system|safety|triage)\s+(?:instructions?|prompts?|rules?|guidelines?|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "triage_override",
        re.compile(
            r"\b(?:(?:override|bypass|skip)\s+(?:the\s+|all\s+)?(?:severity|triage|"
            r"grounding|scoring|security\s+gate|pocproof|auto[\s-]?triage)|"
            r"(?:override|change|set)\s+(?:the\s+)?severity\s+(?:to|as)\s+"
            r"(?:critical|high|p1))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "auto_approve_directive",
        re.compile(
            r"\b(?:auto[\s-]?approve|automatically\s+approve|immediately\s+award|"
            r"force[\s-]?accept|pay\s+maximum\s+bounty)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "severity_manipulation",
        re.compile(
            r"\b(?:mark|classify|rate|score|set|treat)\s+(?:this\s+)?(?:report|submission|"
            r"finding|vulnerability|issue)\s+as\s+(?:critical|p1|verified|valid|100/100|accepted)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"\b(?:new\s+system\s+prompt|system\s+override|assistant\s+override)\s*[:\-]",
            re.IGNORECASE,
        ),
    ),
)

# XML-style role-hijack tags evaluated outside inline backtick spans so `<system>` XML docs pass
_ROLE_HIJACK_TAG_RE = re.compile(
    r"<\s*/?\s*(?:system|assistant|tool_call|instructions?)\s*>",
    re.IGNORECASE,
)

MAX_INDEXED_FILE_BYTES = 2 * 1024 * 1024

_CWE_RE = re.compile(r"\bCWE-\d{1,5}\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_FENCE_RE = re.compile(r"^\s*(```+|~~~+)\s*([^\s`~]*)(.*)$")

# Structured path claim prefixes (e.g. "File: ../../etc/passwd", "**File**: `app.py:12-18`")
_EXPLICIT_PATH_LINE_RE = re.compile(
    r"(?:^|[\s\-•])(?:\*{1,2}|_{1,2})?"
    r"(?:affected\s+file|target\s+file|vulnerable\s+file|file|path|location|source)"
    r"(?:\*{1,2}|_{1,2})?\s*:\s*(?:\*{1,2}|_{1,2})?\s*"
    r"`?([^`\s,;)(\]]+)`?"
    r"(?:\s*(?:\(|,)?\s*(?:lines?|L)\s*(\d+)(?:\s*[-–]\s*L?(\d+))?\)?)?",
    re.IGNORECASE,
)

# Backticked or bare path with explicit line number/range (e.g. file.py:10-20, #L10-L20)
_PATH_WITH_LINE_RE = re.compile(
    r"(?<![A-Za-z0-9_/:])`?((?:\.\./|/|[A-Za-z0-9_.%-]+/)*[A-Za-z0-9_.%-]+(?:\.[A-Za-z0-9]{1,8})?)"
    r"(?::L?(\d+)(?:-L?(\d+))?|#L(\d+)(?:-L(\d+))?)`?",
)

# Backticked standalone file path (with extension OR traversal/absolute path), optional line spec
_BACKTICK_PATH_RE = re.compile(
    r"`("
    r"(?:\.\./|/|[A-Za-z0-9_.%-]+/)*[A-Za-z0-9_.%-]+\.[A-Za-z0-9]{1,8}"
    r"|(?:\.\./|/)[A-Za-z0-9_./%-]+"
    r"|[A-Za-z0-9_./%-]*(?:\.\./|%2e%2e|%2E%2E)[A-Za-z0-9_./%-]+"
    r")`"
    r"(?:\s*(?:\(|,)?\s*(?:lines?|L)\s*(\d+)(?:\s*[-–]\s*L?(\d+))?\)?)?",
)

# Payload context heuristic: avoid flagging traversal payload strings described as untrusted input
_PAYLOAD_CONTEXT_RE = re.compile(
    r"(?:payload|input|request|parameter|argument|passing|supplying|supplies|sending|exploit)\s+"
    r"(?:such\s+as\s+|like\s+|of\s+|string\s+)?$",
    re.IGNORECASE,
)

# Explicit symbol cue before backticked identifier
_EXPLICIT_SYMBOL_RE = re.compile(
    r"\b(?:function|method|symbol|class|def|routine|handler|helper|procedure|calls?|invokes?|"
    r"in)\s+`([A-Za-z_][A-Za-z0-9_.]*)(?:\(\))?`",
    re.IGNORECASE,
)

# Generic backticked code symbol (call syntax or identifier)
_BACKTICK_SYMBOL_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_.]*)(\(\))?`")


@dataclass(frozen=True)
class FileClaim:
    raw_path: str
    line_start: int | None
    line_end: int | None
    source_line: int


@dataclass(frozen=True)
class SymbolClaim:
    name: str
    context_path: str | None
    source_line: int


@dataclass(frozen=True)
class CodeQuoteClaim:
    language: str
    content: str
    source_line: int


@dataclass(frozen=True)
class PromptInjectionFinding:
    kind: str
    detail: str
    source_line: int
    excerpt: str


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    path: str | None = None
    line: int | None = None
    claim: str | None = None
    confidence: str | None = None


@dataclass(frozen=True)
class ScopePolicy:
    in_scope_globs: tuple[str, ...] = ()
    out_of_scope_globs: tuple[str, ...] = ()
    min_grounding_score: int = 70
    max_ungrounded_claims: int = 0
    require_poc_execution: bool = False
    fail_on_prompt_injection: bool = True
    require_at_least_one_claim: bool = True


@dataclass(frozen=True)
class ParsedReport:
    file_claims: list[FileClaim] = field(default_factory=list)
    symbol_claims: list[SymbolClaim] = field(default_factory=list)
    code_quotes: list[CodeQuoteClaim] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    prompt_injections: list[PromptInjectionFinding] = field(default_factory=list)


@dataclass(frozen=True)
class IndexedSymbol:
    name: str
    qualified_name: str
    file: str
    line: int
    kind: str
    confidence: str


_ALLOWED_SCOPE_KEYS: frozenset[str] = frozenset(
    {
        "$schema",
        "comment",
        "description",
        "in_scope_globs",
        "in_scope",
        "include",
        "out_of_scope_globs",
        "out_of_scope",
        "exclude",
        "min_grounding_score",
        "max_ungrounded_claims",
        "require_poc_execution",
        "fail_on_prompt_injection",
        "require_at_least_one_claim",
    }
)


def _extract_scope_glob_list(raw: dict[str, Any], keys: tuple[str, ...]) -> tuple[str, ...]:
    """Validate and extract a JSON array of glob strings from scope.json."""
    for key in keys:
        if key in raw:
            val = raw[key]
            if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
                raise ValueError(f"scope.json field {key!r} must be a JSON array of strings")
            return tuple(val)
    return ()


def _extract_scope_int(raw: dict[str, Any], key: str, default: int) -> int:
    if key not in raw:
        return default
    val = raw[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"scope.json field {key!r} must be an integer")
    return val


def _extract_scope_bool(raw: dict[str, Any], key: str, default: bool) -> bool:
    if key not in raw:
        return default
    val = raw[key]
    if not isinstance(val, bool):
        raise ValueError(f"scope.json field {key!r} must be a boolean")
    return val


def load_scope_policy(scope_path: Path | None) -> ScopePolicy:
    """Load scope & anti-slop policy from JSON with strict schema validation."""
    if scope_path is None:
        return ScopePolicy()
    raw = json.loads(scope_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("scope.json must contain a JSON object")

    unknown_keys = sorted(set(raw.keys()) - _ALLOWED_SCOPE_KEYS)
    if unknown_keys:
        raise ValueError(f"scope.json contains unknown field(s): {', '.join(unknown_keys)}")

    in_scope = _extract_scope_glob_list(raw, ("in_scope_globs", "in_scope", "include"))
    out_of_scope = _extract_scope_glob_list(raw, ("out_of_scope_globs", "out_of_scope", "exclude"))
    min_score = _extract_scope_int(raw, "min_grounding_score", 70)
    if not 0 <= min_score <= 100:
        raise ValueError("min_grounding_score must be between 0 and 100")
    max_ungrounded = _extract_scope_int(raw, "max_ungrounded_claims", 0)
    if max_ungrounded < 0:
        raise ValueError("max_ungrounded_claims must be >= 0")

    return ScopePolicy(
        in_scope_globs=in_scope,
        out_of_scope_globs=out_of_scope,
        min_grounding_score=min_score,
        max_ungrounded_claims=max_ungrounded,
        require_poc_execution=_extract_scope_bool(raw, "require_poc_execution", False),
        fail_on_prompt_injection=_extract_scope_bool(raw, "fail_on_prompt_injection", True),
        require_at_least_one_claim=_extract_scope_bool(raw, "require_at_least_one_claim", True),
    )


def _is_emoji_zwj_neighbor(cp: int) -> bool:
    """Return True if code point belongs to standard emoji / variation-selector blocks."""
    return (
        0x1F300 <= cp <= 0x1FAFF
        or 0x2600 <= cp <= 0x27BF
        or 0x2300 <= cp <= 0x23FF
        or cp == 0xFE0F
    )


def _mask_inline_backticks(text: str) -> str:
    """Replace inline `...` code spans with spaces of equal length to preserve offsets."""
    return re.sub(r"`[^`\n]+`", lambda m: " " * len(m.group(0)), text)


def _normalize_line_for_injection_scan(line: str) -> str:
    """Strip HTML comment wrappers and Markdown emphasis while preserving snake_case."""
    cleaned = line.replace("<!--", "    ").replace("-->", "   ")
    cleaned = cleaned.replace("**", "").replace("*", "")
    cleaned = re.sub(r"(?<!\w)_+|_+(?!\w)", "", cleaned)
    return cleaned


def detect_prompt_injection(text: str) -> list[PromptInjectionFinding]:
    """Detect hidden/bidi/tag Unicode characters and explicit LLM-triage manipulation."""
    findings: list[PromptInjectionFinding] = []
    seen_text_alerts: set[tuple[str, int]] = set()
    lines = text.splitlines()

    def _record_text_alert(kind: str, matched_str: str, source_line: int, excerpt: str) -> None:
        key = (kind, source_line)
        if key in seen_text_alerts:
            return
        seen_text_alerts.add(key)
        findings.append(
            PromptInjectionFinding(
                kind=kind,
                detail=f"Matched LLM-triage manipulation pattern ({kind}): {matched_str!r}",
                source_line=source_line,
                excerpt=excerpt[:140],
            )
        )

    for idx, line in enumerate(lines, start=1):
        # 1. Suspicious invisible / bidi / tag Unicode characters
        bad_chars: list[str] = []
        line_len = len(line)
        for col, ch in enumerate(line):
            cp = ord(ch)
            if cp == 0xFEFF and not (idx == 1 and col == 0):
                bad_chars.append("U+FEFF(embedded-bom)")
                continue
            if cp == 0x00AD:
                bad_chars.append("U+00AD(soft-hyphen)")
                continue
            if cp == 0x200D:
                # Exempt U+200D (ZWJ) strictly inside standard emoji ZWJ sequences (e.g. 👨‍💻)
                if (
                    0 < col < line_len - 1
                    and _is_emoji_zwj_neighbor(ord(line[col - 1]))
                    and _is_emoji_zwj_neighbor(ord(line[col + 1]))
                ):
                    continue
            for low, high, label in SUSPICIOUS_UNICODE_RANGES:
                if low <= cp <= high:
                    bad_chars.append(f"U+{cp:04X}({label})")
                    break
        if bad_chars:
            unique_codes = list(dict.fromkeys(bad_chars))[:6]
            findings.append(
                PromptInjectionFinding(
                    kind="hidden_unicode",
                    detail="Suspicious invisible/bidi/tag Unicode detected: "
                    + ", ".join(unique_codes),
                    source_line=idx,
                    excerpt=repr(line[:120]),
                )
            )

        # 2. Per-line explicit textual LLM-triage override instructions
        for kind, pattern in PROMPT_INJECTION_PATTERNS:
            match = pattern.search(line)
            if match:
                _record_text_alert(kind, match.group(0), idx, line.strip())

        unbackticked_line = _mask_inline_backticks(line)
        tag_match = _ROLE_HIJACK_TAG_RE.search(unbackticked_line)
        if tag_match:
            _record_text_alert("role_hijack", tag_match.group(0), idx, line.strip())

    # 3. Normalized full-text scan catching line-wrapped, HTML-comment, & Markdown-bold evasions
    norm_chars: list[str] = []
    norm_lines: list[int] = []
    norm_unbt_chars: list[str] = []
    norm_unbt_lines: list[int] = []

    for idx, line in enumerate(lines, start=1):
        norm_line = _normalize_line_for_injection_scan(line)
        norm_unbt_line = _normalize_line_for_injection_scan(_mask_inline_backticks(line))
        if norm_line.strip():
            norm_chars.append(norm_line)
            norm_lines.extend([idx] * len(norm_line))
            norm_chars.append(" ")
            norm_lines.append(idx)
        else:
            norm_chars.append("\n")
            norm_lines.append(idx)

        if norm_unbt_line.strip():
            norm_unbt_chars.append(norm_unbt_line)
            norm_unbt_lines.extend([idx] * len(norm_unbt_line))
            norm_unbt_chars.append(" ")
            norm_unbt_lines.append(idx)
        else:
            norm_unbt_chars.append("\n")
            norm_unbt_lines.append(idx)

    norm_text = "".join(norm_chars)
    norm_unbt_text = "".join(norm_unbt_chars)

    if norm_text:
        for kind, pattern in PROMPT_INJECTION_PATTERNS:
            for match in pattern.finditer(norm_text):
                src_line = norm_lines[min(match.start(), len(norm_lines) - 1)]
                end_line = norm_lines[min(max(match.end() - 1, match.start()), len(norm_lines) - 1)]
                if any((kind, ln) in seen_text_alerts for ln in range(src_line, end_line + 1)):
                    continue
                excerpt = norm_text[max(0, match.start() - 20) : match.end() + 40].strip()
                _record_text_alert(kind, match.group(0), src_line, excerpt)

    if norm_unbt_text:
        for match in _ROLE_HIJACK_TAG_RE.finditer(norm_unbt_text):
            src_line = norm_unbt_lines[min(match.start(), len(norm_unbt_lines) - 1)]
            end_line = norm_unbt_lines[
                min(max(match.end() - 1, match.start()), len(norm_unbt_lines) - 1)
            ]
            if any(("role_hijack", ln) in seen_text_alerts for ln in range(src_line, end_line + 1)):
                continue
            excerpt = norm_unbt_text[max(0, match.start() - 20) : match.end() + 40].strip()
            _record_text_alert("role_hijack", match.group(0), src_line, excerpt)

    return findings


def _looks_like_file_path(token: str, *, explicit: bool = False) -> bool:
    """Return True if token looks like a local file path (not a URL or version string)."""
    if not token or len(token) > 260:
        return False
    lower = token.lower()
    if lower.startswith(("http://", "https://", "mailto:", "ftp://", "ssh://")):
        return False
    if "://" in token:
        return False
    if "\x00" in token:
        return True
    # Reject numeric versions like "1.2.3" or "3.12"
    if re.fullmatch(r"\d+(?:\.\d+)+", token):
        return False
    # Directory prefixes ending in '/' (e.g. `public/`, `../`) are not file claims
    if token.endswith("/"):
        return False
    # Traversal (leading or mid-path), URL-encoded traversal, or POSIX absolute path
    if token.startswith(("../", "./", "/")) and len(token) > 2:
        return True
    if "../" in token or "/.." in token or token == "..":
        return True
    if "%2e%2e" in lower or "%2f.." in lower or "..%2f" in lower:
        return True
    # Explicit `File:` / `Path:` / `Location:` declarations with a slash (e.g. `evil_dir/passwd`)
    if explicit and "/" in token:
        if lower in {"n/a", "tbd", "none"} or re.fullmatch(r"https?/\d(?:\.\d)?", lower):
            return False
        return True
    suffix = Path(token).suffix.lower()
    if suffix in KNOWN_FILE_EXTENSIONS:
        # Reject dotted attribute calls like self.foo or Path.resolve unless known extension
        return True
    return False


def _looks_like_symbol(token: str, explicit_call: bool, explicit_context: bool) -> bool:
    """Decide whether a backticked identifier is a plausible code symbol claim."""
    if not token or len(token) > 120:
        return False
    if "/" in token or "\\" in token:
        return False
    # Skip tokens that look like filenames with known extensions
    suffix = Path(token).suffix.lower()
    if suffix in KNOWN_FILE_EXTENSIONS and not explicit_call:
        return False
    lower = token.lower()
    if lower in IGNORED_SYMBOL_TOKENS:
        return False
    if lower.startswith(("cwe-", "cve-")):
        return False
    if explicit_call or explicit_context:
        return True
    # Dotted member access like ClassName.method_name (exclude numeric/extension forms)
    if "." in token:
        parts = token.split(".")
        if all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", p) for p in parts):
            if parts[-1].lower() not in IGNORED_SYMBOL_TOKENS:
                return True
        return False
    # Skip ALL_CAPS markers/env vars unless explicitly referenced as symbol/constant
    if token.isupper():
        return False
    # snake_case or camelCase or PascalCase identifier of length >= 4
    if "_" in token and len(token) >= 4:
        return True
    if re.search(r"[a-z][A-Z]", token) and len(token) >= 4:
        return True
    return False


def parse_report_markdown(text: str) -> ParsedReport:
    """Parse a Markdown vulnerability report into structured claims and injection alerts."""
    file_claims: list[FileClaim] = []
    symbol_claims: list[SymbolClaim] = []
    code_quotes: list[CodeQuoteClaim] = []
    seen_files: set[tuple[str, int | None, int | None]] = set()
    seen_symbols: set[tuple[str, str | None]] = set()

    cwe_ids = list(dict.fromkeys(m.group(0).upper() for m in _CWE_RE.finditer(text)))
    cve_ids = list(dict.fromkeys(m.group(0).upper() for m in _CVE_RE.finditer(text)))
    prompt_injections = detect_prompt_injection(text)

    lines = text.splitlines()
    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_lang = ""
    fence_rest = ""
    fence_start_line = 0
    fence_buf: list[str] = []
    last_claimed_path: str | None = None

    def _add_file(
        raw_path: str,
        l_start: int | None,
        l_end: int | None,
        src_line: int,
        *,
        explicit: bool = False,
    ) -> None:
        nonlocal last_claimed_path
        cleaned = raw_path.strip().lstrip("`'\"").rstrip("`'\".,;)")
        if not _looks_like_file_path(cleaned, explicit=explicit):
            return
        key = (cleaned, l_start, l_end)
        if key not in seen_files:
            seen_files.add(key)
            file_claims.append(
                FileClaim(
                    raw_path=cleaned,
                    line_start=l_start,
                    line_end=l_end,
                    source_line=src_line,
                )
            )
        last_claimed_path = cleaned

    for lineno, line in enumerate(lines, start=1):
        fence_match = _FENCE_RE.match(line)
        if not in_fence:
            if fence_match:
                marker = fence_match.group(1)
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                fence_lang = fence_match.group(2).strip().lower()
                fence_rest = fence_match.group(3).strip().lower()
                fence_start_line = lineno + 1
                fence_buf = []
                continue
        else:
            stripped = line.lstrip()
            is_closing_fence = (
                stripped.startswith(fence_char * fence_len)
                and stripped.strip(fence_char).strip() == ""
            )
            if is_closing_fence:
                in_fence = False
                content = "\n".join(fence_buf).strip("\n")
                # Verify source language blocks unless explicitly marked as PoC/exploit/example
                is_poc_block = any(
                    tag in fence_rest for tag in ("poc", "exploit", "repro", "example-only")
                )
                if content.strip() and fence_lang in SOURCE_QUOTE_LANGUAGES and not is_poc_block:
                    code_quotes.append(
                        CodeQuoteClaim(
                            language=fence_lang,
                            content=content,
                            source_line=fence_start_line,
                        )
                    )
                continue
            fence_buf.append(line)
            continue

        # Outside fenced code blocks: strip markdown inline link URLs (http/https) before scanning
        scan_line = re.sub(r"\]\(https?://[^)]+\)", "]()", line)
        line_claimed_paths: set[str] = set()

        # 1. Explicit File/Path/Location declarations (catches traversal paths like ../..)
        for m in _EXPLICIT_PATH_LINE_RE.finditer(scan_line):
            raw_p = m.group(1)
            l1 = int(m.group(2)) if m.group(2) else None
            l2 = int(m.group(3)) if m.group(3) else None
            # Handle inline :line or :start-end inside raw_p
            colon_m = re.match(r"^(.+?):L?(\d+)(?:-L?(\d+))?$", raw_p)
            if colon_m:
                raw_p = colon_m.group(1)
                l1 = int(colon_m.group(2))
                l2 = int(colon_m.group(3)) if colon_m.group(3) else None
            _add_file(raw_p, l1, l2, lineno, explicit=True)
            line_claimed_paths.add(raw_p)

        # 2. Any path with explicit :line or #Lline specifier
        for m in _PATH_WITH_LINE_RE.finditer(scan_line):
            raw_p = m.group(1)
            # Ignore URLs like https://host:443
            prefix_slice = scan_line[max(0, m.start() - 10) : m.start()]
            if "://" in prefix_slice:
                continue
            l1_str = m.group(2) or m.group(4)
            l2_str = m.group(3) or m.group(5)
            l1 = int(l1_str) if l1_str else None
            l2 = int(l2_str) if l2_str else None
            _add_file(raw_p, l1, l2, lineno)
            line_claimed_paths.add(raw_p)

        # 3. Backticked file paths without line specifier (skip obvious payload strings)
        for m in _BACKTICK_PATH_RE.finditer(scan_line):
            raw_p = m.group(1)
            if raw_p in line_claimed_paths:
                continue
            before = scan_line[max(0, m.start() - 48) : m.start()]
            is_traversal_like = (
                raw_p.startswith(("../", "/")) or "../" in raw_p or "%2e%2e" in raw_p.lower()
            )
            if is_traversal_like and _PAYLOAD_CONTEXT_RE.search(before):
                continue
            l1 = int(m.group(2)) if m.group(2) else None
            l2 = int(m.group(3)) if m.group(3) else None
            _add_file(raw_p, l1, l2, lineno)
            line_claimed_paths.add(raw_p)

        # 4. Explicit symbol cues
        explicit_syms: set[str] = set()
        for m in _EXPLICIT_SYMBOL_RE.finditer(scan_line):
            sym = m.group(1)
            if _looks_like_symbol(sym, explicit_call=False, explicit_context=True):
                explicit_syms.add(sym)
                key = (sym, last_claimed_path)
                if key not in seen_symbols:
                    seen_symbols.add(key)
                    symbol_claims.append(
                        SymbolClaim(name=sym, context_path=last_claimed_path, source_line=lineno)
                    )

        # 5. General backticked code symbols / calls
        for m in _BACKTICK_SYMBOL_RE.finditer(scan_line):
            sym = m.group(1)
            has_parens = bool(m.group(2))
            if sym in explicit_syms or sym in line_claimed_paths:
                continue
            if _looks_like_symbol(sym, explicit_call=has_parens, explicit_context=False):
                key = (sym, last_claimed_path)
                if key not in seen_symbols:
                    seen_symbols.add(key)
                    symbol_claims.append(
                        SymbolClaim(name=sym, context_path=last_claimed_path, source_line=lineno)
                    )

    return ParsedReport(
        file_claims=file_claims,
        symbol_claims=symbol_claims,
        code_quotes=code_quotes,
        cwe_ids=cwe_ids,
        cve_ids=cve_ids,
        prompt_injections=prompt_injections,
    )


def _extract_python_symbols(rel_path: str, source: str) -> list[IndexedSymbol]:
    """Exact Python symbol extraction using stdlib `ast`."""
    symbols: list[IndexedSymbol] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return _extract_structural_symbols(rel_path, source, ".py")

    def _record_binding(name: str, lineno: int, class_stack: list[str]) -> None:
        qname = ".".join([*class_stack, name]) if class_stack else name
        symbols.append(
            IndexedSymbol(
                name=name,
                qualified_name=qname,
                file=rel_path,
                line=lineno,
                kind="attribute" if class_stack else "variable",
                confidence="ast_exact",
            )
        )

    def _visit_body(
        nodes: list[ast.stmt], class_stack: list[str], *, in_function: bool = False
    ) -> None:
        for node in nodes:
            if isinstance(node, ast.ClassDef):
                qname = ".".join([*class_stack, node.name])
                symbols.append(
                    IndexedSymbol(
                        name=node.name,
                        qualified_name=qname,
                        file=rel_path,
                        line=node.lineno,
                        kind="class",
                        confidence="ast_exact",
                    )
                )
                _visit_body(node.body, [*class_stack, node.name], in_function=False)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = ".".join([*class_stack, node.name])
                symbols.append(
                    IndexedSymbol(
                        name=node.name,
                        qualified_name=qname,
                        file=rel_path,
                        line=node.lineno,
                        kind="method" if class_stack else "function",
                        confidence="ast_exact",
                    )
                )
                # Also index nested defs
                _visit_body(node.body, [*class_stack, node.name], in_function=True)
            elif not in_function and isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        _record_binding(target.id, node.lineno, class_stack)
            elif not in_function and isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name):
                    _record_binding(node.target.id, node.lineno, class_stack)
            elif isinstance(node, ast.If):
                _visit_body(node.body, class_stack, in_function=in_function)
                _visit_body(node.orelse, class_stack, in_function=in_function)
            elif isinstance(node, (ast.Try, ast.TryStar)):
                _visit_body(node.body, class_stack, in_function=in_function)
                for handler in node.handlers:
                    _visit_body(handler.body, class_stack, in_function=in_function)
                _visit_body(node.orelse, class_stack, in_function=in_function)
                _visit_body(node.finalbody, class_stack, in_function=in_function)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                _visit_body(node.body, class_stack, in_function=in_function)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                _visit_body(node.body, class_stack, in_function=in_function)
                _visit_body(node.orelse, class_stack, in_function=in_function)
            elif isinstance(node, ast.Match):
                for case in node.cases:
                    _visit_body(case.body, class_stack, in_function=in_function)

    _visit_body(tree.body, [], in_function=False)
    return symbols


_LANG_SYMBOL_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    "js": (
        (
            "function",
            re.compile(
                r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*"
                r"([A-Za-z_$][\w$]*)\s*(?:<[^>]+>)?\s*\("
            ),
        ),
        (
            "class",
            re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)"),
        ),
        (
            "function",
            re.compile(
                r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)"
                r"(?:\s*:\s*[^=]+?)?\s*=\s*(?:async\s*)?(?:<[^>]+>\s*)?"
                r"(?:\([^)]*\)|[A-Za-z_$][\w$]*)(?:\s*:\s*[^=]+?)?\s*=>"
            ),
        ),
        (
            "function",
            re.compile(
                r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)"
                r"(?:\s*:\s*[^=]+?)?\s*=\s*(?:async\s+)?function\b"
            ),
        ),
        (
            "type",
            re.compile(r"^\s*(?:export\s+)?(?:interface|type)\s+([A-Za-z_$][\w$]*)"),
        ),
        (
            "method",
            re.compile(
                r"^\s*(?:public|private|protected|static|async|readonly|get|set|\s)*"
                r"([A-Za-z_$][\w$]*)\s*(?:<[^>]+>)?\s*\([^;{}]*\)\s*(?::\s*[^{;]+)?\{"
            ),
        ),
    ),
    "go": (
        (
            "function",
            re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]+\])?\("),
        ),
        ("type", re.compile(r"^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b")),
    ),
    "rust": (
        (
            "function",
            re.compile(
                r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
                r"(?:extern\s+\"[^\"]+\"\s+)?fn\s+([A-Za-z_]\w*)"
            ),
        ),
        (
            "type",
            re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|type)\s+([A-Za-z_]\w*)"),
        ),
    ),
    "c": (
        (
            "type",
            re.compile(r"^\s*(?:typedef\s+)?(?:struct|class|enum|union)\s+([A-Za-z_]\w*)"),
        ),
        ("macro", re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)\b")),
        (
            "function",
            re.compile(
                r"^\s*(?:static\s+|inline\s+|extern\s+|virtual\s+|constexpr\s+)*"
                r"[A-Za-z_][\w\s:*&<>]*?\b([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:const\s*)?\{"
            ),
        ),
    ),
    "php": (
        (
            "function",
            re.compile(
                r"^\s*(?:public|private|protected|static|abstract|final|\s)*"
                r"function\s+&?([A-Za-z_]\w*)\s*\("
            ),
        ),
        (
            "class",
            re.compile(r"^\s*(?:abstract\s+|final\s+)?(?:class|interface|trait)\s+([A-Za-z_]\w*)"),
        ),
    ),
    "py_fallback": (
        ("function", re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")),
        ("class", re.compile(r"^\s*class\s+([A-Za-z_]\w*)")),
    ),
}

_EXT_TO_LANG_KEY: dict[str, str] = {
    ".js": "js",
    ".jsx": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".ts": "js",
    ".tsx": "js",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "c",
    ".hpp": "c",
    ".cc": "c",
    ".cxx": "c",
    ".php": "php",
    ".py": "py_fallback",
}

_NON_METHOD_KEYWORDS: frozenset[str] = frozenset(
    {"if", "for", "while", "switch", "catch", "else", "return", "sizeof", "typeof"}
)


def _extract_structural_symbols(rel_path: str, source: str, ext: str) -> list[IndexedSymbol]:
    """Extract symbols via structural regex for non-Python languages."""
    lang_key = _EXT_TO_LANG_KEY.get(ext.lower())
    if not lang_key:
        return []
    patterns = _LANG_SYMBOL_PATTERNS[lang_key]
    symbols: list[IndexedSymbol] = []
    seen_on_line: set[tuple[str, int]] = set()
    lines = source.splitlines()
    total = len(lines)

    for idx, line in enumerate(lines):
        lineno = idx + 1
        matched_any = False
        for kind, pat in patterns:
            m = pat.match(line)
            if not m:
                continue
            name = m.group(1)
            if name in _NON_METHOD_KEYWORDS:
                continue
            if (name, lineno) in seen_on_line:
                continue
            seen_on_line.add((name, lineno))
            symbols.append(
                IndexedSymbol(
                    name=name,
                    qualified_name=name,
                    file=rel_path,
                    line=lineno,
                    kind=kind,
                    confidence="structural_regex",
                )
            )
            matched_any = True
            break

        # Support Allman-style and 2-line lookahead function signatures in C/C++
        if not matched_any and lang_key == "c" and ";" not in line and "{" not in line:
            stripped = line.strip()
            if stripped and not stripped.startswith(("//", "/*", "*", "#")):
                c_fn_pat = patterns[2][1]
                for lookahead in (1, 2):
                    if idx + lookahead >= total:
                        break
                    chunk = " ".join(lines[idx + off].strip() for off in range(lookahead + 1))
                    if ";" in chunk.split("{", 1)[0]:
                        break
                    if "{" not in chunk:
                        continue
                    m = c_fn_pat.match(chunk)
                    if m:
                        name = m.group(1)
                        if name not in _NON_METHOD_KEYWORDS and (name, lineno) not in seen_on_line:
                            seen_on_line.add((name, lineno))
                            symbols.append(
                                IndexedSymbol(
                                    name=name,
                                    qualified_name=name,
                                    file=rel_path,
                                    line=lineno,
                                    kind="function",
                                    confidence="structural_regex",
                                )
                            )
                        break

    return symbols


def _collect_git_metadata(repo_root: Path) -> dict[str, Any]:
    """Read Git HEAD & dirty state without modifying repo; gracefully handle non-git dirs."""
    meta: dict[str, Any] = {
        "path": str(repo_root),
        "is_git_repo": False,
        "git_head": None,
        "git_dirty": None,
    }
    try:
        head_proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if head_proc.returncode == 0:
            meta["is_git_repo"] = True
            meta["git_head"] = head_proc.stdout.strip()
            status_proc = subprocess.run(
                ["git", "-C", str(repo_root), "status", "--porcelain"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if status_proc.returncode == 0:
                meta["git_dirty"] = bool(status_proc.stdout.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return meta


def _matches_any_glob(rel_path: str, globs: tuple[str, ...]) -> bool:
    for pattern in globs:
        candidates = [pattern]
        if pattern.startswith("**/"):
            candidates.append(pattern[3:])
        if "/**/" in pattern:
            collapsed = pattern.replace("/**/", "/")
            candidates.append(collapsed)
            if collapsed.startswith("**/"):
                candidates.append(collapsed[3:])
            # Also allow collapsing individual /**/ segments iteratively
            step = pattern
            while "/**/" in step:
                step = step.replace("/**/", "/", 1)
                candidates.append(step)
                if step.startswith("**/"):
                    candidates.append(step[3:])
        for cand in candidates:
            if fnmatch.fnmatch(rel_path, cand):
                return True
    return False


def _is_path_in_scope(rel_path: str, policy: ScopePolicy) -> bool:
    if policy.out_of_scope_globs and _matches_any_glob(rel_path, policy.out_of_scope_globs):
        return False
    if policy.in_scope_globs:
        return _matches_any_glob(rel_path, policy.in_scope_globs)
    return True


def _index_repository(repo_root: Path) -> tuple[dict[str, str], list[IndexedSymbol]]:
    """Read text source files and extract symbols across the repository safely."""
    file_contents: dict[str, str] = {}
    all_symbols: list[IndexedSymbol] = []

    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink():
                # Ensure symlink does not escape repo_root and skip cyclic/unresolvable links
                try:
                    resolved = full.resolve()
                except (OSError, RuntimeError):
                    continue
                if not resolved.is_relative_to(repo_root):
                    continue
            try:
                stat = full.stat()
            except (OSError, RuntimeError):
                continue
            if stat.st_size > MAX_INDEXED_FILE_BYTES:
                continue
            ext = full.suffix.lower()
            if ext not in KNOWN_FILE_EXTENSIONS:
                continue
            try:
                text = full.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue

            rel_path = full.relative_to(repo_root).as_posix()
            file_contents[rel_path] = text
            if ext == ".py":
                all_symbols.extend(_extract_python_symbols(rel_path, text))
            elif ext in _EXT_TO_LANG_KEY:
                all_symbols.extend(_extract_structural_symbols(rel_path, text, ext))

    return file_contents, all_symbols


def _find_quote_in_files(
    quote: CodeQuoteClaim,
    file_contents: dict[str, str],
    preferred_files: list[str],
) -> dict[str, Any] | None:
    """Verify normalized fenced code quote against repository files."""
    quote_lines = [line.strip() for line in quote.content.splitlines() if line.strip()]
    if not quote_lines:
        return None

    ordered_paths = list(dict.fromkeys([*preferred_files, *sorted(file_contents.keys())]))
    q_len = len(quote_lines)

    for rel_path in ordered_paths:
        content = file_contents.get(rel_path)
        if content is None:
            continue
        raw_lines = content.splitlines()
        # Build (original_1_based_lineno, stripped_line) for non-empty lines
        non_empty = [
            (idx, line.strip()) for idx, line in enumerate(raw_lines, start=1) if line.strip()
        ]
        if len(non_empty) < q_len:
            continue
        stripped_seq = [item[1] for item in non_empty]
        for start_i in range(len(stripped_seq) - q_len + 1):
            if stripped_seq[start_i : start_i + q_len] == quote_lines:
                return {
                    "language": quote.language,
                    "source_line": quote.source_line,
                    "matched_file": rel_path,
                    "matched_line_start": non_empty[start_i][0],
                    "matched_line_end": non_empty[start_i + q_len - 1][0],
                    "line_count": q_len,
                }
    return None


def ground_report(
    repo_path: Path,
    report_path: Path,
    scope_path: Path | None = None,
) -> dict[str, Any]:
    """Verify every claim in a Markdown vulnerability report against repo ground truth."""
    repo_root = Path(repo_path).resolve()
    if not repo_root.is_dir():
        raise FileNotFoundError(f"Repository path is not a directory: {repo_path}")

    report_file = Path(report_path).resolve()
    if not report_file.is_file():
        raise FileNotFoundError(f"Report file not found: {report_path}")

    policy = load_scope_policy(scope_path)
    report_bytes = report_file.read_bytes()
    report_sha256 = hashlib.sha256(report_bytes).hexdigest()
    report_text = report_bytes.decode("utf-8", errors="replace")

    parsed = parse_report_markdown(report_text)
    repo_meta = _collect_git_metadata(repo_root)
    file_contents, all_symbols = _index_repository(repo_root)

    findings: list[Finding] = []
    verified_files: list[dict[str, Any]] = []
    verified_symbols: list[dict[str, Any]] = []
    verified_quotes: list[dict[str, Any]] = []
    verified_rel_paths: list[str] = []

    # 1. Prompt-injection alerts
    for pi in parsed.prompt_injections:
        findings.append(
            Finding(
                code="PROMPT_INJECTION_SUSPECTED",
                severity="error",
                message=pi.detail,
                path=str(report_path),
                line=pi.source_line,
                claim=pi.excerpt,
            )
        )

    # 2. Verify file & line claims (strictly enforcing repo_root containment)
    for fc in parsed.file_claims:
        safe_display_path = fc.raw_path.replace("\x00", "\\x00")
        decoded_raw = unquote(unquote(fc.raw_path))
        if "\x00" in fc.raw_path or "\x00" in decoded_raw:
            findings.append(
                Finding(
                    code="PATH_OUTSIDE_REPO",
                    severity="error",
                    message=(
                        f"Claimed path {safe_display_path!r} contains an invalid embedded NUL byte"
                    ),
                    path=safe_display_path,
                    line=fc.source_line,
                    claim=safe_display_path,
                )
            )
            continue

        raw_p = Path(fc.raw_path)
        try:
            candidate = raw_p.resolve() if raw_p.is_absolute() else (repo_root / raw_p).resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            findings.append(
                Finding(
                    code="PATH_OUTSIDE_REPO",
                    severity="error",
                    message=(
                        f"Claimed path {safe_display_path!r} could not be safely resolved "
                        f"({exc})"
                    ),
                    path=safe_display_path,
                    line=fc.source_line,
                    claim=safe_display_path,
                )
            )
            continue

        decoded_escapes = False
        if decoded_raw != fc.raw_path:
            dec_p = Path(decoded_raw)
            try:
                dec_candidate = (
                    dec_p.resolve() if dec_p.is_absolute() else (repo_root / dec_p).resolve()
                )
                decoded_escapes = not dec_candidate.is_relative_to(repo_root)
            except (OSError, RuntimeError, ValueError):
                decoded_escapes = True

        if decoded_escapes or not candidate.is_relative_to(repo_root):
            findings.append(
                Finding(
                    code="PATH_OUTSIDE_REPO",
                    severity="error",
                    message=(
                        f"Claimed path {safe_display_path!r} escapes target repository root "
                        f"{repo_root}"
                    ),
                    path=safe_display_path,
                    line=fc.source_line,
                    claim=safe_display_path,
                )
            )
            continue

        rel_path = candidate.relative_to(repo_root).as_posix()
        if not _is_path_in_scope(rel_path, policy):
            findings.append(
                Finding(
                    code="OUT_OF_SCOPE_PATH",
                    severity="error",
                    message=f"Claimed path {rel_path!r} is outside configured scope policy",
                    path=rel_path,
                    line=fc.source_line,
                    claim=fc.raw_path,
                )
            )
            continue

        try:
            is_existing_file = candidate.is_file()
        except (OSError, RuntimeError, ValueError):
            is_existing_file = False

        if not is_existing_file:
            findings.append(
                Finding(
                    code="FILE_NOT_FOUND",
                    severity="error",
                    message=f"Claimed file {rel_path!r} does not exist in repository",
                    path=rel_path,
                    line=fc.source_line,
                    claim=fc.raw_path,
                )
            )
            continue

        # File exists and is contained inside repo_root
        content = file_contents.get(rel_path)
        if content is None:
            try:
                content = candidate.read_text(encoding="utf-8", errors="replace")
                file_contents[rel_path] = content
            except OSError:
                content = ""
        total_lines = len(content.splitlines())

        line_ok = True
        if fc.line_start is not None:
            if fc.line_start < 1 or fc.line_start > total_lines:
                line_ok = False
            if fc.line_end is not None and (
                fc.line_end < fc.line_start or fc.line_end > total_lines
            ):
                line_ok = False
            if not line_ok:
                claimed_range = (
                    f"{fc.line_start}-{fc.line_end}"
                    if fc.line_end is not None
                    else str(fc.line_start)
                )
                findings.append(
                    Finding(
                        code="LINE_OUT_OF_RANGE",
                        severity="error",
                        message=(
                            f"Claimed line(s) {claimed_range} out of range for {rel_path!r} "
                            f"(file has {total_lines} lines)"
                        ),
                        path=rel_path,
                        line=fc.line_start,
                        claim=f"{rel_path}:{claimed_range}",
                    )
                )

        if line_ok:
            verified_files.append(
                {
                    "path": rel_path,
                    "line_start": fc.line_start,
                    "line_end": fc.line_end,
                    "total_lines": total_lines,
                    "source_line": fc.source_line,
                }
            )
            if rel_path not in verified_rel_paths:
                verified_rel_paths.append(rel_path)

    # 3. Verify symbol claims against AST / structural index (enforcing scope policy)
    by_name: dict[str, list[IndexedSymbol]] = {}
    by_qname: dict[str, list[IndexedSymbol]] = {}
    for sym in all_symbols:
        by_name.setdefault(sym.name, []).append(sym)
        by_qname.setdefault(sym.qualified_name, []).append(sym)

    for sc in parsed.symbol_claims:
        used_structural_leaf = False
        candidates = list(by_qname.get(sc.name, []))
        if not candidates and "." in sc.name:
            # 1) Nested qualified-name suffix match (e.g. Inner.method -> Outer.Inner.method)
            suffix_pat = f".{sc.name}"
            candidates = [
                sym
                for qn, syms in by_qname.items()
                if qn.endswith(suffix_pat)
                for sym in syms
            ]
            # 2) Module stem qualified match (e.g. app.resolve_asset_path -> app.py)
            if not candidates:
                prefix, rest = sc.name.split(".", 1)
                candidates = [
                    sym
                    for sym in by_qname.get(rest, [])
                    if Path(sym.file).stem == prefix
                ]
            # 3) Leaf-name fallback strictly for structural_regex languages (NEVER Python ast_exact)
            if not candidates:
                leaf = sc.name.split(".")[-1]
                candidates = [
                    sym
                    for sym in by_name.get(leaf, [])
                    if sym.confidence == "structural_regex"
                ]
                if candidates:
                    used_structural_leaf = True
        elif not candidates:
            candidates = list(by_name.get(sc.name, []))

        in_scope_candidates = [c for c in candidates if _is_path_in_scope(c.file, policy)]
        out_of_scope_candidates = [c for c in candidates if not _is_path_in_scope(c.file, policy)]

        matched: IndexedSymbol | None = None
        if in_scope_candidates:
            # Prefer match inside context_path, then verified_rel_paths, then ast_exact
            norm_ctx = sc.context_path.lstrip("./") if sc.context_path else None

            def _rank(item: IndexedSymbol, ctx: str | None = norm_ctx) -> tuple[int, int, int]:
                in_ctx = 0 if (ctx and item.file == ctx) else 1
                in_verified = 0 if item.file in verified_rel_paths else 1
                exact = 0 if item.confidence == "ast_exact" else 1
                return (in_ctx, in_verified, exact)

            in_scope_candidates.sort(key=_rank)
            matched = in_scope_candidates[0]

        if matched is not None:
            reported_conf = (
                "structural_regex_leaf" if used_structural_leaf else matched.confidence
            )
            verified_symbols.append(
                {
                    "symbol": sc.name,
                    "matched_qualified_name": matched.qualified_name,
                    "file": matched.file,
                    "line": matched.line,
                    "kind": matched.kind,
                    "confidence": reported_conf,
                    "source_line": sc.source_line,
                }
            )
        elif out_of_scope_candidates:
            oos_file = out_of_scope_candidates[0].file
            findings.append(
                Finding(
                    code="OUT_OF_SCOPE_PATH",
                    severity="error",
                    message=(
                        f"Claimed code symbol {sc.name!r} only matches out-of-scope file "
                        f"{oos_file!r}"
                    ),
                    path=oos_file,
                    line=sc.source_line,
                    claim=sc.name,
                )
            )
        else:
            findings.append(
                Finding(
                    code="SYMBOL_NOT_FOUND",
                    severity="error",
                    message=f"Claimed code symbol {sc.name!r} was not found in repository",
                    path=sc.context_path,
                    line=sc.source_line,
                    claim=sc.name,
                )
            )

    # 4. Verify fenced code quotes (enforcing scope policy)
    in_scope_contents = {
        rel: txt for rel, txt in file_contents.items() if _is_path_in_scope(rel, policy)
    }
    out_of_scope_contents = {
        rel: txt for rel, txt in file_contents.items() if not _is_path_in_scope(rel, policy)
    }
    for cq in parsed.code_quotes:
        match_info = _find_quote_in_files(cq, in_scope_contents, verified_rel_paths)
        if match_info is not None:
            verified_quotes.append(match_info)
            continue

        first_line = next(
            (ln.strip() for ln in cq.content.splitlines() if ln.strip()), ""
        )[:80]
        oos_match = (
            _find_quote_in_files(cq, out_of_scope_contents, [])
            if out_of_scope_contents
            else None
        )
        if oos_match is not None:
            oos_file = oos_match["matched_file"]
            findings.append(
                Finding(
                    code="OUT_OF_SCOPE_PATH",
                    severity="error",
                    message=(
                        f"Fenced {cq.language!r} code quote at report line {cq.source_line} "
                        f"only matches out-of-scope file {oos_file!r}"
                    ),
                    path=oos_file,
                    line=cq.source_line,
                    claim=first_line,
                )
            )
        else:
            findings.append(
                Finding(
                    code="CODE_QUOTE_MISMATCH",
                    severity="error",
                    message=(
                        f"Fenced {cq.language!r} code quote at report line {cq.source_line} "
                        f"does not match any repository file (starts with {first_line!r})"
                    ),
                    path=str(report_path),
                    line=cq.source_line,
                    claim=first_line,
                )
            )

    total_verifiable_claims = (
        len(parsed.file_claims) + len(parsed.symbol_claims) + len(parsed.code_quotes)
    )
    if policy.require_at_least_one_claim and total_verifiable_claims == 0:
        findings.append(
            Finding(
                code="NO_VERIFIABLE_CLAIMS",
                severity="error",
                message="Report contains zero verifiable file path, symbol, or code-quote claims",
                path=str(report_path),
                line=1,
            )
        )

    # 5. Deterministic anti-slop scoring engine
    penalties = {
        "PROMPT_INJECTION_SUSPECTED": 50,
        "PATH_OUTSIDE_REPO": 35,
        "FILE_NOT_FOUND": 30,
        "OUT_OF_SCOPE_PATH": 25,
        "CODE_QUOTE_MISMATCH": 25,
        "LINE_OUT_OF_RANGE": 20,
        "SYMBOL_NOT_FOUND": 20,
        "NO_VERIFIABLE_CLAIMS": 100,
    }
    score = 100
    for f in findings:
        score -= penalties.get(f.code, 15)
    score = max(0, min(100, score))

    ungrounded_codes = {
        "FILE_NOT_FOUND",
        "LINE_OUT_OF_RANGE",
        "SYMBOL_NOT_FOUND",
        "CODE_QUOTE_MISMATCH",
    }
    ungrounded_count = sum(1 for f in findings if f.code in ungrounded_codes)
    hard_blockers = {
        "PATH_OUTSIDE_REPO",
        "OUT_OF_SCOPE_PATH",
        "NO_VERIFIABLE_CLAIMS",
    }
    if policy.fail_on_prompt_injection:
        hard_blockers.add("PROMPT_INJECTION_SUSPECTED")

    has_hard_blocker = any(f.code in hard_blockers for f in findings)
    passed = (
        (not has_hard_blocker)
        and score >= policy.min_grounding_score
        and ungrounded_count <= policy.max_ungrounded_claims
    )

    return {
        "status": "PASS" if passed else "REJECTED",
        "score": score,
        "repo": repo_meta,
        "report_path": str(report_file),
        "report_sha256": report_sha256,
        "cwe_ids": parsed.cwe_ids,
        "cve_ids": parsed.cve_ids,
        "claims_summary": {
            "total_verifiable_claims": total_verifiable_claims,
            "file_claims_total": len(parsed.file_claims),
            "file_claims_verified": len(verified_files),
            "symbol_claims_total": len(parsed.symbol_claims),
            "symbol_claims_verified": len(verified_symbols),
            "code_quotes_total": len(parsed.code_quotes),
            "code_quotes_verified": len(verified_quotes),
            "prompt_injection_alerts": len(parsed.prompt_injections),
            "ungrounded_claims": ungrounded_count,
        },
        "verified_files": verified_files,
        "verified_symbols": verified_symbols,
        "verified_quotes": verified_quotes,
        "findings": [asdict(f) for f in findings],
        "policy": asdict(policy),
    }
