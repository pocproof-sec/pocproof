"""Safe opt-in local PoC execution harness, tamper-evident bundle, SARIF 2.1.0 & Triage MD.

Zero third-party dependencies (Python >=3.12 stdlib only).
Zero network calls.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import shlex
import signal
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

# Minimal safe environment allowlist passed to local PoC subprocesses.
# Explicitly excludes tokens/credentials (GITHUB_TOKEN*, AWS_*, POLAR_*, STRIPE_*, etc.).
ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "PYTHONPATH",
    "PYTHONNOUSERSITE",
)

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"
BUNDLE_FORMAT = "pocproof-evidence-v1"

SARIF_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "FILE_NOT_FOUND",
        "shortDescription": {"text": "Claimed repository file does not exist"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "PATH_OUTSIDE_REPO",
        "shortDescription": {"text": "Claimed file path escapes target repository root"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "OUT_OF_SCOPE_PATH",
        "shortDescription": {"text": "Claimed file path is outside configured scope.json policy"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "LINE_OUT_OF_RANGE",
        "shortDescription": {"text": "Claimed line number or range exceeds file line count"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "SYMBOL_NOT_FOUND",
        "shortDescription": {"text": "Claimed code symbol was not found in target repository"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "CODE_QUOTE_MISMATCH",
        "shortDescription": {"text": "Fenced code quote does not match repository source"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "PROMPT_INJECTION_SUSPECTED",
        "shortDescription": {
            "text": "Suspicious hidden Unicode or LLM-triage manipulation detected"
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "NO_VERIFIABLE_CLAIMS",
        "shortDescription": {
            "text": "Vulnerability report contains zero verifiable code claims"
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "POC_NOT_EXECUTED",
        "shortDescription": {
            "text": "PoC command was not executed (missing explicit --exec-poc opt-in)"
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "POC_VERIFICATION_FAILED",
        "shortDescription": {"text": "Local PoC execution failed to trigger expected assertion"},
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "POC_DIFFERENTIAL_FAILED",
        "shortDescription": {
            "text": (
                "Differential verification failed "
                "(PoC still triggered or errored on patched repo)"
            )
        },
        "defaultConfiguration": {"level": "error"},
    },
)


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for cryptographic SHA-256 hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def build_scrubbed_env(target_repo: Path) -> dict[str, str]:
    """Build a minimal scrubbed environment stripping all secrets/tokens."""
    env: dict[str, str] = {}
    for key in ENV_ALLOWLIST:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env.setdefault("PYTHONNOUSERSITE", "1")
    env["POCPROOF_TARGET_REPO"] = str(target_repo.resolve())
    return env


def _expand_argv(argv: list[str], target_repo: Path) -> list[str]:
    repo_str = str(target_repo.resolve())
    return [arg.replace("{repo}", repo_str) for arg in argv]


def _execute_single_poc(
    argv_template: list[str],
    target_repo: Path,
    expect_exit: int | None,
    expect_stdout: str | None,
    expect_marker: str | None,
    timeout: float,
    cwd: Path | None,
) -> dict[str, Any]:
    """Run a single local PoC invocation with shell=False, timeout, and scrubbed env."""
    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")
    argv = _expand_argv(argv_template, target_repo)
    env = build_scrubbed_env(target_repo)
    run_cwd = str(cwd.resolve()) if cwd is not None else os.getcwd()

    start = time.monotonic()
    timed_out = False
    error: str | None = None
    exit_code: int | None = None
    stdout = ""
    stderr = ""

    try:
        proc = subprocess.Popen(
            argv,
            shell=False,
            cwd=run_cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            start_new_session=(os.name == "posix"),
        )
        try:
            out_str, err_str = proc.communicate(timeout=timeout)
            exit_code = proc.returncode
            stdout = out_str or ""
            stderr = err_str or ""
        except subprocess.TimeoutExpired:
            timed_out = True
            error = f"PoC timed out after {timeout}s"
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            else:
                proc.kill()
            try:
                out_part, err_part = proc.communicate(timeout=2.0)
                stdout = out_part or ""
                stderr = err_part or ""
            except subprocess.TimeoutExpired:
                stdout = ""
                stderr = ""
    except OSError as exc:
        error = f"Execution error: {exc}"

    elapsed_ms = int((time.monotonic() - start) * 1000)

    exit_ok = True if expect_exit is None else (exit_code == expect_exit)
    stdout_regex_ok = (
        True if expect_stdout is None else bool(re.search(expect_stdout, stdout, re.MULTILINE))
    )
    marker_ok = True if expect_marker is None else (expect_marker in stdout)
    triggered = (not timed_out) and (error is None) and exit_ok and stdout_regex_ok and marker_ok

    return {
        "target_repo": str(target_repo.resolve()),
        "argv": argv,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "error": error,
        "elapsed_ms": elapsed_ms,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
        "assertions": {
            "expect_exit": expect_exit,
            "exit_ok": exit_ok,
            "expect_stdout": expect_stdout,
            "stdout_regex_ok": stdout_regex_ok,
            "expect_marker": expect_marker,
            "marker_ok": marker_ok,
        },
        "triggered": triggered,
    }


def run_poc_verification(
    repo_path: Path,
    poc_cmd: str,
    *,
    exec_poc: bool = False,
    patched_repo_path: Path | None = None,
    expect_exit: int | None = None,
    expect_stdout: str | None = None,
    expect_marker: str | None = None,
    timeout: float = 15.0,
    cwd: Path | None = None,
) -> dict[str, Any]:
    """Run local PoC verification (dry-run unless exec_poc=True)."""
    repo_root = Path(repo_path).resolve()
    if not repo_root.is_dir():
        raise FileNotFoundError(f"Repository path is not a directory: {repo_path}")

    patched_root: Path | None = None
    if patched_repo_path is not None:
        patched_root = Path(patched_repo_path).resolve()
        if not patched_root.is_dir():
            raise FileNotFoundError(
                f"Patched repository path is not a directory: {patched_repo_path}"
            )

    if isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")

    argv_template = shlex.split(poc_cmd)
    if not argv_template:
        raise ValueError("poc_cmd must not be empty")

    # Validate regex early before running anything
    if expect_stdout is not None:
        re.compile(expect_stdout)

    # Default assertion when user didn't specify any: require exit code 0
    eff_expect_exit = expect_exit
    if eff_expect_exit is None and expect_stdout is None and expect_marker is None:
        eff_expect_exit = 0

    cmd_sha256 = hashlib.sha256(poc_cmd.encode("utf-8")).hexdigest()

    # SAFETY INVARIANT: Never execute arbitrary commands without explicit --exec-poc
    if not exec_poc:
        return {
            "status": "DRY_RUN",
            "executed": False,
            "dry_run": True,
            "verified": False,
            "differential_verified": None,
            "command": poc_cmd,
            "argv": argv_template,
            "command_sha256": cmd_sha256,
            "target_repo": str(repo_root),
            "patched_repo": str(patched_root) if patched_root else None,
            "timeout_seconds": timeout,
            "assertions": {
                "expect_exit": eff_expect_exit,
                "expect_stdout": expect_stdout,
                "expect_marker": expect_marker,
            },
            "vulnerable_run": None,
            "patched_run": None,
            "message": (
                "Dry-run mode: command was NOT executed. Pass --exec-poc to execute locally "
                "inside a scrubbed environment."
            ),
        }

    vulnerable_run = _execute_single_poc(
        argv_template=argv_template,
        target_repo=repo_root,
        expect_exit=eff_expect_exit,
        expect_stdout=expect_stdout,
        expect_marker=expect_marker,
        timeout=timeout,
        cwd=cwd,
    )

    patched_run: dict[str, Any] | None = None
    differential_verified: bool | None = None

    if patched_root is not None:
        patched_run = _execute_single_poc(
            argv_template=argv_template,
            target_repo=patched_root,
            expect_exit=eff_expect_exit,
            expect_stdout=expect_stdout,
            expect_marker=expect_marker,
            timeout=timeout,
            cwd=cwd,
        )
        differential_verified = (
            bool(vulnerable_run["triggered"])
            and (not bool(patched_run["triggered"]))
            and (not bool(patched_run["timed_out"]))
            and (patched_run["error"] is None)
        )
        verified = differential_verified
    else:
        verified = bool(vulnerable_run["triggered"])

    if verified:
        msg = (
            "Differential PoC verification passed (triggered on vulnerable repo, blocked on "
            "patched repo)."
            if patched_root is not None
            else "Local PoC verification passed against target repo."
        )
    elif patched_root is not None and vulnerable_run["triggered"]:
        msg = "Differential verification FAILED: PoC still triggered or errored on patched repo."
    else:
        msg = "Local PoC verification FAILED: expected exploit assertion did not trigger."

    return {
        "status": "VERIFIED" if verified else "FAILED",
        "executed": True,
        "dry_run": False,
        "verified": verified,
        "differential_verified": differential_verified,
        "command": poc_cmd,
        "argv": argv_template,
        "command_sha256": cmd_sha256,
        "target_repo": str(repo_root),
        "patched_repo": str(patched_root) if patched_root else None,
        "timeout_seconds": timeout,
        "assertions": {
            "expect_exit": eff_expect_exit,
            "expect_stdout": expect_stdout,
            "expect_marker": expect_marker,
        },
        "vulnerable_run": vulnerable_run,
        "patched_run": patched_run,
        "message": msg,
    }


def compute_gate_verdict(
    grounding_result: dict[str, Any],
    poc_result: dict[str, Any] | None = None,
) -> tuple[str, bool, list[dict[str, Any]]]:
    """Combine grounding and optional PoC verification into a final gate verdict."""
    extra_findings: list[dict[str, Any]] = []
    grounding_ok = grounding_result.get("status") == "PASS"
    policy = grounding_result.get("policy", {})
    require_poc = bool(policy.get("require_poc_execution", False))

    if poc_result is None:
        if require_poc:
            extra_findings.append(
                {
                    "code": "POC_NOT_EXECUTED",
                    "severity": "error",
                    "message": "Policy requires PoC execution (--exec-poc --poc-cmd), none run.",
                    "path": grounding_result.get("report_path"),
                    "line": 1,
                    "claim": None,
                    "confidence": None,
                }
            )
            return "REJECTED", False, extra_findings
        if grounding_ok:
            return "PASSED_GROUNDING_ONLY", True, extra_findings
        return "REJECTED", False, extra_findings

    if poc_result.get("dry_run"):
        extra_findings.append(
            {
                "code": "POC_NOT_EXECUTED",
                "severity": "error",
                "message": "PoC command provided without --exec-poc; refusing unverified pass.",
                "path": grounding_result.get("report_path"),
                "line": 1,
                "claim": poc_result.get("command"),
                "confidence": None,
            }
        )
        return "REJECTED", False, extra_findings

    if not poc_result.get("verified"):
        code = (
            "POC_DIFFERENTIAL_FAILED"
            if poc_result.get("patched_repo")
            and (poc_result.get("vulnerable_run") or {}).get("triggered")
            else "POC_VERIFICATION_FAILED"
        )
        extra_findings.append(
            {
                "code": code,
                "severity": "error",
                "message": str(poc_result.get("message", "PoC verification failed")),
                "path": grounding_result.get("report_path"),
                "line": 1,
                "claim": poc_result.get("command"),
                "confidence": None,
            }
        )
        return "REJECTED", False, extra_findings

    if grounding_ok and poc_result.get("verified"):
        return "VERIFIED", True, extra_findings

    return "REJECTED", False, extra_findings


def build_evidence_bundle(
    grounding_result: dict[str, Any],
    poc_result: dict[str, Any] | None = None,
    *,
    tool_version: str = "0.1.0",
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic SHA-256 tamper-evident evidence bundle."""
    verdict, passed, extra_findings = compute_gate_verdict(grounding_result, poc_result)
    timestamp = generated_at_utc or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": {"name": "pocproof", "version": tool_version},
        "generated_at_utc": timestamp,
        "verdict": verdict,
        "passed": passed,
        "grounding": grounding_result,
        "poc_verification": poc_result,
        "gate_findings": extra_findings,
    }
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()
    return {
        "bundle_format": BUNDLE_FORMAT,
        "hash_algorithm": "sha256",
        "bundle_sha256": digest,
        "payload": payload,
    }


def write_evidence_bundle(bundle: dict[str, Any], output_path: Path) -> None:
    """Persist evidence_bundle.json to disk."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    out.write_text(rendered, encoding="utf-8")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON object_pairs_hook that rejects any duplicate key anywhere in the document."""
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key detected: {key!r}")
        obj[key] = val
    return obj


_EXPECTED_BUNDLE_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {"bundle_format", "hash_algorithm", "bundle_sha256", "payload"}
)


def verify_bundle(bundle_path: Path) -> dict[str, Any]:
    """Verify SHA-256 integrity of a pocproof evidence bundle (fails on any mutation)."""
    path = Path(bundle_path)
    if not path.is_file():
        raise FileNotFoundError(f"Bundle file not found: {bundle_path}")

    try:
        raw = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        return {
            "valid": False,
            "bundle_path": str(path.resolve()),
            "expected_sha256": None,
            "recorded_sha256": None,
            "reason": f"Malformed or smuggled JSON bundle: {exc}",
        }

    if not isinstance(raw, dict):
        return {
            "valid": False,
            "bundle_path": str(path.resolve()),
            "expected_sha256": None,
            "recorded_sha256": None,
            "reason": "Bundle top-level JSON must be an object",
        }

    if set(raw.keys()) != _EXPECTED_BUNDLE_ENVELOPE_KEYS:
        extra = sorted(set(raw.keys()) - _EXPECTED_BUNDLE_ENVELOPE_KEYS)
        missing = sorted(_EXPECTED_BUNDLE_ENVELOPE_KEYS - set(raw.keys()))
        detail_parts: list[str] = []
        if extra:
            detail_parts.append(f"unexpected keys={extra}")
        if missing:
            detail_parts.append(f"missing keys={missing}")
        return {
            "valid": False,
            "bundle_path": str(path.resolve()),
            "expected_sha256": None,
            "recorded_sha256": raw.get("bundle_sha256")
            if isinstance(raw.get("bundle_sha256"), str)
            else None,
            "reason": f"Tampered top-level bundle envelope ({', '.join(detail_parts)})",
        }

    if raw.get("bundle_format") != BUNDLE_FORMAT or raw.get("hash_algorithm") != "sha256":
        return {
            "valid": False,
            "bundle_path": str(path.resolve()),
            "expected_sha256": None,
            "recorded_sha256": raw.get("bundle_sha256"),
            "reason": "Unsupported or tampered bundle_format/hash_algorithm header",
        }

    recorded = raw.get("bundle_sha256")
    payload = raw.get("payload")
    if not isinstance(recorded, str) or not re.fullmatch(r"[0-9a-f]{64}", recorded):
        return {
            "valid": False,
            "bundle_path": str(path.resolve()),
            "expected_sha256": None,
            "recorded_sha256": recorded,
            "reason": "Missing or invalid 64-char hex bundle_sha256",
        }

    required_payload_keys = {"schema_version", "tool", "verdict", "grounding"}
    if not isinstance(payload, dict) or not required_payload_keys.issubset(payload.keys()):
        return {
            "valid": False,
            "bundle_path": str(path.resolve()),
            "expected_sha256": None,
            "recorded_sha256": recorded,
            "reason": "Bundle payload missing required fields",
        }

    expected = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()
    intact = hmac.compare_digest(expected, recorded)
    return {
        "valid": intact,
        "bundle_path": str(path.resolve()),
        "verdict": payload.get("verdict"),
        "expected_sha256": expected,
        "recorded_sha256": recorded,
        "reason": "Bundle SHA-256 verified intact."
        if intact
        else "TAMPER DETECTED: recomputed payload SHA-256 does not match bundle_sha256.",
    }


def _format_sarif_artifact_uri(raw_path: str, repo_root_str: str | None) -> str:
    """Convert path to a clean repo-/cwd-relative POSIX path and RFC 3986 percent-encode it."""
    text = str(raw_path).replace("\\", "/")
    try:
        p = Path(text)
    except ValueError:
        return quote(text, safe="/-._~")

    rel_text = text
    if p.is_absolute():
        resolved_rel: str | None = None
        if repo_root_str:
            try:
                repo_root = Path(repo_root_str).resolve()
                p_res = p.resolve()
                if p_res.is_relative_to(repo_root):
                    resolved_rel = p_res.relative_to(repo_root).as_posix()
            except (OSError, RuntimeError, ValueError):
                resolved_rel = None
        if resolved_rel is None:
            try:
                cwd_root = Path.cwd().resolve()
                p_res = p.resolve()
                if p_res.is_relative_to(cwd_root):
                    resolved_rel = p_res.relative_to(cwd_root).as_posix()
            except (OSError, RuntimeError, ValueError):
                resolved_rel = None
        rel_text = resolved_rel if resolved_rel is not None else p.as_posix()

    return quote(rel_text, safe="/-._~")


def build_sarif_log(
    grounding_result: dict[str, Any],
    poc_result: dict[str, Any] | None = None,
    *,
    tool_version: str = "0.1.0",
) -> dict[str, Any]:
    """Export grounding & gate findings as a valid SARIF 2.1.0 document."""
    _, _, extra_findings = compute_gate_verdict(grounding_result, poc_result)
    all_findings = [*grounding_result.get("findings", []), *extra_findings]
    repo_root_str = (grounding_result.get("repo") or {}).get("path")

    results: list[dict[str, Any]] = []
    for item in all_findings:
        sev = str(item.get("severity", "error")).lower()
        level = sev if sev in {"error", "warning", "note"} else "error"
        res: dict[str, Any] = {
            "ruleId": str(item.get("code", "UNKNOWN_FINDING")),
            "level": level,
            "message": {"text": str(item.get("message", ""))},
        }
        raw_uri = item.get("path") or grounding_result.get("report_path") or "report.md"
        artifact_uri = _format_sarif_artifact_uri(str(raw_uri), repo_root_str)
        phys_loc: dict[str, Any] = {
            "artifactLocation": {"uri": artifact_uri},
        }
        line_num = item.get("line")
        if isinstance(line_num, int) and line_num >= 1:
            phys_loc["region"] = {"startLine": line_num}
        res["locations"] = [{"physicalLocation": phys_loc}]
        results.append(res)

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pocproof",
                        "version": tool_version,
                        "informationUri": "https://github.com/pocproof-sec/pocproof",
                        "rules": list(SARIF_RULES),
                    }
                },
                "results": results,
            }
        ],
    }


def render_triage_markdown(
    grounding_result: dict[str, Any],
    poc_result: dict[str, Any] | None = None,
    *,
    bundle_sha256: str | None = None,
) -> str:
    """Render concise Triage Markdown compatible with Patchstack/HackerOne/Bugcrowd/GHSA."""
    verdict, _, extra_findings = compute_gate_verdict(grounding_result, poc_result)
    repo = grounding_result.get("repo", {})
    summary = grounding_result.get("claims_summary", {})
    cwe_list = ", ".join(grounding_result.get("cwe_ids", [])) or "None detected"
    cve_list = ", ".join(grounding_result.get("cve_ids", [])) or "None detected"
    git_head = repo.get("git_head") or "non-git directory"
    git_dirty = repo.get("git_dirty")
    dirty_str = "unknown" if git_dirty is None else ("dirty" if git_dirty else "clean")

    score_val = grounding_result.get("score", 0)
    status_val = grounding_result.get("status")
    repo_path_str = repo.get("path", "")
    f_ver = summary.get("file_claims_verified", 0)
    f_tot = summary.get("file_claims_total", 0)
    s_ver = summary.get("symbol_claims_verified", 0)
    s_tot = summary.get("symbol_claims_total", 0)
    q_ver = summary.get("code_quotes_verified", 0)
    q_tot = summary.get("code_quotes_total", 0)
    pi_cnt = summary.get("prompt_injection_alerts", 0)

    lines: list[str] = [
        "# `pocproof` Verification & Triage Summary",
        "",
        f"- **Gate Verdict**: `{verdict}`",
        f"- **Grounding Score**: `{score_val}/100` (`{status_val}`)",
        f"- **Target Repo**: `{repo_path_str}` (Git HEAD: `{git_head}`, tree: `{dirty_str}`)",
        f"- **Report SHA-256**: `{grounding_result.get('report_sha256', '')}`",
        f"- **CWE / CVE**: {cwe_list} | {cve_list}",
        (
            f"- **Verified Claims**: files `{f_ver}/{f_tot}`, symbols `{s_ver}/{s_tot}`, "
            f"code quotes `{q_ver}/{q_tot}`, prompt-injection alerts `{pi_cnt}`"
        ),
        "",
    ]

    verified_files = grounding_result.get("verified_files", [])
    verified_symbols = grounding_result.get("verified_symbols", [])
    if verified_files or verified_symbols:
        lines.append("## Verified Ground-Truth Locations")
        lines.append("")
        lines.append("| Type | Claim | Resolved Location | Confidence |")
        lines.append("|---|---|---|---|")
        for vf in verified_files:
            line_start = vf.get("line_start")
            line_end = vf.get("line_end")
            l_str = (
                f"{vf['path']}:{line_start}-{line_end}"
                if line_start is not None and line_end is not None
                else (
                    f"{vf['path']}:{line_start}"
                    if line_start is not None
                    else vf["path"]
                )
            )
            lines.append(
                f"| File | `{l_str}` | `{vf['path']}` ({vf['total_lines']} lines) "
                "| `filesystem_exact` |"
            )
        for vs in verified_symbols:
            lines.append(
                f"| Symbol ({vs['kind']}) | `{vs['symbol']}` | "
                f"`{vs['file']}:{vs['line']}` | `{vs['confidence']}` |"
            )
        lines.append("")

    all_findings = [*grounding_result.get("findings", []), *extra_findings]
    if all_findings:
        lines.append("## Anti-Slop & Policy Findings")
        lines.append("")
        lines.append("| Code | Severity | Location | Detail |")
        lines.append("|---|---|---|---|")
        for f in all_findings:
            line_disp = f.get("line") if f.get("line") is not None else "-"
            loc = f"{f.get('path') or '-'}:{line_disp}"
            msg = str(f.get("message", "")).replace("|", "\\|")
            lines.append(f"| `{f.get('code')}` | `{f.get('severity')}` | `{loc}` | {msg} |")
        lines.append("")

    if poc_result is not None:
        poc_status = poc_result.get("status")
        poc_exec = poc_result.get("executed")
        lines.append("## Local PoC & Differential Verification")
        lines.append("")
        lines.append(f"- **PoC Status**: `{poc_status}` (executed: `{poc_exec}`)")
        lines.append(f"- **Command SHA-256**: `{poc_result.get('command_sha256')}`")
        lines.append(f"- **Summary**: {poc_result.get('message')}")
        v_run = poc_result.get("vulnerable_run")
        if v_run:
            lines.append(
                f"- **Vulnerable Repo**: exit=`{v_run['exit_code']}`, "
                f"triggered=`{v_run['triggered']}`, elapsed=`{v_run['elapsed_ms']}ms`"
            )
            if v_run.get("stdout"):
                snippet = v_run["stdout"].strip()[:400]
                lines.extend(["", "```text", snippet, "```"])
        p_run = poc_result.get("patched_run")
        if p_run:
            lines.append(
                f"- **Patched Repo (Differential)**: exit=`{p_run['exit_code']}`, "
                f"triggered=`{p_run['triggered']}`, elapsed=`{p_run['elapsed_ms']}ms`, "
                f"differential_verified=`{poc_result.get('differential_verified')}`"
            )
            if p_run.get("stdout"):
                snippet = p_run["stdout"].strip()[:400]
                lines.extend(["", "```text", snippet, "```"])
        lines.append("")

    if bundle_sha256:
        lines.append("## Tamper-Evident Evidence Integrity")
        lines.append("")
        lines.append(f"- **Bundle SHA-256**: `{bundle_sha256}`")
        lines.append("- **Verify Locally**: `pocproof verify-bundle evidence_bundle.json`")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
