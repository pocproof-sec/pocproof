"""pocproof — Local-first, zero-egress vulnerability claim grounding & PoC verification gate."""

from __future__ import annotations

__version__ = "0.1.0"

from pocproof.grounder import (
    Finding,
    ScopePolicy,
    detect_prompt_injection,
    ground_report,
    load_scope_policy,
    parse_report_markdown,
)
from pocproof.runner import (
    build_evidence_bundle,
    build_sarif_log,
    build_scrubbed_env,
    canonical_json,
    render_triage_markdown,
    run_poc_verification,
    verify_bundle,
    write_evidence_bundle,
)

__all__ = [
    "__version__",
    "Finding",
    "ScopePolicy",
    "build_evidence_bundle",
    "build_sarif_log",
    "build_scrubbed_env",
    "canonical_json",
    "detect_prompt_injection",
    "ground_report",
    "load_scope_policy",
    "parse_report_markdown",
    "render_triage_markdown",
    "run_poc_verification",
    "verify_bundle",
    "write_evidence_bundle",
]
