# Changelog

All notable changes to `pocproof` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-24

### Added
- **Zero-egress, zero-dependency Python 3.12+ CLI (`pocproof`)**:
  - `pocproof ground`: Deterministic Markdown vulnerability report parser (file paths, line numbers/ranges, symbols, fenced code quotes, CWE/CVE IDs), prompt-injection detector (invisible/bidi/tag Unicode + LLM-triage override directives), Git HEAD/dirty state inspection, strict repository path containment, Python `ast` exact + JS/TS/Go/Rust/C/C++/PHP structural symbol verification, and `scope.json` policy engine.
  - `pocproof verify-poc`: Strictly opt-in (`--exec-poc`) local PoC execution harness with `shell=False`, finite wall-clock timeout, scrubbed environment allowlist, exit-code/stdout/regex/marker assertions, and `--patched-repo` differential verification.
  - `pocproof gate`: Unified pre-flight & CI verification gate outputting deterministic SHA-256 tamper-evident `evidence_bundle.json`, valid SARIF 2.1.0 (`pocproof-results.sarif`), and Patchstack/HackerOne/Bugcrowd/GHSA-ready Triage Markdown.
  - `pocproof verify-bundle`: Offline canonical SHA-256 integrity verifier rejecting any 1-byte mutation or envelope smuggling.
  - `pocproof license`: Opt-in zero-backend Polar.sh `Polar-Version: 2026-10` Customer Portal License Key client (`activate`, `validate`, `deactivate`, `status`) with 7-day offline grace cache (never invoked by core offline commands).
- **Reusable Composite GitHub Action (`action.yml`)**: Runs `pocproof gate`, uploads Markdown triage summary to `GITHUB_STEP_SUMMARY`, and exposes `verdict`, `score`, `bundle-sha256`, `sarif-path`, `bundle-path`, and `triage-path` outputs.
- **Self-Contained Runnable Examples (`examples/`)**: Vulnerable vs. patched path-traversal demo fixtures (`vulnerable_repo/`, `patched_repo/`, `valid_report.md`, `slop_report.md`, `poc_exploit.py`, `scope.json`).
- **Release & CI Automation**: `.github/workflows/ci.yml`, `.github/workflows/release.yml` (PyPI OIDC Trusted Publishing), `scripts/verify_release.py`, static landing page (`docs/index.html`), and comprehensive stdlib `unittest` suite.
