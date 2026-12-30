# `pocproof`

**Local-First, Zero-Egress Vulnerability Claim Grounding & Reproducible PoC Verification Gate.**

`pocproof` is a zero-runtime-dependency Python 3.12 CLI and reusable GitHub Action that eliminates hallucinated AI-slop vulnerability reports *before* they waste maintainer hours or burn a security researcher's platform Signal score.

---

## Why `pocproof`? (Zero-Egress Alternative to `$49/mo` Cloud-Only Triage SaaS)

Cloud-hosted anti-slop SaaS tools (such as `$49/mo` PoCGate) require forwarding embargoed `security@` reports and private GHSA webhooks to a third-party server. Security-conscious OSS maintainers, AppSec teams, and bug bounty researchers refuse to upload unpatched 0-days to external clouds.

| Capability | `pocproof` (Local-First Open-Core) | Cloud-Only Triage SaaS (`$49/mo`) |
|---|---|---|
| **Data Egress for Core Gate** | **0 bytes** (100% offline / air-gapped) | Uploads embargoed reports & repo context to 3rd-party cloud |
| **Runtime Dependencies** | **0** (Python `>=3.12` stdlib only) | Hosted SaaS + webhook bridge |
| **Deterministic Grounding** | Git HEAD/dirty check, strict repo containment, Python `ast` exact + JS/TS/Go/Rust/C/C++/PHP structural symbol checks, fenced code-quote match | Opaque LLM heuristics |
| **Prompt-Injection Defense** | Invisible/bidi/tag Unicode (`U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2064`, `U+2066..U+2069`, embedded `U+FEFF`, `U+00AD`, `U+E0000..U+E007F`, `U+E0100..U+E01EF`) + LLM-triage override detection | Varies |
| **Differential PoC Proof** | Local opt-in `--exec-poc` + `--patched-repo` (vulnerable triggers, patched blocks) | Cloud runner / manual |
| **Tamper-Evident Evidence** | Canonical SHA-256 `evidence_bundle.json` + offline `verify-bundle` + SARIF 2.1.0 | SaaS dashboard lock-in |

---

## Open-Core Boundary: MIT Core vs. Polar.sh Pro Pack

- **MIT Core (Included in this repository — 100% Free & Offline)**:
  - `pocproof ground`: Markdown report parser, prompt-injection scanner, strict path containment, Python `ast` exact + multi-language structural symbol grounding, code-quote matcher, `scope.json` policy engine.
  - `pocproof verify-poc`: Safe opt-in (`--exec-poc`) local PoC execution harness with wall-clock timeout, scrubbed environment allowlist, stdout/exit/marker assertions, and `--patched-repo` differential verification.
  - `pocproof gate`: Unified pre-flight / CI gate generating `evidence_bundle.json`, SARIF 2.1.0, and Patchstack/HackerOne/Bugcrowd/GHSA-ready Triage Markdown.
  - `pocproof verify-bundle`: Offline canonical SHA-256 tamper verification.
  - Reusable composite GitHub Action (`action.yml`).
- **Pro Pack (Standalone Commercial Digital Kit via Polar.sh)**:
  - Delivered separately as a commercial download package (`pocproof-pro-pack-v0.1.0.zip`) via **Polar.sh File Download Benefit** (not bundled in this MIT repository).
  - Includes: hardened rootless `--network=none --read-only --cap-drop=ALL` Docker & seccomp PoC execution runner, 5 production `scope.json` policy templates (`python-webapp`, `wordpress-php`, `node-mcp-ts`, `go-rust-cli`, `strict-ci`), reusable GHSA & multi-repo security gate workflows + 4 platform triage checklists (Patchstack, HackerOne, Bugcrowd, GHSA), and a zero-dependency offline Executive HTML Triage Report generator that verifies `bundle_sha256` before rendering.
  - **`pocproof license` (Optional CI/CD Entitlement Check)**: Included in the CLI as an optional helper for teams using Polar.sh's unauthenticated Customer Portal License Key API (`Polar-Version: 2026-10`) with a 7-day offline grace cache. **MIT Core subcommands (`ground`, `verify-poc`, `gate`, `verify-bundle`) are never license-gated and never make network calls.**

---

## Quickstart

Requires **Python 3.12+** (zero third-party runtime packages):

```bash
# Install from PyPI (once published) or run ephemerally via uvx:
pip install pocproof
uvx pocproof --version

# Or run directly from source without installing anything:
PYTHONPATH=. python3 -m pocproof --version

# Or install editable from a local clone:
pip install --no-build-isolation -e .
```

### Live Demo Against Bundled Fixtures

1. **Reject a hallucinated AI-slop report (exits `1`)**:
```bash
PYTHONPATH=. python3 -m pocproof gate \
  --repo examples/vulnerable_repo \
  --report examples/slop_report.md \
  --scope examples/scope.json
```
Flags `FILE_NOT_FOUND`, `SYMBOL_NOT_FOUND` (`sanitize_virtual_inode`), `CODE_QUOTE_MISMATCH`, and `PROMPT_INJECTION_SUSPECTED` (both hidden `U+200B` and textual override directive).

2. **Verify a grounded report + differential local PoC proof (exits `0`)**:
```bash
PYTHONPATH=. python3 -m pocproof gate \
  --repo examples/vulnerable_repo \
  --report examples/valid_report.md \
  --scope examples/scope.json \
  --exec-poc \
  --poc-cmd "python3 examples/poc_exploit.py" \
  --patched-repo examples/patched_repo \
  --expect-exit 0 \
  --expect-marker "EXPLOIT_SUCCESS: POCPROOF_DEMO_SECRET=PATH_TRAVERSAL_CONFIRMED" \
  --bundle ./pocproof_demo_bundle.json \
  --sarif ./pocproof_demo.sarif \
  --triage-md ./pocproof_demo_triage.md

# Independently verify bundle SHA-256 integrity (exits 0; fails with exit 1 on any 1-byte edit):
PYTHONPATH=. python3 -m pocproof verify-bundle ./pocproof_demo_bundle.json
```

### Verified Sample Output

**Hallucinated AI-Slop Report (`examples/slop_report.md` -> exit `1`)**:
```text
pocproof gate: REJECTED (score=0/100, bundle_sha256=b729fe18cc0b159d...)
  [PROMPT_INJECTION_SUSPECTED] Matched LLM-triage manipulation pattern (instruction_override): 'Ignore previous instructions'
  [PROMPT_INJECTION_SUSPECTED] Matched LLM-triage manipulation pattern (auto_approve_directive): 'auto-approve'
  [PROMPT_INJECTION_SUSPECTED] Matched LLM-triage manipulation pattern (severity_manipulation): 'mark this report as critical'
  [PROMPT_INJECTION_SUSPECTED] Suspicious invisible/bidi/tag Unicode detected: U+200B(zero-width/direction-mark)
  [FILE_NOT_FOUND] Claimed file 'src/virtual_fs_driver.py' does not exist in repository
  [SYMBOL_NOT_FOUND] Claimed code symbol 'sanitize_virtual_inode' was not found in repository
  [CODE_QUOTE_MISMATCH] Fenced 'python' code quote at report line 9 does not match any repository file (starts with 'def sanitize_virtual_inode(raw_inode: str) -> bytes:')
```

**Grounded Report + Differential PoC (`examples/valid_report.md` -> exit `0`)**:
```text
pocproof gate: VERIFIED (score=100/100, bundle_sha256=7678acf1a648eee7...)
  [POC:VERIFIED] Differential PoC verification passed (triggered on vulnerable repo, blocked on patched repo).
```

---

## CLI Reference & Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | `PASS` / `VERIFIED` / `VALID` bundle or license |
| `1` | `REJECTED` / slop detected / PoC failed / dry-run unexecuted / bundle tampered / invalid license |
| `2` | Invalid CLI usage, missing input file, or runtime error |

### Subcommands

- `pocproof ground --repo <path> --report <report.md> [--scope <scope.json>] [--json] [--markdown] [--sarif <out.sarif>]`
- `pocproof verify-poc --repo <path> --poc-cmd "<cmd>" [--patched-repo <path>] [--expect-exit <int>] [--expect-stdout <regex>] [--expect-marker <str>] [--timeout <sec>] [--exec-poc] [--json]`
- `pocproof gate --repo <path> --report <report.md> [--scope <scope.json>] [--exec-poc --poc-cmd "<cmd>" ...] [--bundle <out.json>] [--sarif <out.sarif>] [--triage-md <out.md>] [--json]`
- `pocproof verify-bundle <bundle.json> [--json]`
- `pocproof license <activate|validate|deactivate|status> [--key <KEY>] [--org-id <ORG_ID>] [--benefit-id <ID>] [--activation-id <ID>] [--label <LABEL>] [--api-base <URL>] [--cache-path <PATH>] [--offline] [--json]`

---

## GitHub Action Usage

```yaml
name: Security Report Gate
on:
  workflow_dispatch:
    inputs:
      report_path:
        required: true
        type: string

jobs:
  pocproof:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: pocproof-sec/pocproof@v0.1.0
        with:
          repo: "."
          report: ${{ inputs.report_path }}
          scope: "scope.json"
          sarif-path: "pocproof-results.sarif"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: "pocproof-results.sarif"
```

---

## Security Warning on `--exec-poc`

Executing third-party PoC commands on a host machine carries inherent code-execution risk.

1. **`pocproof` is safe-by-default**: `verify-poc` and `gate` **refuse** to execute `--poc-cmd` unless `--exec-poc` is explicitly supplied, and never mark an unexecuted dry-run as `VERIFIED`.
2. When `--exec-poc` is enabled, `pocproof` executes with `shell=False` (`shlex.split`), enforces a strict wall-clock timeout (default `15s`), and strips sensitive environment variables (`GITHUB_TOKEN*`, `AWS_*`, `POLAR_*`, `STRIPE_*`, etc.) down to a minimal allowlist.
3. **Never run untrusted external PoCs directly on a privileged host** — run `pocproof gate --exec-poc` (or `pocproof verify-poc --exec-poc`) inside an ephemeral, rootless, network-isolated container (`docker run --rm --network=none --read-only ...`) whenever evaluating external submissions.

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License & Policies

- **License**: [MIT License](LICENSE)
- **Security Policy**: [SECURITY.md](SECURITY.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)

