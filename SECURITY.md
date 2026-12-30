# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Report vulnerabilities privately via GitHub Security Advisories:

- **Private GHSA link**: https://github.com/pocproof-sec/pocproof/security/advisories/new

Please include:
1. A clear description of the vulnerability and affected file/line or CLI subcommand.
2. A minimal, reproducible Proof-of-Concept (PoC) or test case.
3. Any suggested mitigation or patch.

We aim to acknowledge private reports within 72 hours and coordinate a fix before public disclosure.

## Security Invariants & Threat Model

`pocproof` is designed for triaging untrusted, potentially adversarial vulnerability reports:

1. **Zero-Egress Core**: Core subcommands (`ground`, `verify-poc`, `gate`, `verify-bundle`) are 100% offline, have zero third-party runtime dependencies, and never send embargoed reports or source code to external servers. The only network-capable subcommand is the explicitly opt-in `pocproof license` client for Polar.sh commercial entitlement checks.
2. **Safe-by-Default PoC Execution (`--exec-poc` Opt-In)**: `pocproof verify-poc` and `pocproof gate` refuse to execute `--poc-cmd` unless `--exec-poc` is explicitly passed. Without `--exec-poc`, they run in dry-run mode and never report `VERIFIED`.
3. **Subprocess Hardening (`shell=False` & Scrubbed Environment)**: When `--exec-poc` is explicitly enabled, commands are parsed with `shlex.split` and executed with `shell=False`, a finite positive wall-clock timeout (default `15s`), and a minimal allowlisted environment that strips sensitive credentials (`GITHUB_TOKEN*`, `AWS_*`, `POLAR_*`, `STRIPE_*`, etc.).
4. **Strict Repository Containment**: Grounding checks resolve paths strictly inside the target `--repo` root and reject path traversal / symlink escapes.
5. **Untrusted PoC Containerization Guidance**: `--exec-poc` executes arbitrary user-supplied PoC code on the runner. **Never** run untrusted external PoCs directly on a privileged developer workstation or production CI host. Always execute `pocproof gate --exec-poc` inside an ephemeral, rootless, network-isolated container (e.g., `docker run --rm --network=none --read-only --cap-drop=ALL --pids-limit=128 --security-opt no-new-privileges ...`).
