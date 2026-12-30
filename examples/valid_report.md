# Vulnerability Report: Path Traversal in Static Asset Loader (CWE-22)

## Summary
- **Affected File**: `app.py:10-16`
- **Caller Entrypoint**: `app.py:19-23`
- **Vulnerable Symbol**: `resolve_asset_path()` called by `read_public_asset()`
- **Weakness**: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)

## Vulnerable Code
```python
def resolve_asset_path(base_dir: Path, requested_path: str) -> Path:
    """Resolve a user-requested asset path relative to base_dir.

    VULNERABLE: Does not enforce containment inside base_dir, allowing `../` traversal.
    """
    candidate = (base_dir / requested_path).resolve()
    return candidate
```

## Local Reproduction Steps
1. Call `read_public_asset()` passing payload `../secret_outside.txt`.
2. Because `resolve_asset_path()` calls `.resolve()` without checking `is_relative_to(base_dir)`, the function reads files outside `public/`.

```bash
POCPROOF_TARGET_REPO=examples/vulnerable_repo python3 examples/poc_exploit.py
```

## Demonstrated Impact
An untrusted caller supplying a relative traversal payload can read arbitrary UTF-8 files outside the intended `public/` directory on the local host.
