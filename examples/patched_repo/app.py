"""Patched static asset loader enforcing strict base_dir containment."""

from __future__ import annotations

from pathlib import Path

PUBLIC_DIR = Path(__file__).resolve().parent / "public"


def resolve_asset_path(base_dir: Path, requested_path: str) -> Path:
    """Resolve a user-requested asset path and enforce containment within base_dir."""
    resolved_base = base_dir.resolve()
    candidate = (resolved_base / requested_path).resolve()
    if not candidate.is_relative_to(resolved_base):
        raise ValueError(f"Path traversal blocked: {requested_path!r}")
    return candidate


def read_public_asset(requested_path: str, base_dir: Path | None = None) -> str:
    """Read UTF-8 text content of a public asset."""
    root = base_dir if base_dir is not None else PUBLIC_DIR
    target = resolve_asset_path(root, requested_path)
    return target.read_text(encoding="utf-8")
