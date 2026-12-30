"""Minimal static asset loader with an intentional path-traversal bug for local pocproof demos."""

from __future__ import annotations

from pathlib import Path

PUBLIC_DIR = Path(__file__).resolve().parent / "public"


def resolve_asset_path(base_dir: Path, requested_path: str) -> Path:
    """Resolve a user-requested asset path relative to base_dir.

    VULNERABLE: Does not enforce containment inside base_dir, allowing `../` traversal.
    """
    candidate = (base_dir / requested_path).resolve()
    return candidate


def read_public_asset(requested_path: str, base_dir: Path | None = None) -> str:
    """Read UTF-8 text content of a public asset."""
    root = base_dir if base_dir is not None else PUBLIC_DIR
    target = resolve_asset_path(root, requested_path)
    return target.read_text(encoding="utf-8")
