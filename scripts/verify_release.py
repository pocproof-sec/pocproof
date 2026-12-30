#!/usr/bin/env python3
"""Local-only release verification script for pocproof (Python 3.12 stdlib only).

Runs unittest, ruff, PEP 517 build (asserting zero SetuptoolsDeprecationWarning),
archive hygiene inspection, fresh-venv --no-deps wheel installation, and E2E CLI /
SARIF 2.1.0 / bundle-tamper smoke checks inside an isolated temporary directory.

NEVER executes external publish commands (gh, git push, twine upload).
Use --print-publish-steps to print human-only publish instructions to stdout.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_VERSION = "0.1.0"

PUBLISH_STEPS_TEXT = """\
========================================================================
pocproof v0.1.0 — Human-Only Publish Steps (NOT executed automatically)
========================================================================

1. Create public GitHub repo & push main (Human Gate #2):
   cd <pocproof-repo-dir>
   gh repo create pocproof-sec/pocproof --public --source=. --remote=origin --push

2. Register PyPI OIDC Trusted Publishing BEFORE pushing v0.1.0 (zero API tokens):
   - Open https://pypi.org/manage/account/publishing/
   - Add pending publisher:
       PyPI Project Name : pocproof
       Owner             : pocproof-sec
       Repository name   : pocproof
       Workflow name     : release.yml
       Environment name  : pypi

3. Push v0.1.0 tag & publish to GitHub Actions Marketplace:
   git push origin v0.1.0
   - Wait for the "Release" GitHub Action (release.yml) to publish to PyPI
     and create the v0.1.0 GitHub Release.
   - Open https://github.com/pocproof-sec/pocproof/releases/tag/v0.1.0
   - Edit release -> check "Publish this Action to the GitHub Marketplace"
   - Verify primary category ("Security") and save.

4. Polar.sh Pro Pack Commercial Listing (Human Gate #1 & #3):
   - Upload the separately packaged pocproof-pro-pack-v0.1.0.zip
     as a File Download Benefit (see POLAR_LISTING.md in your launch kit).
========================================================================
"""


def _run(
    cmd: list[str],
    *,
    cwd: Path = REPO_ROOT,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (exit {proc.returncode}): {' '.join(cmd)}\n"
            f"--- STDOUT ---\n{proc.stdout}\n--- STDERR ---\n{proc.stderr}"
        )
    return proc


def _verify_unittest() -> None:
    print("[1/6] Running unittest suite...")
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    proc = _run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], env=env)
    summary_line = [ln for ln in proc.stderr.splitlines() if ln.startswith("Ran ")]
    print(f"  PASS: {summary_line[-1] if summary_line else 'unittest OK'}")


def _verify_ruff() -> None:
    print("[2/6] Running ruff check...")
    ruff_bin = shutil.which("ruff")
    if not ruff_bin:
        raise RuntimeError("ruff not found on PATH; install ruff before releasing.")
    _run([ruff_bin, "check", "."])
    print("  PASS: ruff check clean")


def _build_distributions(dist_dir: Path) -> tuple[Path, Path]:
    print("[3/6] Building PEP 517 wheel and sdist...")
    uv_bin = shutil.which("uv")
    if uv_bin:
        cmd = [uv_bin, "build", "--out-dir", str(dist_dir), str(REPO_ROOT)]
    else:
        cmd = [sys.executable, "-m", "build", "--outdir", str(dist_dir), str(REPO_ROOT)]

    proc = _run(cmd)
    combined = proc.stdout + "\n" + proc.stderr
    if "SetuptoolsDeprecationWarning" in combined:
        raise RuntimeError(f"SetuptoolsDeprecationWarning detected during build:\n{combined}")

    wheels = sorted(dist_dir.glob("pocproof-*.whl"))
    sdists = sorted(dist_dir.glob("pocproof-*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise RuntimeError(f"Expected 1 wheel and 1 sdist in {dist_dir}, found {wheels}, {sdists}")

    print(f"  PASS: built {wheels[0].name} and {sdists[0].name} (0 deprecation warnings)")
    return wheels[0], sdists[0]


def _inspect_archives(wheel_path: Path, sdist_path: Path) -> None:
    print("[4/6] Inspecting wheel & sdist archive hygiene...")
    forbidden_tokens = ("__pycache__", ".pyc", ".ruff_cache", ".pytest_cache")

    with zipfile.ZipFile(wheel_path) as zf:
        wheel_names = zf.namelist()
    if not any(name.endswith("/LICENSE") or name == "LICENSE" for name in wheel_names):
        raise RuntimeError(f"LICENSE missing from wheel: {wheel_names}")
    bad_wheel = [n for n in wheel_names if any(tok in n for tok in forbidden_tokens)]
    if bad_wheel:
        raise RuntimeError(f"Forbidden cache files leaked into wheel: {bad_wheel}")

    with tarfile.open(sdist_path, "r:gz") as tf:
        sdist_names = tf.getnames()
    if not any(name.endswith("/LICENSE") or name == "LICENSE" for name in sdist_names):
        raise RuntimeError(f"LICENSE missing from sdist: {sdist_names}")
    bad_sdist = [n for n in sdist_names if any(tok in n for tok in forbidden_tokens)]
    if bad_sdist:
        raise RuntimeError(f"Forbidden cache files leaked into sdist: {bad_sdist}")

    print("  PASS: LICENSE included, zero cache leaks in wheel & sdist")


def _smoke_test_wheel(wheel_path: Path, scratch_dir: Path) -> None:
    print("[5/6] Installing wheel with --no-deps into isolated venv & running E2E CLI checks...")
    venv_dir = scratch_dir / "smoke_venv"
    uv_bin = shutil.which("uv")
    if uv_bin:
        _run([uv_bin, "venv", "--python", sys.executable, str(venv_dir)])
    else:
        _run([sys.executable, "-m", "venv", str(venv_dir)])

    bin_dir = venv_dir / ("Scripts" if os.name == "nt" else "bin")
    venv_python = bin_dir / ("python.exe" if os.name == "nt" else "python")
    pocproof_bin = bin_dir / ("pocproof.exe" if os.name == "nt" else "pocproof")

    if uv_bin:
        _run([uv_bin, "pip", "install", "--python", str(venv_python), "--no-deps", str(wheel_path)])
    else:
        _run([str(venv_python), "-m", "pip", "install", "--no-deps", str(wheel_path)])

    # 1. --version
    ver_proc = _run([str(pocproof_bin), "--version"])
    if ver_proc.stdout.strip() != f"pocproof {EXPECTED_VERSION}":
        raise RuntimeError(f"Unexpected --version output: {ver_proc.stdout!r}")

    # 2. Slop report -> exit 1 + REJECTED
    slop_proc = _run(
        [
            str(pocproof_bin),
            "gate",
            "--repo",
            "examples/vulnerable_repo",
            "--report",
            "examples/slop_report.md",
            "--scope",
            "examples/scope.json",
        ],
        check=False,
    )
    if slop_proc.returncode != 1 or "REJECTED" not in slop_proc.stdout:
        raise RuntimeError(
            f"Expected slop report exit 1 & REJECTED, got exit {slop_proc.returncode}: "
            f"{slop_proc.stdout}"
        )

    # 3. Valid report + differential PoC -> exit 0 + VERIFIED + SARIF 2.1.0 + bundle
    bundle_path = scratch_dir / "valid_bundle.json"
    sarif_path = scratch_dir / "valid.sarif"
    triage_path = scratch_dir / "valid_triage.md"
    valid_proc = _run(
        [
            str(pocproof_bin),
            "gate",
            "--repo",
            "examples/vulnerable_repo",
            "--report",
            "examples/valid_report.md",
            "--scope",
            "examples/scope.json",
            "--exec-poc",
            "--poc-cmd",
            f"{sys.executable} examples/poc_exploit.py",
            "--patched-repo",
            "examples/patched_repo",
            "--expect-exit",
            "0",
            "--expect-marker",
            "EXPLOIT_SUCCESS: POCPROOF_DEMO_SECRET=PATH_TRAVERSAL_CONFIRMED",
            "--bundle",
            str(bundle_path),
            "--sarif",
            str(sarif_path),
            "--triage-md",
            str(triage_path),
        ],
    )
    if "VERIFIED" not in valid_proc.stdout:
        raise RuntimeError(f"Expected VERIFIED output, got: {valid_proc.stdout}")

    # 4. verify-bundle intact -> exit 0; 1-byte tampered -> exit 1
    intact_proc = _run([str(pocproof_bin), "verify-bundle", str(bundle_path)])
    if "VALID" not in intact_proc.stdout:
        raise RuntimeError(f"Expected VALID bundle output, got: {intact_proc.stdout}")

    tampered_path = scratch_dir / "tampered_bundle.json"
    tampered_text = bundle_path.read_text(encoding="utf-8").replace("VERIFIED", "VERIFIE0", 1)
    tampered_path.write_text(tampered_text, encoding="utf-8")
    tamper_proc = _run([str(pocproof_bin), "verify-bundle", str(tampered_path)], check=False)
    if tamper_proc.returncode != 1:
        raise RuntimeError(
            f"Expected tampered bundle exit 1, got {tamper_proc.returncode}: {tamper_proc.stdout}"
        )

    # 5. SARIF 2.1.0 structural validation
    sarif_data = json.loads(sarif_path.read_text(encoding="utf-8"))
    if sarif_data.get("version") != "2.1.0":
        raise RuntimeError(f"Invalid SARIF version: {sarif_data.get('version')!r}")
    driver_name = sarif_data["runs"][0]["tool"]["driver"]["name"]
    if driver_name != "pocproof":
        raise RuntimeError(f"Unexpected SARIF driver name: {driver_name!r}")

    print("  PASS: --no-deps wheel install, slop/valid differential PoC, tamper check, SARIF 2.1.0")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Local-only release verification for pocproof (never pushes externally)."
    )
    parser.add_argument(
        "--print-publish-steps",
        action="store_true",
        help="Print human-only GitHub/Marketplace/PyPI/Polar.sh publish commands to stdout.",
    )
    args = parser.parse_args(argv)

    _verify_unittest()
    _verify_ruff()

    with tempfile.TemporaryDirectory(prefix="pocproof_release_verify_") as tmp:
        scratch_dir = Path(tmp)
        dist_dir = scratch_dir / "dist"
        dist_dir.mkdir(parents=True, exist_ok=True)
        wheel_path, sdist_path = _build_distributions(dist_dir)
        _inspect_archives(wheel_path, sdist_path)
        _smoke_test_wheel(wheel_path, scratch_dir)

    print("[6/6] All local release verification checks PASSED.")
    if args.print_publish_steps:
        print()
        print(PUBLISH_STEPS_TEXT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
