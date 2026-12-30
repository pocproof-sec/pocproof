"""CLI entrypoint for `pocproof` + opt-in Polar.sh `2026-10` Customer Portal License Client.

Exit codes:
  0 — PASS / VERIFIED / VALID
  1 — REJECTED / SLOP DETECTED / FAILED / TAMPERED / INVALID
  2 — Usage error, missing input file, or unexpected runtime error

Strict offline invariant:
  Core subcommands (`ground`, `verify-poc`, `gate`, `verify-bundle`) NEVER import or perform
  any network requests. The Polar.sh `2026-10` license client is invoked ONLY when the user
  explicitly runs `pocproof license <activate|validate|deactivate|status>`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pocproof import __version__
from pocproof.grounder import ground_report
from pocproof.runner import (
    build_evidence_bundle,
    build_sarif_log,
    compute_gate_verdict,
    render_triage_markdown,
    run_poc_verification,
    verify_bundle,
    write_evidence_bundle,
)

DEFAULT_POLAR_API_BASE = "https://api.polar.sh"
POLAR_API_VERSION = "2026-10"
OFFLINE_GRACE_DAYS = 7


def _default_license_cache_path() -> Path:
    env_override = os.environ.get("POCPROOF_LICENSE_CACHE")
    if env_override:
        return Path(env_override).expanduser()
    return Path.home() / ".config" / "pocproof" / "license.json"


def _key_fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _mask_key(key: str) -> str:
    if len(key) <= 8:
        return "***"
    return f"{key[:4]}...{key[-4:]}"


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    normalized = raw.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class _PolarProtocolError(Exception):
    """Raised when the Polar.sh API returns non-UTF-8, malformed JSON, or non-object JSON."""


class PolarLicenseClient:
    """Zero-backend Polar.sh `Polar-Version: 2026-10` Customer Portal License Key client.

    Uses public unauthenticated Customer Portal endpoints only (zero embedded secrets).
    Maintains a 7-day offline grace cache so air-gapped CI runs do not fail mid-outage.
    """

    def __init__(
        self,
        *,
        api_base: str = DEFAULT_POLAR_API_BASE,
        cache_path: Path | None = None,
        timeout: float = 10.0,
        grace_days: int = OFFLINE_GRACE_DAYS,
    ) -> None:
        self.api_base = api_base.rstrip("/")
        self.cache_path = cache_path or _default_license_cache_path()
        self.timeout = timeout
        self.grace_days = grace_days

    def _post_json(self, endpoint: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Send an unauthenticated Polar.sh 2026-10 Customer Portal JSON POST request."""
        import http.client
        import urllib.error
        import urllib.request

        url = f"{self.api_base}{endpoint}"
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Polar-Version": POLAR_API_VERSION,
                "User-Agent": f"pocproof/{__version__}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = int(resp.status)
                raw_bytes = resp.read()
                if not raw_bytes:
                    return status, {}
                try:
                    decoded = raw_bytes.decode("utf-8")
                    parsed = json.loads(decoded)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise _PolarProtocolError(
                        f"Malformed JSON response from Polar.sh API: {exc}"
                    ) from exc
                if not isinstance(parsed, dict):
                    raise _PolarProtocolError(
                        "Unexpected non-object JSON response from Polar.sh API "
                        f"({type(parsed).__name__})"
                    )
                return status, parsed
        except urllib.error.HTTPError as exc:
            try:
                raw_err = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            except http.client.HTTPException as read_exc:
                raise _PolarProtocolError(
                    f"HTTP protocol error from Polar.sh API: {read_exc}"
                ) from read_exc
            try:
                parsed_err = json.loads(raw_err) if raw_err else {"detail": str(exc.reason)}
            except json.JSONDecodeError:
                parsed_err = {"detail": raw_err or str(exc.reason)}
            if not isinstance(parsed_err, dict):
                parsed_err = {"detail": parsed_err}
            return int(exc.code), parsed_err
        except http.client.HTTPException as exc:
            raise _PolarProtocolError(
                f"HTTP protocol error from Polar.sh API: {exc}"
            ) from exc

    def _read_cache(self) -> dict[str, Any] | None:
        if not self.cache_path.is_file():
            return None
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def _write_cache(self, record: dict[str, Any]) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        try:
            os.chmod(self.cache_path, 0o600)
        except OSError:
            pass

    def _clear_cache(self) -> None:
        try:
            if self.cache_path.is_file():
                self.cache_path.unlink()
        except OSError:
            pass

    def _cache_matches(
        self, cached: dict[str, Any] | None, *, key: str, org_id: str
    ) -> bool:
        return bool(
            cached
            and cached.get("key_fingerprint") == _key_fingerprint(key)
            and cached.get("organization_id") == org_id
        )

    def _clear_cache_if_matching(self, *, key: str, org_id: str) -> None:
        cached = self._read_cache()
        if self._cache_matches(cached, key=key, org_id=org_id):
            self._clear_cache()

    def _evaluate_offline_cache(
        self,
        *,
        key: str | None = None,
        org_id: str | None = None,
        benefit_id: str | None = None,
        now_utc: datetime | None = None,
    ) -> dict[str, Any]:
        now = now_utc or datetime.now(UTC)
        cached = self._read_cache()
        if not cached:
            return {
                "valid": False,
                "status": "missing",
                "offline_grace": True,
                "reason": "No local license cache found.",
            }
        if key and cached.get("key_fingerprint") != _key_fingerprint(key):
            return {
                "valid": False,
                "status": "mismatch",
                "offline_grace": True,
                "reason": "Cached license belongs to a different license key.",
            }
        if org_id and cached.get("organization_id") != org_id:
            return {
                "valid": False,
                "status": "mismatch",
                "offline_grace": True,
                "reason": "Cached license belongs to a different organization_id.",
            }
        if benefit_id and cached.get("benefit_id") != benefit_id:
            return {
                "valid": False,
                "status": "mismatch",
                "offline_grace": True,
                "reason": "Cached license belongs to a different benefit_id.",
            }
        if cached.get("status") != "granted":
            return {
                "valid": False,
                "status": str(cached.get("status", "invalid")),
                "offline_grace": True,
                "reason": f"Cached license status is not granted ({cached.get('status')!r}).",
            }
        raw_expires = cached.get("expires_at")
        if raw_expires is not None:
            expires_at = _parse_iso_utc(raw_expires)
            if expires_at is None:
                return {
                    "valid": False,
                    "status": "corrupt_cache",
                    "offline_grace": True,
                    "reason": "Cached license contains invalid expires_at timestamp.",
                }
            if now >= expires_at:
                return {
                    "valid": False,
                    "status": "expired",
                    "offline_grace": True,
                    "reason": f"License expired at {raw_expires}.",
                }
        validated_at = _parse_iso_utc(cached.get("validated_at_utc"))
        if validated_at is None:
            return {
                "valid": False,
                "status": "corrupt_cache",
                "offline_grace": True,
                "reason": "Cached license missing valid validated_at_utc timestamp.",
            }
        if validated_at > now + timedelta(minutes=5):
            return {
                "valid": False,
                "status": "corrupt_cache",
                "offline_grace": True,
                "reason": "Cached license has future-dated validated_at_utc timestamp.",
            }
        grace_until = validated_at + timedelta(days=self.grace_days)
        if now > grace_until:
            return {
                "valid": False,
                "status": "grace_expired",
                "offline_grace": True,
                "validated_at_utc": cached.get("validated_at_utc"),
                "grace_until_utc": grace_until.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "reason": (
                    f"Offline {self.grace_days}-day grace window expired at "
                    f"{grace_until.strftime('%Y-%m-%dT%H:%M:%SZ')}."
                ),
            }
        return {
            "valid": True,
            "status": "granted",
            "offline_grace": True,
            "organization_id": cached.get("organization_id"),
            "benefit_id": cached.get("benefit_id"),
            "activation_id": cached.get("activation_id"),
            "key_masked": cached.get("key_masked"),
            "validated_at_utc": cached.get("validated_at_utc"),
            "grace_until_utc": grace_until.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "reason": (
                f"Using cached Polar.sh license valid under offline grace until "
                f"{grace_until.strftime('%Y-%m-%dT%H:%M:%SZ')}."
            ),
        }

    def activate(
        self,
        *,
        key: str,
        org_id: str,
        label: str | None = None,
        benefit_id: str | None = None,
    ) -> dict[str, Any]:
        import urllib.error

        payload: dict[str, Any] = {
            "key": key,
            "organization_id": org_id,
            "label": label or socket.gethostname(),
        }
        try:
            status_code, data = self._post_json(
                "/v1/customer-portal/license-keys/activate", payload
            )
        except _PolarProtocolError as exc:
            return {
                "valid": False,
                "status": "protocol_error",
                "reason": f"Invalid Polar.sh API response during activation: {exc}",
            }
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {
                "valid": False,
                "status": "network_error",
                "reason": f"Could not reach Polar.sh API to activate key: {exc}",
            }

        if status_code not in (200, 201):
            return {
                "valid": False,
                "status": "rejected",
                "http_status": status_code,
                "detail": data,
                "reason": f"Polar.sh activation failed (HTTP {status_code}).",
            }

        if not data:
            return {
                "valid": False,
                "status": "invalid",
                "http_status": status_code,
                "reason": "Polar.sh activation returned empty response body.",
            }

        lk = data.get("license_key") if isinstance(data.get("license_key"), dict) else data
        raw_status = lk.get("status")
        lk_status = raw_status if isinstance(raw_status, str) and raw_status else "invalid"
        server_benefit_id = lk.get("benefit_id")
        activation_id = data.get("id") or data.get("activation_id")
        if lk_status == "granted" and benefit_id and server_benefit_id != benefit_id:
            return {
                "valid": False,
                "status": "benefit_mismatch",
                "http_status": status_code,
                "activation_id": activation_id,
                "organization_id": org_id,
                "benefit_id": server_benefit_id,
                "requested_benefit_id": benefit_id,
                "cache_path": str(self.cache_path),
                "reason": (
                    f"License benefit_id mismatch: server returned {server_benefit_id!r}, "
                    f"expected {benefit_id!r}."
                ),
            }
        effective_benefit_id = (
            server_benefit_id if server_benefit_id is not None else benefit_id
        )
        now_str = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        record = {
            "polar_version": POLAR_API_VERSION,
            "organization_id": org_id,
            "benefit_id": effective_benefit_id,
            "activation_id": activation_id,
            "key_fingerprint": _key_fingerprint(key),
            "key_masked": _mask_key(key),
            "status": lk_status,
            "expires_at": lk.get("expires_at"),
            "validated_at_utc": now_str,
        }
        if lk_status == "granted":
            self._write_cache(record)

        return {
            "valid": lk_status == "granted",
            "status": lk_status,
            "http_status": status_code,
            "activation_id": activation_id,
            "organization_id": org_id,
            "benefit_id": effective_benefit_id,
            "cache_path": str(self.cache_path),
            "reason": "License activated and cached locally."
            if lk_status == "granted"
            else f"License status is {lk_status!r}.",
        }

    def validate(
        self,
        *,
        key: str,
        org_id: str,
        benefit_id: str | None = None,
        activation_id: str | None = None,
        offline: bool = False,
    ) -> dict[str, Any]:
        import urllib.error

        if offline:
            return self._evaluate_offline_cache(
                key=key, org_id=org_id, benefit_id=benefit_id
            )

        cached = self._read_cache()
        eff_activation_id = activation_id or (
            cached.get("activation_id")
            if self._cache_matches(cached, key=key, org_id=org_id)
            else None
        )
        payload: dict[str, Any] = {
            "key": key,
            "organization_id": org_id,
        }
        if benefit_id:
            payload["benefit_id"] = benefit_id
        if eff_activation_id:
            payload["activation_id"] = eff_activation_id

        try:
            status_code, data = self._post_json(
                "/v1/customer-portal/license-keys/validate", payload
            )
        except _PolarProtocolError as exc:
            grace_res = self._evaluate_offline_cache(
                key=key, org_id=org_id, benefit_id=benefit_id
            )
            grace_res["protocol_error"] = str(exc)
            return grace_res
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            # Network unavailable: check 7-day local offline grace cache
            grace_res = self._evaluate_offline_cache(
                key=key, org_id=org_id, benefit_id=benefit_id
            )
            grace_res["network_error"] = str(exc)
            return grace_res

        if status_code == 429 or 500 <= status_code < 600:
            # Transient server/rate-limit outage: fall back to 7-day offline grace cache
            grace_res = self._evaluate_offline_cache(
                key=key, org_id=org_id, benefit_id=benefit_id
            )
            grace_res["http_status"] = status_code
            return grace_res

        if status_code != 200:
            # Explicit client/revocation rejection (400/401/403/404/422): fail closed & clear cache
            self._clear_cache_if_matching(key=key, org_id=org_id)
            return {
                "valid": False,
                "status": "rejected",
                "offline_grace": False,
                "http_status": status_code,
                "detail": data,
                "reason": f"Polar.sh validation rejected key (HTTP {status_code}).",
            }

        raw_status = data.get("status")
        lk_status = raw_status if isinstance(raw_status, str) and raw_status else "invalid"
        server_benefit_id = data.get("benefit_id")
        now_str = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        if lk_status == "granted" and benefit_id and server_benefit_id != benefit_id:
            self._clear_cache_if_matching(key=key, org_id=org_id)
            return {
                "valid": False,
                "status": "benefit_mismatch",
                "offline_grace": False,
                "http_status": status_code,
                "organization_id": org_id,
                "benefit_id": server_benefit_id,
                "requested_benefit_id": benefit_id,
                "validated_at_utc": now_str,
                "reason": (
                    f"License benefit_id mismatch: server returned {server_benefit_id!r}, "
                    f"expected {benefit_id!r}."
                ),
            }
        effective_benefit_id = (
            server_benefit_id if server_benefit_id is not None else benefit_id
        )
        if lk_status == "granted":
            act_obj = data.get("activation")
            act_id = act_obj.get("id") if isinstance(act_obj, dict) else None
            record = {
                "polar_version": POLAR_API_VERSION,
                "organization_id": org_id,
                "benefit_id": effective_benefit_id,
                "activation_id": eff_activation_id or act_id,
                "key_fingerprint": _key_fingerprint(key),
                "key_masked": _mask_key(key),
                "status": lk_status,
                "expires_at": data.get("expires_at"),
                "validated_at_utc": now_str,
            }
            self._write_cache(record)
        else:
            self._clear_cache_if_matching(key=key, org_id=org_id)

        return {
            "valid": lk_status == "granted",
            "status": lk_status,
            "offline_grace": False,
            "http_status": status_code,
            "organization_id": org_id,
            "benefit_id": effective_benefit_id,
            "validated_at_utc": now_str,
            "reason": "License validated online with Polar.sh."
            if lk_status == "granted"
            else f"License not granted (status={lk_status!r}).",
        }

    def deactivate(
        self,
        *,
        key: str,
        org_id: str,
        activation_id: str | None = None,
    ) -> dict[str, Any]:
        import urllib.error

        cached = self._read_cache()
        eff_activation_id = activation_id or (
            cached.get("activation_id")
            if self._cache_matches(cached, key=key, org_id=org_id)
            else None
        )
        if not eff_activation_id:
            return {
                "valid": False,
                "status": "missing_activation_id",
                "reason": "No activation_id provided or present in local cache.",
            }

        payload = {
            "key": key,
            "organization_id": org_id,
            "activation_id": eff_activation_id,
        }
        try:
            status_code, data = self._post_json(
                "/v1/customer-portal/license-keys/deactivate", payload
            )
        except _PolarProtocolError as exc:
            return {
                "valid": False,
                "status": "protocol_error",
                "reason": f"Invalid Polar.sh API response during deactivation: {exc}",
            }
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return {
                "valid": False,
                "status": "network_error",
                "reason": f"Could not reach Polar.sh API to deactivate key: {exc}",
            }

        if status_code not in (200, 204):
            return {
                "valid": False,
                "status": "rejected",
                "http_status": status_code,
                "detail": data,
                "reason": f"Polar.sh deactivation failed (HTTP {status_code}).",
            }

        self._clear_cache_if_matching(key=key, org_id=org_id)
        return {
            "valid": True,
            "status": "deactivated",
            "http_status": status_code,
            "activation_id": eff_activation_id,
            "reason": "License deactivated and matching local cache removed.",
        }

    def status(self) -> dict[str, Any]:
        """Purely offline check of cached license status."""
        return self._evaluate_offline_cache()


def _write_json_file(data: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pocproof",
        description=(
            "Local-first, zero-egress vulnerability claim grounding & reproducible PoC "
            "verification gate."
        ),
    )
    parser.add_argument("--version", action="version", version=f"pocproof {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # 1. ground
    p_ground = sub.add_parser(
        "ground",
        help="Offline verify claimed files, lines, symbols, quotes & prompt injection",
    )
    p_ground.add_argument("--repo", required=True, help="Path to local target repository")
    p_ground.add_argument("--report", required=True, help="Path to Markdown vulnerability report")
    p_ground.add_argument("--scope", help="Optional path to scope.json policy file")
    p_ground.add_argument("--json", dest="as_json", action="store_true", help="Print JSON output")
    p_ground.add_argument(
        "--markdown", dest="as_markdown", action="store_true", help="Print Triage Markdown output"
    )
    p_ground.add_argument("--sarif", help="Write SARIF 2.1.0 report to path")

    # 2. verify-poc
    p_poc = sub.add_parser(
        "verify-poc",
        help="Safe opt-in local PoC verification harness (dry-run unless --exec-poc)",
    )
    p_poc.add_argument("--repo", required=True, help="Path to local vulnerable repository")
    p_poc.add_argument("--poc-cmd", required=True, help="Local PoC command string (shell=False)")
    p_poc.add_argument(
        "--patched-repo",
        help="Optional path to patched repository for differential verification",
    )
    p_poc.add_argument("--expect-exit", type=int, help="Expected exit code on vulnerable repo")
    p_poc.add_argument("--expect-stdout", help="Expected stdout regex on vulnerable repo")
    p_poc.add_argument("--expect-marker", help="Expected exact stdout marker on vulnerable repo")
    p_poc.add_argument(
        "--timeout", type=float, default=15.0, help="Wall-clock timeout in seconds (default: 15)"
    )
    p_poc.add_argument(
        "--exec-poc",
        action="store_true",
        help="Explicit opt-in required to actually execute --poc-cmd locally",
    )
    p_poc.add_argument("--json", dest="as_json", action="store_true", help="Print JSON output")

    # 3. gate
    p_gate = sub.add_parser(
        "gate",
        help="Unified anti-slop grounding + optional PoC gate with bundle/SARIF/triage outputs",
    )
    p_gate.add_argument("--repo", required=True, help="Path to local target repository")
    p_gate.add_argument("--report", required=True, help="Path to Markdown vulnerability report")
    p_gate.add_argument("--scope", help="Optional path to scope.json policy file")
    p_gate.add_argument(
        "--exec-poc",
        action="store_true",
        help="Explicit opt-in to execute --poc-cmd locally",
    )
    p_gate.add_argument("--poc-cmd", help="Optional local PoC command string")
    p_gate.add_argument(
        "--patched-repo",
        help="Optional patched repository path for differential proof",
    )
    p_gate.add_argument("--expect-exit", type=int, help="Expected exit code on vulnerable repo")
    p_gate.add_argument("--expect-stdout", help="Expected stdout regex on vulnerable repo")
    p_gate.add_argument("--expect-marker", help="Expected exact stdout marker on vulnerable repo")
    p_gate.add_argument(
        "--timeout", type=float, default=15.0, help="Wall-clock timeout in seconds (default: 15)"
    )
    p_gate.add_argument("--bundle", help="Write tamper-evident evidence_bundle.json to path")
    p_gate.add_argument("--sarif", help="Write SARIF 2.1.0 output to path")
    p_gate.add_argument("--triage-md", help="Write concise Triage Markdown report to path")
    p_gate.add_argument("--json", dest="as_json", action="store_true", help="Print JSON output")

    # 4. verify-bundle
    p_vb = sub.add_parser(
        "verify-bundle",
        help="Offline SHA-256 integrity check of an evidence_bundle.json file",
    )
    p_vb.add_argument("bundle_path", help="Path to evidence_bundle.json")
    p_vb.add_argument("--json", dest="as_json", action="store_true", help="Print JSON output")

    # 5. license (strictly opt-in Polar.sh 2026-10 Customer Portal client)
    p_lic = sub.add_parser(
        "license",
        help="Opt-in Polar.sh 2026-10 Customer Portal license key helper (never run by core gates)",
    )
    p_lic.add_argument(
        "action",
        choices=("activate", "validate", "deactivate", "status"),
        help="License operation",
    )
    p_lic.add_argument("--key", help="Polar.sh license key (or POCPROOF_LICENSE_KEY)")
    p_lic.add_argument("--org-id", help="Polar.sh organization_id (or POCPROOF_POLAR_ORG_ID)")
    p_lic.add_argument("--benefit-id", help="Optional Polar.sh benefit_id")
    p_lic.add_argument("--activation-id", help="Optional Polar.sh activation_id")
    p_lic.add_argument("--label", help="Activation device/CI label (default: hostname)")
    p_lic.add_argument(
        "--api-base",
        default=os.environ.get("POCPROOF_POLAR_API_BASE", DEFAULT_POLAR_API_BASE),
        help=f"Polar.sh API base URL (default: {DEFAULT_POLAR_API_BASE})",
    )
    p_lic.add_argument("--cache-path", help="Path to local offline grace license cache JSON")
    p_lic.add_argument(
        "--offline",
        action="store_true",
        help="Validate strictly against 7-day local offline grace cache without network access",
    )
    p_lic.add_argument("--json", dest="as_json", action="store_true", help="Print JSON output")

    return parser


def _cmd_ground(args: argparse.Namespace) -> int:
    result = ground_report(
        repo_path=Path(args.repo),
        report_path=Path(args.report),
        scope_path=Path(args.scope) if args.scope else None,
    )
    if args.sarif:
        sarif = build_sarif_log(result, tool_version=__version__)
        _write_json_file(sarif, Path(args.sarif))

    if args.as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif args.as_markdown:
        print(render_triage_markdown(result), end="")
    else:
        print(
            f"pocproof ground: {result['status']} (score={result['score']}/100, "
            f"findings={len(result['findings'])})"
        )
        for f in result["findings"]:
            print(f"  [{f['code']}] {f['message']}")
    return 0 if result["status"] == "PASS" else 1


def _cmd_verify_poc(args: argparse.Namespace) -> int:
    result = run_poc_verification(
        repo_path=Path(args.repo),
        poc_cmd=args.poc_cmd,
        exec_poc=bool(args.exec_poc),
        patched_repo_path=Path(args.patched_repo) if args.patched_repo else None,
        expect_exit=args.expect_exit,
        expect_stdout=args.expect_stdout,
        expect_marker=args.expect_marker,
        timeout=args.timeout,
    )
    if args.as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(
            f"pocproof verify-poc: {result['status']} "
            f"(executed={result['executed']}, verified={result['verified']})"
        )
        print(f"  {result['message']}")
    return 0 if result["verified"] else 1


def _cmd_gate(args: argparse.Namespace) -> int:
    has_poc_opts = any(
        (
            bool(args.exec_poc),
            args.patched_repo is not None,
            args.expect_exit is not None,
            args.expect_stdout is not None,
            args.expect_marker is not None,
        )
    )
    if args.poc_cmd is not None and not args.poc_cmd.strip():
        raise ValueError("--poc-cmd must not be empty or whitespace")
    if has_poc_opts and not (args.poc_cmd and args.poc_cmd.strip()):
        raise ValueError(
            "--poc-cmd is required when --exec-poc, --patched-repo, or --expect-* "
            "options are specified"
        )

    grounding_res = ground_report(
        repo_path=Path(args.repo),
        report_path=Path(args.report),
        scope_path=Path(args.scope) if args.scope else None,
    )
    poc_res: dict[str, Any] | None = None
    if args.poc_cmd:
        poc_res = run_poc_verification(
            repo_path=Path(args.repo),
            poc_cmd=args.poc_cmd,
            exec_poc=bool(args.exec_poc),
            patched_repo_path=Path(args.patched_repo) if args.patched_repo else None,
            expect_exit=args.expect_exit,
            expect_stdout=args.expect_stdout,
            expect_marker=args.expect_marker,
            timeout=args.timeout,
        )

    bundle = build_evidence_bundle(grounding_res, poc_res, tool_version=__version__)
    verdict, passed, extra_findings = compute_gate_verdict(grounding_res, poc_res)

    if args.bundle:
        write_evidence_bundle(bundle, Path(args.bundle))
    if args.sarif:
        sarif = build_sarif_log(grounding_res, poc_res, tool_version=__version__)
        _write_json_file(sarif, Path(args.sarif))
    if args.triage_md:
        md = render_triage_markdown(
            grounding_res,
            poc_res,
            bundle_sha256=bundle["bundle_sha256"],
        )
        out_md = Path(args.triage_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md, encoding="utf-8")

    output_obj = {
        "verdict": verdict,
        "passed": passed,
        "score": grounding_res["score"],
        "bundle_sha256": bundle["bundle_sha256"],
        "grounding": grounding_res,
        "poc_verification": poc_res,
        "gate_findings": extra_findings,
    }

    if args.as_json:
        print(json.dumps(output_obj, indent=2, ensure_ascii=False))
    else:
        print(
            f"pocproof gate: {verdict} (score={grounding_res['score']}/100, "
            f"bundle_sha256={bundle['bundle_sha256'][:16]}...)"
        )
        for f in [*grounding_res["findings"], *extra_findings]:
            print(f"  [{f['code']}] {f['message']}")
        if poc_res:
            print(f"  [POC:{poc_res['status']}] {poc_res['message']}")
    return 0 if passed else 1


def _cmd_verify_bundle(args: argparse.Namespace) -> int:
    res = verify_bundle(Path(args.bundle_path))
    if args.as_json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        tag = "VALID" if res["valid"] else "INVALID"
        print(f"pocproof verify-bundle: {tag} — {res['reason']}")
    return 0 if res["valid"] else 1


def _cmd_license(args: argparse.Namespace) -> int:
    cache_path = Path(args.cache_path).expanduser() if args.cache_path else None
    client = PolarLicenseClient(api_base=args.api_base, cache_path=cache_path)

    if args.action == "status":
        res = client.status()
    else:
        key = args.key or os.environ.get("POCPROOF_LICENSE_KEY")
        org_id = args.org_id or os.environ.get("POCPROOF_POLAR_ORG_ID")
        if not key or not org_id:
            print(
                "Error: --key (or POCPROOF_LICENSE_KEY) and --org-id "
                "(or POCPROOF_POLAR_ORG_ID) are required.",
                file=sys.stderr,
            )
            return 2

        if args.action == "activate":
            res = client.activate(
                key=key,
                org_id=org_id,
                label=args.label,
                benefit_id=args.benefit_id,
            )
        elif args.action == "validate":
            res = client.validate(
                key=key,
                org_id=org_id,
                benefit_id=args.benefit_id,
                activation_id=args.activation_id,
                offline=bool(args.offline),
            )
        else:
            res = client.deactivate(
                key=key,
                org_id=org_id,
                activation_id=args.activation_id,
            )

    if res.get("offline_grace") and res.get("valid"):
        print(f"Notice: {res.get('reason')}", file=sys.stderr)

    if args.as_json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        tag = "VALID" if res.get("valid") else "INVALID"
        print(f"pocproof license {args.action}: {tag} ({res.get('status')}) — {res.get('reason')}")
    return 0 if res.get("valid") else 1


def main(argv: list[str] | None = None) -> int:
    """CLI main function returning strict process exit codes (0, 1, or 2)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    try:
        if args.subcommand == "ground":
            return _cmd_ground(args)
        if args.subcommand == "verify-poc":
            return _cmd_verify_poc(args)
        if args.subcommand == "gate":
            return _cmd_gate(args)
        if args.subcommand == "verify-bundle":
            return _cmd_verify_bundle(args)
        if args.subcommand == "license":
            return _cmd_license(args)
        return 2
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"pocproof error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # pragma: no cover - defensive runtime catch
        print(f"pocproof unexpected error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
