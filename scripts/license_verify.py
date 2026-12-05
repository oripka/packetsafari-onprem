#!/usr/bin/env python3
from __future__ import annotations

import argparse
import os
from product_capabilities import license_products_error
import json
from datetime import datetime, timezone
from pathlib import Path

from license_common import b64url_decode, openssl_verify, pqsig, read_token, slhdsa_verify_license

LICENSE_CLAIM_SCHEMA_VERSION = 1
REQUIRED_LICENSE_CLAIMS = (
    ("schema_version", "schemaVersion"),
    ("agent_enabled", "agentEnabled"),
    ("max_users", "maxUsers"),
    ("customer_id", "customerId"),
    ("deployment_id", "deploymentId", "licenseId"),
    ("support_tier", "supportTier"),
)
CANONICAL_AI_LIMIT_CLAIMS = (
    ("max_analysis_runs_per_month", "maxAnalysisRunsPerMonth"),
    ("max_quick_questions_per_month", "maxQuickQuestionsPerMonth"),
    ("max_prompt_coach_requests_per_month", "maxPromptCoachRequestsPerMonth"),
)


def _claim(payload: dict, *names: str):
    for name in names:
        if name in payload:
            return payload.get(name)
    return None


def _blank(value) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _require_claims(payload: dict) -> None:
    product_error = license_products_error(payload)
    if product_error:
        raise SystemExit(product_error)
    for key in ("max_host_cpus", "max_host_ram_gib"):
        if key in payload and (type(payload[key]) is not int or (payload[key] != -1 and payload[key] < 1)):
            raise SystemExit(f"Invalid {key}; use a positive integer or -1.")
    if "max_analysis_cpu_slots" in payload:
        slots = payload["max_analysis_cpu_slots"]
        if type(slots) is not int or (slots != -1 and slots < 1):
            raise SystemExit("License token has invalid max_analysis_cpu_slots; use a positive integer or -1.")
    missing = [names[0] for names in REQUIRED_LICENSE_CLAIMS if _blank(_claim(payload, *names))]
    if missing:
        raise SystemExit(f"License token is missing required claims: {', '.join(missing)}.")

    has_canonical_ai_limits = any(
        not _blank(_claim(payload, *names)) for names in CANONICAL_AI_LIMIT_CLAIMS
    )
    if has_canonical_ai_limits:
        missing_ai_limits = [names[0] for names in CANONICAL_AI_LIMIT_CLAIMS if _blank(_claim(payload, *names))]
    else:
        legacy_analysis_limit = _claim(payload, "max_agent_runs_per_month", "maxAgentRunsPerMonth")
        missing_ai_limits = [] if not _blank(legacy_analysis_limit) else ["max_analysis_runs_per_month"]
    if missing_ai_limits:
        raise SystemExit(f"License token is missing required claims: {', '.join(missing_ai_limits)}.")

    schema_version = _claim(payload, "schema_version", "schemaVersion")
    try:
        parsed_schema_version = int(schema_version)
    except (TypeError, ValueError):
        raise SystemExit("License token has invalid schema_version.")
    if parsed_schema_version not in {1, 2, 3, 4}:
        raise SystemExit(f"Unsupported license schema_version: {parsed_schema_version}.")
    if parsed_schema_version >= 2 and "max_analysis_cpu_slots" not in payload:
        raise SystemExit("License token is missing required claims: max_analysis_cpu_slots.")
    if parsed_schema_version >= 3 and any(key not in payload for key in ("max_host_cpus", "max_host_ram_gib")):
        raise SystemExit("Schema 3 requires max_host_cpus and max_host_ram_gib.")
    if parsed_schema_version < 3 and any(payload.get(key, -1) != -1 for key in ("max_host_cpus", "max_host_ram_gib")):
        raise SystemExit("Host limits require schema_version 3.")
    if parsed_schema_version == 1 and payload.get("max_analysis_cpu_slots", -1) != -1:
        raise SystemExit("Capacity-limited licenses require schema_version 2.")

    limit_claims = {"max_users": ("max_users", "maxUsers")}
    if has_canonical_ai_limits:
        limit_claims.update({names[0]: names for names in CANONICAL_AI_LIMIT_CLAIMS})
    else:
        limit_claims["max_agent_runs_per_month"] = ("max_agent_runs_per_month", "maxAgentRunsPerMonth")
    for key, aliases in limit_claims.items():
        try:
            value = int(_claim(payload, *aliases))
        except (TypeError, ValueError):
            raise SystemExit(f"License token has invalid {key}.")
        if value < -1:
            raise SystemExit(f"License token has invalid {key}; use -1 for unlimited.")


def _resolve_slhdsa_public_key(public_key_path: Path, explicit: str | None) -> Path | None:
    if explicit:
        candidate = Path(explicit).expanduser()
        return candidate if candidate.is_file() else None
    configured = str(os.getenv("PACKETSAFARI_LICENSE_SLHDSA_PUBLIC_KEY") or "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file():
            return candidate
    for sibling in (
        public_key_path.with_name("license-slhdsa-public.pem"),
        public_key_path.with_name("ng-license-slhdsa-public.pem"),
    ):
        if sibling.is_file():
            return sibling
    repo_default = Path(__file__).resolve().parents[1] / "keys" / "ng-license-slhdsa-public.pem"
    if repo_default.is_file():
        return repo_default
    return None


def _verify_pq_leg(
    token_path: Path,
    token: dict,
    payload_bytes: bytes,
    public_key_path: Path,
    *,
    alg: str,
    slhdsa_public_key: str | None,
    pqverify_bin: str | None,
    require_pq: bool,
) -> None:
    pq_block = token.get("pq_signatures")
    sidecar = pqsig.slhdsa_sig_path(token_path)
    needs_pq = bool(
        require_pq
        or slhdsa_public_key
        or pq_block is not None
        or sidecar.is_file()
        or alg == "EdDSA"
    )
    if not needs_pq:
        return
    pq_key = _resolve_slhdsa_public_key(public_key_path, slhdsa_public_key)
    if pq_key is None:
        raise SystemExit("SLH-DSA-SHA2-256s license public key not found.")
    if pq_block is not None:
        if not isinstance(pq_block, dict) or pqsig.ALG_SLHDSA not in pq_block:
            raise SystemExit("License token is missing required SLH-DSA-SHA2-256s signature leg.")
        entry = pq_block[pqsig.ALG_SLHDSA]
        if not isinstance(entry, dict):
            raise SystemExit("Invalid SLH-DSA-SHA2-256s signature entry.")
        ctx = str(entry.get("context") or "").strip()
        if ctx != pqsig.CONTEXT_LICENCE:
            raise SystemExit(f"License SLH-DSA-SHA2-256s context must be {pqsig.CONTEXT_LICENCE}.")
        sig_raw = str(entry.get("signature") or "").strip()
        if not sig_raw:
            raise SystemExit("License token SLH-DSA-SHA2-256s signature is empty.")
        slhdsa_verify_license(
            pq_key,
            payload_bytes,
            b64url_decode(sig_raw),
            pqverify_bin=pqverify_bin,
        )
        return
    if sidecar.is_file():
        slhdsa_verify_license(
            pq_key,
            token_path.read_bytes(),
            sidecar.read_bytes(),
            pqverify_bin=pqverify_bin,
        )
        return
    raise SystemExit("License token is missing required SLH-DSA-SHA2-256s signature leg.")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--token", required=True)
    parser.add_argument("--public-key", required=True)
    parser.add_argument("--slhdsa-public-key")
    parser.add_argument("--pqverify")
    parser.add_argument("--require-pq", action="store_true")
    args = parser.parse_args()

    token_path = Path(args.token)
    public_key_path = Path(args.public_key)
    token = read_token(token_path)
    alg = str(token.get("alg") or "").strip()
    if alg not in {"RS256", "EdDSA"}:
        raise SystemExit("License token alg must be RS256 or EdDSA.")
    payload_bytes = b64url_decode(token["payload"])
    signature = b64url_decode(token["signature"])
    openssl_verify(public_key_path, payload_bytes, signature, alg=alg)
    _verify_pq_leg(
        token_path,
        token,
        payload_bytes,
        public_key_path,
        alg=alg,
        slhdsa_public_key=args.slhdsa_public_key,
        pqverify_bin=args.pqverify,
        require_pq=bool(args.require_pq),
    )
    payload = json.loads(payload_bytes.decode("utf-8"))
    _require_claims(payload)
    expires_at = str(_claim(payload, "offline_expiry", "offlineExpiry", "expiresAt") or "").strip()
    if not expires_at:
        raise SystemExit("License token is missing required claims: offline_expiry.")
    try:
        expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        raise SystemExit("License token has invalid expiry.")
    if expiry < datetime.now(timezone.utc):
        raise SystemExit("License token has expired.")
    print(json.dumps({"verified": True, "payload": payload}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
