#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from packetsafari_onprem import pqsig


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(value: str) -> bytes:
    text = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def canonical_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def iso_now() -> datetime:
    return datetime.now(timezone.utc)


def default_expiry(days: int = 365) -> str:
    return (iso_now() + timedelta(days=days)).isoformat()


def classical_token_alg(private_key: Path) -> str:
    if private_key.is_file():
        try:
            if pqsig.detect_private_key_algorithm(private_key) == pqsig.ALG_ED25519:
                return "EdDSA"
        except ValueError:
            pass
    return "RS256"


def openssl_sign(private_key: Path, payload: bytes) -> bytes:
    _, signature = pqsig.sign_classical_bytes(private_key, payload)
    return signature


def openssl_verify(public_key: Path, payload: bytes, signature: bytes, *, alg: str | None = None) -> None:
    try:
        pqsig.verify_classical_bytes(public_key, payload, signature, expected_alg=alg)
    except (RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        raise SystemExit(str(exc) or "Signature verification failed.") from exc


def slhdsa_sign_license(private_key: Path, payload: bytes) -> bytes:
    return pqsig.sign_slhdsa_bytes(private_key, payload, pqsig.CONTEXT_LICENCE)


def slhdsa_verify_license(
    public_key: Path,
    payload: bytes,
    signature: bytes,
    *,
    pqverify_bin: str | Path | None = None,
    extra_dirs: tuple[Path, ...] = (),
) -> None:
    try:
        pqsig.verify_slhdsa_bytes(
            public_key,
            payload,
            signature,
            pqsig.CONTEXT_LICENCE,
            extra_dirs=extra_dirs,
            pqverify_bin=pqverify_bin,
        )
    except (RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        raise SystemExit(str(exc) or "SLH-DSA-SHA2-256s license signature verification failed.") from exc


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_token(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
