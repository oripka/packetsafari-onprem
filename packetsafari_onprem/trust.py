"""Release key trust set (release round 1).

An ng host keeps the release public keys it trusts under <state>/trust/: keys/<fingerprint>.pem plus trust.json with
the active fingerprints and a revocation list. Once the set exists it is the only authority for release signatures:

* a key passed on the command line (``--bundle-public-key``, ``--public-key``) counts only if it is in the set;
* a revoked key never verifies anything, whatever the caller passes;
* rotation arrives inside a signed release manifest (``trust.addKeys`` / ``trust.revoke``), so only a currently trusted
  key can introduce or retire another one; operators can also add or revoke by hand (root on the host).

The set is seeded at the first ng install from the key that verified the bundle (trust on first use, the same anchor
as before). Hosts without a set (legacy line, SaaS) keep the old single-key lookup unchanged.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import pqsig

SCHEMA = 1


def trust_dir(state_dir: Path) -> Path:
    return state_dir / "trust"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def fingerprint(public_key: Path) -> str:
    """sha256 over the DER form of the public key (stable across PEM formatting)."""
    return pqsig.public_key_fingerprint(public_key)


def _key_algorithm(path: Path, item: dict | None = None) -> str:
    recorded = str((item or {}).get("algorithm") or "").strip().lower()
    if recorded:
        return recorded
    if path.is_file():
        try:
            return pqsig.detect_public_key_algorithm(path)
        except ValueError:
            return pqsig.ALG_RSA
    return pqsig.ALG_RSA


def _matches_family(alg: str, family: str | None) -> bool:
    if family is None:
        return True
    if family == "classical":
        return alg in pqsig.CLASSICAL_ALGORITHMS
    return alg == family


def load(state_dir: Path) -> dict | None:
    path = trust_dir(state_dir) / "trust.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(data, dict):
        raise RuntimeError(f"{path} is not a trust set; refusing to verify releases with it.")
    data.setdefault("keys", [])
    data.setdefault("revoked", [])
    return data


def _save(state_dir: Path, data: dict) -> None:
    directory = trust_dir(state_dir)
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o755)
    tmp = directory / "trust.json.tmp"
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp.chmod(0o644)
    tmp.replace(directory / "trust.json")


def revoked_fingerprints(data: dict | None) -> set[str]:
    return {str(item.get("fingerprint")) for item in (data or {}).get("revoked", []) if isinstance(item, dict)}


def active_keys(state_dir: Path, *, algorithm: str | None = None) -> list[Path]:
    data = load(state_dir)
    if data is None:
        return []
    revoked = revoked_fingerprints(data)
    keys = []
    for item in data.get("keys", []):
        fp = str(item.get("fingerprint") or "")
        path = trust_dir(state_dir) / "keys" / (fp.replace(":", "_") + ".pem")
        if fp and fp not in revoked and path.is_file():
            if _matches_family(_key_algorithm(path, item), algorithm):
                keys.append(path)
    return keys


def active_classical_keys(state_dir: Path) -> list[Path]:
    return active_keys(state_dir, algorithm="classical")


def active_slhdsa_keys(state_dir: Path) -> list[Path]:
    return active_keys(state_dir, algorithm=pqsig.ALG_SLHDSA)


def add_key(state_dir: Path, public_key: Path, *, source: str) -> str:
    fp = fingerprint(public_key)
    alg = pqsig.detect_public_key_algorithm(public_key)
    data = load(state_dir) or {"schemaVersion": SCHEMA, "keys": [], "revoked": []}
    if fp in revoked_fingerprints(data):
        raise RuntimeError(f"Key {fp} is revoked on this host; it cannot be trusted again.")
    keys_dir = trust_dir(state_dir) / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    target = keys_dir / (fp.replace(":", "_") + ".pem")
    target.write_bytes(public_key.read_bytes())
    target.chmod(0o644)
    if fp not in {str(item.get("fingerprint")) for item in data["keys"]}:
        data["keys"].append({"fingerprint": fp, "algorithm": alg, "addedAt": _now(), "source": source})
    _save(state_dir, data)
    return fp


def revoke(state_dir: Path, fp: str, *, reason: str) -> None:
    data = load(state_dir)
    if data is None:
        raise RuntimeError("This host has no release trust set (legacy line); nothing to revoke.")
    revoked = revoked_fingerprints(data)
    target_family = None
    for item in data["keys"]:
        if str(item.get("fingerprint")) == fp:
            path = trust_dir(state_dir) / "keys" / (fp.replace(":", "_") + ".pem")
            alg = _key_algorithm(path, item)
            target_family = pqsig.ALG_SLHDSA if alg == pqsig.ALG_SLHDSA else "classical"
            break
    remaining = []
    for item in data["keys"]:
        item_fp = str(item.get("fingerprint") or "")
        if item_fp in revoked | {fp}:
            continue
        path = trust_dir(state_dir) / "keys" / (item_fp.replace(":", "_") + ".pem")
        if _matches_family(_key_algorithm(path, item), target_family):
            remaining.append(item)
    if not remaining:
        raise RuntimeError("Refusing to revoke the last trusted release key; add its successor first.")
    if fp not in revoked:
        data["revoked"].append({"fingerprint": fp, "revokedAt": _now(), "reason": reason})
    _save(state_dir, data)


def ensure_seeded(
    state_dir: Path,
    public_key: Path | None,
    *,
    source: str,
    slhdsa_public_key: Path | None = None,
) -> str | None:
    """First ng install: trust the key that verified the bundle. No-op when a set exists or no key is known."""
    seeded = None
    if load(state_dir) is None and public_key is not None and public_key.is_file():
        seeded = add_key(state_dir, public_key, source=source)
    if slhdsa_public_key is not None and slhdsa_public_key.is_file():
        if load(state_dir) is not None and not active_slhdsa_keys(state_dir):
            add_key(state_dir, slhdsa_public_key, source=source)
    return seeded


def keys_for_verification(
    state_dir: Path,
    explicit: Path | None,
    *,
    algorithm: str | None = None,
) -> list[Path] | None:
    """Keys a signature may be checked against, or None when the host has no trust set (old lookup applies)."""
    data = load(state_dir)
    if data is None:
        return None
    family = algorithm or (
        pqsig.ALG_SLHDSA
        if explicit is not None and explicit.is_file() and pqsig.is_slhdsa_public_key(explicit)
        else "classical"
    )
    keys = active_keys(state_dir, algorithm=family)
    if explicit is not None and explicit.is_file():
        fp = fingerprint(explicit)
        if fp in revoked_fingerprints(data):
            raise RuntimeError(f"The key passed for verification ({fp}) is revoked on this host.")
        if not any(fingerprint(k) == fp for k in keys):
            raise RuntimeError(f"The key passed for verification ({fp}) is not in this host's release trust set. "
                               "Trusted keys: `packetsafari-ops trust list`.")
    if family == pqsig.ALG_SLHDSA:
        return keys
    if not keys:
        raise RuntimeError("This host's release trust set has no active key; refusing to verify anything.")
    return keys


def apply_manifest_rotation(state_dir: Path, manifest: dict, work_dir: Path) -> dict:
    """Apply ``trust.addKeys`` / ``trust.revoke`` from a manifest whose signature was already verified."""
    block = manifest.get("trust") if isinstance(manifest.get("trust"), dict) else {}
    if not block or load(state_dir) is None:
        return {"added": [], "revoked": []}
    added, revoked = [], []
    for index, item in enumerate(block.get("addKeys") or []):
        pem = str((item or {}).get("pem") or "")
        if "BEGIN PUBLIC KEY" not in pem or "PRIVATE" in pem:
            raise RuntimeError("Release manifest trust.addKeys holds something that is not a public key.")
        path = work_dir / f"trust-add-{index}.pem"
        path.write_text(pem.strip() + "\n", encoding="utf-8")
        expected = str((item or {}).get("fingerprint") or "")
        if expected and fingerprint(path) != expected:
            raise RuntimeError("Release manifest trust.addKeys fingerprint does not match its key.")
        added.append(add_key(state_dir, path, source=f"manifest {manifest.get('version') or ''}".strip()))
    for item in block.get("revoke") or []:
        fp = str((item or {}).get("fingerprint") if isinstance(item, dict) else item)
        revoke(state_dir, fp, reason=str((item or {}).get("reason") if isinstance(item, dict) else "") or "release manifest")
        revoked.append(fp)
    return {"added": added, "revoked": revoked}


def describe(state_dir: Path) -> dict:
    data = load(state_dir)
    if data is None:
        return {"trustSet": False, "message": "No release trust set (legacy line): the installed release key is used."}
    revoked = revoked_fingerprints(data)
    entries = []
    for item in data["keys"]:
        fp = str(item.get("fingerprint") or "")
        path = trust_dir(state_dir) / "keys" / (fp.replace(":", "_") + ".pem")
        entries.append({
            **item,
            "algorithm": _key_algorithm(path, item),
            "active": fp not in revoked,
        })
    return {
        "trustSet": True,
        "keys": entries,
        "revoked": data["revoked"],
    }
