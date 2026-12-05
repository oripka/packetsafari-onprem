from __future__ import annotations

import base64
import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path

CONTEXT_RELEASE = "packetsafari-release-v1"
CONTEXT_MANIFEST = "packetsafari-manifest-v1"
CONTEXT_CONTENT = "packetsafari-content-v1"
CONTEXT_LICENCE = "packetsafari-licence-v1"

ALG_RSA = "rsa"
ALG_ED25519 = "ed25519"
ALG_SLHDSA = "slh-dsa-sha2-256s"
CLASSICAL_ALGORITHMS = frozenset({ALG_RSA, ALG_ED25519})

HEADER_MAGIC = b"packetsafari-sig"
HEADER_VERSION = 0x01
DIGEST_SHA512 = 0x01
SLHDSA_SIGNATURE_SIZE = 29792
SLHDSA_SUFFIX = ".slhdsa.sig"
ED25519_RAW_FALLBACK_MAX_BYTES = 16 * 1024 * 1024

_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_SLHDSA_SPKI_PREFIX = bytes.fromhex("3050300b0609608648016503040318034100")
_ED25519_OID_DER = bytes.fromhex("06032b6570")
_SLHDSA_OID_DER = bytes.fromhex("0609608648016503040318")
_RSA_OID_DER = bytes.fromhex("06092a864886f70d010101")


def _parse_pem(raw: bytes, expected_types: tuple[str, ...]) -> tuple[str, bytes]:
    text = raw.decode("ascii", errors="strict")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) < 3 or not lines[0].startswith("-----BEGIN ") or not lines[0].endswith("-----"):
        raise ValueError("Invalid PEM header.")
    block_type = lines[0][11:-5]
    if block_type not in expected_types:
        raise ValueError(f"Unexpected PEM block type: {block_type}")
    end_marker = f"-----END {block_type}-----"
    if lines[-1] != end_marker:
        raise ValueError("Invalid PEM footer.")
    body = "".join(lines[1:-1])
    if "-----" in body:
        raise ValueError("Expected a single PEM block.")
    return block_type, base64.b64decode(body, validate=True)


def pem_der_bytes(public_key: Path) -> bytes:
    _, der = _parse_pem(public_key.read_bytes(), ("PUBLIC KEY",))
    return der


def public_key_fingerprint(public_key: Path) -> str:
    return "sha256:" + hashlib.sha256(pem_der_bytes(public_key)).hexdigest()


def detect_public_key_algorithm(public_key: Path) -> str:
    der = pem_der_bytes(public_key)
    if len(der) == 82 and der.startswith(_SLHDSA_SPKI_PREFIX):
        return ALG_SLHDSA
    if len(der) == 44 and der.startswith(_ED25519_SPKI_PREFIX):
        return ALG_ED25519
    if _RSA_OID_DER in der[:32]:
        return ALG_RSA
    raise ValueError(f"Unsupported public key algorithm in {public_key}")


def detect_private_key_algorithm(private_key: Path) -> str:
    block_type, der = _parse_pem(
        private_key.read_bytes(),
        ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"),
    )
    if block_type == "RSA PRIVATE KEY":
        return ALG_RSA
    if _SLHDSA_OID_DER in der[:40]:
        return ALG_SLHDSA
    if _ED25519_OID_DER in der[:40]:
        return ALG_ED25519
    if _RSA_OID_DER in der[:40]:
        return ALG_RSA
    raise ValueError(f"Unsupported private key algorithm in {private_key}")


def is_slhdsa_public_key(public_key: Path) -> bool:
    try:
        return detect_public_key_algorithm(public_key) == ALG_SLHDSA
    except (OSError, ValueError):
        return False


def signed_header_for_bytes(data: bytes) -> bytes:
    return (
        HEADER_MAGIC
        + bytes((HEADER_VERSION, DIGEST_SHA512))
        + struct.pack(">Q", len(data))
        + hashlib.sha512(data).digest()
    )


def signed_header_for_file(path: Path) -> bytes:
    digest = hashlib.sha512()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            size += len(chunk)
            digest.update(chunk)
    return (
        HEADER_MAGIC
        + bytes((HEADER_VERSION, DIGEST_SHA512))
        + struct.pack(">Q", size)
        + digest.digest()
    )


def slhdsa_sig_path(payload_path: Path) -> Path:
    return payload_path.with_name(payload_path.name + SLHDSA_SUFFIX)


def find_openssl(*, require_slhdsa: bool = False) -> str:
    configured = str(os.getenv("PACKETSAFARI_OPENSSL_BIN") or "").strip()
    if configured:
        return configured
    if require_slhdsa:
        for candidate in (
            "/opt/homebrew/opt/openssl@4/bin/openssl",
            "/usr/local/opt/openssl@4/bin/openssl",
        ):
            if os.access(candidate, os.X_OK):
                return candidate
    return shutil.which("openssl") or "openssl"


def find_pqverify(
    extra_dirs: Iterable[Path] = (),
    explicit: str | Path | None = None,
) -> Path | None:
    if explicit:
        candidate = Path(explicit).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    configured = str(os.getenv("PACKETSAFARI_PQVERIFY_BIN") or "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    pkg_root = Path(__file__).resolve().parents[1]
    search_dirs = [
        *[Path(item) for item in extra_dirs],
        pkg_root / "bin",
        pkg_root,
    ]
    for directory in search_dirs:
        candidate = directory / "packetsafari-pqverify"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("packetsafari-pqverify")
    return Path(found) if found else None


def _run_ed25519_verify(openssl_bin: str, public_key: Path, signature_path: Path, data_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            openssl_bin,
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            str(public_key),
            "-sigfile",
            str(signature_path),
            "-in",
            str(data_path),
        ],
        check=False,
        capture_output=True,
        text=True,
    )


def sign_classical_file(private_key: Path, payload_path: Path, signature_path: Path) -> Path:
    openssl_bin = find_openssl()
    alg = detect_private_key_algorithm(private_key)
    if alg == ALG_ED25519:
        header = signed_header_for_file(payload_path)
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(header)
            header_path = Path(handle.name)
        try:
            subprocess.run(
                [
                    openssl_bin,
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    str(private_key),
                    "-in",
                    str(header_path),
                    "-out",
                    str(signature_path),
                ],
                check=True,
            )
        finally:
            header_path.unlink(missing_ok=True)
        return signature_path
    if alg == ALG_RSA:
        subprocess.run(
            [
                openssl_bin,
                "dgst",
                "-sha256",
                "-sign",
                str(private_key),
                "-out",
                str(signature_path),
                str(payload_path),
            ],
            check=True,
        )
        return signature_path
    raise ValueError(f"Key {private_key} is not a classical signing key ({alg}).")


def verify_classical_file(public_key: Path, payload_path: Path, signature_path: Path) -> None:
    openssl_bin = find_openssl()
    alg = detect_public_key_algorithm(public_key)
    if alg == ALG_RSA:
        subprocess.run(
            [
                openssl_bin,
                "dgst",
                "-sha256",
                "-verify",
                str(public_key),
                "-signature",
                str(signature_path),
                str(payload_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        return
    if alg == ALG_ED25519:
        header = signed_header_for_file(payload_path)
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(header)
            header_path = Path(handle.name)
        try:
            res = _run_ed25519_verify(openssl_bin, public_key, signature_path, header_path)
            if res.returncode == 0:
                return
            if payload_path.stat().st_size <= ED25519_RAW_FALLBACK_MAX_BYTES:
                raw_res = _run_ed25519_verify(openssl_bin, public_key, signature_path, payload_path)
                if raw_res.returncode == 0:
                    return
                res = raw_res
            raise subprocess.CalledProcessError(res.returncode, res.args, output=res.stdout, stderr=res.stderr)
        finally:
            header_path.unlink(missing_ok=True)
    raise ValueError(f"Key {public_key} is not a classical public key ({alg}).")


def sign_classical_bytes(private_key: Path, payload: bytes) -> tuple[str, bytes]:
    openssl_bin = find_openssl()
    alg = detect_private_key_algorithm(private_key)
    if alg == ALG_ED25519:
        with tempfile.NamedTemporaryFile(delete=False) as in_handle:
            in_handle.write(payload)
            in_path = Path(in_handle.name)
        with tempfile.NamedTemporaryFile(delete=False) as out_handle:
            out_path = Path(out_handle.name)
        try:
            subprocess.run(
                [
                    openssl_bin,
                    "pkeyutl",
                    "-sign",
                    "-rawin",
                    "-inkey",
                    str(private_key),
                    "-in",
                    str(in_path),
                    "-out",
                    str(out_path),
                ],
                check=True,
                capture_output=True,
            )
            return "EdDSA", out_path.read_bytes()
        finally:
            in_path.unlink(missing_ok=True)
            out_path.unlink(missing_ok=True)
    if alg == ALG_RSA:
        proc = subprocess.run(
            [openssl_bin, "dgst", "-sha256", "-sign", str(private_key)],
            input=payload,
            check=True,
            capture_output=True,
        )
        return "RS256", proc.stdout
    raise ValueError(f"Key {private_key} is not a classical signing key ({alg}).")


def verify_classical_bytes(
    public_key: Path,
    payload: bytes,
    signature: bytes,
    *,
    expected_alg: str | None = None,
) -> None:
    openssl_bin = find_openssl()
    key_alg = detect_public_key_algorithm(public_key)
    if expected_alg == "RS256" and key_alg != ALG_RSA:
        raise RuntimeError("License token alg RS256 requires an RSA public key.")
    if expected_alg == "EdDSA" and key_alg != ALG_ED25519:
        raise RuntimeError("License token alg EdDSA requires an Ed25519 public key.")
    with tempfile.NamedTemporaryFile(delete=False) as sig_handle:
        sig_handle.write(signature)
        sig_path = Path(sig_handle.name)
    in_path: Path | None = None
    try:
        if key_alg == ALG_ED25519:
            with tempfile.NamedTemporaryFile(delete=False) as in_handle:
                in_handle.write(payload)
                in_path = Path(in_handle.name)
            res = _run_ed25519_verify(openssl_bin, public_key, sig_path, in_path)
            if res.returncode != 0:
                raise RuntimeError("Signature verification failed.")
            return
        if key_alg == ALG_RSA:
            proc = subprocess.run(
                [openssl_bin, "dgst", "-sha256", "-verify", str(public_key), "-signature", str(sig_path)],
                input=payload,
                capture_output=True,
                text=False,
            )
            if proc.returncode != 0:
                raise RuntimeError("Signature verification failed.")
            return
        raise RuntimeError(f"Unsupported classical public key algorithm: {key_alg}")
    finally:
        sig_path.unlink(missing_ok=True)
        if in_path is not None:
            in_path.unlink(missing_ok=True)


def sign_slhdsa_file(
    private_key: Path,
    payload_path: Path,
    signature_path: Path,
    context: str,
) -> Path:
    openssl_bin = find_openssl(require_slhdsa=True)
    header = signed_header_for_file(payload_path)
    with tempfile.NamedTemporaryFile(delete=False) as handle:
        handle.write(header)
        header_path = Path(handle.name)
    try:
        subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(private_key),
                "-in",
                str(header_path),
                "-out",
                str(signature_path),
                "-pkeyopt",
                f"context-string:{context}",
            ],
            check=True,
        )
    finally:
        header_path.unlink(missing_ok=True)
    return signature_path


def sign_slhdsa_bytes(private_key: Path, payload: bytes, context: str) -> bytes:
    with tempfile.NamedTemporaryFile(delete=False) as in_handle:
        in_handle.write(payload)
        in_path = Path(in_handle.name)
    with tempfile.NamedTemporaryFile(delete=False) as sig_handle:
        sig_path = Path(sig_handle.name)
    try:
        sign_slhdsa_file(private_key, in_path, sig_path, context)
        return sig_path.read_bytes()
    finally:
        in_path.unlink(missing_ok=True)
        sig_path.unlink(missing_ok=True)


def verify_slhdsa_file(
    public_key: Path,
    payload_path: Path,
    signature_path: Path,
    context: str,
    *,
    extra_dirs: Iterable[Path] = (),
    pqverify_bin: str | Path | None = None,
) -> None:
    if detect_public_key_algorithm(public_key) != ALG_SLHDSA:
        raise RuntimeError(f"Public key {public_key} is not an SLH-DSA-SHA2-256s key.")
    verifier = find_pqverify(extra_dirs=extra_dirs, explicit=pqverify_bin)
    if verifier is None:
        raise RuntimeError("packetsafari-pqverify binary not found; refusing to skip SLH-DSA-SHA2-256s verification.")
    subprocess.run(
        [
            str(verifier),
            "-pub",
            str(public_key),
            "-context",
            context,
            "-sig",
            str(signature_path),
            "-in",
            str(payload_path),
        ],
        check=True,
        capture_output=True,
        text=True,
    )


def verify_slhdsa_bytes(
    public_key: Path,
    payload: bytes,
    signature: bytes,
    context: str,
    *,
    extra_dirs: Iterable[Path] = (),
    pqverify_bin: str | Path | None = None,
) -> None:
    with tempfile.NamedTemporaryFile(delete=False) as in_handle:
        in_handle.write(payload)
        in_path = Path(in_handle.name)
    with tempfile.NamedTemporaryFile(delete=False) as sig_handle:
        sig_handle.write(signature)
        sig_path = Path(sig_handle.name)
    try:
        verify_slhdsa_file(
            public_key,
            in_path,
            sig_path,
            context,
            extra_dirs=extra_dirs,
            pqverify_bin=pqverify_bin,
        )
    finally:
        in_path.unlink(missing_ok=True)
        sig_path.unlink(missing_ok=True)
