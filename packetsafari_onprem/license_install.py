"""Licence status and replacement: `packetsafari-ops license status|install FILE`.

An operator never replaces licence files by hand (review 4 Dec). `install` checks the new token before anything
changes: signature against the licence key this host already trusts, expiry, release channel, that the installed
release stays allowed (`allowed_versions`), and the Air-Gapped edition on an air-gapped host. It shows the old and the
new claims, asks (Enter = yes; --yes without a terminal; --dry-run stops after the checks), then replaces
state/license-token.json atomically with the same mode and owner and keeps the previous token as
license-token.json.prev. No restart: the app and the worker read the licence file on every check.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

EXPIRY_WARNING_DAYS = 30


def _ops():
    from . import operations  # late import: operations imports many modules

    return operations


def _parse_time(value: object) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _unlimited(value: object) -> object:
    return "unlimited" if value in (None, -1, "-1") else value


def claims_summary(payload: dict) -> dict:
    """The claims an operator compares; never the signature or e-mail addresses."""
    expires = payload.get("expiresAt") or payload.get("offline_expiry")
    allowed = [str(item).strip() for item in payload.get("allowed_versions") or [] if str(item).strip()]
    return {
        "customer": payload.get("customer_name") or payload.get("customer_id") or payload.get("customerId") or "",
        "licenseId": payload.get("licenseId") or payload.get("deployment_id") or "",
        "expiresAt": expires or "",
        "users": _unlimited(payload.get("max_users")),
        "allowedVersions": allowed or "any",
        "channel": payload.get("channel") or "any",
        "edition": payload.get("edition") or "",
        "analysisRunsPerMonth": _unlimited(payload.get("max_analysis_runs_per_month")),
    }


def _installed_context(layout) -> dict:
    ops = _ops()
    manifest = ops._read_json(layout.release_manifest_path, {})
    from .envfile import parse_env_file

    env = parse_env_file(layout.runtime_env_path) if layout.runtime_env_path.exists() else {}
    installed = ""
    if layout.deployment_state_path.exists() or layout.release_manifest_path.exists():
        installed = ops._current_release_version(layout) or ""
    return {
        "version": installed,
        "channel": str(manifest.get("channel") or "").strip(),
        "connectivity": str(env.get("PACKETSAFARI_CONNECTIVITY_POLICY") or "connected").strip().lower(),
    }


def claim_problems(layout, payload: dict, *, now: datetime | None = None) -> list[str]:
    """Reasons the token must not be installed on this host; empty when it may."""
    now = now or datetime.now(timezone.utc)
    context = _installed_context(layout)
    problems: list[str] = []
    expires = _parse_time(payload.get("expiresAt") or payload.get("offline_expiry"))
    if expires is not None and expires <= now:
        problems.append(f"the licence expired on {expires.date().isoformat()}")
    channel = str(payload.get("channel") or "").strip()
    if channel and context["channel"] and channel != context["channel"]:
        problems.append(f"the licence is for channel {channel!r}, this host runs channel {context['channel']!r}")
    allowed = [str(item).strip() for item in payload.get("allowed_versions") or [] if str(item).strip()]
    if allowed and context["version"] and context["version"] not in allowed:
        problems.append(f"the licence does not allow the installed release {context['version']} (allows {', '.join(allowed)})")
    if context["connectivity"] == "airgapped" and payload.get("schema_version") == 4 and payload.get("edition") != "onprem_airgapped":
        problems.append("this host is air-gapped and the licence does not include the Air-Gapped edition")
    return problems


def verify_quiet(token: Path, public_key: Path, *, layout=None) -> tuple[bool, str]:
    """license_verify.py without its payload dump on stdout (doctor --json and status stay clean); returns the
    script's own reason (expired, missing claim, bad signature) on failure."""
    ops = _ops()
    from . import pqsig

    script = ops._script_path(ops.bundle_root(), "license_verify.py")
    cmd = [sys.executable, str(script), "--token", str(token), "--public-key", str(public_key)]
    if layout is not None and layout.license_slhdsa_public_key_path.is_file():
        cmd.extend(["--slhdsa-public-key", str(layout.license_slhdsa_public_key_path)])
    pqverify_bin = pqsig.find_pqverify(extra_dirs=ops._pqverify_search_dirs(layout))
    if pqverify_bin is not None:
        cmd.extend(["--pqverify", str(pqverify_bin)])
    done = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if done.returncode == 0:
        return True, ""
    lines = [line.strip() for line in (done.stderr or done.stdout or "").splitlines() if line.strip()]
    return False, (lines[-1].rstrip(".") if lines else f"license_verify.py exited {done.returncode}")


def _read_payload(path: Path) -> dict:
    return _ops()._license_payload(path)


def status(layout) -> dict:
    token = layout.license_token_path
    if not token.exists():
        return {"installed": False, "message": "No licence installed. Install one with `packetsafari-ops license install <file>`."}
    signature_ok, error = verify_quiet(token, layout.license_public_key_path, layout=layout)
    payload = _read_payload(token)
    report = {"installed": True, "signatureValid": signature_ok, **claims_summary(payload)}
    if not signature_ok:
        report["error"] = error
    problems = claim_problems(layout, payload)
    if problems:
        report["problems"] = problems
    expires = _parse_time(report.get("expiresAt"))
    if expires is not None:
        report["daysLeft"] = (expires - datetime.now(timezone.utc)).days
    return report


def doctor_check(layout) -> dict:
    """Doctor `license` line. Fails only on a bad signature or an expired licence (both block sign-in anyway);
    nearing expiry, no licence, or an installed release outside allowed_versions are warnings."""
    report = status(layout)
    if not report.get("installed"):
        return {"ok": True, "warning": True, **report}  # report["message"] says how to install one
    expired = any("expired" in problem for problem in report.get("problems", []))
    ok = bool(report.get("signatureValid")) and not expired
    warning = bool(report.get("problems")) or (report.get("daysLeft") is not None and report["daysLeft"] < EXPIRY_WARNING_DAYS)
    if not ok or warning:
        reasons = list(report.get("problems", []))
        if not report.get("signatureValid"):
            reasons.insert(0, "the licence signature does not verify")
        if not reasons and report.get("daysLeft") is not None:
            reasons.append(f"the licence expires in {report['daysLeft']} days")
        if not report.get("signatureValid") and report.get("error"):
            reasons[0] = f"the licence does not verify ({report['error']})"
        report["message"] = "; ".join(reasons) + ": `packetsafari-ops license install <file>`"
    return {"ok": ok, "warning": warning, **report}


def _confirm(args, old: dict | None, new: dict) -> None:
    say = lambda text: print(text, file=sys.stderr, flush=True)  # noqa: E731
    say("Licence change:")
    for key in ("customer", "licenseId", "expiresAt", "users", "allowedVersions", "channel", "edition", "analysisRunsPerMonth"):
        before = "-" if old is None else old.get(key, "")
        say(f"  {key:22} {before!s:30} -> {new.get(key, '')!s}")
    say("No restart: PacketSafari reads the licence on every check. The previous token is kept as license-token.json.prev.")
    if bool(getattr(args, "dry_run", False)):
        raise LicenseDryRun("Dry run: the licence is valid for this host; nothing changed.")
    if bool(getattr(args, "yes", False)):
        return
    if not sys.stdin.isatty():
        raise RuntimeError("Licence install needs a confirmation; pass --yes when running without a terminal (or --dry-run to only check).")
    if input("  Install this licence? [Y/n]: ").strip().lower() not in {"", "y", "yes"}:
        raise RuntimeError("Licence install cancelled; nothing changed.")


class LicenseDryRun(Exception):
    pass


def _atomic_replace(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    mode, uid, gid = 0o644, None, None
    if target.exists():
        info = target.stat()
        mode, uid, gid = info.st_mode & 0o777, info.st_uid, info.st_gid
        shutil.copy2(target, target.with_name(target.name + ".prev"))
    fd, tmp_name = tempfile.mkstemp(prefix=".license-token.", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(source.read_bytes())
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        if uid is not None and os.geteuid() == 0:
            os.chown(tmp_name, uid, gid)
        os.replace(tmp_name, target)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def install(layout, token_file: Path, args) -> dict:
    token_file = token_file.expanduser()
    if not token_file.is_file():
        raise RuntimeError(f"Licence file not found: {token_file}")
    if not layout.license_public_key_path.exists():
        raise RuntimeError("This host has no licence public key yet; install PacketSafari first (`install --license ...`).")
    try:
        payload = _read_payload(token_file)
    except (ValueError, KeyError) as exc:
        raise RuntimeError(f"Not a PacketSafari licence token: {token_file} ({exc}); nothing changed.") from exc
    verified, reason = verify_quiet(token_file, layout.license_public_key_path, layout=layout)
    problems = claim_problems(layout, payload)
    if not verified:
        detail = "; ".join(problems) if problems else reason
        raise RuntimeError(f"This licence does not verify on this host: {detail}. Nothing changed.")
    if problems:
        raise RuntimeError("This licence cannot be installed here: " + "; ".join(problems) + ". Nothing changed.")
    old = claims_summary(_read_payload(layout.license_token_path)) if layout.license_token_path.exists() else None
    new = claims_summary(payload)
    try:
        _confirm(args, old, new)
    except LicenseDryRun as done:
        return {"status": "dry-run", "message": str(done), "licence": new}
    _atomic_replace(token_file, layout.license_token_path)
    after = status(layout)
    if not after.get("signatureValid"):
        prev = layout.license_token_path.with_name(layout.license_token_path.name + ".prev")
        if prev.exists():
            os.replace(prev, layout.license_token_path)
        raise RuntimeError("The installed licence did not verify after the replacement; the previous licence is back.")
    return {"status": "installed", "licence": new, "previous": old}
