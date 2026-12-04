"""TLS in the frontend container: ``packetsafari-ops tls`` and the doctor check.

The frontend container (nginx) terminates TLS itself when the runtime env sets
``PACKETSAFARI_TLS_MODE`` (see docs/tls.md and frontend/config/start-frontend.sh
in the application repository):

- ``files``: a certificate and key under ``<runtime root>/configuration/tls``.
- ``acme``: nginx obtains and renews the certificate itself.

``enable`` checks everything it can before it touches the install, changes the
runtime env, recreates only the frontend container, confirms that the expected
certificate is served and puts the previous state back when that fails.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from .envfile import parse_env_file, write_env_file

CERT_NAME = "fullchain.pem"
KEY_NAME = "privkey.pem"
ACME_CA_NAME = "acme-ca.pem"
EXPIRY_WARNING_DAYS = 30
ACME_EXPIRY_WARNING_DAYS = 14
ACME_WAIT_SECONDS = 120
FRONTEND_CONTAINER = os.environ.get("PACKETSAFARI_FRONTEND_CONTAINER", "packetsafari-frontend")
# Keys this module owns in the runtime env; ``disable`` restores what they were before ``enable``.
MANAGED_KEYS = (
    "PACKETSAFARI_TLS_MODE", "PACKETSAFARI_TLS_DOMAIN", "PACKETSAFARI_TLS_ACME_CONTACT",
    "PACKETSAFARI_TLS_ACME_ACCEPT_TOS", "PACKETSAFARI_TLS_ACME_DIRECTORY", "PACKETSAFARI_TLS_ACME_CA_FILE",
    "PACKETSAFARI_TLS_HTTP_PUBLISH", "PACKETSAFARI_TLS_HTTPS_PUBLISH", "PACKETSAFARI_FRONTEND_PUBLISH",
    "PACKETSAFARI_BACKEND_PUBLISH", "APP_BASE_URL", "PACKETSAFARI_PUBLIC_BASE_URL", "PACKETSAFARI_AUTH_COOKIE_SECURE",
)
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_EMAIL = re.compile(r"^[^@\s;{}]+@[^@\s;{}]+\.[^@\s;{}]+$")
_ENV_HEADER = ["# Managed by PacketSafari ops.", "# TLS settings are written by `packetsafari-ops tls`."]


class TlsError(RuntimeError):
    """A problem the operator can fix; ``hint`` says how."""

    def __init__(self, message: str, hint: str = ""):
        super().__init__(message)
        self.hint = hint


# -- paths -----------------------------------------------------------------------

def tls_dir(layout) -> Path:
    return layout.runtime_root / "configuration" / "tls"


def acme_state_dir(layout) -> Path:
    return layout.runtime_root / "state" / "acme"


def state_path(layout) -> Path:
    return layout.state_dir / "tls.json"


def _read_state(layout) -> dict:
    try:
        value = json.loads(state_path(layout).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


# -- certificates ----------------------------------------------------------------

def decode_certificate(pem_path: Path) -> dict:
    """Names and validity of the first certificate in a PEM file (standard library only)."""
    try:
        decoded = ssl._ssl._test_decode_cert(str(pem_path))  # noqa: SLF001 - the only stdlib decoder for a file
    except Exception as exc:
        raise TlsError(f"{pem_path} is not a readable PEM certificate ({exc}).",
                       "The file must start with -----BEGIN CERTIFICATE-----; put the server certificate first, then the chain.") from exc
    names = [value for kind, value in decoded.get("subjectAltName", ()) if kind == "DNS"]
    if not names:
        names = [value for rdn in decoded.get("subject", ()) for key, value in rdn if key == "commonName"]
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(decoded["notAfter"]), tz=timezone.utc)
    not_before = datetime.fromtimestamp(ssl.cert_time_to_seconds(decoded["notBefore"]), tz=timezone.utc)
    issuer = ", ".join(value for rdn in decoded.get("issuer", ()) for key, value in rdn if key in {"commonName", "organizationName"})
    return {"names": names, "notBefore": not_before.isoformat(), "notAfter": not_after.isoformat(),
            "daysLeft": int((not_after - datetime.now(timezone.utc)).total_seconds() // 86400),
            "issuer": issuer, "serial": str(decoded.get("serialNumber") or "")}


def name_matches(hostname: str, names: list[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for name in names:
        pattern = name.lower().rstrip(".")
        if pattern == host:
            return True
        if pattern.startswith("*.") and "." in host and host.split(".", 1)[1] == pattern[2:]:
            return True
    return False


def check_certificate_files(cert: Path, key: Path, hostname: str) -> dict:
    for label, path in (("certificate", cert), ("private key", key)):
        if not path.is_file():
            raise TlsError(f"The {label} file {path} does not exist.")
    info = decode_certificate(cert)
    if info["daysLeft"] < 0:
        raise TlsError(f"The certificate expired on {info['notAfter'][:10]}.", "Get a new certificate and run the command again.")
    if not name_matches(hostname, info["names"]):
        raise TlsError(f"The certificate is for {', '.join(info['names']) or 'no name'}, not for {hostname}.",
                       "Use the host name users type in the browser, or a certificate that lists it.")
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(cert), str(key))
    except ssl.SSLError as exc:
        raise TlsError(f"The private key does not belong to the certificate, or is encrypted ({exc.reason or exc}).",
                       "Use the key the certificate request was made with, without a passphrase.") from exc
    return info


def served_certificate(port: int, hostname: str, *, address: str = "127.0.0.1", timeout: float = 5.0) -> dict | None:
    """What a TLS client gets on ``address:port`` for ``hostname``; None when nothing answers with TLS."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((address, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                der = tls.getpeercert(binary_form=True)
                version = tls.version()
    except (OSError, ssl.SSLError):
        return None
    if not der:
        return None
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
        handle.write(ssl.DER_cert_to_PEM_cert(der))
        temp = Path(handle.name)
    try:
        info = decode_certificate(temp)
    finally:
        temp.unlink(missing_ok=True)
    info["protocol"] = version
    return info


# -- state of an install ---------------------------------------------------------

def _publish_port(value: str, default: int) -> int:
    text = str(value or "").strip().rsplit(":", 1)[-1]
    return int(text) if text.isdigit() else default


def _host_of(url: str) -> str:
    match = re.match(r"^https?://([^/:]+)", str(url or "").strip())
    return match.group(1) if match else ""


def health(layout, *, probe: bool = True) -> dict:
    """The doctor's view: ``ok`` False only for a state in which users cannot connect securely."""
    env = parse_env_file(layout.runtime_env_path)
    mode = str(env.get("PACKETSAFARI_TLS_MODE") or "off").strip().lower()
    public_url = str(env.get("PACKETSAFARI_PUBLIC_BASE_URL") or env.get("APP_BASE_URL") or "")
    report: dict = {"mode": mode, "publicUrl": public_url, "ok": True, "warning": False}
    if mode in {"", "off"}:
        report["mode"] = "off"
        report["message"] = ("TLS is terminated in front of PacketSafari (proxy or CDN)." if public_url.startswith("https://")
                             else "No TLS: plain HTTP. Run `packetsafari-ops tls enable` to serve HTTPS from this server.")
        report["warning"] = not public_url.startswith("https://")
        return report
    hostname = str(env.get("PACKETSAFARI_TLS_DOMAIN") or "") or _host_of(public_url)
    port = _publish_port(env.get("PACKETSAFARI_TLS_HTTPS_PUBLISH", ""), 443)
    report.update({"hostname": hostname, "httpsPort": port})
    problems: list[str] = []
    if mode == "files":
        cert, key = tls_dir(layout) / CERT_NAME, tls_dir(layout) / KEY_NAME
        try:
            report["certificate"] = check_certificate_files(cert, key, hostname)
        except TlsError as exc:
            report.update({"ok": False, "message": str(exc), "hint": exc.hint})
            return report
    elif mode != "acme":
        report.update({"ok": False, "message": f"Unknown PACKETSAFARI_TLS_MODE '{mode}'.",
                       "hint": "Run `packetsafari-ops tls enable` again."})
        return report
    served = served_certificate(port, hostname) if probe else None
    if probe:
        report["served"] = served
        if served is None:
            report.update({"ok": False, "message": f"Nothing answers with TLS on port {port} of this server.",
                           "hint": "Check `docker logs packetsafari-frontend`; the frontend container may be stopped or too old for TLS."})
            return report
        if not name_matches(hostname, served["names"]):
            problems.append(f"the served certificate is for {', '.join(served['names']) or 'no name'}, not {hostname}")
        if mode == "files" and served["serial"] != report["certificate"]["serial"]:
            report["warning"] = True
            report["message"] = "The certificate files were replaced but the frontend still serves the old one."
            report["hint"] = "Run `packetsafari-ops tls enable --mode files ...` again, or restart the frontend container."
    current = served or report.get("certificate")
    if current:
        days = int(current["daysLeft"])
        report["daysLeft"] = days
        limit = EXPIRY_WARNING_DAYS if mode == "files" else ACME_EXPIRY_WARNING_DAYS
        if days < 0:
            problems.append(f"the certificate expired {-days} days ago")
        elif days < limit:
            report["warning"] = True
            report["message"] = (f"The certificate expires in {days} days."
                                 if mode == "files" else f"The certificate expires in {days} days and was not renewed automatically.")
            report["hint"] = ("Install the new certificate with `packetsafari-ops tls enable --mode files --cert ... --key ...`."
                              if mode == "files" else
                              "Port 80 must be reachable from the certificate authority; see `docker logs packetsafari-frontend`.")
    if problems:
        report.update({"ok": False, "message": "TLS is not usable: " + "; ".join(problems) + "."})
    elif "message" not in report:
        report["message"] = (f"HTTPS on port {port} for {hostname}; certificate valid for {report.get('daysLeft', '?')} more days"
                             + (" (renewed automatically)." if mode == "acme" else "."))
    return report


def format_status(report: dict) -> str:
    mark = "✗" if not report.get("ok") else "!" if report.get("warning") else "✓"
    lines = [f"{mark} {report.get('message', '')}"]
    if report.get("hint"):
        lines.append(f"  Try: {report['hint']}")
    if report.get("mode") not in {None, "off"}:
        lines.append(f"  Mode: {report['mode']}   Host name: {report.get('hostname', '')}   Port: {report.get('httpsPort', '')}")
        current = report.get("served") or report.get("certificate")
        if current:
            lines.append(f"  Certificate: {', '.join(current['names'])}; issued by {current['issuer'] or 'unknown'}; "
                         f"valid until {current['notAfter'][:10]}")
    return "\n".join(lines)


# -- enable / disable ------------------------------------------------------------

def _port_owner(port: int) -> str:
    """'' when the port is free on this host, else a short description of who holds it."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("0.0.0.0", port))
        return ""
    except OSError as exc:
        return str(exc)
    finally:
        probe.close()


def _frontend_holds(port: int) -> bool:
    try:
        output = subprocess.run(["docker", "port", FRONTEND_CONTAINER], capture_output=True, text=True,
                                check=False, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return any(line.strip().endswith(f":{port}") for line in output.splitlines())


def _frontend_image_supports_tls() -> bool | None:
    """True/False from the frontend container's environment (the image sets PACKETSAFARI_TLS_MODE when it has the
    TLS start script); None when there is no such container to look at."""
    try:
        result = subprocess.run(["docker", "inspect", "--format", "{{json .Config.Env}}", FRONTEND_CONTAINER],
                                capture_output=True, text=True, check=False, timeout=20)
        if result.returncode != 0:
            return None
        return any(str(item).startswith("PACKETSAFARI_TLS_MODE=") for item in json.loads(result.stdout or "[]"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def _install_file(source: Path, target: Path, mode: int) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(target.name + ".new")
    shutil.copyfile(source, temp)
    os.chmod(temp, mode)
    os.replace(temp, target)


def _write_env(layout, values: dict[str, str]) -> None:
    write_env_file(layout.runtime_env_path, values, header_lines=_ENV_HEADER)
    try:
        os.chmod(layout.runtime_env_path, 0o600)
    except OSError:
        pass


def _preflight(layout, *, http_port: int, https_port: int) -> None:
    if not layout.runtime_env_path.exists():
        raise TlsError("PacketSafari is not installed here (no runtime env file).", "Run `packetsafari-ops install` first.")
    compose = layout.compose_file.read_text(encoding="utf-8") if layout.compose_file.exists() else ""
    if "PACKETSAFARI_TLS_HTTPS_PUBLISH" not in compose:
        raise TlsError("This install's compose file is older than the TLS support.",
                       "Upgrade to a current release (`packetsafari-ops update apply`), then run this command again.")
    if "\n  frontend:" not in compose:
        raise TlsError("This install has no frontend container (static SaaS profile); a CDN terminates TLS there.")
    if _frontend_image_supports_tls() is False:
        raise TlsError("The installed frontend image is older than the TLS support.",
                       "Upgrade to a current release, then run this command again.")
    for port in (http_port, https_port):
        owner = _port_owner(port)
        if owner and not _frontend_holds(port):
            raise TlsError(f"Port {port} on this server is already in use ({owner}).",
                           f"Stop the program that listens on port {port} (often a web server or an old proxy), or choose another "
                           "port with --http-port/--https-port.")


def _wait_for_certificate(https_port: int, hostname: str, *, seconds: float, serial: str = "") -> dict | None:
    deadline = time.monotonic() + seconds
    while True:
        served = served_certificate(https_port, hostname)
        if served and name_matches(hostname, served["names"]) and (not serial or served["serial"] == serial):
            return served
        if time.monotonic() >= deadline:
            return served if served and not serial and name_matches(hostname, served["names"]) else None
        time.sleep(2)


def make_self_signed(layout, hostname: str) -> tuple[Path, Path]:
    """A certificate made on this host for ``hostname`` (plus this host's addresses), valid 825 days. It is the setup
    default so the first install is HTTPS at once; replace it with your own (`tls enable --mode files`) or ACME later."""
    directory = tls_dir(layout) / "self-signed"
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    names = [f"DNS:{hostname}"]
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(socket.gethostname(), None)}
    except OSError:
        addresses = set()
    names += [f"IP:{a}" for a in sorted(addresses) if ":" not in a and not a.startswith("127.")]
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "825", "-subj", f"/CN={hostname}",
                    "-addext", "subjectAltName=" + ",".join(names), "-addext", "extendedKeyUsage=serverAuth",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    os.chmod(key, 0o600)
    return cert, key


def enable(layout, *, mode: str, hostname: str, cert: str = "", key: str = "", email: str = "", accept_tos: bool = False,
           acme_directory: str = "", acme_ca: str = "", http_port: int = 80, https_port: int = 443,
           restart=None, say=print) -> dict:
    """Turn TLS on (or install a renewed certificate). ``restart(layout)`` recreates the frontend container."""
    hostname = str(hostname or "").strip().lower()
    if not hostname:
        # Replacing the certificate keeps the host name setup already configured, so the quickstart's one-line
        # `tls enable --mode files --cert … --key …` works (gate run 6 FAIL at tls-enable on drill.ps.test).
        env = parse_env_file(layout.runtime_env_path)
        hostname = (str(env.get("PACKETSAFARI_TLS_DOMAIN") or "")
                    or _host_of(str(env.get("PACKETSAFARI_PUBLIC_BASE_URL") or env.get("APP_BASE_URL") or ""))).strip().lower()
    if not _HOSTNAME.match(hostname):
        raise TlsError("Give the host name users type in the browser with --hostname (for example packetsafari.example.org).")
    if mode not in {"files", "acme", "self-signed"}:
        raise TlsError("--mode must be files, acme or self-signed.")
    self_signed = mode == "self-signed"
    if self_signed:
        generated = make_self_signed(layout, hostname)
        cert, key, mode = str(generated[0]), str(generated[1]), "files"
    _preflight(layout, http_port=http_port, https_port=https_port)
    env_before = parse_env_file(layout.runtime_env_path)
    values = dict(env_before)
    info: dict = {}
    if mode == "files":
        if not cert or not key:
            raise TlsError("Mode files needs --cert and --key (PEM files; the certificate first, then its chain).")
        info = check_certificate_files(Path(cert).expanduser(), Path(key).expanduser(), hostname)
        if info["daysLeft"] < EXPIRY_WARNING_DAYS:
            say(f"! The certificate expires in {info['daysLeft']} days.")
    else:
        if not _EMAIL.match(str(email or "")):
            raise TlsError("Mode acme needs --email: the address the certificate authority warns before an expiry.")
        if not accept_tos:
            raise TlsError("Mode acme needs --accept-tos.",
                           "With it you accept the terms of service of the certificate authority (Let's Encrypt by default: "
                           "https://letsencrypt.org/repository/).")
        if acme_directory and not re.match(r"^https://[^\s;{}]+$", acme_directory):
            raise TlsError("--acme-directory must be an https URL.")
        if acme_ca and not Path(acme_ca).expanduser().is_file():
            raise TlsError(f"The ACME authority certificate {acme_ca} does not exist.")
        if not acme_directory:
            try:
                addresses = {item[4][0] for item in socket.getaddrinfo(hostname, None)}
            except OSError:
                addresses = set()
            if not addresses:
                raise TlsError(f"{hostname} does not resolve to an address.",
                               "Create the DNS record for this server first; the certificate authority connects to it on port 80.")

    previous = _read_state(layout).get("previous") or {key_: env_before.get(key_) for key_ in MANAGED_KEYS}
    directory = tls_dir(layout)
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    backups: list[tuple[Path, Path]] = []
    if mode == "files":
        for name, source, file_mode in ((CERT_NAME, cert, 0o644), (KEY_NAME, key, 0o600)):
            target = directory / name
            if target.exists():
                kept = target.with_name(target.name + ".previous")
                shutil.copy2(target, kept)
                backups.append((kept, target))
            _install_file(Path(source).expanduser(), target, file_mode)
    else:
        acme_state_dir(layout).mkdir(parents=True, exist_ok=True)
        os.chmod(acme_state_dir(layout), 0o700)
        if acme_ca:
            _install_file(Path(acme_ca).expanduser(), directory / ACME_CA_NAME, 0o644)

    public_url = f"https://{hostname}" + ("" if https_port == 443 else f":{https_port}")
    values.update({
        "PACKETSAFARI_TLS_MODE": mode, "PACKETSAFARI_TLS_DOMAIN": hostname,
        "PACKETSAFARI_TLS_HTTP_PUBLISH": str(http_port), "PACKETSAFARI_TLS_HTTPS_PUBLISH": str(https_port),
        "PACKETSAFARI_FRONTEND_PUBLISH": "127.0.0.1:3000",
        "APP_BASE_URL": public_url, "PACKETSAFARI_PUBLIC_BASE_URL": public_url, "PACKETSAFARI_AUTH_COOKIE_SECURE": "true",
    })
    for name in ("PACKETSAFARI_TLS_ACME_CONTACT", "PACKETSAFARI_TLS_ACME_ACCEPT_TOS", "PACKETSAFARI_TLS_ACME_DIRECTORY",
                 "PACKETSAFARI_TLS_ACME_CA_FILE"):
        values.pop(name, None)
    if mode == "acme":
        values.update({"PACKETSAFARI_TLS_ACME_CONTACT": email, "PACKETSAFARI_TLS_ACME_ACCEPT_TOS": "true"})
        if acme_directory:
            values["PACKETSAFARI_TLS_ACME_DIRECTORY"] = acme_directory
        if acme_ca:
            values["PACKETSAFARI_TLS_ACME_CA_FILE"] = f"/etc/packetsafari/tls/{ACME_CA_NAME}"
    url_changed = env_before.get("PACKETSAFARI_PUBLIC_BASE_URL") != public_url

    def roll_back(reason: str, hint: str) -> None:
        _write_env(layout, env_before)
        for kept, target in backups:
            os.replace(kept, target)
        if restart is not None:
            try:
                restart(layout, all_services=False)
            except Exception:  # the original problem is the one to report
                pass
        raise TlsError(reason + " The previous configuration was put back.", hint)

    _write_env(layout, values)
    served: dict | None = None
    if restart is not None:
        say("  Applying the configuration (the frontend container restarts) ...")
        try:
            restart(layout, all_services=False)
        except Exception as exc:
            roll_back(f"The frontend container did not start ({exc}).", "See `docker logs packetsafari-frontend`.")
        if mode == "files":
            served = _wait_for_certificate(https_port, hostname, seconds=30, serial=info["serial"])
            if served is None:
                roll_back(f"The frontend does not serve the new certificate on port {https_port}.",
                          "See `docker logs packetsafari-frontend`.")
        else:
            say(f"  Waiting for the certificate authority (up to {ACME_WAIT_SECONDS} seconds) ...")
            served = _wait_for_certificate(https_port, hostname, seconds=ACME_WAIT_SECONDS)
            if served is None:
                roll_back(f"No certificate for {hostname} arrived within {ACME_WAIT_SECONDS} seconds.",
                          f"The certificate authority must reach http://{hostname}/ on port {http_port} of this server: check the "
                          "DNS record and the firewall, then run the command again. Details: `docker logs packetsafari-frontend`.")
        if url_changed:
            # Backend, worker and gateways read the public URL and the cookie setting from the same env file.
            say("  The public address changed: restarting the application containers ...")
            try:
                restart(layout, all_services=True)
            except Exception as exc:
                raise TlsError(f"TLS is on, but the application containers did not restart ({exc}).",
                               "Run `packetsafari-ops diagnostics restart`.") from exc
    for kept, _target in backups:
        kept.unlink(missing_ok=True)
    state_path(layout).parent.mkdir(parents=True, exist_ok=True)
    state_path(layout).write_text(json.dumps({
        "mode": mode, "selfSigned": self_signed, "hostname": hostname, "httpsPort": https_port, "httpPort": http_port,
        "enabledAt": datetime.now(timezone.utc).isoformat(), "previous": previous}, indent=2) + "\n", encoding="utf-8")
    return {"mode": mode, "selfSigned": self_signed, "hostname": hostname, "publicUrl": public_url, "certificate": served or info,
            "restarted": restart is not None, "urlChanged": url_changed}


# -- backup and restore ----------------------------------------------------------
# A backup copies runtime.env; with PACKETSAFARI_TLS_MODE=files the certificate and key under configuration/tls are
# part of the same configuration. Without them a restore onto a fresh host starts a frontend that refuses to run
# ("no certificate at /etc/packetsafari/tls/fullchain.pem", gaia gate 4 Dec 2026). ACME state is not copied: nginx
# obtains a new certificate on the restored host.

SNAPSHOT_TLS_DIR = "tls"
SNAPSHOT_TLS_STATE = "tls-state.json"
_SNAPSHOT_FILES = ((CERT_NAME, 0o644), (KEY_NAME, 0o600), (ACME_CA_NAME, 0o644))


def snapshot_files(layout, snapshot_dir: Path) -> list[str]:
    """Copy the TLS files and tls.json into a backup snapshot directory. Returns the names copied."""
    copied: list[str] = []
    source = tls_dir(layout)
    target = Path(snapshot_dir) / SNAPSHOT_TLS_DIR
    for name, file_mode in _SNAPSHOT_FILES:
        if (source / name).is_file():
            target.mkdir(mode=0o700, exist_ok=True)
            os.chmod(target, 0o700)
            _install_file(source / name, target / name, file_mode)
            copied.append(name)
    if state_path(layout).is_file():
        _install_file(state_path(layout), Path(snapshot_dir) / SNAPSHOT_TLS_STATE, 0o600)
        copied.append(SNAPSHOT_TLS_STATE)
    return copied


def restore_files(layout, snapshot_dir: Path, *, host_env: dict | None = None, say=None) -> dict:
    """Put the TLS files of a snapshot back, after its runtime.env was restored and before the services start.

    A snapshot without TLS material (made before the TLS files were part of backups) does not decide TLS: the
    restored runtime.env gets this host's own TLS settings back (``host_env``, the runtime.env before the restore),
    and this host's TLS files stay. Last resort, when the result still asks for TLS from files that do not exist:
    TLS is turned off so the frontend starts, and the operator turns it on again with ``packetsafari-ops tls enable``.
    """
    if say is None:  # stdout carries the --json result of the restore command
        def say(message: str) -> None:
            print(message, file=__import__("sys").stderr)
    snapshot_dir = Path(snapshot_dir)
    restored: list[str] = []
    source = snapshot_dir / SNAPSHOT_TLS_DIR
    for name, file_mode in _SNAPSHOT_FILES:
        if (source / name).is_file():
            directory = tls_dir(layout)
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
            _install_file(source / name, directory / name, file_mode)
            restored.append(name)
    if (snapshot_dir / SNAPSHOT_TLS_STATE).is_file():
        state_path(layout).parent.mkdir(parents=True, exist_ok=True)
        _install_file(snapshot_dir / SNAPSHOT_TLS_STATE, state_path(layout), 0o600)
        restored.append(SNAPSHOT_TLS_STATE)
    env = parse_env_file(layout.runtime_env_path) if layout.runtime_env_path.exists() else {}
    kept_host = False
    if not restored and host_env and env:
        for key in MANAGED_KEYS:
            if host_env.get(key) is None:
                env.pop(key, None)
            else:
                env[key] = str(host_env[key])
        _write_env(layout, env)
        kept_host = True
        say("  The backup holds no TLS certificate or settings file (older backup): this host keeps its own TLS "
            f"settings (PACKETSAFARI_TLS_MODE={env.get('PACKETSAFARI_TLS_MODE') or 'off'}, "
            f"address {env.get('PACKETSAFARI_PUBLIC_BASE_URL') or env.get('APP_BASE_URL') or 'unchanged'}).")
    mode = str(env.get("PACKETSAFARI_TLS_MODE") or "off").strip().lower()
    missing = [name for name in (CERT_NAME, KEY_NAME) if not (tls_dir(layout) / name).is_file()]
    if mode == "files" and missing:
        result = disable(layout, restart=None, say=say)
        message = ("The backup asks for TLS from certificate files, but it holds no certificate and this host has none "
                   f"({', '.join(missing)} missing). TLS is now off so the application starts at {result.get('publicUrl')}; "
                   "turn it on again with `packetsafari-ops tls enable --mode files ...`.")
        say("  " + message)
        return {"restored": restored, "keptHostTls": kept_host, "tlsTurnedOff": True, "message": message}
    return {"restored": restored, "keptHostTls": kept_host, "tlsTurnedOff": False}


def disable(layout, *, restart=None, say=print) -> dict:
    """Back to what the install had before ``enable`` (plain HTTP, or TLS in front of PacketSafari)."""
    env = parse_env_file(layout.runtime_env_path)
    if str(env.get("PACKETSAFARI_TLS_MODE") or "off").lower() in {"", "off"}:
        return {"changed": False, "message": "TLS in the frontend container is already off."}
    previous = _read_state(layout).get("previous") or {}
    domain = str(env.get("PACKETSAFARI_TLS_DOMAIN") or "").strip()
    for key in MANAGED_KEYS:
        value = previous.get(key)
        if value is None:
            env.pop(key, None)
        else:
            env[key] = str(value)
    env["PACKETSAFARI_TLS_MODE"] = "off"
    public_url = str(env.get("PACKETSAFARI_PUBLIC_BASE_URL") or "")
    if not public_url:
        host = domain or socket.getfqdn() or "localhost"
        env["APP_BASE_URL"] = env["PACKETSAFARI_PUBLIC_BASE_URL"] = public_url = f"http://{host}:3000"
    if not public_url.startswith("https://"):
        env["PACKETSAFARI_AUTH_COOKIE_SECURE"] = "false"
    _write_env(layout, env)
    if restart is not None:
        say("  Restarting the containers ...")
        restart(layout, all_services=True)
    state_path(layout).unlink(missing_ok=True)
    return {"changed": True, "publicUrl": public_url,
            "message": f"TLS in the frontend container is off. The application is at {public_url}."}


# -- command line ----------------------------------------------------------------

def add_parser(subparsers) -> None:
    parser = subparsers.add_parser(
        "tls", help="HTTPS from this server itself: turn it on, install a renewed certificate, check it, or turn it off.",
        description="TLS in the frontend container. No proxy or load balancer is needed. Examples:\n"
                    "  packetsafari-ops tls enable --mode acme --hostname ps.example.org --email ops@example.org --accept-tos\n"
                    "  packetsafari-ops tls enable --mode files --hostname ps.intra.example --cert cert.pem --key key.pem\n"
                    "  packetsafari-ops tls status",
        formatter_class=__import__("argparse").RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["status", "enable", "disable"])
    parser.add_argument("--mode", choices=["files", "acme", "self-signed"],
                        help="files: your own certificate (internal CA, air-gapped). acme: obtained and renewed automatically "
                             "(Let's Encrypt, or an internal ACME authority). self-signed: made on this host (the setup default; "
                             "browsers warn until you install your own).")
    parser.add_argument("--hostname", help="The host name users type in the browser (default: the one setup configured).")
    parser.add_argument("--cert", help="files: PEM certificate, server certificate first, then the chain.")
    parser.add_argument("--key", help="files: PEM private key without a passphrase.")
    parser.add_argument("--email", help="acme: address the certificate authority warns before an expiry.")
    parser.add_argument("--accept-tos", action="store_true",
                        help="acme: you accept the certificate authority's terms of service.")
    parser.add_argument("--acme-directory", default="", help="acme: directory URL of an internal ACME authority.")
    parser.add_argument("--acme-ca", default="", help="acme: root certificate of an internal ACME authority (PEM).")
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--https-port", type=int, default=443)
    parser.add_argument("--no-restart", action="store_true", help="Write the configuration only; restart later yourself.")
    parser.add_argument("--json", action="store_true")


def run(args) -> int:
    from . import operations

    layout = operations.runtime_layout(args.runtime_root, args.container_runtime_root)

    def restart(target_layout, *, all_services: bool) -> None:
        if not all_services:
            operations.render_compose(target_layout, target_layout.release_manifest_path,
                                      profile=operations._active_deployment_profile(target_layout))
            operations._restart_ironproxy_if_running(target_layout)
        # The frontend reads the certificate at start: recreate it even when its compose config did not change
        # (gaia gate run 7: same mount path, new files, old certificate still served).
        operations.docker_compose_up(target_layout, services=None if all_services else ["frontend"],
                                     force_recreate=not all_services)

    def show(payload: dict, text: str) -> None:
        print(json.dumps(payload, indent=2) if args.json else text)

    try:
        if args.action == "status":
            report = health(layout)
            show(report, format_status(report))
            return 0 if report.get("ok") else 1
        say = (lambda _text: None) if args.json else print
        if args.action == "disable":
            result = disable(layout, restart=None if args.no_restart else restart, say=say)
            show(result, result["message"])
            return 0
        if not args.mode:
            raise TlsError("Choose --mode files (your own certificate), --mode acme (automatic, for example Let's Encrypt) "
                           "or --mode self-signed (made on this host).")
        result = enable(layout, mode=args.mode, hostname=args.hostname or "", cert=args.cert or "", key=args.key or "",
                        email=args.email or "", accept_tos=bool(args.accept_tos), acme_directory=args.acme_directory,
                        acme_ca=args.acme_ca, http_port=args.http_port, https_port=args.https_port,
                        restart=None if args.no_restart else restart, say=say)
        certificate = result.get("certificate") or {}
        text = f"✓ HTTPS is on: {result['publicUrl']}"
        if certificate.get("notAfter"):
            text += (f"\n  Certificate for {', '.join(certificate.get('names') or [])}, valid until {certificate['notAfter'][:10]}"
                     + (" (renewed automatically)." if args.mode == "acme" else
                        ". Install the next one with the same command; `packetsafari-ops doctor` warns 30 days before it expires."))
        if not result["restarted"]:
            text += "\n  Not restarted (--no-restart): run `packetsafari-ops diagnostics restart` to apply it."
        if result.get("urlChanged"):
            text += ("\n  The address changed: users sign in again at the new address. If the host name itself changed, "
                     "passkeys registered under the old name must be registered again.")
        show(result, text)
        return 0
    except TlsError as exc:
        payload = {"ok": False, "error": str(exc), "hint": exc.hint}
        show(payload, f"✗ {exc}" + (f"\n  Try: {exc.hint}" if exc.hint else ""))
        return 1
