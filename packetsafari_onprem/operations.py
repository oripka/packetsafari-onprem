from __future__ import annotations

import fcntl
import argparse
import ast
import copy
import base64
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import threading
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .envfile import parse_env_file, quote_env_value, write_env_file
from . import pqsig
from . import storage as storage_contract
from . import trust as trust_set

DEFAULT_RUNTIME_ROOT = "/opt/packetsafari"
DEFAULT_CONTAINER_RUNTIME_ROOT = "/storage/onprem"
DEFAULT_API_BASE_URL = "http://127.0.0.1:3000"
DEFAULT_DATA_ROOT = str(Path.home() / "packetsafari-data")
DEPLOYMENT_PROFILES = {"onprem", "saas"}
CONNECTIVITY_POLICIES = {"connected", "restricted", "airgapped"}
EGRESS_MODES = {"allowlist", "unrestricted"}
AIRGAPPED_LOCAL_AI_PROVIDERS = {"lm_studio", "llmster", "ollama", "openai_compatible"}
AIRGAPPED_FORBIDDEN_TRUE_SETTINGS = {
    "PACKETSAFARI_FEATURE_BYO_OPENAI_API_KEY_ENABLED": "User-supplied OpenAI keys require public AI egress.",
    "PACKETSAFARI_FEATURE_CODEX_CHATGPT_LOGIN_ENABLED": "ChatGPT browser login requires public identity and AI egress.",
    "PACKETSAFARI_FEATURE_SOCIAL_LOGIN_OAUTH_ENABLED": "Social login requires public identity-provider egress.",
    "PACKETSAFARI_INTELLIGENCE_AUTO_UPDATE_ENABLED": "Automatic intelligence updates require Internet egress.",
    "PACKETSAFARI_INTELLIGENCE_SPAMHAUS_DROP_ENABLED": "Spamhaus DROP refreshes require Internet egress.",
    "PACKETSAFARI_TLS_CERTIFICATE_PUBLIC_CT_ENRICHMENT_ENABLED": "Public CT enrichment requires Internet egress.",
}
SAAS_REQUIRED_ENV_KEYS = [
    "PACKETSAFARI_PUBLIC_BASE_URL",
    "OPENAI_API_KEY",
    "PACKETSAFARI_PADDLE_API_KEY",
    "PACKETSAFARI_PADDLE_WEBHOOK_SECRET",
]
IRONPROXY_UPSTREAM_SECRET_KEYS = {
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "PACKETSAFARI_PADDLE_API_KEY",
}
IRONPROXY_PLACEHOLDER_VALUES = {
    "OPENAI_API_KEY": "ps_proxy_openai_api_key",
    "OPENROUTER_API_KEY": "ps_proxy_openrouter_api_key",
    "PACKETSAFARI_PADDLE_API_KEY": "ps_proxy_paddle_api_key",
}
INVALID_REQUIRED_ENV_VALUES = {
    "",
    "changeme",
    "change-me",
    "todo",
    "replace-me",
    "example",
    "example-secret",
    "ps_proxy_openai_api_key",
    "ps_proxy_openrouter_api_key",
    "ps_proxy_paddle_api_key",
}
BACKUP_MODES = {"inline", "require-recent", "skip"}
UPGRADE_SIMULATION_PHASES = {"preflight", "compose", "migration", "healthcheck", "promote"}
MIB = 1024 * 1024
GIB = 1024 * MIB
MIN_HOST_VCPUS = 2
MIN_HOST_MEMORY_BYTES = 16 * GIB
HOST_MEMORY_VISIBILITY_TOLERANCE_RATIO = 0.05
RECOMMENDED_SMALL_HOST_VCPUS = 4
RECOMMENDED_SMALL_HOST_MEMORY_BYTES = 16 * GIB
SIZING_PROFILES = {"auto", "small", "medium", "large", "none"}
DEFAULT_IMAGE_RETENTION_KEEP_DEPLOYMENTS = 2
DEFAULT_FULL_BACKUP_RETENTION_KEEP = 2
BACKUP_SNAPSHOT_NAME = re.compile(r"[0-9]{8}-[0-9]{6}")
DOCTOR_STARTUP_GRACE_CHECKS = frozenset({
    "security_queue_consumer",
    "intelligence_updates",
    # Reachability right after `compose up`: the frontend and app refuse or reset connections for some seconds while
    # they start; setup's readiness wait failed on the first poll (gaia drill 3 Dec 2026). Still bounded by the timeout.
    "backend_health",
    "backend_config_info",
    "frontend_runtime_config",
})
AUTO_GENERATED_UPGRADE_ENV_KEYS = frozenset({
    "AI_AGENT_STREAM_TICKET_SECRET",
    "PACKETSAFARI_AUTH_MFA_SECRET_KEY",
    "PACKETSAFARI_ORGANIZATION_SECRET_KEY",
})
INTELLIGENCE_EGRESS_REGISTRY_NAME = "approved-intelligence-egress-hosts.json"
INTELLIGENCE_EGRESS_MANAGED_BY = "packetsafari-egress-intelligence"
SHARED_SAAS_EGRESS_OVERLAY = "shared-saas.json"
SHARED_SAAS_DEPLOYMENT_MODE = "shared_saas"
INTELLIGENCE_EGRESS_METADATA_ADDRESSES = {
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
}
INTELLIGENCE_EGRESS_CUSTOMER_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "10.0.0.0/8",
        "100.64.0.0/10",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    )
)

DEFAULT_LOGGING_VALUES = {
    "AUDIT_LOG_ENABLED": "true",
    "AUDIT_LOG_PERSIST": "true",
    "AUDIT_RETENTION_DAYS": "365",
    "AUDIT_FORWARDING_MODE": "stdout_json",
    "AUDIT_FORWARDER_TYPE": "none",
}
GLOBAL_WRAPPER_PATH = Path("/usr/local/bin/packetsafari-ops")
_MACHINE_PLATFORMS = {"x86_64": "linux-amd64", "amd64": "linux-amd64", "aarch64": "linux-arm64", "arm64": "linux-arm64"}


def detect_release_platform() -> str:
    """Release platform of this host (linux-amd64 / linux-arm64), from the kernel's machine name.

    Used whenever --platform is not given, so an amd64 host never fetches the arm64 release by default."""
    machine = os.uname().machine.lower()
    platform = _MACHINE_PLATFORMS.get(machine)
    if platform is None:
        raise RuntimeError(f"Unsupported host architecture {machine!r}; pass --platform linux-amd64 or linux-arm64.")
    return platform


DEFAULT_UPDATE_PLATFORM = "linux-arm64"  # display fallback only; discovery uses detect_release_platform()
DEFAULT_UPDATE_BASE_URL = "https://releases.packetsafari.com"
DEFAULT_SAAS_UPDATE_BUCKET = "packetsafari-release-channels-166826692770"
DEFAULT_SAAS_UPDATE_REGION = "eu-central-1"
JOURNALD_RETENTION_CONFIG_PATH = Path("/etc/systemd/journald.conf.d/packetsafari.conf")
JOURNALD_RETENTION_CONFIG = """# Managed by packetsafari-ops. Keeps container logs after Docker recreates containers.
[Journal]
Storage=persistent
SystemMaxUse=2G
SystemKeepFree=5G
MaxRetentionSec=7day
MaxFileSec=1day
Compress=yes
"""


@dataclass(slots=True)
class RuntimeLayout:
    runtime_root: Path
    container_runtime_root: Path

    @property
    def kind(self) -> str:
        if (self.runtime_root / "env" / "active" / "runtime").exists():
            return "local-data-root"
        return "onprem-runtime-root"

    @property
    def state_dir(self) -> Path:
        if self.kind == "local-data-root":
            return self.runtime_root / "state"
        return self.runtime_root / "state"

    @property
    def compose_dir(self) -> Path:
        if self.kind == "local-data-root":
            return self.runtime_root / "compose"
        return self.runtime_root / "compose"

    @property
    def env_dir(self) -> Path:
        if self.kind == "local-data-root":
            return self.runtime_root / "env" / "active" / "runtime"
        return self.runtime_root / "env"

    @property
    def secrets_dir(self) -> Path:
        return self.runtime_root / "secrets"

    @property
    def model_profiles_dir(self) -> Path:
        return self.runtime_root / "model-profiles"

    @property
    def storage_state_path(self) -> Path:
        return storage_contract.storage_state_path(self.state_dir)

    @property
    def data_root(self) -> Path | None:
        """Host directory holding every data volume, or None for plain Docker volumes."""
        if self.kind == "local-data-root":
            return None
        return storage_contract.data_root_from_state(self.state_dir)

    @property
    def backup_dir(self) -> Path:
        if self.kind != "local-data-root":
            configured = str(storage_contract.read_storage_state(self.state_dir).get("backupDir") or "").strip()
            if configured:
                return Path(configured)
        return self.runtime_root / "backups"

    @property
    def tmp_dir(self) -> Path:
        return self.runtime_root / "tmp"

    @property
    def logging_dir(self) -> Path:
        return self.runtime_root / "logging" / "vector"

    @property
    def configuration_dir(self) -> Path:
        return self.runtime_root / "configuration"

    @property
    def tooling_root(self) -> Path:
        return self.runtime_root / "tooling" / "onprem"

    @property
    def bin_dir(self) -> Path:
        return self.runtime_root / "bin"

    @property
    def runtime_env_path(self) -> Path:
        if self.kind == "local-data-root":
            return self.env_dir / ".env.production"
        return self.env_dir / "runtime.env"

    @property
    def ironproxy_env_path(self) -> Path:
        return self.env_dir / "ironproxy.env"

    @property
    def intelligence_egress_registry_path(self) -> Path:
        return self.configuration_dir / INTELLIGENCE_EGRESS_REGISTRY_NAME

    @property
    def production_egress_allowlist_path(self) -> Path:
        return self.configuration_dir / "egress-allowlist.production.yaml"

    @property
    def production_ironproxy_config_path(self) -> Path:
        return self.configuration_dir / "iron-proxy" / "proxy.production.generated.yaml"

    @property
    def deployment_state_path(self) -> Path:
        return self.state_dir / "deployment-state.json"

    @property
    def release_manifest_path(self) -> Path:
        return self.state_dir / "release-manifest.json"

    @property
    def target_release_manifest_path(self) -> Path:
        return self.state_dir / "target-release-manifest.json"

    @property
    def license_token_path(self) -> Path:
        return self.state_dir / "license-token.json"

    @property
    def license_public_key_path(self) -> Path:
        return self.state_dir / "license-public.pem"

    @property
    def license_slhdsa_public_key_path(self) -> Path:
        return self.state_dir / "license-slhdsa-public.pem"

    @property
    def release_public_key_path(self) -> Path:
        return self.state_dir / "release-public.pem"

    @property
    def release_slhdsa_public_key_path(self) -> Path:
        return self.state_dir / "release-slhdsa-public.pem"

    @property
    def pqverify_path(self) -> Path:
        return self.bin_dir / "packetsafari-pqverify"

    @property
    def upgrade_lock_path(self) -> Path:
        return self.state_dir / "upgrade.lock"

    @property
    def helper_status_path(self) -> Path:
        return self.state_dir / "helper-status.json"

    @property
    def compose_file(self) -> Path:
        return self.compose_dir / "docker-compose.onprem.yml"

    @property
    def compose_sizing_file(self) -> Path:
        return self.compose_dir / "docker-compose.sizing.yml"

    @property
    def runtime_sizing_env_path(self) -> Path:
        return self.env_dir / "runtime-sizing.env"

    @property
    def sizing_state_path(self) -> Path:
        return self.state_dir / "sizing.json"

    @property
    def wrapper_path(self) -> Path:
        return self.bin_dir / "packetsafari-ops"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def bundle_root() -> Path:
    return Path(__file__).resolve().parents[1]


def version() -> str:
    return __version__


def _manifest_tooling_requirements(manifest: dict) -> dict:
    tooling = manifest.get("tooling")
    return tooling if isinstance(tooling, dict) else {}


def required_ops_version(manifest: dict) -> str:
    tooling = _manifest_tooling_requirements(manifest)
    return str(tooling.get("minOpsVersion") or tooling.get("minimumOpsVersion") or "").strip()


def tooling_update_status(manifest: dict) -> dict:
    required = required_ops_version(manifest)
    tooling = _manifest_tooling_requirements(manifest)
    target = str(tooling.get("version") or required or "").strip()
    current = version()
    if not required:
        return {
            "required": False,
            "currentVersion": current,
            "requiredVersion": "",
            "targetVersion": target,
            "available": bool(target and _version_key(current) < _version_key(target)),
            "status": "not_required",
            "message": "Release manifest does not declare a minimum packetsafari-ops version.",
        }
    if _version_key(current) < _version_key(required):
        return {
            "required": True,
            "currentVersion": current,
            "requiredVersion": required,
            "targetVersion": target or required,
            "available": True,
            "status": "upgrade_required",
            "message": (
                f"This release requires packetsafari-ops {required} or newer; "
                f"this host is running {current}. Update the on-prem tooling before applying the release."
            ),
        }
    return {
        "required": True,
        "currentVersion": current,
        "requiredVersion": required,
        "targetVersion": target or required,
        "available": bool(target and _version_key(current) < _version_key(target)),
        "status": "ok",
        "message": f"packetsafari-ops {current} satisfies release requirement {required}.",
    }


def validate_tooling_requirement(manifest: dict) -> None:
    status = tooling_update_status(manifest)
    if status["status"] == "upgrade_required":
        raise RuntimeError(str(status["message"]))


def _tooling_archive_source(manifest: dict, bundle_dir: Path | None = None) -> str:
    tooling = _manifest_tooling_requirements(manifest)
    archive_path = str(tooling.get("archivePath") or tooling.get("archive") or "").strip()
    if archive_path:
        path = Path(archive_path)
        if not path.is_absolute() and bundle_dir is not None:
            path = bundle_dir / path
        return str(path)
    return str(tooling.get("archiveUrl") or tooling.get("url") or "").strip()


def _verify_sha256(path: Path, expected: str, label: str) -> None:
    expected = str(expected or "").strip().lower()
    if not expected:
        return
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    actual = digest.hexdigest()
    if actual != expected:
        raise RuntimeError(f"{label} checksum mismatch: expected {expected}, got {actual}.")


def _find_tooling_root(extract_dir: Path) -> Path:
    candidates = [extract_dir, *[path for path in extract_dir.iterdir() if path.is_dir()]]
    for candidate in candidates:
        if (candidate / "packetsafari_onprem" / "cli.py").exists():
            return candidate
    raise RuntimeError("Downloaded packetsafari-ops archive does not contain packetsafari_onprem/cli.py.")


def _copy_tooling_tree(source: Path, destination: Path) -> None:
    shutil.copytree(
        source,
        destination,
        ignore=shutil.ignore_patterns(
            ".git",
            ".nosy",
            ".pytest_cache",
            ".venv",
            "__pycache__",
            "*.pyc",
            "*.egg-info",
            "build",
            "dist",
        ),
    )


def _tooling_archive_identity(source_root: Path) -> dict[str, str]:
    tree = ast.parse((source_root / "packetsafari_onprem" / "__init__.py").read_text())
    runtime = next((ast.literal_eval(node.value) for node in tree.body
                    if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "__version__"
                                                           for target in node.targets)), "")
    return {
        "runtime": str(runtime),
        "source": (source_root / "VERSION").read_text().strip(),
        "package": str(tomllib.loads((source_root / "pyproject.toml").read_text())["project"]["version"]),
    }


def _install_tooling_archive(layout: RuntimeLayout, archive: Path, expected_version: str) -> None:
    parent = layout.tooling_root.parent
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="packetsafari-ops-tooling-") as tmp:
        extract_dir = Path(tmp) / "extract"
        extract_dir.mkdir(parents=True)
        shutil.unpack_archive(str(archive), str(extract_dir))
        source_root = _find_tooling_root(extract_dir)
        identities = _tooling_archive_identity(source_root)
        if any(value != expected_version for value in identities.values()):
            raise RuntimeError(f"Ops archive version mismatch: target={expected_version}, identities={identities}")
        new_root = parent / f".onprem-new-{os.getpid()}"
        backup_root = parent / f".onprem-previous-{utc_now().replace(':', '').replace('+', '-')}"
        shutil.rmtree(new_root, ignore_errors=True)
        _copy_tooling_tree(source_root, new_root)
        try:
            if layout.tooling_root.exists():
                os.replace(layout.tooling_root, backup_root)
            os.replace(new_root, layout.tooling_root)
            install_wrapper(layout)
            shutil.rmtree(backup_root, ignore_errors=True)
        except Exception:
            if layout.tooling_root.exists():
                shutil.rmtree(layout.tooling_root, ignore_errors=True)
            if backup_root.exists():
                os.replace(backup_root, layout.tooling_root)
            raise
        finally:
            shutil.rmtree(new_root, ignore_errors=True)


def maybe_self_update_tooling(args, layout: RuntimeLayout, manifest: dict, *, bundle_dir: Path | None = None) -> dict:
    status = tooling_update_status(manifest)
    if not bool(status.get("available")):
        return {"updated": False, **status}
    if os.getenv("PACKETSAFARI_OPS_SELF_UPDATE_REEXEC") == "1":
        installed = layout.tooling_root / "VERSION"
        identity = installed.read_text().strip() if installed.exists() else "missing"
        raise RuntimeError(f"Ops self-update stopped after one re-exec: running={version()}, installed={identity}, target={status.get('targetVersion')}")
    if layout.kind != "onprem-runtime-root":
        return {"updated": False, "skipped": True, "reason": "local_data_root", **status}
    source = _tooling_archive_source(manifest, bundle_dir=bundle_dir)
    if not source:
        if status.get("status") == "upgrade_required":
            raise RuntimeError(f"{status['message']} The release manifest does not provide a tooling archive.")
        return {"updated": False, "skipped": True, "reason": "missing_archive", **status}

    archive = materialize_source(
        source,
        layout.tmp_dir / "downloads",
        "packetsafari-ops archive",
        args,
        default_name="packetsafari-onprem.tar.gz",
    )
    tooling = _manifest_tooling_requirements(manifest)
    inside_verified_bundle = bundle_dir is not None and Path(str(source)).expanduser().resolve().is_relative_to(bundle_dir.resolve())
    if not str(tooling.get("sha256") or "").strip() and not inside_verified_bundle:
        # Release round 1: nothing unsigned is executed. A downloaded tooling archive needs its sha256 in the signed manifest.
        raise RuntimeError("The signed release manifest carries no sha256 for the packetsafari-ops archive; refusing to run a "
                           "downloaded tooling archive without it.")
    _verify_sha256(archive, str(tooling.get("sha256") or ""), "packetsafari-ops archive")
    write_helper_status(layout, status="upgrading", message=f"Updating packetsafari-ops {version()} -> {status.get('targetVersion')}.")
    _install_tooling_archive(layout, archive, str(status.get("targetVersion") or ""))
    write_helper_status(layout, status="ok", message=f"packetsafari-ops updated to {status.get('targetVersion')}.")
    if _truthy(os.getenv("PACKETSAFARI_OPS_SELF_UPDATE_NO_REEXEC")):
        return {"updated": True, "reexec": False, **status}
    cli_path = layout.tooling_root / "packetsafari_onprem" / "cli.py"
    os.environ["PACKETSAFARI_OPS_SELF_UPDATE_REEXEC"] = "1"
    os.execv(sys.executable, [sys.executable, str(cli_path), *sys.argv[1:]])
    raise RuntimeError("Failed to re-exec updated packetsafari-ops.")


def runtime_layout(runtime_root: str = DEFAULT_RUNTIME_ROOT, container_runtime_root: str = DEFAULT_CONTAINER_RUNTIME_ROOT) -> RuntimeLayout:
    return RuntimeLayout(Path(runtime_root).expanduser(), Path(container_runtime_root).expanduser())


def detect_runtime_root(preferred: str | None = None) -> str:
    if preferred:
        return str(Path(preferred).expanduser())
    configured = str(os.getenv("PACKETSAFARI_ONPREM_RUNTIME_ROOT") or "").strip()
    if configured:
        return str(Path(configured).expanduser())
    data_root = str(os.getenv("PACKETSAFARI_DATA_ROOT") or "").strip()
    if data_root:
        return str(Path(data_root).expanduser())
    home_data_root = Path(DEFAULT_DATA_ROOT).expanduser()
    if home_data_root.exists():
        return str(home_data_root)
    return DEFAULT_RUNTIME_ROOT


def app_repo_root() -> Path | None:
    configured = str(os.getenv("PACKETSAFARI_APP_ROOT") or "").strip()
    if configured:
        path = Path(configured).expanduser()
        if (path / "docker-compose-dev.yml").exists():
            return path
    sibling = bundle_root().parents[1] / "packetsafari"
    if (sibling / "docker-compose-dev.yml").exists():
        return sibling
    cwd = Path.cwd()
    if (cwd / "docker-compose-dev.yml").exists():
        return cwd
    return None


def _script_path(root: Path, relative: str) -> Path:
    return root / "scripts" / relative


def _run_script(root: Path, relative: str, args: list[str]) -> None:
    script = _script_path(root, relative)
    subprocess.run([sys.executable, str(script), *args], check=True)


def _read_json(path: Path, default: dict | list | None = None):
    if not path.exists():
        return {} if default is None else default
    return json.loads(path.read_text(encoding="utf-8"))


# The Go app (uid 4242, gid 4141) rewrites these in place (onboarding draft/finalize); created by root as 0644 they were
# read-only for it ("open .../deployment-state.json: permission denied") and runtime.env was world-readable with the
# database password and signing secrets (baseline drill on gaia, 3 Dec 2026). Owner app user, mode 0640.
APP_UID = 4242
APP_GID = 4141


def grant_app_state_files(layout: "RuntimeLayout") -> None:
    if os.geteuid() != 0:
        return
    state_dir = getattr(layout, "state_dir", None)
    if state_dir is not None and state_dir.is_dir() and not state_dir.is_symlink():
        # Group write for the app's in-place rewrites; others keep read + traverse as before (0755 root), so operator and
        # support scripts read release-line, version floor and licence status without sudo. Files keep their own modes:
        # runtime.env and deployment-state.json 0640 below, secrets stay closed (gaia gate 20261204T204100).
        os.chown(state_dir, APP_UID, APP_GID)
        state_dir.chmod(0o775)
    env_dir = layout.runtime_env_path.parent
    if env_dir.is_dir() and not env_dir.is_symlink():
        os.chown(env_dir, APP_UID, APP_GID)
        env_dir.chmod(0o770)
    for path in (layout.runtime_env_path, layout.deployment_state_path):
        if path.exists() and not path.is_symlink():
            os.chown(path, APP_UID, APP_GID)
            path.chmod(0o640)


def _harden_backup_tree(root: Path) -> None:
    if root.is_symlink() or not root.exists():
        return
    if root.is_dir():
        root.chmod(0o700)
        for dirpath, dirnames, filenames in os.walk(root):
            current = Path(dirpath)
            if not current.is_symlink():
                current.chmod(0o700)
            for name in dirnames:
                child = current / name
                if not child.is_symlink():
                    child.chmod(0o700)
            for name in filenames:
                child = current / name
                if not child.is_symlink():
                    child.chmod(0o600)
    elif root.is_file():
        root.chmod(0o600)


def _open_private_write(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    return os.fdopen(fd, "wb")


def _secret_paths(layout: "RuntimeLayout") -> list[Path]:
    paths = [layout.runtime_env_path, layout.ironproxy_env_path]
    if layout.secrets_dir.is_dir():
        paths += [p for p in layout.secrets_dir.iterdir() if p.is_file() and not p.is_symlink()]
    return [p for p in paths if p.exists() and not p.is_symlink()]


def harden_secret_modes(layout: "RuntimeLayout") -> None:
    """Backups hold a database dump and copies of runtime.env: backup root and snapshot directories 0700. Secret-bearing
    files are never world-readable (gaia drill 3 Dec 2026: dump 0644 in a 0755 directory, runtime.env 0644). Runs on
    every on-prem render, so an update repairs existing hosts."""
    if os.geteuid() != 0:
        return
    if layout.backup_dir.is_dir():
        _harden_backup_tree(layout.backup_dir)
    if layout.secrets_dir.is_dir() and not layout.secrets_dir.is_symlink():
        layout.secrets_dir.chmod(0o700)
    for path in _secret_paths(layout):
        mode = path.stat().st_mode & 0o777
        if mode & 0o007:
            path.chmod(mode & 0o770)


def secret_mode_report(layout: "RuntimeLayout") -> dict:
    problems = []
    for path in _secret_paths(layout):
        if path.stat().st_mode & 0o007:
            problems.append(f"{path} is readable by every local user")
    if layout.backup_dir.is_dir():
        for dirpath, dirnames, filenames in os.walk(layout.backup_dir):
            current = Path(dirpath)
            if not current.is_symlink() and current.stat().st_mode & 0o077:
                problems.append(f"{current} is open to other users (backups hold the database dump)")
            for name in filenames:
                child = current / name
                if not child.is_symlink() and child.stat().st_mode & 0o077:
                    problems.append(f"{child} is open to other users (backups hold sensitive material)")
    return {"ok": not problems, "problems": problems[:10],
            "message": "Secret files and backups are closed to other users." if not problems
            else "Run `sudo packetsafari-ops upgrade` or `chmod -R go-rwx` on the listed paths."}


def published_ports_report() -> dict:
    """D30: only the edge container publishes host ports (packetsafari-frontend: 80/443 with TLS, else the plain-HTTP
    port). Any other PacketSafari container with a published port fails."""
    try:
        out = subprocess.run(["docker", "ps", "--filter", "name=packetsafari-", "--format", "{{.Names}}\t{{.Ports}}"],
                             capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "message": f"docker ps failed: {exc}"}
    offenders, edge = [], ""
    for line in out.stdout.splitlines():
        name, _, ports = line.partition("\t")
        if "->" not in ports:
            continue
        if name == "packetsafari-frontend":
            edge = ports
        else:
            offenders.append(f"{name}: {ports}")
    return {"ok": not offenders, "edgePorts": edge, "offenders": offenders,
            "message": "Only the edge container publishes host ports." if not offenders
            else "Containers other than the edge publish host ports: " + "; ".join(offenders)}


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def ensure_runtime_dirs(layout: RuntimeLayout) -> None:
    for path in (
        layout.runtime_root,
        layout.state_dir,
        layout.compose_dir,
        layout.env_dir,
        layout.secrets_dir,
        layout.backup_dir,
        layout.tmp_dir,
        layout.logging_dir,
        layout.configuration_dir,
        layout.tooling_root,
        layout.bin_dir,
    ):
        path.mkdir(parents=True, exist_ok=True)
    for private_dir in (layout.backup_dir, layout.secrets_dir):
        if private_dir.is_dir() and not private_dir.is_symlink():
            private_dir.chmod(0o700)


def supports_onprem_host_actions(layout: RuntimeLayout) -> bool:
    return layout.kind == "onprem-runtime-root"


def ensure_journald_retention_config() -> dict[str, object]:
    path = JOURNALD_RETENTION_CONFIG_PATH
    current = path.read_text(encoding="utf-8") if path.exists() else ""
    if current == JOURNALD_RETENTION_CONFIG:
        return {"path": str(path), "changed": False, "restarted": False}

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(JOURNALD_RETENTION_CONFIG, encoding="utf-8")
    restarted = False
    if shutil.which("systemctl"):
        subprocess.run(["systemctl", "restart", "systemd-journald"], check=True)
        restarted = True
    return {"path": str(path), "changed": True, "restarted": restarted}


def deployment_profile(args) -> str:
    profile = str(getattr(args, "profile", "onprem") or "onprem").strip().lower()
    if profile not in DEPLOYMENT_PROFILES:
        raise RuntimeError(f"Unsupported deployment profile: {profile}")
    return profile


def validate_manifest_profile(manifest: dict, *, expected_profile: str) -> str:
    if expected_profile not in DEPLOYMENT_PROFILES:
        raise RuntimeError(f"Unsupported deployment profile: {expected_profile}")
    target_profile = str(manifest.get("targetProfile") or "").strip().lower()
    if not target_profile:
        # Compatibility for manifests published before the profile contract.
        # Existing license/operator authorization remains the trust boundary.
        return expected_profile
    if target_profile not in DEPLOYMENT_PROFILES:
        raise RuntimeError(f"Release manifest has unsupported targetProfile: {target_profile}")
    if target_profile != expected_profile:
        raise RuntimeError(
            f"Release manifest targets profile {target_profile!r}, but this operation targets {expected_profile!r}."
        )
    return target_profile


def supports_upgrade_host_actions(layout: RuntimeLayout, *, profile: str) -> bool:
    if profile == "onprem":
        return supports_onprem_host_actions(layout)
    return layout.kind == "onprem-runtime-root"


def resolve_backup_mode(args, *, profile: str) -> str:
    raw = str(getattr(args, "backup_mode", "") or "").strip().lower()
    command = str(getattr(args, "command", "") or "").strip().lower()
    if raw:
        mode = raw
    elif profile == "onprem":
        mode = "inline"
    elif command == "update":
        mode = "skip"
    else:
        mode = "require-recent"
    if mode not in BACKUP_MODES:
        raise RuntimeError(f"Unsupported backup mode: {mode}")
    return mode


def report_backup_storage_preflight(layout: RuntimeLayout, *, backup_mode: str) -> None:
    """Show existing data archives and bounded size estimates before upgrade work."""
    existing_bytes = 0
    incomplete = 0
    for snapshot in layout.backup_dir.iterdir() if layout.backup_dir.exists() else ():
        if snapshot.is_symlink() or not snapshot.is_dir():
            continue
        archives = [snapshot / name for name in ("postgres.dump", "storage.tar")]
        sizes = [path.stat().st_size for path in archives if path.is_file() and not path.is_symlink()]
        existing_bytes += sum(sizes)
        if sizes and not _verified_full_backup(snapshot):
            incomplete += 1
    free_bytes = shutil.disk_usage(layout.runtime_root).free
    gib = 1024 ** 3
    print(
        f"Backup storage: existing data archives {existing_bytes / gib:.2f} GiB; "
        f"{incomplete} incomplete/unverified snapshots; free {free_bytes / gib:.2f} GiB. "
        f"Directory: {layout.backup_dir}",
        file=sys.stderr, flush=True,
    )
    if backup_mode != "inline":
        return
    postgres = _postgres_env(layout)
    try:
        storage = subprocess.run(
            # The Go app image has no du: a one-off container of the shell service that mounts /storage measures it.
            [*_compose_base_command(layout), "run", "--rm", "-T", "--no-deps", "--pull", "never",
             storage_shell_service(layout), "du", "-sb", "--exclude=/storage/onprem", "/storage"],
            check=True, capture_output=True, text=True, timeout=60,
        )
        database = subprocess.run(
            [*_compose_base_command(layout), "exec", "-T", "postgres", "psql",
             "-U", postgres["POSTGRES_USER"], "-d", postgres["POSTGRES_DB"],
             "-Atc", "SELECT pg_database_size(current_database());"],
            check=True, capture_output=True, text=True, timeout=10,
        )
        storage_bytes = int(storage.stdout.split()[0])
        database_bytes = int(database.stdout.strip())
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        print("WARNING: Inline backup selected; size estimate unavailable. PostgreSQL and all capture storage will be copied locally before deployment.", file=sys.stderr, flush=True)
        return
    estimate = storage_bytes + database_bytes
    print(
        f"WARNING: Inline backup will copy /storage ({storage_bytes / gib:.2f} GiB) "
        f"and PostgreSQL (database size {database_bytes / gib:.2f} GiB) before deployment. "
        "Archive size and duration depend on compression and filesystem overhead; "
        "cancelling can leave incomplete backup files.",
        file=sys.stderr, flush=True,
    )
    if estimate >= free_bytes:
        print("WARNING: Estimated source bytes exceed available backup disk space. Review capacity or the selected backup mode before continuing.", file=sys.stderr, flush=True)


def acknowledge_unbacked_upgrade(args, *, backup_mode: str) -> None:
    if backup_mode != "skip":
        return
    if bool(getattr(args, "allow_unbacked_upgrade", False)) or _truthy(
        os.getenv("PACKETSAFARI_ALLOW_UNBACKED_UPGRADE")
    ):
        return
    if not bool(getattr(args, "human_output", False)):
        raise RuntimeError(
            "A non-interactive update without a PacketSafari data backup requires "
            "--allow-unbacked-upgrade or PACKETSAFARI_ALLOW_UNBACKED_UPGRADE=true."
        )
    print(
        "WARNING: No local PostgreSQL or /storage backup will be created.\n"
        "Automatic rollback can restore runtime metadata only. Confirm that a VM/EBS backup exists,\n"
        "or accept that data rollback may require separate recovery.",
        file=sys.stderr,
        flush=True,
    )
    try:
        answer = input("Continue without a local PacketSafari data backup? Type yes: ").strip().lower()
    except EOFError as exc:
        raise RuntimeError("Update cancelled: no backup confirmation was received.") from exc
    if answer != "yes":
        raise RuntimeError("Update cancelled: no local data backup was confirmed.")
    setattr(args, "allow_unbacked_upgrade", True)


def requested_upgrade_simulation_phase(args) -> str:
    phase = str(getattr(args, "simulate_failure_phase", "") or "").strip().lower()
    if not phase:
        return ""
    if phase not in UPGRADE_SIMULATION_PHASES:
        raise RuntimeError(f"Unsupported upgrade simulation failure phase: {phase}")
    if not _truthy(os.getenv("PACKETSAFARI_ENABLE_UPGRADE_SIMULATION")):
        raise RuntimeError("Upgrade failure simulation is disabled. Set PACKETSAFARI_ENABLE_UPGRADE_SIMULATION=true only on disposable test hosts.")
    return phase


def maybe_fail_upgrade_simulation(layout: RuntimeLayout, args, phase: str) -> None:
    requested = requested_upgrade_simulation_phase(args)
    if requested != phase:
        return
    if phase in {"migration", "healthcheck", "promote"}:
        postgres = _postgres_env(layout)
        env = {"PGPASSWORD": postgres["POSTGRES_PASSWORD"]}
        docker_compose_exec(
            layout,
            "postgres",
            [
                "psql",
                "-U",
                postgres["POSTGRES_USER"],
                "-d",
                postgres["POSTGRES_DB"],
                "-c",
                "create table if not exists packetsafari_upgrade_simulated_corruption(id integer primary key, phase text); insert into packetsafari_upgrade_simulated_corruption(id, phase) values (1, 'simulation') on conflict (id) do update set phase = excluded.phase;",
            ],
            env=env,
        )
        docker_compose_run(
            layout,
            storage_shell_service(layout),
            ["sh", "-c", "printf simulation > /storage/upgrade-simulated-corruption.txt"],
        )
    raise RuntimeError(f"Simulated upgrade failure during {phase}.")


def _parse_timestamp(value: str) -> datetime | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def verify_external_backup_proof(layout: RuntimeLayout, args, *, max_age_minutes: int) -> dict[str, object]:
    configured = str(getattr(args, "backup_proof", "") or os.getenv("PACKETSAFARI_BACKUP_PROOF") or "").strip()
    proof_path = Path(configured).expanduser() if configured else layout.state_dir / "latest-backup.json"
    if not proof_path.exists():
        raise RuntimeError(
            f"External backup proof is required before this upgrade. Create {proof_path} after a verified snapshot, "
            "or pass --backup-mode inline to let packetsafari-ops create a local backup."
        )
    if proof_path.stat().st_size <= 0:
        raise RuntimeError(f"External backup proof is empty: {proof_path}")

    try:
        payload = json.loads(proof_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"External backup proof must be a JSON object: {proof_path}") from exc
    if not isinstance(payload, dict):
        raise RuntimeError(f"External backup proof must be a JSON object: {proof_path}")

    status = str(payload.get("status") or "").strip().lower()
    if status and status not in {"ok", "complete", "completed", "available", "success", "succeeded"}:
        raise RuntimeError(f"External backup proof does not show a completed backup: status={status!r}.")
    for key in ("verifiedRestore", "restoreVerified", "restorable"):
        if key in payload and not _truthy(payload.get(key)):
            raise RuntimeError(f"External backup proof marks {key}=false: {proof_path}")

    proof: dict[str, object] = {
        **payload,
        "path": str(proof_path),
        "verifiedAt": "",
        "ageSeconds": None,
        "maxAgeMinutes": max_age_minutes,
    }
    timestamp = None
    for key in ("verifiedAt", "completedAt", "createdAt", "timestamp"):
        timestamp = _parse_timestamp(str(payload.get(key) or ""))
        if timestamp is not None:
            proof["verifiedAt"] = timestamp.isoformat()
            break
    if timestamp is None:
        raise RuntimeError(f"External backup proof must include an ISO timestamp: verifiedAt, completedAt, createdAt, or timestamp.")

    age_seconds = max(0.0, (datetime.now(timezone.utc) - timestamp).total_seconds())
    proof["ageSeconds"] = age_seconds
    if age_seconds > max(1, max_age_minutes) * 60:
        raise RuntimeError(
            f"External backup proof is too old: {proof_path} is {int(age_seconds // 60)} minutes old; "
            f"limit is {max_age_minutes} minutes."
        )
    return proof


def _saas_operator_token_candidates(layout: RuntimeLayout, explicit: str | None = None) -> list[str]:
    candidates: list[str] = []
    if explicit:
        candidates.append(str(explicit).strip())
    env_token = str(os.getenv("PACKETSAFARI_SAAS_OPERATOR_TOKEN") or "").strip()
    if env_token:
        candidates.append(env_token)
    token_path = layout.secrets_dir / "saas-operator-token"
    if token_path.exists():
        candidates.append(token_path.read_text(encoding="utf-8").strip())
    return [candidate for candidate in candidates if candidate]


def _manifest_saas_token_hash(manifest: dict) -> str:
    profiles = manifest.get("deploymentProfiles")
    if isinstance(profiles, dict):
        saas = profiles.get("saas")
        if isinstance(saas, dict):
            value = str(saas.get("operatorTokenSha256") or "").strip().lower()
            if value:
                return value
    return str(os.getenv("PACKETSAFARI_SAAS_OPERATOR_TOKEN_SHA256") or "").strip().lower()


def _local_saas_operator_token_hash(layout: RuntimeLayout) -> str:
    token_path = layout.secrets_dir / "saas-operator-token"
    if not token_path.exists():
        return ""
    token = token_path.read_text(encoding="utf-8").strip()
    if not token:
        return ""
    return hashlib.sha256(token.encode("utf-8")).hexdigest().lower()


def verify_saas_operator_authorization(layout: RuntimeLayout, args, manifest: dict) -> None:
    expected_hash = _manifest_saas_token_hash(manifest) or _local_saas_operator_token_hash(layout)
    if not expected_hash:
        raise RuntimeError(
            "SaaS profile requires an internal operator token hash. Set deploymentProfiles.saas.operatorTokenSha256 "
            "in the manifest, PACKETSAFARI_SAAS_OPERATOR_TOKEN_SHA256 on the host, or install "
            "/opt/packetsafari/secrets/saas-operator-token."
        )
    for token in _saas_operator_token_candidates(layout, getattr(args, "saas_operator_token", None)):
        if hashlib.sha256(token.encode("utf-8")).hexdigest().lower() == expected_hash:
            return
    raise RuntimeError(
        "SaaS profile is not authorized on this host. Install /opt/packetsafari/secrets/saas-operator-token "
        "or set PACKETSAFARI_SAAS_OPERATOR_TOKEN for PacketSafari-operated SaaS hosts."
    )


def _truthy(value: object) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def _profile_config(manifest: dict, profile: str) -> dict:
    profiles = manifest.get("deploymentProfiles")
    if isinstance(profiles, dict):
        config = profiles.get(profile)
        if isinstance(config, dict):
            return config
    return {}


def _profile_uses_static_frontend(manifest: dict, profile: str) -> bool:
    config = _profile_config(manifest, profile)
    return _truthy(config.get("staticFrontend")) or _truthy(config.get("omitFrontendService"))


def _is_url(source: str) -> bool:
    parsed = urllib.parse.urlparse(str(source or ""))
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _is_s3_uri(source: str) -> bool:
    parsed = urllib.parse.urlparse(str(source or ""))
    return parsed.scheme == "s3" and bool(parsed.netloc) and bool(parsed.path.strip("/"))


def _split_env_headers(value: str) -> list[str]:
    headers: list[str] = []
    for raw_line in value.replace(";;", "\n").splitlines():
        header = raw_line.strip()
        if header:
            headers.append(header)
    return headers


def _download_headers(args=None) -> dict[str, str]:
    headers: dict[str, str] = {"User-Agent": f"packetsafari-ops/{version()}"}
    bearer = str(getattr(args, "download_bearer_token", "") or os.getenv("PACKETSAFARI_DOWNLOAD_BEARER_TOKEN") or "").strip()
    basic = str(getattr(args, "download_basic", "") or os.getenv("PACKETSAFARI_DOWNLOAD_BASIC_AUTH") or "").strip()
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    if basic:
        headers["Authorization"] = "Basic " + base64.b64encode(basic.encode("utf-8")).decode("ascii")

    raw_headers: list[str] = []
    raw_headers.extend(getattr(args, "download_header", []) or [])
    raw_headers.extend(_split_env_headers(os.getenv("PACKETSAFARI_DOWNLOAD_HEADER") or ""))
    for raw_header in raw_headers:
        if ":" not in raw_header:
            raise RuntimeError(f"Invalid download header {raw_header!r}; expected 'Name: value'.")
        name, value = raw_header.split(":", 1)
        name = name.strip()
        if not name:
            raise RuntimeError(f"Invalid download header {raw_header!r}; header name is empty.")
        headers[name] = value.strip()
    return headers


def _download_timeout(args=None) -> int:
    raw = getattr(args, "download_timeout", None) or os.getenv("PACKETSAFARI_DOWNLOAD_TIMEOUT") or 300
    return max(1, int(raw))


def _download_context(args=None):
    if _truthy(getattr(args, "allow_insecure_download", False)) or _truthy(os.getenv("PACKETSAFARI_ALLOW_INSECURE_DOWNLOAD")):
        return ssl._create_unverified_context()
    return None


def _safe_download_name(source: str, default_name: str) -> str:
    parsed = urllib.parse.urlparse(source)
    name = Path(parsed.path).name or default_name
    return re.sub(r"[^0-9A-Za-z_.-]+", "-", name)


def _aws_quote(value: str, *, safe: str = "") -> str:
    return urllib.parse.quote(value, safe=safe)


def _http_json(url: str, *, method: str = "GET", headers: dict[str, str] | None = None, timeout: int = 3) -> dict:
    request = urllib.request.Request(url, method=method, headers=headers or {})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _aws_credentials_from_env() -> dict[str, str]:
    access_key = str(os.getenv("AWS_ACCESS_KEY_ID") or "").strip()
    secret_key = str(os.getenv("AWS_SECRET_ACCESS_KEY") or "").strip()
    session_token = str(os.getenv("AWS_SESSION_TOKEN") or "").strip()
    if access_key and secret_key:
        return {
            "AccessKeyId": access_key,
            "SecretAccessKey": secret_key,
            "Token": session_token,
        }
    return {}


def _aws_credentials_from_imds() -> dict[str, str]:
    endpoint = "http://169.254.169.254/latest"
    token = ""
    try:
        request = urllib.request.Request(
            f"{endpoint}/api/token",
            method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"},
        )
        with urllib.request.urlopen(request, timeout=2) as response:
            token = response.read().decode("utf-8")
    except Exception:
        token = ""
    headers = {"X-aws-ec2-metadata-token": token} if token else {}
    try:
        role_request = urllib.request.Request(f"{endpoint}/meta-data/iam/security-credentials/", headers=headers)
        with urllib.request.urlopen(role_request, timeout=2) as response:
            role_name = response.read().decode("utf-8").splitlines()[0].strip()
        if not role_name:
            return {}
        return _http_json(
            f"{endpoint}/meta-data/iam/security-credentials/{_aws_quote(role_name)}",
            headers=headers,
            timeout=2,
        )
    except Exception:
        return {}


def _aws_credentials() -> dict[str, str]:
    credentials = _aws_credentials_from_env() or _aws_credentials_from_imds()
    if not credentials.get("AccessKeyId") or not credentials.get("SecretAccessKey"):
        raise RuntimeError("No AWS credentials available from env or EC2 instance metadata.")
    return credentials


def _aws_signing_key(secret_key: str, datestamp: str, region: str, service: str) -> bytes:
    def sign(key: bytes, message: str) -> bytes:
        return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()

    k_date = sign(("AWS4" + secret_key).encode("utf-8"), datestamp)
    k_region = sign(k_date, region)
    k_service = sign(k_region, service)
    return sign(k_service, "aws4_request")


def _copy_s3_source_sigv4(source: str, destination: Path, partial: Path) -> None:
    parsed = urllib.parse.urlparse(source)
    bucket = parsed.netloc
    key = parsed.path.lstrip("/")
    region = str(os.getenv("PACKETSAFARI_UPDATE_S3_REGION") or DEFAULT_SAAS_UPDATE_REGION).strip()
    credentials = _aws_credentials()
    now = datetime.now(timezone.utc)
    amzdate = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    host = f"{bucket}.s3.{region}.amazonaws.com"
    canonical_uri = "/" + _aws_quote(key, safe="/")
    canonical_querystring = ""
    headers = {
        "host": host,
        "x-amz-content-sha256": "UNSIGNED-PAYLOAD",
        "x-amz-date": amzdate,
    }
    token = str(credentials.get("Token") or "").strip()
    if token:
        headers["x-amz-security-token"] = token
    signed_headers = ";".join(sorted(headers))
    canonical_headers = "".join(f"{name}:{headers[name]}\n" for name in sorted(headers))
    canonical_request = "\n".join([
        "GET",
        canonical_uri,
        canonical_querystring,
        canonical_headers,
        signed_headers,
        "UNSIGNED-PAYLOAD",
    ])
    credential_scope = f"{datestamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amzdate,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])
    signing_key = _aws_signing_key(str(credentials["SecretAccessKey"]), datestamp, region, "s3")
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    headers["authorization"] = (
        "AWS4-HMAC-SHA256 "
        f"Credential={credentials['AccessKeyId']}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, "
        f"Signature={signature}"
    )
    request = urllib.request.Request(f"https://{host}{canonical_uri}", headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response, partial.open("wb") as output:
        shutil.copyfileobj(response, output, length=1024 * 1024)
    partial.replace(destination)


def _copy_s3_source(source: str, destination: Path, partial: Path, label: str) -> None:
    aws_bin = shutil.which("aws")
    if aws_bin:
        region = str(os.getenv("PACKETSAFARI_UPDATE_S3_REGION") or DEFAULT_SAAS_UPDATE_REGION).strip()
        cmd = [aws_bin, "s3", "cp", source, str(partial), "--only-show-errors"]
        if region:
            cmd.extend(["--region", region])
        subprocess.run(cmd, check=True)
        partial.replace(destination)
        return
    try:
        _copy_s3_source_sigv4(source, destination, partial)
    except Exception as exc:
        raise RuntimeError(
            f"Cannot fetch {label} from {source} with AWS CLI or instance-role SigV4: {exc}"
        ) from exc


def materialize_source(
    source: str | os.PathLike[str],
    destination_dir: Path,
    label: str,
    args=None,
    *,
    default_name: str,
    max_bytes: int | None = None,
) -> Path:
    raw = str(source or "").strip()
    if not raw:
        raise RuntimeError(f"Missing {label} source.")
    if _is_s3_uri(raw):
        destination_dir.mkdir(parents=True, exist_ok=True)
        destination = destination_dir / _safe_download_name(raw, default_name)
        partial = destination.with_name(f"{destination.name}.download")
        try:
            _copy_s3_source(raw, destination, partial, label)
        finally:
            partial.unlink(missing_ok=True)
        if max_bytes is not None and destination.stat().st_size > max_bytes:
            destination.unlink(missing_ok=True)
            raise RuntimeError(f"Downloaded {label} exceeds the {max_bytes}-byte limit.")
        return destination
    if not _is_url(raw):
        path = Path(raw).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"{label.capitalize()} not found: {path}")
        if max_bytes is not None and path.stat().st_size > max_bytes:
            raise RuntimeError(f"{label.capitalize()} exceeds the {max_bytes}-byte limit.")
        return path

    destination_dir.mkdir(parents=True, exist_ok=True)
    destination = destination_dir / _safe_download_name(raw, default_name)
    partial = destination.with_name(f"{destination.name}.download")
    request = urllib.request.Request(raw, headers=_download_headers(args))
    context = _download_context(args)
    try:
        if context is not None and urllib.parse.urlparse(raw).scheme == "https":
            response = urllib.request.urlopen(request, timeout=_download_timeout(args), context=context)
        else:
            response = urllib.request.urlopen(request, timeout=_download_timeout(args))
        with response, partial.open("wb") as output:
            copied = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                copied += len(chunk)
                if max_bytes is not None and copied > max_bytes:
                    raise RuntimeError(f"Downloaded {label} exceeds the {max_bytes}-byte limit.")
                output.write(chunk)
        partial.replace(destination)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Failed to download {label} from {raw}: HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Failed to download {label} from {raw}: {exc.reason}") from exc
    finally:
        partial.unlink(missing_ok=True)
    return destination


def _materialize_license_public_key(layout: RuntimeLayout, args, work_dir: Path, *, bundle_dir: Path | None = None) -> Path:
    explicit = str(getattr(args, "license_public_key", "") or "").strip()
    if explicit:
        return materialize_source(explicit, work_dir, "license public key", args, default_name="license-public.pem")
    bundled = bundle_dir / "license-public.pem" if bundle_dir is not None else None
    if bundled is not None and bundled.exists() and bool(getattr(args, "allow_bundled_license_public_key", False)):
        return bundled
    default = bundle_root() / "keys" / "license-public.pem"
    if default.exists():
        return default
    raise RuntimeError("No PacketSafari license public key found. Pass --license-public-key.")


def _materialize_license_slhdsa_public_key(
    layout: RuntimeLayout,
    args,
    work_dir: Path,
    *,
    bundle_dir: Path | None = None,
    classical_public_key: Path | None = None,
) -> Path | None:
    explicit = str(getattr(args, "license_slhdsa_public_key", "") or "").strip()
    if explicit:
        return materialize_source(explicit, work_dir, "license SLH-DSA public key", args, default_name="license-slhdsa-public.pem")
    configured = str(os.getenv("PACKETSAFARI_LICENSE_SLHDSA_PUBLIC_KEY") or "").strip()
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file():
            return candidate
    bundled = bundle_dir / "license-slhdsa-public.pem" if bundle_dir is not None else None
    if bundled is not None and bundled.exists() and bool(getattr(args, "allow_bundled_license_public_key", False)):
        return bundled
    if layout.license_slhdsa_public_key_path.is_file():
        return layout.license_slhdsa_public_key_path
    bundled_default = bundle_root() / "keys" / "license-slhdsa-public.pem"
    if bundled_default.is_file():
        return bundled_default
    if classical_public_key is not None and classical_public_key.is_file():
        try:
            if pqsig.detect_public_key_algorithm(classical_public_key) == pqsig.ALG_ED25519:
                ng_default = bundle_root() / "keys" / "ng-license-slhdsa-public.pem"
                if ng_default.is_file():
                    return ng_default
        except ValueError:
            pass
    return None


def _read_host_memory_bytes() -> int:
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for raw_line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if not raw_line.startswith("MemTotal:"):
                continue
            parts = raw_line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1]) * 1024
                except Exception:
                    break
    try:
        return int(os.sysconf("SC_PAGE_SIZE")) * int(os.sysconf("SC_PHYS_PAGES"))
    except Exception:
        return 16 * GIB


def _runtime_disk_usage(layout: RuntimeLayout) -> dict[str, int | str]:
    path = layout.runtime_root if layout.runtime_root.exists() else layout.runtime_root.parent
    if not path.exists():
        path = Path("/")
    usage = shutil.disk_usage(path)
    return {
        "path": str(path),
        "totalBytes": int(usage.total),
        "usedBytes": int(usage.used),
        "freeBytes": int(usage.free),
    }


def _host_resource_snapshot(layout: RuntimeLayout) -> dict[str, object]:
    return {
        "vcpus": max(1, int(os.cpu_count() or 1)),
        "memoryBytes": int(_read_host_memory_bytes()),
        "disk": _runtime_disk_usage(layout),
    }


def _gib_label(value: int) -> str:
    return f"{float(value) / float(GIB):.1f} GiB"


def _host_memory_meets_requirement(memory_bytes: int, required_bytes: int) -> bool:
    """Allow for memory reserved by the host before Linux reports MemTotal."""
    tolerance_bytes = int(required_bytes * HOST_MEMORY_VISIBILITY_TOLERANCE_RATIO)
    return memory_bytes >= required_bytes - tolerance_bytes


def host_requirements_report(layout: RuntimeLayout) -> dict[str, object]:
    host = _host_resource_snapshot(layout)
    vcpus = int(host.get("vcpus") or 0)
    memory_bytes = int(host.get("memoryBytes") or 0)
    warnings: list[str] = []
    if vcpus < MIN_HOST_VCPUS:
        warnings.append(f"host has {vcpus} vCPU; PacketSafari requires at least {MIN_HOST_VCPUS} vCPU")
    memory_meets_minimum = _host_memory_meets_requirement(memory_bytes, MIN_HOST_MEMORY_BYTES)
    if not memory_meets_minimum:
        warnings.append(
            f"host has {_gib_label(memory_bytes)} RAM; PacketSafari requires at least {_gib_label(MIN_HOST_MEMORY_BYTES)} RAM"
        )
    memory_meets_recommended = _host_memory_meets_requirement(memory_bytes, RECOMMENDED_SMALL_HOST_MEMORY_BYTES)
    if not warnings and (vcpus < RECOMMENDED_SMALL_HOST_VCPUS or not memory_meets_recommended):
        warnings.append(
            "host meets the supported floor but is below the recommended small-production baseline "
            f"of {RECOMMENDED_SMALL_HOST_VCPUS} vCPU and {_gib_label(RECOMMENDED_SMALL_HOST_MEMORY_BYTES)} RAM"
        )
    message = "; ".join(warnings) if warnings else "host satisfies PacketSafari on-prem CPU and RAM requirements"
    return {
        "ok": not (vcpus < MIN_HOST_VCPUS or not memory_meets_minimum),
        "message": message,
        "host": host,
        "minimum": {
            "vcpus": MIN_HOST_VCPUS,
            "memoryBytes": MIN_HOST_MEMORY_BYTES,
            "memory": _gib_label(MIN_HOST_MEMORY_BYTES),
        },
        "recommendedSmall": {
            "vcpus": RECOMMENDED_SMALL_HOST_VCPUS,
            "memoryBytes": RECOMMENDED_SMALL_HOST_MEMORY_BYTES,
            "memory": _gib_label(RECOMMENDED_SMALL_HOST_MEMORY_BYTES),
        },
        "warnings": warnings,
    }


def sizing_state_status(layout: RuntimeLayout) -> dict[str, object]:
    host = _host_resource_snapshot(layout)
    sizing = _read_json(layout.sizing_state_path, {})
    saved_host = sizing.get("host") if isinstance(sizing.get("host"), dict) else {}
    if not saved_host:
        return {
            "ok": True,
            "stale": False,
            "message": "no generated sizing state found",
            "currentHost": host,
            "sizedHost": {},
            "warnings": [],
        }

    current_vcpus = int(host.get("vcpus") or 0)
    current_memory = int(host.get("memoryBytes") or 0)
    sized_vcpus = int(saved_host.get("vcpus") or 0)
    sized_memory = int(saved_host.get("memoryBytes") or 0)
    memory_delta = abs(current_memory - sized_memory)
    memory_threshold = max(512 * MIB, int(max(current_memory, sized_memory) * 0.05))
    warnings: list[str] = []
    if sized_vcpus and current_vcpus != sized_vcpus:
        warnings.append(f"host vCPU count changed from {sized_vcpus} to {current_vcpus}")
    if sized_memory and memory_delta >= memory_threshold:
        warnings.append(f"host RAM changed from {_gib_label(sized_memory)} to {_gib_label(current_memory)}")

    stale = bool(warnings)
    message = (
        "host sizing state is stale; run `packetsafari-ops tune --apply` to regenerate runtime sizing"
        if stale
        else "host sizing state matches current CPU and RAM"
    )
    return {
        "ok": not stale,
        "stale": stale,
        "message": message,
        "currentHost": host,
        "sizedHost": saved_host,
        "warnings": warnings,
        "state": str(layout.sizing_state_path),
        "env": str(layout.runtime_sizing_env_path),
        "compose": str(layout.compose_sizing_file),
    }


def warn_if_sizing_state_stale(layout: RuntimeLayout) -> dict[str, object]:
    report = sizing_state_status(layout)
    if report.get("stale"):
        print(f"WARNING: {report['message']}.", file=sys.stderr)
        for warning in report.get("warnings") or []:
            print(f"WARNING: {warning}.", file=sys.stderr)
    return report


def warn_if_host_below_requirements(layout: RuntimeLayout) -> dict[str, object]:
    report = host_requirements_report(layout)
    for warning in report.get("warnings") or []:
        print(f"WARNING: {warning}.", file=sys.stderr)
    return report


def _auto_sizing_profile(host: dict[str, object]) -> str:
    vcpus = int(host.get("vcpus") or 1)
    memory_gib = float(int(host.get("memoryBytes") or 0)) / float(GIB)
    if vcpus >= 16 and memory_gib >= 64:
        return "large"
    if vcpus >= 8 and memory_gib >= 32:
        return "medium"
    return "small"


def _round_cpu(value: float) -> float:
    return round(max(0.25, float(value)) * 4.0) / 4.0


def _compose_memory(value: int) -> str:
    mib = max(128, int(round(float(value) / float(MIB))))
    if mib >= 1024 and mib % 1024 == 0:
        return f"{mib // 1024}g"
    return f"{mib}m"


def _postgres_memory(value: int) -> str:
    mib = max(1, int(round(float(value) / float(MIB))))
    if mib >= 1024 and mib % 1024 == 0:
        return f"{mib // 1024}GB"
    return f"{mib}MB"


def _service_cpu_plan(vcpus: int, profile: str) -> dict[str, float]:
    if profile == "large":
        frontend = 0.75
        redis = 1.0
        postgres = min(4.0, max(2.0, vcpus * 0.10))
        backend = min(6.0, max(1.5, vcpus * 0.15))
        # The engine service runs every engine (indexing, IDS, Agent and browser requests); the
        # worker is Python and I/O only: the two formulas are swapped since the engine moved.
        packet_engine = min(24.0, max(4.0, vcpus * 0.75))
        worker = min(24.0, max(4.0, vcpus * 0.55))
    elif profile == "medium":
        frontend = 0.5
        redis = 0.75
        postgres = 1.5
        backend = min(2.0, max(1.0, vcpus * 0.15))
        packet_engine = min(10.0, max(1.5, vcpus * 0.55))
        worker = min(6.0, max(1.25, vcpus * 0.35))
    else:
        frontend = 0.5
        redis = 0.5
        postgres = 1.0
        backend = min(1.25, max(0.75, vcpus * 0.18))
        packet_engine = min(2.0, max(1.0, vcpus * 0.25))
        worker = min(1.5, max(1.0, vcpus * 0.20))

    return {
        "frontend": _round_cpu(frontend),
        "backend": _round_cpu(backend),
        "worker": _round_cpu(worker),
        "redis": _round_cpu(redis),
        "postgres": _round_cpu(postgres),
        "packet-engine": _round_cpu(packet_engine),
        "audit-forwarder": 0.25,
    }


def _scale_memory_plan(memory_bytes: int, raw: dict[str, int]) -> dict[str, int]:
    reserve = min(max(1 * GIB, int(memory_bytes * 0.12)), 4 * GIB)
    target = max(2 * GIB, memory_bytes - reserve)
    total = sum(raw.values())
    if total <= target:
        return raw
    scale = float(target) / float(total)
    floors = {
        "frontend": 256 * MIB,
        "backend": 768 * MIB,
        "worker": 1536 * MIB,
        "redis": 256 * MIB,
        "postgres": 1024 * MIB,
        "packet-engine": 2048 * MIB,
        "audit-forwarder": 128 * MIB,
    }
    return {
        service: max(int(floors.get(service, 256 * MIB)), int(value * scale))
        for service, value in raw.items()
    }


def _service_memory_plan(memory_bytes: int, profile: str) -> dict[str, int]:
    # The engine share moved from the worker to the engine service (owner, 30 Nov 2026): the
    # worker no longer runs engines. Index concurrency is derived from the engine service's share.
    memory_bytes = max(4 * GIB, int(memory_bytes or 16 * GIB))
    max_by_profile = {
        "small": {
            "frontend": 1 * GIB,
            "backend": 3 * GIB,
            "worker": 4 * GIB,
            "redis": 1536 * MIB,
            "postgres": 3 * GIB,
            "packet-engine": 6 * GIB,
            "audit-forwarder": 512 * MIB,
        },
        "medium": {
            "frontend": 1536 * MIB,
            "backend": 6 * GIB,
            "worker": 8 * GIB,
            "redis": 3 * GIB,
            "postgres": 6 * GIB,
            "packet-engine": 18 * GIB,
            "audit-forwarder": 768 * MIB,
        },
        "large": {
            "frontend": 2 * GIB,
            "backend": 8 * GIB,
            "worker": 24 * GIB,
            "redis": 6 * GIB,
            "postgres": 10 * GIB,
            "packet-engine": 48 * GIB,
            "audit-forwarder": 1 * GIB,
        },
    }[profile]
    if profile == "large":
        weights = {
            "frontend": 0.03,
            "backend": 0.08,
            "worker": 0.30,
            "redis": 0.04,
            "postgres": 0.08,
            "packet-engine": 0.48,
            "audit-forwarder": 0.02,
        }
    elif profile == "medium":
        weights = {
            "frontend": 0.03,
            "backend": 0.10,
            "worker": 0.22,
            "redis": 0.05,
            "postgres": 0.10,
            "packet-engine": 0.38,
            "audit-forwarder": 0.02,
        }
    else:
        weights = {
            "frontend": 0.03,
            "backend": 0.12,
            "worker": 0.18,
            "redis": 0.06,
            "postgres": 0.12,
            "packet-engine": 0.32,
            "audit-forwarder": 0.02,
        }
    raw = {
        "frontend": min(max_by_profile["frontend"], max(512 * MIB, int(memory_bytes * weights["frontend"]))),
        "backend": min(max_by_profile["backend"], max(1 * GIB, int(memory_bytes * weights["backend"]))),
        "worker": min(max_by_profile["worker"], max(3 * GIB, int(memory_bytes * weights["worker"]))),
        "redis": min(max_by_profile["redis"], max(512 * MIB, int(memory_bytes * weights["redis"]))),
        "postgres": min(max_by_profile["postgres"], max(2 * GIB, int(memory_bytes * weights["postgres"]))),
        "packet-engine": min(max_by_profile["packet-engine"], max(2 * GIB, int(memory_bytes * weights["packet-engine"]))),
        "audit-forwarder": min(
            max_by_profile["audit-forwarder"],
            max(256 * MIB, int(memory_bytes * weights["audit-forwarder"])),
        ),
    }
    return _scale_memory_plan(memory_bytes, raw)


def _index_memory_reserve_mib(engine_memory_mib: int) -> int:
    # Index work runs on the engine service's engines: reserve and per-task memory come from its share.
    if engine_memory_mib <= 4096:
        return 1024
    if engine_memory_mib <= 12288:
        return 2048
    return 4096


def _index_memory_per_task_mib(*, engine_memory_bytes: int, profile: str) -> int:
    profile_default = {"small": 3072, "medium": 2048, "large": 1536}[profile]
    engine_memory_mib = max(1, int(int(engine_memory_bytes) / MIB))
    reserve_mib = _index_memory_reserve_mib(engine_memory_mib)
    usable_mib = max(512, engine_memory_mib - reserve_mib)
    return max(512, min(int(profile_default), int(usable_mib)))


def _build_sizing_plan(layout: RuntimeLayout, requested_profile: str) -> dict[str, object]:
    host = _host_resource_snapshot(layout)
    effective_profile = _auto_sizing_profile(host) if requested_profile == "auto" else requested_profile
    vcpus = int(host.get("vcpus") or 1)
    memory_bytes = int(host.get("memoryBytes") or 16 * GIB)
    cpu_plan = _service_cpu_plan(vcpus, effective_profile)
    memory_plan = _service_memory_plan(memory_bytes, effective_profile)
    services = {
        service: {
            "cpus": _round_cpu(cpu_plan[service]),
            "memoryBytes": int(memory_plan[service]),
            "memoryLimited": False,
        }
        for service in ("frontend", "backend", "worker", "postgres", "redis", "packet-engine", "audit-forwarder")
    }

    aichat_concurrency = {"small": 2, "medium": 2, "large": 3}[effective_profile]
    uwsgi_processes = {
        "small": max(4, min(6, vcpus * 2 or 4)),
        "medium": max(4, min(8, vcpus // 2)),
        "large": max(6, min(12, vcpus // 2)),
    }[effective_profile]
    engine_session_lru_size = {"small": 4, "medium": 10, "large": 16}[effective_profile]
    # Engine processes of the engine service: index tasks (up to PACKETSAFARI_CELERY_INDEX_CONCURRENCY_MAX)
    # all queue on its pool, plus browser sessions.
    gateway_engine_processes = {"small": 4, "medium": 12, "large": 24}[effective_profile]
    rule_shard_workers = {"small": 1, "medium": 2, "large": 4}[effective_profile]
    index_cpu_fraction = {"small": "0.60", "medium": "0.70", "large": "0.85"}[effective_profile]
    engine_memory_mib = max(1, int(int(services["packet-engine"]["memoryBytes"]) / MIB))
    index_memory_reserve_mib = _index_memory_reserve_mib(engine_memory_mib)
    index_memory_per_task_mib = _index_memory_per_task_mib(
        engine_memory_bytes=int(services["packet-engine"]["memoryBytes"]),
        profile=effective_profile,
    )
    backend_mem_mib = max(768, int(int(services["backend"]["memoryBytes"]) / MIB))
    reload_on_rss = max(512, min(2048, int((backend_mem_mib * 0.70) / max(1, uwsgi_processes))))
    redis_max_bytes = max(128 * MIB, int(int(services["redis"]["memoryBytes"]) * 0.75))
    postgres_mem_bytes = int(services["postgres"]["memoryBytes"])
    postgres_shared_buffers = max(256 * MIB, min(8 * GIB, int(postgres_mem_bytes * 0.25)))
    postgres_effective_cache_size = max(512 * MIB, int(postgres_mem_bytes * 0.65))
    postgres_work_mem = max(4 * MIB, min(64 * MIB, int(postgres_mem_bytes * 0.01)))
    postgres_maintenance_work_mem = max(64 * MIB, min(1 * GIB, int(postgres_mem_bytes * 0.08)))

    env = {
        "PACKETSAFARI_SIZING_PROFILE": effective_profile,
        "PACKETSAFARI_SIZING_REQUESTED_PROFILE": requested_profile,
        "PACKETSAFARI_SIZING_HOST_VCPUS": str(vcpus),
        "PACKETSAFARI_SIZING_HOST_MEMORY_BYTES": str(memory_bytes),
        "CELERY_AICHAT_CONCURRENCY": str(aichat_concurrency),
        "CELERY_INDEX_CONCURRENCY": "auto",
        "PACKETSAFARI_CELERY_INDEX_CONCURRENCY_MAX": str({"small": 4, "medium": 12, "large": 24}[effective_profile]),
        "PACKETSAFARI_CELERY_INDEX_CPU_FRACTION": index_cpu_fraction,
        "PACKETSAFARI_CELERY_INDEX_MEMORY_PER_TASK_MIB": str(index_memory_per_task_mib),
        "PACKETSAFARI_CELERY_INDEX_MEMORY_RESERVE_MIB": str(index_memory_reserve_mib),
        "CELERY_AICHAT_LOGLEVEL": "info",
        "CELERY_INDEX_LOGLEVEL": "info",
        "PACKETSAFARI_UWSGI_PROCESSES": str(uwsgi_processes),
        "PACKETSAFARI_UWSGI_THREADS": "2",
        "PACKETSAFARI_UWSGI_RELOAD_ON_RSS_MB": str(reload_on_rss),
        "PACKETSAFARI_BACKEND_LIVENESS_TIMEOUT_SECONDS": "10",
        "PACKETSAFARI_BACKEND_LIVENESS_FAILURE_THRESHOLD": "6",
        "PACKETSAFARI_BACKEND_LIVENESS_RESTART_COOLDOWN_SECONDS": "60",
        "PACKETSAFARI_ROW_WINDOW_MAX_LIMIT_ROWS": "512",
        "PACKETSAFARI_ROW_WINDOW_INFLIGHT_WAIT_SECONDS": "12",
        "PACKETSAFARI_ROW_WINDOW_LOCK_TTL_SECONDS": "30",
        "PACKETSAFARI_MAINTENANCE_STORAGE_CLEANUP_RESCHEDULE_ENABLED": "true",
        # Go set name; the old name stays for the Python set of older releases.
        "PACKETSAFARI_CAPTURE_ENGINE_LRU_SIZE": str(engine_session_lru_size),
        "PACKETSAFARI_CAPTURE_SHARKD_LRU_SIZE": str(engine_session_lru_size),
        "PACKETSAFARI_GATEWAY_ENGINE_MAX_PROCESSES": str(gateway_engine_processes),
        "PACKETSAFARI_SHARKD_PACKETSTATS_RULE_SHARD_WORKERS": str(rule_shard_workers),
        "HEAVY_STAGE_MIN_AVAILABLE_MIB": str({"small": 768, "medium": 1024, "large": 1536}[effective_profile]),
        "HEAVY_STAGE_MEMORY_SOFT_LIMIT_PERCENT": str({"small": 78, "medium": 82, "large": 84}[effective_profile]),
        "HEAVY_STAGE_MEMORY_HARD_LIMIT_PERCENT": "90",
        "PACKETSAFARI_REDIS_MAXMEMORY": _compose_memory(redis_max_bytes),
        "POSTGRES_SHARED_BUFFERS": _postgres_memory(postgres_shared_buffers),
        "POSTGRES_EFFECTIVE_CACHE_SIZE": _postgres_memory(postgres_effective_cache_size),
        "POSTGRES_WORK_MEM": _postgres_memory(postgres_work_mem),
        "POSTGRES_MAINTENANCE_WORK_MEM": _postgres_memory(postgres_maintenance_work_mem),
    }

    return {
        "schemaVersion": 1,
        "requestedProfile": requested_profile,
        "effectiveProfile": effective_profile,
        "host": host,
        "hostRequirements": host_requirements_report(layout),
        "services": services,
        "env": env,
        "generatedAt": utc_now(),
        "files": {
            "state": str(layout.sizing_state_path),
            "env": str(layout.runtime_sizing_env_path),
            "compose": str(layout.compose_sizing_file),
        },
    }


def _sizing_redis_command(layout: RuntimeLayout) -> str:
    from .compose_defaults import redis_command  # same rule as the base compose render

    return redis_command(_active_deployment_profile(layout), maxmemory_env="PACKETSAFARI_REDIS_MAXMEMORY")


def _render_sizing_compose(layout: RuntimeLayout, plan: dict[str, object]) -> str:
    from .compose_defaults import ENGINE_SERVICE, LEGACY_ENGINE_SERVICE, engine_service_in

    services = plan.get("services") if isinstance(plan.get("services"), dict) else {}
    env = plan.get("env") if isinstance(plan.get("env"), dict) else {}
    rendered_services = _rendered_compose_services(layout)
    if not rendered_services and layout.compose_file.exists():
        # A host with generation updates serves a JSON Compose file (rolling_update.Runtime.render).
        try:
            rendered = json.loads(layout.compose_file.read_text(encoding="utf-8"))
            rendered_services = set(rendered.get("services") or {}) if isinstance(rendered, dict) else set()
        except (OSError, ValueError):
            rendered_services = set()
    include_frontend = "frontend" in rendered_services
    # The overlay must name the engine service as the base Compose file does (packet-gateway
    # before the rename): a block for a service the base lacks is an incomplete service.
    # render_compose() rewrites this overlay after each base render.
    engine_service = engine_service_in(rendered_services)
    # The Go set (app, worker; no Redis) takes the backend and worker shares of the plan.
    go = "app" in rendered_services and "backend" not in rendered_services
    plan_share = {"app": "backend"}

    def service_value(name: str, key: str) -> str:
        name = plan_share.get(name, name)
        if name in (ENGINE_SERVICE, LEGACY_ENGINE_SERVICE):
            # Plans written before the rename keep the engine share under its old name.
            name = next((item for item in (ENGINE_SERVICE, LEGACY_ENGINE_SERVICE) if isinstance(services.get(item), dict)), name)
        service = services.get(name) if isinstance(services.get(name), dict) else {}
        return str(service.get(key) or "")

    def service_block(
        name: str,
        *,
        env_file: bool = False,
        extra: list[str] | None = None,
    ) -> list[str]:
        lines = [
            f"  {name}:",
            f"    cpus: {service_value(name, 'cpus')}",
        ]
        if env_file:
            lines.extend(
                [
                    "    env_file:",
                    f"      - {json.dumps(str(layout.runtime_env_path))}",
                    f"      - {json.dumps(str(layout.runtime_sizing_env_path))}",
                ]
            )
        lines.extend(extra or [])
        return lines

    worker_command = [
        "    environment:",
        "      - PYTHONPATH=/app",
        "    command:",
        "      - /bin/bash",
        "      - -c",
        "      - |",
        "        set -euo pipefail",
        "        PIDS=()",
        "        shutdown() { kill -TERM \"$${PIDS[@]}\" 2>/dev/null || true; }",
        "        if [[ -f /app/scripts/worker_supervisor.sh ]]; then source /app/scripts/worker_supervisor.sh; else trap shutdown TERM INT; fi",
        "        python3 /app/scripts/wait_for_backend_startup.py \\",
        "          --timeout-seconds \"$${PACKETSAFARI_WORKER_BACKEND_STARTUP_WAIT_SECONDS:-45}\"",
        "",
        "        CELERY_AICHAT_CONCURRENCY=\"$$(python3 /app/scripts/resolve_worker_concurrency.py aichat)\"",
        "        CELERY_INDEX_CONCURRENCY=\"$$(python3 /app/scripts/resolve_worker_concurrency.py index)\"",
        "        export CELERY_AICHAT_CONCURRENCY CELERY_INDEX_CONCURRENCY",
        "        echo \"Resolved Celery worker concurrency: aichat=$$CELERY_AICHAT_CONCURRENCY index=$$CELERY_INDEX_CONCURRENCY\"",
        "",
        "        PACKETSAFARI_CELERY_TASK_PROFILE=aichat celery -A packetsafari.celery_app worker \\",
        "          --loglevel=\"$${CELERY_AICHAT_LOGLEVEL:-info}\" \\",
        "          --without-gossip --without-mingle \\",
        "          --concurrency=\"$${CELERY_AICHAT_CONCURRENCY:-2}\" \\",
        "          --queues=aichat,aichat_priority \\",
        "          --hostname=aichat@%h &",
        "        AICHAT_PID=$$!",
        "        PIDS+=(\"$$AICHAT_PID\")",
        "",
        "        CELERY_PRIORITY_AGENT_CONCURRENCY=\"$${PACKETSAFARI_CELERY_PRIORITY_AGENT_CONCURRENCY:-1}\"",
        "        PACKETSAFARI_CELERY_TASK_PROFILE=aichat celery -A packetsafari.celery_app worker \\",
        "          --loglevel=\"$${CELERY_AICHAT_LOGLEVEL:-info}\" \\",
        "          --without-gossip --without-mingle --prefetch-multiplier=1 \\",
        "          --concurrency=\"$$CELERY_PRIORITY_AGENT_CONCURRENCY\" \\",
        "          --queues=aichat_priority --hostname=aichat-priority@%h &",
        "        PIDS+=(\"$$!\")",
        "",
        "        PACKETSAFARI_CELERY_TASK_PROFILE=index PACKETSAFARI_CELERY_RUN_STARTUP_MAINTENANCE=1 celery -A packetsafari.celery_app worker \\",
        "          --loglevel=\"$${CELERY_INDEX_LOGLEVEL:-info}\" \\",
        "          --pool=threads \\",
        "          --without-gossip --without-mingle \\",
        "          --concurrency=\"$${CELERY_INDEX_CONCURRENCY:-auto}\" \\",
        "          --queues=index,index_priority \\",
        "          --hostname=index@%h &",
        "        INDEX_PID=$$!",
        "        PIDS+=(\"$$INDEX_PID\")",
        "",
        "        CELERY_PRIORITY_ANALYSIS_CONCURRENCY=\"$${PACKETSAFARI_CELERY_PRIORITY_ANALYSIS_CONCURRENCY:-1}\"",
        "        PACKETSAFARI_CELERY_TASK_PROFILE=index_priority celery -A packetsafari.celery_app worker \\",
        "          --loglevel=\"$${CELERY_INDEX_LOGLEVEL:-info}\" --pool=threads \\",
        "          --without-gossip --without-mingle --prefetch-multiplier=1 \\",
        "          --concurrency=\"$$CELERY_PRIORITY_ANALYSIS_CONCURRENCY\" \\",
        "          --queues=index_priority --hostname=index-priority@%h &",
        "        PIDS+=(\"$$!\")",
        "",
        "        # Keep the managed sizing overlay aligned with the base worker command:",
        "        # intelligence refreshes require a dedicated security queue consumer.",
        "        PACKETSAFARI_CELERY_TASK_PROFILE=security celery -A packetsafari.celery_app worker \\",
        "          --loglevel=\"$${CELERY_INDEX_LOGLEVEL:-info}\" --pool=solo \\",
        "          --without-gossip --without-mingle --prefetch-multiplier=1 \\",
        "          --concurrency=1 --queues=security --hostname=security@%h &",
        "        PIDS+=(\"$$!\")",
        "",
        "        CELERY_RESERVED_ANALYSIS_CONCURRENCY=\"$${PACKETSAFARI_RESERVED_ANALYSIS_SLOTS:-0}\"",
        "        if [ \"$$CELERY_RESERVED_ANALYSIS_CONCURRENCY\" -gt 0 ]; then",
        "          PACKETSAFARI_CELERY_TASK_PROFILE=aichat celery -A packetsafari.celery_app worker \\",
        "            --loglevel=\"$${CELERY_AICHAT_LOGLEVEL:-info}\" \\",
        "            --without-gossip --without-mingle --prefetch-multiplier=1 \\",
        "            --concurrency=\"$$CELERY_RESERVED_ANALYSIS_CONCURRENCY\" \\",
        "            --queues=aichat_reserved --hostname=aichat-reserved@%h &",
        "          PIDS+=(\"$$!\")",
        "",
        "          PACKETSAFARI_CELERY_TASK_PROFILE=index_priority celery -A packetsafari.celery_app worker \\",
        "            --loglevel=\"$${CELERY_INDEX_LOGLEVEL:-info}\" --pool=threads \\",
        "            --without-gossip --without-mingle --prefetch-multiplier=1 \\",
        "            --concurrency=\"$$CELERY_RESERVED_ANALYSIS_CONCURRENCY\" \\",
        "            --queues=index_reserved --hostname=index-reserved@%h &",
        "          PIDS+=(\"$$!\")",
        "        fi",
        "",
        "        if declare -F worker_wait >/dev/null; then worker_wait; exit $$?; fi",
        "        wait -n \"$${PIDS[@]}\"",
        "        EXIT_CODE=$$?",
        "        shutdown",
        "        wait || true",
        "        exit \"$${EXIT_CODE}\"",
    ]
    postgres_command = [
        "    command:",
        "      - postgres",
        "      - -c",
        "      - checkpoint_timeout=15min",
        "      - -c",
        "      - checkpoint_completion_target=0.95",
        "      - -c",
        "      - max_wal_size=4GB",
        "      - -c",
        "      - min_wal_size=1GB",
        "      - -c",
        "      - wal_compression=on",
        "      - -c",
        f"      - shared_buffers={env.get('POSTGRES_SHARED_BUFFERS') or '512MB'}",
        "      - -c",
        f"      - effective_cache_size={env.get('POSTGRES_EFFECTIVE_CACHE_SIZE') or '2GB'}",
        "      - -c",
        f"      - work_mem={env.get('POSTGRES_WORK_MEM') or '16MB'}",
        "      - -c",
        f"      - maintenance_work_mem={env.get('POSTGRES_MAINTENANCE_WORK_MEM') or '256MB'}",
        "      - -c",
        "      - bgwriter_delay=50ms",
        "      - -c",
        "      - bgwriter_lru_maxpages=200",
        # Go set: app + worker pools for two generations (compose template, postgres).
        *(["      - -c", "      - max_connections=200"] if go else []),
    ]
    redis_command = [
        "    command: >-",
        "      " + _sizing_redis_command(layout),
    ]

    lines = [
        "# Generated by packetsafari-ops tune. Do not edit by hand.",
        "services:",
        *([] if not include_frontend else service_block("frontend")),
        # TODO(go-port): Go worker concurrency from the plan. The Celery values in the sizing env
        # (CELERY_*, PACKETSAFARI_CELERY_*) have no Go worker equivalent wired here yet; the Go set
        # gets the CPU/memory shares and the engine process count only.
        *(service_block("app", env_file=True) if go else service_block("backend", env_file=True)),
        *(service_block("worker", env_file=True) if go else service_block("worker", env_file=True, extra=worker_command)),
        *service_block("postgres", env_file=True, extra=postgres_command),
        *([] if go else service_block("redis", env_file=True, extra=redis_command)),
        *service_block(
            engine_service,
            env_file=True,
            extra=[
                "    environment:",
                f"      - PACKETSAFARI_ENGINE_MAX_PROCESSES={env.get('PACKETSAFARI_GATEWAY_ENGINE_MAX_PROCESSES') or '8'}",
            ],
        ),
        *service_block("audit-forwarder"),
    ]
    return "\n".join(lines) + "\n"


def write_sizing_profile(layout: RuntimeLayout, *, profile: str) -> dict[str, object]:
    normalized = str(profile or "auto").strip().lower()
    if normalized not in SIZING_PROFILES:
        raise RuntimeError(f"Unsupported sizing profile: {profile}")
    ensure_runtime_dirs(layout)
    if normalized == "none":
        for path in (layout.sizing_state_path, layout.runtime_sizing_env_path, layout.compose_sizing_file):
            try:
                path.unlink()
            except FileNotFoundError:
                pass
        return {
            "schemaVersion": 1,
            "requestedProfile": "none",
            "effectiveProfile": "none",
            "generatedAt": utc_now(),
            "filesRemoved": [
                str(layout.sizing_state_path),
                str(layout.runtime_sizing_env_path),
                str(layout.compose_sizing_file),
            ],
        }

    plan = _build_sizing_plan(layout, normalized)
    env = plan.get("env") if isinstance(plan.get("env"), dict) else {}
    write_env_file(
        layout.runtime_sizing_env_path,
        {str(key): str(value) for key, value in env.items()},
        header_lines=[
            "# Managed by PacketSafari on-prem Python operations.",
            "# Generated by packetsafari-ops tune. Do not edit by hand.",
        ],
    )
    layout.compose_sizing_file.write_text(_render_sizing_compose(layout, plan), encoding="utf-8")
    _write_json(layout.sizing_state_path, plan)
    return plan


def refresh_managed_sizing_profile(layout: RuntimeLayout) -> dict[str, object] | None:
    """Regenerate an existing managed profile so release defaults reach upgrades."""
    state = _read_json(layout.sizing_state_path, {})
    requested_profile = str(
        state.get("requestedProfile") or state.get("requested_profile") or ""
    ).strip().lower()
    if not requested_profile or requested_profile == "none":
        return None
    return write_sizing_profile(layout, profile=requested_profile)


def resolve_logging_values(args) -> dict[str, str]:
    values = dict(DEFAULT_LOGGING_VALUES)
    def _bool(raw: object, *, default: str) -> str:
        if raw is None or raw == "":
            return default
        return "true" if str(raw).strip().lower() in {"1", "true", "yes", "y", "on"} else "false"

    if getattr(args, "non_interactive", False) or not sys.stdin.isatty():
        values["AUDIT_LOG_ENABLED"] = _bool(getattr(args, "audit_log_enabled", None), default=values["AUDIT_LOG_ENABLED"])
        values["AUDIT_LOG_PERSIST"] = _bool(getattr(args, "audit_log_persist", None), default=values["AUDIT_LOG_PERSIST"])
        if getattr(args, "audit_retention_days", None):
            values["AUDIT_RETENTION_DAYS"] = str(max(1, int(args.audit_retention_days)))
        if getattr(args, "audit_forwarding_mode", None):
            values["AUDIT_FORWARDING_MODE"] = str(args.audit_forwarding_mode).strip().lower()
        if getattr(args, "audit_forwarder_type", None):
            values["AUDIT_FORWARDER_TYPE"] = str(args.audit_forwarder_type).strip().lower()
        if values["AUDIT_FORWARDING_MODE"] != "forwarder_profile":
            values["AUDIT_FORWARDER_TYPE"] = "none"
        return values

    print("PacketSafari audit logging configuration")
    values["AUDIT_LOG_ENABLED"] = _prompt_bool("Enable audit logging", values["AUDIT_LOG_ENABLED"])
    values["AUDIT_LOG_PERSIST"] = _prompt_bool("Persist audit events in SQL", values["AUDIT_LOG_PERSIST"])
    values["AUDIT_RETENTION_DAYS"] = _prompt_int("Audit retention in days", values["AUDIT_RETENTION_DAYS"])
    values["AUDIT_FORWARDING_MODE"] = _prompt_choice(
        "Forwarding mode",
        ["stdout_json", "forwarder_profile", "custom_driver"],
        values["AUDIT_FORWARDING_MODE"],
    )
    if values["AUDIT_FORWARDING_MODE"] == "forwarder_profile":
        values["AUDIT_FORWARDER_TYPE"] = _prompt_choice(
            "Forwarder type",
            ["splunk", "elasticsearch", "opensearch", "loki", "syslog"],
            "splunk",
        )
    else:
        values["AUDIT_FORWARDER_TYPE"] = "none"
    return values


def _prompt_bool(label: str, default: str) -> str:
    suffix = "Y/n" if default == "true" else "y/N"
    while True:
        raw = input(f"{label} [{suffix}]: ").strip().lower()
        if not raw:
            return default
        if raw in {"y", "yes"}:
            return "true"
        if raw in {"n", "no"}:
            return "false"


def _prompt_choice(label: str, options: list[str], default: str) -> str:
    prompt = "/".join(options)
    while True:
        raw = input(f"{label} [{default}] ({prompt}): ").strip().lower()
        if not raw:
            return default
        if raw in options:
            return raw


def _prompt_int(label: str, default: str) -> str:
    while True:
        raw = input(f"{label} [{default}]: ").strip()
        if not raw:
            return default
        try:
            return str(max(1, int(raw)))
        except Exception:
            continue


def _install_pqverify_binary(layout: RuntimeLayout, source: Path) -> None:
    if not source.is_file():
        return
    layout.bin_dir.mkdir(parents=True, exist_ok=True)
    target = layout.pqverify_path
    try:
        if source.resolve() == target.resolve():
            target.chmod(0o755)
            return
    except FileNotFoundError:
        pass
    tmp = target.with_name(f".{target.name}.tmp")
    shutil.copy2(source, tmp)
    tmp.chmod(0o755)
    os.replace(tmp, target)


def sync_bundle(layout: RuntimeLayout) -> None:
    source = bundle_root()
    destination = layout.tooling_root
    destination.mkdir(parents=True, exist_ok=True)
    for child in source.iterdir():
        if child.name in {".git", "__pycache__", ".pytest_cache"}:
            continue
        if child.name in {"install.sh", "upgrade.sh", "rollback.sh", "install-helper.sh", ".venv", "build", "packetsafari_onprem.egg-info"}:
            continue
        target = destination / child.name
        try:
            if child.resolve() == target.resolve():
                continue
        except FileNotFoundError:
            pass
        if child.is_dir():
            shutil.copytree(
                child,
                target,
                dirs_exist_ok=True,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store"),
            )
        else:
            shutil.copy2(child, target)
    for candidate in (source / "bin" / "packetsafari-pqverify", source / "packetsafari-pqverify"):
        if candidate.is_file():
            _install_pqverify_binary(layout, candidate)
            break
    install_wrapper(layout)


def install_wrapper(layout: RuntimeLayout) -> None:
    layout.bin_dir.mkdir(parents=True, exist_ok=True)
    cli_path = layout.tooling_root / "packetsafari_onprem" / "cli.py"
    wrapper = f"""#!/usr/bin/env bash
set -euo pipefail
export PYTHONPATH={str(layout.tooling_root)!r}${{PYTHONPATH:+:${{PYTHONPATH}}}}
exec python3 {str(cli_path)!r} "$@"
"""
    layout.wrapper_path.write_text(wrapper, encoding="utf-8")
    layout.wrapper_path.chmod(0o755)
    install_global_wrapper(layout)


def install_global_wrapper(layout: RuntimeLayout) -> None:
    if layout.kind != "onprem-runtime-root":
        return
    GLOBAL_WRAPPER_PATH.parent.mkdir(parents=True, exist_ok=True)
    if GLOBAL_WRAPPER_PATH.is_symlink() or not GLOBAL_WRAPPER_PATH.exists():
        tmp_link = GLOBAL_WRAPPER_PATH.with_name(f".{GLOBAL_WRAPPER_PATH.name}.tmp")
        try:
            tmp_link.unlink()
        except FileNotFoundError:
            pass
        tmp_link.symlink_to(layout.wrapper_path)
        os.replace(tmp_link, GLOBAL_WRAPPER_PATH)
        return
    if GLOBAL_WRAPPER_PATH.is_file():
        existing = GLOBAL_WRAPPER_PATH.read_text(encoding="utf-8", errors="ignore")
        if "packetsafari_onprem" in existing or "packetsafari-ops" in existing:
            GLOBAL_WRAPPER_PATH.write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
exec {str(layout.wrapper_path)!r} "$@"
""",
                encoding="utf-8",
            )
            GLOBAL_WRAPPER_PATH.chmod(0o755)
            return
    raise RuntimeError(
        f"Cannot install {GLOBAL_WRAPPER_PATH}: path exists and is not a PacketSafari-managed wrapper."
    )


def write_helper_status(layout: RuntimeLayout, *, status: str = "ok", message: str = "ready") -> None:
    _write_json(
        layout.helper_status_path,
        {
            "service": "packetsafari-ops",
            "installed": True,
            "commandPath": str(layout.wrapper_path),
            "globalCommandPath": str(GLOBAL_WRAPPER_PATH) if layout.kind == "onprem-runtime-root" else "",
            "status": status,
            "message": message,
            "updatedAt": utc_now(),
        },
    )


def _apply_profile_egress_overlay(layout: RuntimeLayout, source_root: Path, *, profile: str) -> None:
    if profile != "saas":
        return

    runtime_env = parse_env_file(layout.runtime_env_path)
    deployment_mode = str(runtime_env.get("PACKETSAFARI_DEPLOYMENT_MODE") or "").strip().lower()
    if deployment_mode and deployment_mode != SHARED_SAAS_DEPLOYMENT_MODE:
        return

    overlay_path = source_root / "templates" / "egress-profiles" / SHARED_SAAS_EGRESS_OVERLAY
    overlay = _read_json(overlay_path, {})
    if (
        overlay.get("deploymentProfile") != "saas"
        or overlay.get("deploymentMode") != SHARED_SAAS_DEPLOYMENT_MODE
        or not isinstance(overlay.get("destinations"), list)
    ):
        raise RuntimeError(f"Invalid shared-SaaS egress overlay: {overlay_path}")

    allowlist_path = layout.production_egress_allowlist_path
    allowlist = _read_json(allowlist_path, {})
    destinations = allowlist.get("destinations") if isinstance(allowlist, dict) else None
    if not isinstance(destinations, list):
        raise RuntimeError(f"Invalid egress allowlist: {allowlist_path}")

    overlay_destinations = overlay["destinations"]
    overlay_hosts = {
        (str(item.get("host") or "").strip().lower(), int(item.get("port") or 443))
        for item in overlay_destinations
        if isinstance(item, dict) and str(item.get("host") or "").strip()
    }
    retained = [
        item
        for item in destinations
        if not (
            isinstance(item, dict)
            and (str(item.get("host") or "").strip().lower(), int(item.get("port") or 443)) in overlay_hosts
        )
    ]
    allowlist["destinations"] = [*retained, *overlay_destinations]
    _write_json(allowlist_path, allowlist)


def active_backend_service(layout: RuntimeLayout) -> str:
    from .rolling_update import active_service
    return active_service(layout)


def active_runtime_service(layout: RuntimeLayout, service: str) -> str:
    from .rolling_update import active_service
    return active_service(layout, service)


AGENT_RUNNER_APPARMOR_PROFILE = "packetsafari-agent-runner"
USERNS_RESTRICTION_SYSCTL = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")


def userns_restricted() -> bool:
    """True when AppArmor forbids unconfined processes to create user namespaces (Ubuntu 24.04 default)."""
    try:
        return USERNS_RESTRICTION_SYSCTL.read_text(encoding="utf-8").strip() == "1"
    except OSError:
        return False


def apparmor_profile_loaded(name: str) -> bool:
    try:
        text = Path("/sys/kernel/security/apparmor/profiles").read_text(encoding="utf-8")
    except OSError:
        return False
    return any(line.split(" (")[0] == name for line in text.splitlines())


def ensure_agent_runner_apparmor(root: Path) -> str:
    """AppArmor setting for agent-runner: 'unconfined' where user namespaces are not restricted, else the narrow
    packetsafari-agent-runner profile (installed to /etc/apparmor.d and loaded). No silent fallback: when the
    restriction is on and the profile cannot be loaded, stop with the fix, because bwrap would fail at run time."""
    if not userns_restricted():
        return "unconfined"
    source = root / "templates" / "security" / f"{AGENT_RUNNER_APPARMOR_PROFILE}.apparmor"
    target = Path("/etc/apparmor.d") / AGENT_RUNNER_APPARMOR_PROFILE
    parser = shutil.which("apparmor_parser")
    if not source.is_file() or not parser:
        raise RuntimeError(
            "This host restricts user namespaces (kernel.apparmor_restrict_unprivileged_userns=1) and the agent "
            "sandbox needs them. Install apparmor (apparmor_parser) and run the command again."
        )
    try:
        if not target.exists() or target.read_bytes() != source.read_bytes():
            shutil.copyfile(source, target)
            target.chmod(0o644)
        subprocess.run([parser, "-r", "-W", str(target)], check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        raise RuntimeError(
            f"Could not load the AppArmor profile {AGENT_RUNNER_APPARMOR_PROFILE} from {target}: {detail.strip()} "
            "The agent sandbox needs it on this host (user namespaces are restricted). Fix the profile load and run again."
        ) from exc
    if not apparmor_profile_loaded(AGENT_RUNNER_APPARMOR_PROFILE):
        raise RuntimeError(f"AppArmor profile {AGENT_RUNNER_APPARMOR_PROFILE} is not loaded after apparmor_parser -r.")
    return AGENT_RUNNER_APPARMOR_PROFILE


def render_compose(layout: RuntimeLayout, manifest_path: Path, *, source_root: Path | None = None, profile: str = "onprem", maintenance: bool = False) -> dict[str, bool]:
    from .rolling_update import enabled
    journal = _read_json(layout.state_dir / 'rolling/transaction.json', {})
    if enabled(layout) and not (maintenance and journal.get('mode') == 'maintenance' and journal.get('phase') == 'preparing'):
        raise ValueError('Rolling runtime enabled; refuse to overwrite its active Compose topology')
    root = source_root or layout.tooling_root
    ironproxy_config_before = (
        layout.production_ironproxy_config_path.read_bytes()
        if layout.production_ironproxy_config_path.exists()
        else None
    )
    config_source = root / "templates" / "egress-config"
    preserved_registries = {}
    for purpose in ("intelligence", "ai", "identity"):
        path = layout.configuration_dir / f"approved-{purpose}-egress-hosts.json"
        if path.exists():
            preserved_registries[path] = _load_endpoint_egress_registry(layout, purpose)
    previous_allowlist = _read_json(layout.production_egress_allowlist_path, {})
    preserved_monitor_mode = (
        previous_allowlist.get("monitor_mode")
        if isinstance(previous_allowlist, dict) and isinstance(previous_allowlist.get("monitor_mode"), bool)
        else None
    )
    if config_source.exists():
        shutil.copytree(config_source, layout.configuration_dir, dirs_exist_ok=True)
    # Host files the Go set's compose file references (agent-runner seccomp profile).
    security_source = root / "templates" / "security"
    if security_source.exists():
        shutil.copytree(security_source, layout.configuration_dir / "security", dirs_exist_ok=True)
    for path, registry in preserved_registries.items():
        _write_json(path, registry)
    if profile == "onprem" and preserved_monitor_mode is not None:
        installed_allowlist = _read_json(layout.production_egress_allowlist_path, {})
        if not isinstance(installed_allowlist, dict):
            raise RuntimeError(f"Invalid egress allowlist: {layout.production_egress_allowlist_path}")
        installed_allowlist["monitor_mode"] = preserved_monitor_mode
        _write_json(layout.production_egress_allowlist_path, installed_allowlist)
    _apply_profile_egress_overlay(layout, root, profile=profile)
    for purpose in ("intelligence", "ai", "identity"):
        _sync_intelligence_egress_config(layout, purpose=purpose)
    _sync_acme_egress_config(layout)
    # On-prem only; the SaaS render keeps its earlier output (Stockholm is not changed by this line of work).
    agent_runner_apparmor = ensure_agent_runner_apparmor(root) if profile == "onprem" else "unconfined"
    if profile == "onprem":
        grant_app_state_files(layout)
        harden_secret_modes(layout)
    _run_script(
        root,
        "render_compose.py",
        [
            "--agent-runner-apparmor",
            agent_runner_apparmor,
            "--manifest",
            str(manifest_path),
            "--template",
            str(root / "templates" / "docker-compose.onprem.yml.tpl"),
            "--runtime-env-path",
            str(layout.runtime_env_path),
            "--ironproxy-env-path",
            str(layout.ironproxy_env_path),
            "--host-runtime-root",
            str(layout.runtime_root),
            "--container-runtime-root",
            str(layout.container_runtime_root),
            "--profile",
            profile,
            "--data-root",
            str(layout.data_root or ""),
            "--output",
            str(layout.compose_file),
        ],
    )
    _rewrite_sizing_overlay(layout)
    ironproxy_config_after = (
        layout.production_ironproxy_config_path.read_bytes()
        if layout.production_ironproxy_config_path.exists()
        else None
    )
    return {"ironProxyConfigChanged": ironproxy_config_before != ironproxy_config_after}


def _rewrite_sizing_overlay(layout: RuntimeLayout) -> None:
    """Re-render the managed sizing overlay from its saved plan against the base just rendered.

    The overlay names base services; a release that renames one (the engine service,
    packet-gateway -> packet-engine) or drops the frontend would otherwise leave the
    overlay describing a service the base no longer has.
    """
    if not layout.compose_sizing_file.exists():
        return
    plan = _read_json(layout.sizing_state_path, {})
    if not isinstance(plan, dict) or not isinstance(plan.get("services"), dict):
        return
    layout.compose_sizing_file.write_text(_render_sizing_compose(layout, plan), encoding="utf-8")


def render_logging_config(layout: RuntimeLayout, *, source_root: Path | None = None) -> None:
    root = source_root or layout.tooling_root
    _run_script(
        root,
        "render_logging_config.py",
        [
            "--runtime-env",
            str(layout.runtime_env_path),
            "--output",
            str(layout.logging_dir / "vector.toml"),
        ],
    )


def verify_license(
    token_path: Path,
    public_key_path: Path,
    *,
    source_root: Path | None = None,
    slhdsa_public_key_path: Path | None = None,
    layout: RuntimeLayout | None = None,
) -> None:
    root = source_root or bundle_root()
    script_args = [
        "--token",
        str(token_path),
        "--public-key",
        str(public_key_path),
    ]
    pq_key = slhdsa_public_key_path
    if pq_key is None and layout is not None and layout.license_slhdsa_public_key_path.is_file():
        pq_key = layout.license_slhdsa_public_key_path
    if pq_key is not None and pq_key.is_file():
        script_args.extend(["--slhdsa-public-key", str(pq_key)])
    pqverify_bin = pqsig.find_pqverify(extra_dirs=_pqverify_search_dirs(layout) if layout is not None else (root / "bin", root))
    if pqverify_bin is not None:
        script_args.extend(["--pqverify", str(pqverify_bin)])
    _run_script(root, "license_verify.py", script_args)


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode((value + "=" * (-len(value) % 4)).encode("ascii"))


def _license_payload(token_path: Path) -> dict:
    token = _read_json(token_path, {})
    payload = token.get("payload")
    if not payload:
        return {}
    return json.loads(_b64url_decode(str(payload)).decode("utf-8"))


def verify_license_allows_release(layout: RuntimeLayout, manifest: dict) -> None:
    verify_license(layout.license_token_path, layout.license_public_key_path, layout=layout)
    payload = _license_payload(layout.license_token_path)
    license_channel = str(payload.get("channel") or "").strip()
    manifest_channel = str(manifest.get("channel") or "").strip()
    if license_channel and manifest_channel and license_channel != manifest_channel:
        raise RuntimeError(f"License channel {license_channel!r} does not allow release channel {manifest_channel!r}. "
                           "Install a licence for that channel first: `packetsafari-ops license install <file>`.")
    allowed_versions = [str(item).strip() for item in payload.get("allowed_versions", []) if str(item).strip()]
    target_version = str(manifest.get("version") or "").strip()
    if allowed_versions and target_version not in allowed_versions:
        raise RuntimeError(f"License does not allow release version {target_version!r}. Install a licence that allows it "
                           "first: `packetsafari-ops license install <file>` (nothing changed).")


def _version_key(value: str) -> tuple:
    cleaned = str(value or "").strip().removeprefix("v")
    parts = re.split(r"([0-9]+|[A-Za-z]+)", cleaned)
    key: list[tuple[int, object]] = []
    for part in parts:
        if not part or part in {".", "-"}:
            continue
        if part.isdigit():
            key.append((0, int(part)))
        elif part.isalpha():
            key.append((1, part.lower()))
        else:
            key.append((2, part))
    return tuple(key)


def _release_order_key(value: str) -> tuple:
    """Semver-style order: 10.0.0-beta.151 < 10.0.0 < 10.0.1 (a pre-release sorts before its final release)."""
    cleaned = str(value or "").strip().removeprefix("v").split("+", 1)[0]
    core, _, pre = cleaned.partition("-")
    return (_version_key(core), (0, _version_key(pre)) if pre else (1,))


def _current_release_version(layout: RuntimeLayout) -> str:
    state = _read_json(layout.deployment_state_path, {})
    state_version = str(((state.get("deployment") or {}).get("installedVersion") or "")).strip()
    return state_version or _release_version(layout.release_manifest_path)


SUPPORTED_MANIFEST_FORMAT = 2
RELEASE_LINE_MARKER = "release-line"


def manifest_release_line(manifest: dict) -> str:
    return str(manifest.get("releaseLine") or "legacy").strip() or "legacy"


def host_release_line(layout: RuntimeLayout) -> str:
    """The host's release line from its marker; no marker means legacy (never upgraded into ng)."""
    marker = layout.state_dir / RELEASE_LINE_MARKER
    try:
        return marker.read_text(encoding="utf-8").strip() or "legacy"
    except FileNotFoundError:
        return "legacy"


def write_release_line_marker(layout: RuntimeLayout, manifest: dict) -> str:
    line = manifest_release_line(manifest)
    if line != "legacy":
        marker = layout.state_dir / RELEASE_LINE_MARKER
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(line + "\n", encoding="utf-8")
        marker.chmod(0o644)
    return line


def validate_manifest_format(manifest: dict) -> None:
    fmt = int(manifest.get("manifestFormat") or 1)
    if fmt > SUPPORTED_MANIFEST_FORMAT:
        raise RuntimeError(
            f"Release manifest format {fmt} is newer than this tooling understands ({SUPPORTED_MANIFEST_FORMAT}). "
            "Update packetsafari-ops from this release's bundle first."
        )


def validate_release_line(layout: RuntimeLayout, manifest: dict, *, profile: str) -> None:
    """Release round 1 legacy guard: an upgrade never crosses release lines (outside SaaS, which is untouched)."""
    if profile == "saas":
        return
    host, target = host_release_line(layout), manifest_release_line(manifest)
    if host != target:
        raise RuntimeError(
            f"This host is on the {host} release line and the release is on the {target} line; upgrade never crosses "
            "lines. A legacy host moves to ng only by a fresh install with backup and restore."
        )


UPGRADE_CONTRACT_MIGRATIONS = {"none", "forward-only", "reversible"}


def validate_upgrade_contract(layout: RuntimeLayout, manifest: dict, *, profile: str, backup_mode: str) -> dict:
    """Release round 1: the per-release upgrade contract (manifest ``upgradeContract``), enforced on ng hosts.

    minFrom: oldest installed version this release upgrades from. requiresBackup: refuse --backup-mode skip.
    migrations: none | forward-only | reversible (recorded and shown). A rollback restores the pre-upgrade snapshot in
    every case, so data written after the upgrade is lost; the plan line says so before anything changes."""
    contract = manifest.get("upgradeContract")
    if profile == "saas" or not isinstance(contract, dict):
        return {}
    current = _current_release_version(layout)
    min_from = str(contract.get("minFrom") or "").strip()
    if min_from and current and _release_order_key(current) < _release_order_key(min_from):
        raise RuntimeError(f"Release {manifest.get('version')} upgrades from {min_from} or newer; this host runs {current}. "
                           f"Upgrade to {min_from} first.")
    if contract.get("requiresBackup", True) and backup_mode == "skip":
        raise RuntimeError(f"Release {manifest.get('version')} requires a backup before upgrading; --backup-mode skip is refused.")
    migrations = str(contract.get("migrations") or "forward-only")
    if migrations not in UPGRADE_CONTRACT_MIGRATIONS:
        raise RuntimeError(f"Unknown upgradeContract.migrations {migrations!r}; this tooling understands "
                           f"{', '.join(sorted(UPGRADE_CONTRACT_MIGRATIONS))}.")
    # On-prem rollback restores the full pre-upgrade snapshot whatever the migrations are (rollback_release).
    rollback = "rollback restores the pre-upgrade snapshot; data written after the upgrade is lost"
    print(f"Upgrade contract: {current or 'unknown'} -> {manifest.get('version')}, migrations {migrations}, {rollback}.",
          file=sys.stderr, flush=True)
    return {"minFrom": min_from, "migrations": migrations, "rollback": rollback}


VERSION_FLOOR_FILE = "version-floor.json"


def version_floor(layout: RuntimeLayout) -> str:
    return str(_read_json(layout.state_dir / VERSION_FLOOR_FILE, {}).get("highestVersion") or "")


def record_version_floor(layout: RuntimeLayout, version_value: str) -> None:
    """Monotonic record of the highest release this ng host has run; rollback never lowers it."""
    if host_release_line(layout) != "ng" or not version_value:
        return
    current = version_floor(layout)
    if current and _release_order_key(version_value) <= _release_order_key(current):
        return
    _write_json(layout.state_dir / VERSION_FLOOR_FILE, {**_read_json(layout.state_dir / VERSION_FLOOR_FILE, {}),
                                                         "schemaVersion": 1, "highestVersion": version_value, "recordedAt": utc_now()})


def rollback_floor(layout: RuntimeLayout) -> str:
    return str(_read_json(layout.state_dir / VERSION_FLOOR_FILE, {}).get("minRollbackVersion") or "")


def record_rollback_floor(layout: RuntimeLayout, manifest: dict) -> None:
    contract = manifest.get("upgradeContract") if isinstance(manifest.get("upgradeContract"), dict) else {}
    declared = str(contract.get("minRollback") or "").strip()
    if host_release_line(layout) != "ng" or not declared:
        return
    current = rollback_floor(layout)
    if current and _release_order_key(declared) <= _release_order_key(current):
        return
    _write_json(layout.state_dir / VERSION_FLOOR_FILE, {**_read_json(layout.state_dir / VERSION_FLOOR_FILE, {}),
                                                         "schemaVersion": 1, "minRollbackVersion": declared,
                                                         "minRollbackSetBy": str(manifest.get("version") or ""),
                                                         "minRollbackRecordedAt": utc_now()})


def guard_rollback_floor(layout: RuntimeLayout, snapshot_dir: Path | None) -> None:
    floor = rollback_floor(layout)
    if not floor or snapshot_dir is None:
        return
    target = str(_read_json(snapshot_dir / "snapshot.json", {}).get("sourceRelease") or "").strip()
    if not target:
        raise RuntimeError(f"This host must not run a release older than {floor}, and the snapshot {snapshot_dir.name} does not "
                           "name its release; rollback refused.")
    if _release_order_key(target) < _release_order_key(floor):
        setter = str(_read_json(layout.state_dir / VERSION_FLOOR_FILE, {}).get("minRollbackSetBy") or "a later release")
        raise RuntimeError(f"Rollback to {target} refused: release {setter} set {floor} as the oldest release this host may "
                           "return to. Restore service with the running release, or install a newer one.")


def _database_schema_versions(layout: RuntimeLayout) -> list[str] | None:
    """Applied schema versions of the running database (Go runtime table + Alembic head), or None if not reachable."""
    query = ("select version from go_runtime.schema_migrations union all select version_num from alembic_version")
    try:
        result = subprocess.run(["docker", "exec", "packetsafari-postgres", "psql", "-U", "packetsafari", "-d", "packetsafari",
                                 "-Atc", query], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def guard_release_target(layout: RuntimeLayout, manifest: dict, *, profile: str) -> None:
    """Downgrade policy (ng line), run on every path BEFORE images are loaded or tooling is replaced:
    format, line, never below the running release, never below the highest release this host has run, and never a
    bundle that does not know every schema version the database already has."""
    if profile == "saas":
        return
    validate_manifest_format(manifest)
    target = str(manifest.get("version") or "").strip()
    current = _current_release_version(layout) if layout.deployment_state_path.exists() or layout.release_manifest_path.exists() else ""
    if current:
        validate_release_line(layout, manifest, profile=profile)
        if target and _release_order_key(target) < _release_order_key(current):
            raise RuntimeError(f"Release {target} is older than the installed {current}; refused. Going back is `packetsafari-ops rollback`.")
    floor = version_floor(layout)
    if floor and target and _release_order_key(target) < _release_order_key(floor):
        raise RuntimeError(f"Release {target} is older than {floor}, the highest release this host has run; refused.")
    known = manifest.get("databaseSchema", {}).get("versions") if isinstance(manifest.get("databaseSchema"), dict) else None
    if known and current:
        applied = _database_schema_versions(layout)
        if applied:
            unknown = [v for v in applied if v not in set(known)]
            if unknown:
                raise RuntimeError(f"The database already has schema version(s) {', '.join(unknown)} that release {target} does not "
                                   "know (it is older than the data); refused.")


def validate_upgrade_path(layout: RuntimeLayout, manifest: dict, *, profile: str = "") -> None:
    current = _current_release_version(layout)
    target = str(manifest.get("version") or "").strip()
    if not target:
        raise RuntimeError("Target manifest is missing version.")
    # Release round 1: an upgrade never goes backwards on customer hosts, whatever the source (connected discovery,
    # --manifest, --bundle). Going back is `rollback` to a kept generation. The SaaS path keeps its old behaviour.
    if profile != "saas" and current and _release_order_key(target) < _release_order_key(current):
        raise RuntimeError(
            f"Release {target} is older than the installed {current}; upgrade refuses to go backwards. "
            "Use `packetsafari-ops rollback` to return to the previous generation."
        )
    if current and current == target:
        pending = _read_json(layout.state_dir / 'rolling/transaction.json', {})
        if pending.get('mode') in ('fleet', 'maintenance') and pending.get('phase') in ('committing', 'committed'):
            return
        raise RuntimeError(f"Release {target} is already active.")
    minimum = str(manifest.get("minUpgradeableFrom") or "").strip()
    if minimum and current and _version_key(current) < _version_key(minimum):
        raise RuntimeError(f"Current release {current} is older than minimum supported upgrade source {minimum}.")
    allowed_from = [str(item).strip() for item in manifest.get("upgradeableFrom", []) if str(item).strip()]
    if allowed_from and current not in allowed_from:
        raise RuntimeError(f"Current release {current or 'unknown'} is not listed in target upgradeableFrom.")


def _profile_required_env_keys(profile: str) -> list[str]:
    if profile == "saas":
        return list(SAAS_REQUIRED_ENV_KEYS)
    return []


def _merged_required_env_keys(manifest: dict, *, profile: str) -> list[str]:
    keys: list[str] = []
    profile_required_env = []
    profile_required = manifest.get("profileRequiredEnv")
    if isinstance(profile_required, dict):
        profile_items = profile_required.get(profile)
        if isinstance(profile_items, list):
            profile_required_env = [str(item).strip() for item in profile_items]
    for item in (
        _profile_required_env_keys(profile)
        + profile_required_env
        + [str(item).strip() for item in (manifest.get("requiredEnv") or [])]
    ):
        key = str(item or "").strip()
        if key and key not in keys:
            keys.append(key)
    return keys


def _required_env_value_is_valid(key: str, value: str) -> bool:
    normalized = str(value or "").strip().strip("'\"")
    if not normalized:
        return False
    if normalized.lower() in INVALID_REQUIRED_ENV_VALUES:
        return False
    if normalized.startswith("${") and normalized.endswith("}"):
        return False
    if key == "PACKETSAFARI_PUBLIC_BASE_URL":
        return normalized.startswith(("https://", "http://"))
    return True


def _effective_required_env_values(layout: RuntimeLayout) -> dict[str, str]:
    runtime_env = parse_env_file(layout.runtime_env_path)
    ironproxy_env = parse_env_file(layout.ironproxy_env_path)
    values = dict(runtime_env)
    for key in IRONPROXY_UPSTREAM_SECRET_KEYS:
        if key in ironproxy_env:
            values[key] = ironproxy_env[key]
    return values


def validate_required_env(layout: RuntimeLayout, manifest: dict, *, profile: str) -> None:
    runtime_env = _effective_required_env_values(layout)
    required = _merged_required_env_keys(manifest, profile=profile)
    missing = [key for key in required if not _required_env_value_is_valid(key, str(runtime_env.get(key, "")))]
    if missing:
        profile_note = " for SaaS profile" if profile == "saas" else ""
        raise RuntimeError(
            f"Target manifest requires missing or placeholder runtime env keys{profile_note}: {', '.join(missing)}. "
            "Run `packetsafari-ops config prompt-env --profile "
            f"{profile} --manifest <release-manifest>` or update the managed runtime env before deploying."
        )


def _required_env_keys(manifest: dict, *, profile: str = "onprem") -> list[str]:
    return _merged_required_env_keys(manifest, profile=profile)


def _secret_env_key(key: str) -> bool:
    upper = key.upper()
    return any(marker in upper for marker in ("PASSWORD", "SECRET", "TOKEN", "PRIVATE_KEY", "API_KEY", "CREDENTIAL"))


def _generated_env_default(key: str) -> str:
    upper = key.upper()
    if upper in {
        "PACKETSAFARI_AUTH_JWT_SECRET_KEY",
        "PACKETSAFARI_AUTH_MFA_SECRET_KEY",
        "PACKETSAFARI_ORGANIZATION_SECRET_KEY",
        "AI_AGENT_STREAM_TICKET_SECRET",
        "PACKETSAFARI_CAPTURE_SHARKD_JWT_SECRET",
        "REDIS_PASSWORD",
        "PACKETSAFARI_RUNTIME_REDIS_PASSWORD",
        "PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_PASSWORD",
        "PACKETSAFARI_RUNTIME_CACHE_REDIS_PASSWORD",
    }:
        return secrets.token_urlsafe(48)
    if upper == "POSTGRES_DB":
        return "packetsafari"
    if upper == "POSTGRES_USER":
        return "packetsafari"
    if upper == "POSTGRES_PASSWORD":
        return secrets.token_urlsafe(48)
    if upper == "PACKETSAFARI_RUNTIME_POSTGRES_ENABLED":
        return "true"
    if upper == "PACKETSAFARI_RUNTIME_POSTGRES_URL":
        postgres_db = os.getenv("POSTGRES_DB", "packetsafari")
        postgres_user = os.getenv("POSTGRES_USER", "packetsafari")
        postgres_password = os.getenv("POSTGRES_PASSWORD", "")
        return f"postgresql+psycopg2://{postgres_user}:{postgres_password}@postgres:5432/{postgres_db}"
    if upper in {
        "PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_HOST",
        "PACKETSAFARI_RUNTIME_CACHE_REDIS_HOST",
    }:
        return "redis"
    if upper in {
        "PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_PORT",
        "PACKETSAFARI_RUNTIME_CACHE_REDIS_PORT",
    }:
        return "6379"
    if upper in {
        "PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_DB",
        "PACKETSAFARI_RUNTIME_CACHE_REDIS_DB",
        "PACKETSAFARI_RUNTIME_CHECKPOINT_REDIS_DB",
    }:
        return "0"
    return ""


def _redis_alias_default(values: dict[str, str]) -> str:
    for key in (
        "REDIS_PASSWORD",
        "PACKETSAFARI_RUNTIME_REDIS_PASSWORD",
        "PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_PASSWORD",
        "PACKETSAFARI_RUNTIME_CACHE_REDIS_PASSWORD",
    ):
        value = str(values.get(key) or "").strip()
        if value:
            return value
    return secrets.token_urlsafe(48)


def _postgres_url_default(values: dict[str, str]) -> str:
    postgres_db = str(values.get("POSTGRES_DB") or "packetsafari").strip()
    postgres_user = str(values.get("POSTGRES_USER") or "packetsafari").strip()
    postgres_password = str(values.get("POSTGRES_PASSWORD") or "").strip()
    if not postgres_password:
        postgres_password = secrets.token_urlsafe(48)
        values["POSTGRES_PASSWORD"] = postgres_password
    values.setdefault("POSTGRES_DB", postgres_db)
    values.setdefault("POSTGRES_USER", postgres_user)
    return f"postgresql+psycopg2://{postgres_user}:{postgres_password}@postgres:5432/{postgres_db}"


def _generated_env_default_for_values(key: str, values: dict[str, str]) -> str:
    upper = key.upper()
    if upper in {
        "REDIS_PASSWORD",
        "PACKETSAFARI_RUNTIME_REDIS_PASSWORD",
        "PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_PASSWORD",
        "PACKETSAFARI_RUNTIME_CACHE_REDIS_PASSWORD",
    }:
        return _redis_alias_default(values)
    if upper == "PACKETSAFARI_RUNTIME_POSTGRES_URL":
        return _postgres_url_default(values)
    return _generated_env_default(key)


def ensure_generated_upgrade_env(
    layout: RuntimeLayout,
    manifest: dict,
    *,
    profile: str,
) -> list[str]:
    """Backfill safe internal secrets required by a newer release.

    Existing valid values are never rotated. Only explicitly allowlisted,
    PacketSafari-internal values may be generated during a non-interactive
    upgrade; customer credentials continue to require operator input.
    """

    required = set(_merged_required_env_keys(manifest, profile=profile))
    required.add("PACKETSAFARI_ORGANIZATION_SECRET_KEY")
    if profile == "onprem":
        required.add("PACKETSAFARI_AUTH_MFA_SECRET_KEY")
    values = parse_env_file(layout.runtime_env_path)
    generated: list[str] = []
    for key in sorted(AUTO_GENERATED_UPGRADE_ENV_KEYS & required):
        if _required_env_value_is_valid(key, str(values.get(key, ""))):
            continue
        generated_value = _generated_env_default_for_values(key, values)
        if not _required_env_value_is_valid(key, generated_value):
            raise RuntimeError(f"Unable to generate required internal runtime value: {key}")
        values[key] = generated_value
        generated.append(key)

    if generated:
        write_env_file(
            layout.runtime_env_path,
            values,
            header_lines=[
                "# Managed by PacketSafari ops.",
                "# Missing internal secrets may be generated during upgrades; existing values are preserved.",
            ],
        )
    return generated


def configure_required_env(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    manifest_arg = str(getattr(args, "doctor_manifest", "") or getattr(args, "_doctor_manifest_path", "") or getattr(args, "manifest", "") or "").strip()
    if not manifest_arg:
        raise RuntimeError(f"config {getattr(args, 'action', '')} requires --manifest.")
    ensure_runtime_dirs(layout)
    manifest_path = materialize_source(
        manifest_arg,
        layout.tmp_dir / "downloads",
        "release manifest",
        args,
        default_name="release-manifest.json",
    )
    manifest = _read_json(manifest_path, {})
    profile = deployment_profile(args)
    required = _required_env_keys(manifest, profile=profile)
    env_path = Path(str(getattr(args, "output", "") or "")).expanduser() if getattr(args, "output", None) else layout.runtime_env_path
    split_proxy_env = profile == "saas" and not getattr(args, "output", None)
    runtime_existing = parse_env_file(env_path)
    proxy_existing = parse_env_file(layout.ironproxy_env_path) if split_proxy_env else {}
    existing = dict(runtime_existing)
    if split_proxy_env:
        for key in IRONPROXY_UPSTREAM_SECRET_KEYS:
            if key in proxy_existing:
                existing[key] = proxy_existing[key]
    missing = [key for key in required if not _required_env_value_is_valid(key, str(existing.get(key, "")))]
    action = str(getattr(args, "action", "") or "")

    if action == "check-env":
        return {
            "profile": profile,
            "manifest": str(manifest_path),
            "envPath": str(env_path),
            "required": required,
            "missing": missing,
            "ok": not missing,
        }

    if action != "prompt-env":
        raise RuntimeError(f"Unsupported config action for env configuration: {action}")

    values = dict(existing)
    prompted: list[str] = []
    for key in missing:
        generated_default = _generated_env_default_for_values(key, values)
        if generated_default:
            prompt = f"{key} [press enter to generate]: "
        else:
            prompt = f"{key}: "
        while True:
            if _secret_env_key(key):
                value = getpass.getpass(prompt)
            else:
                value = input(prompt)
            if value.strip():
                values[key] = value.strip()
                prompted.append(key)
                break
            if generated_default:
                values[key] = generated_default
                prompted.append(key)
                break
            print(f"{key} is required.")

    if split_proxy_env:
        runtime_values = dict(runtime_existing)
        proxy_values = dict(proxy_existing)
        for key, value in values.items():
            if key in IRONPROXY_UPSTREAM_SECRET_KEYS:
                proxy_values[key] = value
                runtime_values[key] = IRONPROXY_PLACEHOLDER_VALUES[key]
            else:
                runtime_values[key] = value
        write_env_file(
            env_path,
            runtime_values,
            header_lines=[
                "# Managed by PacketSafari ops.",
                "# Generated/updated by packetsafari-ops config prompt-env.",
                "# Upstream OpenAI/OpenRouter/Paddle API secrets are stored in ironproxy.env.",
            ],
        )
        write_env_file(
            layout.ironproxy_env_path,
            proxy_values,
            header_lines=[
                "# Managed by PacketSafari ops.",
                "# Upstream egress proxy secrets. Mount only into egress-proxy.",
            ],
        )
    else:
        write_env_file(
            env_path,
            values,
            header_lines=[
                "# Managed by PacketSafari ops.",
                "# Generated/updated by packetsafari-ops config prompt-env.",
            ],
        )
    return {
        "profile": profile,
        "manifest": str(manifest_path),
        "envPath": str(env_path),
        "required": required,
        "prompted": prompted,
        "missingBefore": missing,
        "missingAfter": [key for key in required if not _required_env_value_is_valid(key, str(values.get(key, "")))],
        "ok": True,
    }


def _validate_upstream_proxy_url(value: str, *, field: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise RuntimeError(f"{field} cannot be empty.")
    parsed = urllib.parse.urlparse(text)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise RuntimeError(f"{field} must be an http:// or https:// proxy URL with a host.")
    return text


def configure_upstream_proxy(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    proxy_url = str(getattr(args, "proxy_url", "") or "").strip()
    http_proxy = str(getattr(args, "http_proxy", "") or "").strip()
    https_proxy = str(getattr(args, "https_proxy", "") or "").strip()
    no_proxy = getattr(args, "no_proxy", None)
    clear = bool(getattr(args, "clear", False))
    restart = bool(getattr(args, "restart", False))

    if clear and any([proxy_url, http_proxy, https_proxy, no_proxy is not None]):
        raise RuntimeError("--clear cannot be combined with proxy values.")
    if proxy_url and (http_proxy or https_proxy):
        raise RuntimeError("--proxy-url cannot be combined with --http-proxy or --https-proxy.")
    if not clear and not any([proxy_url, http_proxy, https_proxy, no_proxy is not None]):
        raise RuntimeError("Provide --proxy-url, --http-proxy/--https-proxy, --no-proxy, or --clear.")

    values = parse_env_file(layout.ironproxy_env_path)
    changed_keys: list[str] = []

    def set_or_remove(key: str, value: str | None) -> None:
        previous = values.get(key)
        if value is None:
            if key in values:
                values.pop(key, None)
                changed_keys.append(key)
            return
        if previous != value:
            values[key] = value
            changed_keys.append(key)

    if clear:
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
            set_or_remove(key, None)
    else:
        if proxy_url:
            validated = _validate_upstream_proxy_url(proxy_url, field="--proxy-url")
            set_or_remove("HTTP_PROXY", validated)
            set_or_remove("HTTPS_PROXY", validated)
        else:
            if http_proxy:
                set_or_remove("HTTP_PROXY", _validate_upstream_proxy_url(http_proxy, field="--http-proxy"))
            if https_proxy:
                set_or_remove("HTTPS_PROXY", _validate_upstream_proxy_url(https_proxy, field="--https-proxy"))
        if no_proxy is not None:
            set_or_remove("NO_PROXY", str(no_proxy).strip())

    write_env_file(
        layout.ironproxy_env_path,
        values,
        header_lines=[
            "# Managed by PacketSafari ops.",
            "# Upstream egress proxy secrets and corporate proxy settings.",
            "# Mounted only into egress-proxy.",
        ],
    )

    restarted = False
    if restart:
        restart_args = type(
            "RestartArgs",
            (),
            {
                "runtime_root": args.runtime_root,
                "container_runtime_root": args.container_runtime_root,
                "service": "egress-proxy",
            },
        )()
        diagnostics_restart(restart_args)
        restarted = True

    return {
        "ok": True,
        "envPath": str(layout.ironproxy_env_path),
        "changed": bool(changed_keys),
        "changedKeys": changed_keys,
        "cleared": clear,
        "restartRequested": restart,
        "restarted": restarted,
        "proxy": {
            "HTTP_PROXY": values.get("HTTP_PROXY", ""),
            "HTTPS_PROXY": values.get("HTTPS_PROXY", ""),
            "NO_PROXY": values.get("NO_PROXY", ""),
        },
    }


def _parse_intelligence_egress_url(value: str, *, resolve_dns: bool, purpose: str = "intelligence", onprem: bool = True) -> dict[str, object]:
    raw = str(value or "").strip()
    if not raw:
        raise RuntimeError("--url is required.")
    if len(raw) > 4096 or any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in raw):
        raise RuntimeError("--url must be a bounded URL without whitespace or control characters.")
    parsed = urllib.parse.urlsplit(raw)
    scheme = str(parsed.scheme or "").lower()
    allowed_schemes = {"https", "http"} if onprem and purpose != "intelligence" else {"https"}
    if scheme not in allowed_schemes:
        raise RuntimeError("Endpoint must use HTTPS (HTTP is supported only for on-prem AI and identity endpoints).")
    if parsed.username or parsed.password:
        raise RuntimeError("Intelligence feed URLs must not embed credentials.")
    if parsed.fragment:
        raise RuntimeError("Intelligence feed URLs must not include a fragment.")
    if purpose != "intelligence" and parsed.query:
        raise RuntimeError("AI and identity endpoint URLs must not include a query string.")
    host = str(parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise RuntimeError("Intelligence feed URL must include a hostname.")
    if not host.isascii():
        raise RuntimeError("Intelligence feed URL must use an ASCII hostname or IP address.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or any(not label or len(label) > 63 or not label[0].isalnum()
                                or not label[-1].isalnum() or any(not (c.isalnum() or c == "-") for c in label)
                                for label in host.split(".")):
            raise RuntimeError("Endpoint must use a valid hostname or IP address.")
    default_port = 443 if scheme == "https" else 80
    try:
        port = int(parsed.port if parsed.port is not None else default_port)
    except Exception as exc:
        raise RuntimeError("Intelligence feed URL contains an invalid port.") from exc
    if port < 1 or port > 65535:
        raise RuntimeError("Intelligence feed URL port must be between 1 and 65535.")

    def unsafe(address: str) -> bool:
        ip = ipaddress.ip_address(address)
        if onprem and ip not in INTELLIGENCE_EGRESS_METADATA_ADDRESSES and any(
            ip in network for network in INTELLIGENCE_EGRESS_CUSTOMER_PRIVATE_NETWORKS
        ):
            return False
        return ip in INTELLIGENCE_EGRESS_METADATA_ADDRESSES or any(
            (
                not ip.is_global,
                ip.is_loopback,
                ip.is_link_local,
                ip.is_multicast,
                ip.is_reserved,
                ip.is_unspecified,
            )
        )

    if resolve_dns:
        try:
            literal = ipaddress.ip_address(host.strip("[]"))
            addresses = {str(literal)}
        except ValueError:
            original_timeout = socket.getdefaulttimeout()
            try:
                socket.setdefaulttimeout(2.0)
                addresses = {
                    str(row[4][0])
                    for row in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                    if row and row[4]
                }
            except OSError as exc:
                raise RuntimeError(f"Intelligence feed hostname did not resolve: {host}") from exc
            finally:
                socket.setdefaulttimeout(original_timeout)
        if not addresses:
            raise RuntimeError(f"Intelligence feed hostname did not resolve: {host}")
        blocked = sorted(address for address in addresses if unsafe(address))
        if blocked:
            raise RuntimeError(
                "Intelligence feed host resolves to a forbidden loopback, link-local, reserved, or metadata address: "
                + ", ".join(blocked)
            )

    display_host = f"[{host}]" if ":" in host else host
    return {
        "host": host,
        "port": port,
        "scheme": scheme,
        "origin": urllib.parse.urlunsplit((scheme, display_host if port == default_port else f"{display_host}:{port}", "", "", "")),
    }


def _load_intelligence_egress_registry(layout: RuntimeLayout) -> dict[str, object]:
    payload = _read_json(layout.intelligence_egress_registry_path, {"approved_hosts": [], "version": 1})
    approved_hosts = payload.get("approved_hosts") if isinstance(payload, dict) else []
    return {
        "approved_hosts": [entry for entry in approved_hosts if isinstance(entry, dict)] if isinstance(approved_hosts, list) else [],
        "version": 1,
    }


def _load_endpoint_egress_registry(layout: RuntimeLayout, purpose: str) -> dict:
    path = layout.configuration_dir / f"approved-{purpose}-egress-hosts.json"
    registry = _read_json(path, {"approved_hosts": [], "version": 1})
    if not isinstance(registry, dict) or not isinstance(registry.get("approved_hosts"), list):
        raise RuntimeError(f"Invalid {purpose} approval registry")
    for entry in registry["approved_hosts"]:
        if not isinstance(entry, dict) or not entry.get("host"):
            raise RuntimeError(f"Invalid {purpose} approval entry")
        if not isinstance(entry.get("organization_ids", []), list):
            raise RuntimeError("Invalid AI organization scope")
    return registry


def _operate_endpoint_egress(args, layout: RuntimeLayout, purpose: str) -> dict:
    action = args.action
    organization_id = str(getattr(args, "organization_id", "") or "").strip()
    if organization_id and (purpose != "ai" or action.startswith("list-")):
        raise RuntimeError("--organization-id is supported only for AI endpoint approvals and removals.")
    registry_path = layout.configuration_dir / f"approved-{purpose}-egress-hosts.json"
    registry = _load_endpoint_egress_registry(layout, purpose)
    if action == f"list-{purpose}-hosts":
        return {"ok": True, "registryPath": str(registry_path), "approvedHosts": registry["approved_hosts"]}
    parsed = _parse_intelligence_egress_url(
        str(getattr(args, "url", "") or ""), resolve_dns=action == f"approve-{purpose}-host",
        purpose=purpose, onprem=_active_deployment_profile(layout) == "onprem",
    )
    target = (parsed["host"], parsed["port"], parsed["scheme"])
    entries = registry["approved_hosts"]
    existing = next((entry for entry in entries if (
        str(entry.get("host") or "").lower(), int(entry.get("port") or 443), entry.get("scheme", "https")
    ) == target), None)
    changed = False
    if action == f"approve-{purpose}-host":
        entry = dict(existing or {})
        entry.update({key: parsed[key] for key in ("host", "port", "scheme")})
        entry.update(approved_at=utc_now(), approved_by=getattr(args, "approved_by", "") or getpass.getuser(),
                     notes=getattr(args, "notes", "") or "")
        if purpose == "ai":
            # An existing platform-wide grant must not silently become team-only.
            scopes = existing.get("organization_ids", []) if existing else None
            entry["organization_ids"] = (sorted(set(scopes or []) | {organization_id})
                                          if organization_id and scopes != [] else [])
        if existing is not None:
            entries.remove(existing)
        entries.append(entry)
        changed = True
    elif existing is not None:
        if organization_id:
            scopes = existing.get("organization_ids", [])
            if not scopes:
                raise RuntimeError("This is a deployment-wide grant; a single team cannot be removed from it.")
            changed = organization_id in scopes
            existing["organization_ids"] = [value for value in scopes if value != organization_id]
            if not existing["organization_ids"]:
                entries.remove(existing)
        else:
            entries.remove(existing)
            changed = True
    if not changed:
        return {"ok": True, "action": action, "changed": False, "restarted": False}
    paths = (registry_path, layout.production_egress_allowlist_path, layout.production_ironproxy_config_path)
    previous = {path: path.read_bytes() if path.exists() else None for path in paths}
    if any(previous[path] is None for path in paths[1:]):
        raise RuntimeError("Installed egress allowlist and Iron proxy configuration are required.")
    restart_attempted = False
    try:
        _write_json(registry_path, registry)
        synced = _sync_intelligence_egress_config(layout, purpose=purpose)
        restart_attempted = True
        restarted = _restart_ironproxy_if_running(layout)
    except Exception:
        for path, content in previous.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)
        if restart_attempted:
            _restart_ironproxy_if_running(layout)
        raise
    return {"ok": True, "action": action, "target": parsed, "changed": True,
            "restarted": restarted, "registryPath": str(registry_path), **synced}


def _replace_ironproxy_domains(path: Path, hosts: list[str], *, warn: bool) -> None:
    if not path.exists():
        raise RuntimeError(f"Iron proxy configuration is missing: {path}")
    lines = path.read_text(encoding="utf-8").splitlines()
    try:
        allowlist_marker = next(index for index, line in enumerate(lines) if line.strip() == "- name: allowlist")
        domains_marker = next(
            index
            for index, line in enumerate(lines[allowlist_marker + 1 :], start=allowlist_marker + 1)
            if line.strip() == "domains:"
        )
    except StopIteration as exc:
        raise RuntimeError(f"Iron proxy allowlist transform is missing from {path}") from exc
    end = domains_marker + 1
    while end < len(lines) and lines[end].startswith("        - "):
        end += 1
    transform_prefix = [
        line
        for line in lines[allowlist_marker:domains_marker]
        if not line.strip().startswith("warn:")
    ]
    if warn:
        transform_prefix.append("      warn: true")
    rendered = [
        *lines[:allowlist_marker],
        *transform_prefix,
        lines[domains_marker],
        *(f'        - "{host}"' for host in hosts),
        *lines[end:],
    ]
    path.write_text("\n".join(rendered) + "\n", encoding="utf-8")


def _sync_intelligence_egress_config(layout: RuntimeLayout, *, purpose: str = "intelligence") -> dict[str, object]:
    allowlist_path = layout.production_egress_allowlist_path
    if not allowlist_path.exists():
        raise RuntimeError(f"Egress allowlist is missing: {allowlist_path}")
    allowlist = _read_json(allowlist_path, {"destinations": [], "version": 1})
    if not isinstance(allowlist, dict):
        raise RuntimeError(f"Egress allowlist is not an object: {allowlist_path}")
    destinations = allowlist.get("destinations")
    if not isinstance(destinations, list):
        destinations = []
    retained = [
        item
        for item in destinations
        if not (isinstance(item, dict) and str(item.get("managed_by") or "") == f"packetsafari-egress-{purpose}")
    ]
    registry = _load_endpoint_egress_registry(layout, purpose)
    for entry in registry["approved_hosts"]:
        host = str(entry.get("host") or "").strip().lower()
        if not host:
            continue
        retained.append(
            {
                "classification": "feature-optional",
                "host": host,
                "managed_by": f"packetsafari-egress-{purpose}",
                "notes": "Host-approved " + {"intelligence": "custom intelligence feed", "ai": "external AI provider endpoint", "identity": "external identity provider endpoint"}[purpose] + " routed through the egress proxy.",
                "owners": ["backend", "worker"],
                "port": int(entry.get("port") or 443),
                "purpose": {"intelligence": "Security intelligence", "ai": "Approved external AI providers", "identity": "Approved external identity providers"}[purpose],
            }
        )
    allowlist["destinations"] = retained
    allowlist["version"] = 1
    _write_json(allowlist_path, allowlist)
    hosts = sorted(
        {
            str(item.get("host") or "").strip().lower()
            for item in retained
            if isinstance(item, dict) and str(item.get("host") or "").strip()
        }
    )
    unrestricted = allowlist.get("monitor_mode") is True
    _replace_ironproxy_domains(
        layout.production_ironproxy_config_path,
        hosts,
        warn=unrestricted,
    )
    return {
        "allowlistPath": str(allowlist_path),
        "proxyConfigPath": str(layout.production_ironproxy_config_path),
        "approvedHosts": registry["approved_hosts"],
        "egressMode": "unrestricted" if unrestricted else "allowlist",
    }


ACME_DEFAULT_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"


def acme_egress_host(runtime_env: dict[str, str]) -> str:
    if str(runtime_env.get("PACKETSAFARI_TLS_MODE") or "").strip().lower() != "acme":
        return ""
    directory = str(runtime_env.get("PACKETSAFARI_TLS_ACME_DIRECTORY") or "").strip() or ACME_DEFAULT_DIRECTORY
    return str(urllib.parse.urlparse(directory).hostname or "").strip().lower()


def _sync_acme_egress_config(layout: RuntimeLayout) -> str:
    allowlist_path = layout.production_egress_allowlist_path
    if not allowlist_path.exists():
        return ""
    allowlist = _read_json(allowlist_path, {"destinations": [], "version": 1})
    if not isinstance(allowlist, dict):
        raise RuntimeError(f"Egress allowlist is not an object: {allowlist_path}")
    destinations = [
        item for item in (allowlist.get("destinations") if isinstance(allowlist.get("destinations"), list) else [])
        if not (isinstance(item, dict) and str(item.get("managed_by") or "") == "packetsafari-egress-acme")
    ]
    host = acme_egress_host(parse_env_file(layout.runtime_env_path))
    if host:
        destinations.append({
            "classification": "feature-optional",
            "host": host,
            "managed_by": "packetsafari-egress-acme",
            "notes": "ACME certificate authority for TLS in the frontend container (packetsafari-ops tls enable --mode acme).",
            "owners": ["frontend"],
            "port": 443,
            "purpose": "TLS certificates",
        })
    allowlist["destinations"] = destinations
    _write_json(allowlist_path, allowlist)
    _sync_intelligence_egress_config(layout, purpose="intelligence")
    return host


def _restart_ironproxy_if_running(layout: RuntimeLayout) -> bool:
    result = subprocess.run(
        ["docker", "ps", "--format", "{{.Names}}"],
        check=False,
        text=True,
        capture_output=True,
    )
    running = {line.strip() for line in result.stdout.splitlines() if line.strip()}
    if not {"packetsafari-egress-proxy", "egress-proxy"}.intersection(running):
        return False
    docker_compose_restart(layout, services=["egress-proxy"])
    return True


def operate_intelligence_egress(args) -> dict[str, object]:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    action = str(getattr(args, "action", "") or "").strip()
    if action == "sync-identity-hosts":
        return sync_identity_egress(args)
    if action in {f"{verb}-{purpose}-{suffix}" for purpose in ("ai", "identity")
                  for verb, suffix in (("approve", "host"), ("remove", "host"), ("list", "hosts"))}:
        return _operate_endpoint_egress(args, layout, action.split("-")[1])
    if getattr(args, "organization_id", ""):
        raise RuntimeError("--organization-id is supported only for AI endpoint approvals and removals.")
    registry = _load_intelligence_egress_registry(layout)
    if action == "mode":
        if _active_deployment_profile(layout) != "onprem":
            raise RuntimeError("Unrestricted egress mode is supported only for customer-operated on-prem deployments.")
        requested_mode = str(getattr(args, "egress_mode", "") or "").strip().lower()
        if requested_mode not in EGRESS_MODES:
            raise RuntimeError(f"Unsupported egress mode: {requested_mode or '<unset>'}")
        allowlist_path = layout.production_egress_allowlist_path
        if not allowlist_path.exists():
            raise RuntimeError(f"Egress allowlist is missing: {allowlist_path}")
        allowlist = _read_json(allowlist_path, {})
        if not isinstance(allowlist, dict):
            raise RuntimeError(f"Egress allowlist is not an object: {allowlist_path}")
        current_mode = "unrestricted" if allowlist.get("monitor_mode") is True else "allowlist"
        changed = current_mode != requested_mode
        proxy_path = layout.production_ironproxy_config_path
        if not proxy_path.exists():
            raise RuntimeError(f"Iron proxy configuration is missing: {proxy_path}")
        previous_allowlist = allowlist_path.read_bytes()
        previous_proxy_config = proxy_path.read_bytes()
        allowlist["monitor_mode"] = requested_mode == "unrestricted"
        restart_attempted = False
        try:
            _write_json(allowlist_path, allowlist)
            synced = _sync_intelligence_egress_config(layout)
            if changed:
                restart_attempted = True
                restarted = _restart_ironproxy_if_running(layout)
            else:
                restarted = False
        except Exception as transition_error:
            rollback_errors: list[str] = []
            for path, previous_content in (
                (allowlist_path, previous_allowlist),
                (proxy_path, previous_proxy_config),
            ):
                try:
                    path.write_bytes(previous_content)
                except Exception as rollback_error:
                    rollback_errors.append(f"restore {path}: {rollback_error}")
            if restart_attempted:
                try:
                    if not _restart_ironproxy_if_running(layout):
                        rollback_errors.append("IronProxy was not running after the failed restart")
                except Exception as rollback_error:
                    rollback_errors.append(f"restart IronProxy with restored config: {rollback_error}")
            if rollback_errors:
                raise RuntimeError(
                    "Egress mode transition failed and rollback was incomplete: "
                    + "; ".join(rollback_errors)
                ) from transition_error
            raise RuntimeError(
                f"Egress mode transition failed; previous {current_mode} mode was restored."
            ) from transition_error
        return {
            "ok": True,
            "action": action,
            "previousMode": current_mode,
            "egressMode": requested_mode,
            "changed": changed,
            "restarted": restarted,
            "message": (
                "Unrestricted proxy-routed HTTP(S) egress is active; unmatched destinations are logged as warnings."
                if requested_mode == "unrestricted"
                else "Default-deny IronProxy allowlist enforcement is active."
            ),
            **synced,
        }
    if action == "list-intelligence-hosts":
        allowlist = _read_json(layout.production_egress_allowlist_path, {})
        return {
            "ok": True,
            "registryPath": str(layout.intelligence_egress_registry_path),
            "approvedHosts": registry["approved_hosts"],
            "egressMode": "unrestricted" if allowlist.get("monitor_mode") is True else "allowlist",
        }

    parsed = _parse_intelligence_egress_url(
        str(getattr(args, "url", "") or ""),
        resolve_dns=action == "approve-intelligence-host",
    )
    target = (parsed["host"], parsed["port"], parsed["scheme"])
    approved_hosts = list(registry["approved_hosts"])
    retained = []
    matched = False
    for entry in approved_hosts:
        key = (
            str(entry.get("host") or "").strip().lower(),
            int(entry.get("port") or 443),
            str(entry.get("scheme") or "https").strip().lower(),
        )
        if key == target:
            matched = True
            if action == "remove-intelligence-host":
                continue
        retained.append(entry)

    if action == "approve-intelligence-host":
        approved_by = str(getattr(args, "approved_by", "") or getpass.getuser()).strip()
        notes = str(getattr(args, "notes", "") or "").strip()
        entry = {
            "approved_at": utc_now(),
            "approved_by": approved_by,
            "host": parsed["host"],
            "notes": notes,
            "port": parsed["port"],
            "scheme": parsed["scheme"],
        }
        if matched:
            retained = [
                entry if (
                    str(item.get("host") or "").strip().lower(),
                    int(item.get("port") or 443),
                    str(item.get("scheme") or "https").strip().lower(),
                ) == target else item
                for item in retained
            ]
        else:
            retained.append(entry)
    elif action != "remove-intelligence-host":
        raise RuntimeError(f"Unsupported egress action: {action}")

    retained.sort(key=lambda item: (str(item.get("host") or ""), int(item.get("port") or 443)))
    _write_json(
        layout.intelligence_egress_registry_path,
        {"approved_hosts": retained, "version": 1},
    )
    synced = _sync_intelligence_egress_config(layout)
    changed = action == "approve-intelligence-host" or matched
    restarted = _restart_ironproxy_if_running(layout) if changed else False
    return {
        "ok": True,
        "action": action,
        "target": parsed,
        "changed": changed,
        "removed": action == "remove-intelligence-host" and matched,
        "restarted": restarted,
        "registryPath": str(layout.intelligence_egress_registry_path),
        **synced,
    }


def _pqverify_search_dirs(layout: RuntimeLayout | None, *, extra_dirs: tuple[Path, ...] = ()) -> tuple[Path, ...]:
    dirs: list[Path] = list(extra_dirs)
    if layout is not None:
        dirs.extend([layout.bin_dir, layout.tooling_root / "bin", layout.tooling_root])
    dirs.extend([bundle_root() / "bin", bundle_root()])
    return tuple(dirs)


def _release_public_key_candidates(layout: RuntimeLayout, explicit: str | None = None) -> list[Path]:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    configured = str(os.getenv("PACKETSAFARI_RELEASE_PUBLIC_KEY") or "").strip()
    if configured:
        candidates.append(Path(configured).expanduser())
    candidates.extend(
        [
            layout.release_public_key_path,
            layout.secrets_dir / "release-public.pem",
            bundle_root() / "keys" / "release-public.pem",
        ]
    )
    return candidates


def _release_slhdsa_public_key_candidates(layout: RuntimeLayout, explicit: str | None = None) -> list[Path]:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    configured = str(os.getenv("PACKETSAFARI_RELEASE_SLHDSA_PUBLIC_KEY") or "").strip()
    if configured:
        candidates.append(Path(configured).expanduser())
    candidates.extend(
        [
            layout.release_slhdsa_public_key_path,
            layout.secrets_dir / "release-slhdsa-public.pem",
            bundle_root() / "keys" / "release-slhdsa-public.pem",
            bundle_root() / "keys" / "ng-release-slhdsa-public.pem",
        ]
    )
    return candidates


def _resolve_release_slhdsa_public_key(layout: RuntimeLayout, explicit: str | None = None) -> Path | None:
    for candidate in _release_slhdsa_public_key_candidates(layout, explicit):
        if candidate.exists():
            return candidate
    return None


def _remember_verified_slhdsa_key(layout: RuntimeLayout, key: Path) -> None:
    try:
        target = layout.tmp_dir / "verified-release-slhdsa-key.pem"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(key, target)
    except OSError:
        pass


def _requires_release_slhdsa(
    layout: RuntimeLayout,
    verified_classical_key: Path,
    slhdsa_signature: Path | None,
    explicit_slhdsa_key: str | None,
) -> bool:
    if slhdsa_signature is not None and slhdsa_signature.is_file():
        return True
    if explicit_slhdsa_key or str(os.getenv("PACKETSAFARI_RELEASE_SLHDSA_PUBLIC_KEY") or "").strip():
        return True
    if layout.release_slhdsa_public_key_path.is_file():
        return True
    if (bundle_root() / "keys" / "release-slhdsa-public.pem").is_file():
        return True
    if trust_set.active_slhdsa_keys(layout.state_dir):
        return True
    try:
        if pqsig.detect_public_key_algorithm(verified_classical_key) == pqsig.ALG_ED25519:
            return True
    except (OSError, ValueError):
        pass
    return False


def _verify_release_slhdsa_signature(
    layout: RuntimeLayout,
    payload: Path,
    signature: Path,
    context: str,
    *,
    explicit: str | None = None,
    extra_pqverify_dirs: tuple[Path, ...] = (),
) -> Path:
    explicit_path = Path(explicit).expanduser() if explicit else None
    keys = trust_set.keys_for_verification(layout.state_dir, explicit_path, algorithm=pqsig.ALG_SLHDSA)
    search_dirs = _pqverify_search_dirs(layout, extra_dirs=extra_pqverify_dirs)
    if keys is None or not keys:
        key = _resolve_release_slhdsa_public_key(layout, explicit)
        if key is None:
            candidates = ", ".join(str(path) for path in _release_slhdsa_public_key_candidates(layout, explicit))
            raise RuntimeError(f"No PacketSafari SLH-DSA-SHA2-256s release public key found. Checked: {candidates}")
        pqsig.verify_slhdsa_file(key, payload, signature, context, extra_dirs=search_dirs)
        _remember_verified_slhdsa_key(layout, key)
        return key
    last: Exception | None = None
    for key in keys:
        try:
            pqsig.verify_slhdsa_file(key, payload, signature, context, extra_dirs=search_dirs)
            return key
        except (subprocess.CalledProcessError, RuntimeError) as exc:
            last = exc
    assert last is not None
    raise last


def verify_release_signature(
    layout: RuntimeLayout,
    payload: Path,
    signature: Path,
    explicit: str | None = None,
    *,
    context: str | None = None,
    slhdsa_signature: Path | None = None,
    slhdsa_public_key: str | None = None,
    extra_pqverify_dirs: tuple[Path, ...] = (),
) -> Path:
    """Check a release signature. With a trust set (ng host) only its active keys count and an explicit key must be
    in it; without one (legacy, SaaS) the old single-key lookup applies. Returns the key that verified. Raises
    CalledProcessError when no key verifies (callers keep their own messages)."""
    explicit_path = Path(explicit).expanduser() if explicit else None
    keys = trust_set.keys_for_verification(layout.state_dir, explicit_path, algorithm="classical")
    verified_key: Path | None = None
    if keys is None:
        key = _resolve_release_public_key(layout, explicit)
        if key is None:
            candidates = ", ".join(str(path) for path in _release_public_key_candidates(layout, explicit))
            raise RuntimeError(f"No PacketSafari release public key found. Checked: {candidates}")
        verify_detached_signature(key, payload, signature)
        _remember_verified_key(layout, key)
        verified_key = key
    else:
        last: Exception | None = None
        for key in keys:
            try:
                verify_detached_signature(key, payload, signature)
                verified_key = key
                break
            except subprocess.CalledProcessError as exc:
                last = exc
        if verified_key is None:
            assert last is not None
            raise last
    pq_sig = slhdsa_signature
    if pq_sig is None:
        sibling = pqsig.slhdsa_sig_path(payload)
        if sibling.is_file():
            pq_sig = sibling
    if _requires_release_slhdsa(layout, verified_key, pq_sig, slhdsa_public_key):
        if pq_sig is None or not pq_sig.is_file():
            raise RuntimeError(
                f"Missing required SLH-DSA-SHA2-256s signature ({payload.name}{pqsig.SLHDSA_SUFFIX})."
            )
        _verify_release_slhdsa_signature(
            layout,
            payload,
            pq_sig,
            context or pqsig.CONTEXT_RELEASE,
            explicit=slhdsa_public_key,
            extra_pqverify_dirs=extra_pqverify_dirs,
        )
    return verified_key


def _remember_verified_key(layout: RuntimeLayout, key: Path) -> None:
    """Keep the key that verified a bundle before any trust set exists, so an ng install can seed the set with it."""
    try:
        target = layout.tmp_dir / "verified-release-key.pem"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(key, target)
    except OSError:
        pass


def _resolve_release_public_key(layout: RuntimeLayout, explicit: str | None = None) -> Path | None:
    for candidate in _release_public_key_candidates(layout, explicit):
        if candidate.exists():
            return candidate
    return None


def verify_detached_signature(public_key: Path, payload_path: Path, signature_path: Path) -> None:
    pqsig.verify_classical_file(public_key, payload_path, signature_path)


def _manifest_slhdsa_signature_source(manifest_source: str, args=None) -> str | None:
    explicit = str(getattr(args, "manifest_slhdsa_signature", "") or "").strip()
    if explicit:
        return explicit
    source = str(manifest_source or "").strip()
    parsed = urllib.parse.urlsplit(source)
    if parsed.scheme in {"http", "https"} and parsed.query:
        return None
    if parsed.scheme in {"http", "https", "s3"}:
        return urllib.parse.urlunsplit(parsed._replace(path=f"{parsed.path}{pqsig.SLHDSA_SUFFIX}"))
    candidate = Path(f"{Path(source).expanduser()}{pqsig.SLHDSA_SUFFIX}")
    return str(candidate) if candidate.is_file() else None


def _manifest_signature_source(manifest_source: str, args=None) -> str:
    explicit = str(getattr(args, "manifest_signature", "") or "").strip()
    if explicit:
        return explicit

    source = str(manifest_source or "").strip()
    parsed = urllib.parse.urlsplit(source)
    if parsed.scheme in {"http", "https"} and parsed.query:
        raise RuntimeError(
            "Cannot derive a detached signature URL from a manifest URL with a query string. "
            "Pass --manifest-signature explicitly."
        )
    if parsed.scheme in {"http", "https", "s3"}:
        return urllib.parse.urlunsplit(parsed._replace(path=f"{parsed.path}.sig"))
    return f"{Path(source).expanduser()}.sig"


def materialize_verified_release_manifest(
    layout: RuntimeLayout,
    manifest_source: str,
    args=None,
    *,
    destination: Path | None = None,
) -> Path:
    downloads = layout.tmp_dir / "downloads"
    manifest_path = materialize_source(
        manifest_source,
        downloads,
        "release manifest",
        args,
        default_name="release-manifest.json",
        max_bytes=MIB,
    )
    signature_path = materialize_source(
        _manifest_signature_source(manifest_source, args),
        downloads,
        "release manifest signature",
        args,
        default_name="release-manifest.json.sig",
        max_bytes=64 * 1024,
    )
    slhdsa_sig_path: Path | None = None
    slhdsa_sig_source = _manifest_slhdsa_signature_source(manifest_source, args)
    if slhdsa_sig_source:
        try:
            slhdsa_sig_path = materialize_source(
                slhdsa_sig_source,
                downloads,
                "release manifest SLH-DSA signature",
                args,
                default_name="release-manifest.json.slhdsa.sig",
                max_bytes=128 * 1024,
            )
        except Exception:
            if str(getattr(args, "manifest_slhdsa_signature", "") or "").strip():
                raise
            slhdsa_sig_path = None
    try:
        verify_release_signature(
            layout,
            manifest_path,
            signature_path,
            context=pqsig.CONTEXT_MANIFEST,
            slhdsa_signature=slhdsa_sig_path,
        )
    except (FileNotFoundError, subprocess.CalledProcessError) as exc:
        raise RuntimeError("PacketSafari release manifest signature verification failed.") from exc

    if destination is None:
        retained_signature = Path(str(manifest_path) + '.sig')
        if signature_path.resolve() != retained_signature.resolve():
            shutil.copy2(signature_path, retained_signature)
        if slhdsa_sig_path is not None and slhdsa_sig_path.is_file():
            retained_slhdsa = Path(str(manifest_path) + pqsig.SLHDSA_SUFFIX)
            if slhdsa_sig_path.resolve() != retained_slhdsa.resolve():
                shutil.copy2(slhdsa_sig_path, retained_slhdsa)
        return manifest_path
    destination.parent.mkdir(parents=True, exist_ok=True)
    if manifest_path.resolve() != destination.resolve():
        shutil.copy2(manifest_path, destination)
    if signature_path.resolve() != Path(str(destination) + '.sig').resolve():
        shutil.copy2(signature_path, str(destination) + '.sig')
    if slhdsa_sig_path is not None and slhdsa_sig_path.is_file():
        target_slhdsa = Path(str(destination) + pqsig.SLHDSA_SUFFIX)
        if slhdsa_sig_path.resolve() != target_slhdsa.resolve():
            shutil.copy2(slhdsa_sig_path, target_slhdsa)
    return destination


def _safe_extract_content_pack(archive_path: Path, destination: Path) -> Path:
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:*") as archive:
        members = archive.getmembers()
        if len(members) > 256:
            raise RuntimeError("Security-content pack contains too many archive members.")
        total = 0
        for member in members:
            member_path = Path(member.name)
            if member_path.is_absolute() or ".." in member_path.parts or member.issym() or member.islnk() or member.isdev():
                raise RuntimeError(f"Unsafe security-content archive member: {member.name}")
            total += max(0, int(member.size))
            if total > GIB:
                raise RuntimeError("Security-content pack exceeds the 1 GiB extraction limit.")
        for member in members:
            target = destination / member.name
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                raise RuntimeError(f"Unsupported security-content archive member: {member.name}")
            source = archive.extractfile(member)
            if source is None:
                raise RuntimeError(f"Could not read security-content archive member: {member.name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with source, target.open("wb") as output:
                shutil.copyfileobj(source, output, length=MIB)
    candidates = [path.parent for path in destination.rglob("content-manifest.json")]
    if len(candidates) != 1:
        raise RuntimeError("Security-content pack must contain exactly one content-manifest.json.")
    return candidates[0]


def _verify_content_pack(
    pack_dir: Path,
    public_key: Path,
    *,
    layout: RuntimeLayout | None = None,
    slhdsa_public_key: Path | None = None,
    require_pq: bool = False,
) -> dict:
    manifest_path = pack_dir / "content-manifest.json"
    signature_path = pack_dir / "content-manifest.json.sig"
    slhdsa_signature_path = pqsig.slhdsa_sig_path(manifest_path)
    if manifest_path.stat().st_size > MIB:
        raise RuntimeError("Security-content manifest exceeds 1 MiB.")
    if layout is not None and trust_set.load(layout.state_dir) is not None:
        verify_release_signature(
            layout,
            manifest_path,
            signature_path,
            explicit=str(public_key) if public_key else None,
            context=pqsig.CONTEXT_CONTENT,
            slhdsa_signature=slhdsa_signature_path if slhdsa_signature_path.is_file() else None,
            slhdsa_public_key=str(slhdsa_public_key) if slhdsa_public_key else None,
        )
    else:
        verify_detached_signature(public_key, manifest_path, signature_path)
        needs_pq = bool(
            require_pq
            or slhdsa_signature_path.is_file()
            or slhdsa_public_key is not None
            or (layout is not None and _requires_release_slhdsa(layout, public_key, slhdsa_signature_path if slhdsa_signature_path.is_file() else None, str(slhdsa_public_key) if slhdsa_public_key else None))
        )
        if not needs_pq:
            try:
                needs_pq = pqsig.detect_public_key_algorithm(public_key) == pqsig.ALG_ED25519
            except (OSError, ValueError):
                needs_pq = False
        if needs_pq:
            if not slhdsa_signature_path.is_file():
                raise RuntimeError("Security-content pack is missing required content-manifest.json.slhdsa.sig.")
            if layout is not None:
                _verify_release_slhdsa_signature(
                    layout,
                    manifest_path,
                    slhdsa_signature_path,
                    pqsig.CONTEXT_CONTENT,
                    explicit=str(slhdsa_public_key) if slhdsa_public_key else None,
                )
            else:
                pq_key = slhdsa_public_key
                if pq_key is None:
                    for candidate in (
                        public_key.with_name("release-slhdsa-public.pem"),
                        public_key.with_name("ng-release-slhdsa-public.pem"),
                        bundle_root() / "keys" / "release-slhdsa-public.pem",
                        bundle_root() / "keys" / "ng-release-slhdsa-public.pem",
                    ):
                        if candidate.is_file():
                            pq_key = candidate
                            break
                if pq_key is None:
                    raise RuntimeError("No PacketSafari SLH-DSA-SHA2-256s public key found for security-content verification.")
                pqsig.verify_slhdsa_file(
                    pq_key,
                    manifest_path,
                    slhdsa_signature_path,
                    pqsig.CONTEXT_CONTENT,
                    extra_dirs=_pqverify_search_dirs(None),
                )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != "packetsafari-security-content-v1":
        raise RuntimeError("Unsupported security-content manifest schema.")
    packages = manifest.get("packages")
    if not isinstance(packages, list) or not packages or len(packages) > 64:
        raise RuntimeError("Security-content manifest must contain 1-64 packages.")
    total = 0
    for package in packages:
        if not isinstance(package, dict):
            raise RuntimeError("Invalid security-content package entry.")
        relative = Path(str(package.get("path") or ""))
        if not str(relative) or relative.is_absolute() or ".." in relative.parts:
            raise RuntimeError("Unsafe security-content package path.")
        source = pack_dir / relative
        try:
            source.resolve(strict=True).relative_to(pack_dir.resolve(strict=True))
        except (FileNotFoundError, ValueError) as exc:
            raise RuntimeError(f"Security-content package escapes the pack: {package.get('id')}") from exc
        declared_size = int(package.get("size") or -1)
        if not source.is_file() or source.is_symlink() or source.stat().st_size != declared_size:
            raise RuntimeError(f"Security-content package size mismatch: {package.get('id')}")
        if _sha256(source) != str(package.get("sha256") or "").lower():
            raise RuntimeError(f"Security-content package digest mismatch: {package.get('id')}")
        total += declared_size
    if total > GIB:
        raise RuntimeError("Security-content packages exceed the 1 GiB verification limit.")
    return {
        "ok": True,
        "channel": str(manifest.get("channel") or ""),
        "sequence": int(manifest.get("sequence") or 0),
        "version": str(manifest.get("version") or ""),
        "packages": len(packages),
        "bytes": total,
        "manifestSha256": _sha256(manifest_path),
    }


def _content_backend_command(layout: RuntimeLayout, args: list[str], *, volumes: list[str] | None = None) -> dict:
    if _runs_go_set(layout):
        # The Go images have no shell or Python: a one-off app-init container (the api binary, /storage and the env
        # mounted) runs `packetsafari-api content ...`; the verified pack and key come in as read-only mounts.
        command = [*_compose_base_command(layout), "run", "--rm", "-T", "--no-deps", "--pull", "never",
                   "--name", f"packetsafari-ops-content-{os.getpid()}-{secrets.token_hex(4)}",
                   *[part for volume in volumes or [] for part in ("-v", volume)], "app-init", "content", *args]
    else:
        # exec-ok: Python set only (Go set: app-init content above)
        command = [*_compose_base_command(layout), "exec", "-T", active_backend_service(layout), "python3", "-m", "packetsafari.common.security_content_channel", *args]
    result = subprocess.run(command, check=False, capture_output=True, text=True, timeout=300)
    output = result.stdout.strip()
    try:
        payload = json.loads(output or "{}")
    except json.JSONDecodeError:
        try:
            payload = json.loads(output.splitlines()[-1] if output else "{}")
        except json.JSONDecodeError:
            payload = {"status": "error", "stdout": output}
    if result.returncode != 0:
        raise RuntimeError(str(payload.get("error") or result.stderr.strip() or "Security-content backend command failed."))
    return payload


def operate_security_content(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    action = str(args.action)
    if action == "status":
        return _content_backend_command(layout, ["status"])
    if action == "rollback":
        return _content_backend_command(layout, ["rollback"])
    source = str(getattr(args, "pack", "") or getattr(args, "pack_path", "") or "").strip()
    if not source:
        raise RuntimeError("content check/apply/import requires --pack or a pack path with a local path or authenticated URL.")
    public_key = _resolve_release_public_key(layout, getattr(args, "public_key", None))
    if public_key is None:
        trusted_classical = trust_set.active_classical_keys(layout.state_dir)
        public_key = trusted_classical[0] if trusted_classical else None
    if public_key is None:
        raise RuntimeError("No PacketSafari release public key is installed. Pass --public-key.")
    slhdsa_public_key_arg = str(getattr(args, "slhdsa_public_key", "") or "").strip()
    slhdsa_public_key = Path(slhdsa_public_key_arg).expanduser() if slhdsa_public_key_arg else None
    with tempfile.TemporaryDirectory(prefix="packetsafari-content-") as tmp:
        work = Path(tmp)
        archive = materialize_source(
            source,
            work,
            "security-content pack",
            args,
            default_name="security-content-pack.tar.gz",
            max_bytes=GIB + MIB,
        )
        pack_dir = _safe_extract_content_pack(archive, work / "extracted")
        verified = _verify_content_pack(
            pack_dir,
            public_key,
            layout=layout,
            slhdsa_public_key=slhdsa_public_key,
        )
        if action == "check":
            return verified
        if _runs_go_set(layout):
            command_args = ["apply", "--pack-dir", "/content-pack", "--public-key", "/content-release-public.pem"]
            if bool(getattr(args, "allow_downgrade", False)):
                command_args.append("--allow-downgrade")
            pack_dir.chmod(0o755)
            for path in pack_dir.rglob("*"):
                path.chmod(0o755 if path.is_dir() else 0o644)
            work.chmod(0o755)
            activated = _content_backend_command(layout, command_args, volumes=[f"{pack_dir}:/content-pack:ro",
                                                                                f"{public_key}:/content-release-public.pem:ro"])
            return {"verified": verified, "activated": activated}
        container_root = f"/tmp/packetsafari-content-{secrets.token_hex(8)}"
        compose = _compose_base_command(layout)
        try:
            # exec-ok: Python set only (Go set returned above)
            subprocess.run([*compose, "exec", "-T", active_backend_service(layout), "mkdir", "-p", container_root], check=True)
            subprocess.run([*compose, "cp", f"{pack_dir}/.", f"{active_backend_service(layout)}:{container_root}/pack"], check=True)
            subprocess.run([*compose, "cp", str(public_key), f"{active_backend_service(layout)}:{container_root}/release-public.pem"], check=True)
            command_args = ["apply", "--pack-dir", f"{container_root}/pack", "--public-key", f"{container_root}/release-public.pem"]
            if bool(getattr(args, "allow_downgrade", False)):
                command_args.append("--allow-downgrade")
            activated = _content_backend_command(layout, command_args)
        finally:
            # exec-ok: Python set only (Go set returned above)
            subprocess.run([*compose, "exec", "-T", active_backend_service(layout), "rm", "-rf", container_root], check=False)
        return {"verified": verified, "activated": activated}


@contextmanager
def upgrade_cancellation_guard():
    """Route operator signals through recovery, protecting recovery from repeats."""
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}

    def cancel(signum, _frame):
        for sig in previous:
            signal.signal(sig, signal.SIG_IGN)
        print("Upgrade cancellation requested; recovering the previous deployment. Please wait.", file=sys.stderr, flush=True)
        raise KeyboardInterrupt(f"operator cancellation ({signal.Signals(signum).name})")

    try:
        for sig in previous:
            signal.signal(sig, cancel)
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


@contextmanager
def upgrade_lock(layout: RuntimeLayout):
    layout.state_dir.mkdir(parents=True, exist_ok=True)
    with layout.upgrade_lock_path.open("w", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Another PacketSafari install, upgrade, or rollback is already running.") from exc
        handle.write(f"{os.getpid()} {utc_now()}\n")
        handle.flush()
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _compose_logging_args(runtime_env_path: Path) -> list[str]:
    env_values = parse_env_file(runtime_env_path)
    if str(env_values.get("AUDIT_FORWARDING_MODE") or "").strip().lower() == "forwarder_profile":
        return ["--profile", "logging"]
    return []


def _compose_file_args(layout: RuntimeLayout) -> list[str]:
    args = ["-f", str(layout.compose_file)]
    if layout.compose_sizing_file.exists():
        args.extend(["-f", str(layout.compose_sizing_file)])
    return args


def _compose_env_file_args(layout: RuntimeLayout) -> list[str]:
    args = ["--env-file", str(layout.runtime_env_path)]
    if layout.runtime_sizing_env_path.exists():
        args.extend(["--env-file", str(layout.runtime_sizing_env_path)])
    return args


def _compose_base_command(layout: RuntimeLayout) -> list[str]:
    return [
        "docker",
        "compose",
        *_compose_env_file_args(layout),
        *_compose_file_args(layout),
        *_compose_logging_args(layout.runtime_env_path),
    ]


ECR_REGISTRY_RE = re.compile(r"^\d+\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$")


def _image_registry(image: str) -> str:
    first = str(image or "").split("/", 1)[0].strip()
    if "." in first or ":" in first or first == "localhost":
        return first
    return ""


def _rendered_compose_images(layout: RuntimeLayout) -> set[str]:
    if layout.kind == "local-data-root" or not layout.compose_file.exists():
        return set()
    try:
        result = subprocess.run(
            [*_compose_base_command(layout), "config", "--images"],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            return {line.strip() for line in result.stdout.splitlines() if line.strip()}
    except (OSError, subprocess.SubprocessError):
        pass

    images: set[str] = set()
    for path in (layout.compose_file, layout.compose_sizing_file):
        if not path.exists():
            continue
        for match in re.finditer(r"^\s*image:\s*['\"]?([^'\"\s#]+)", path.read_text(encoding="utf-8"), re.MULTILINE):
            images.add(match.group(1).strip())
    return images


def _run_text(command: list[str], *, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=check, capture_output=True, text=True)


def _format_bytes(value: object) -> str:
    try:
        size = float(value or 0)
    except Exception:
        size = 0.0
    units = ["B", "KB", "MB", "GB", "TB"]
    unit = units[0]
    for unit in units:
        if size < 1000 or unit == units[-1]:
            break
        size /= 1000
    if unit == "B":
        return f"{int(size)} {unit}"
    return f"{size:.1f} {unit}"


def _docker_image_id(ref: str) -> str:
    raw = str(ref or "").strip()
    if not raw:
        return ""
    result = _run_text(["docker", "image", "inspect", raw, "--format", "{{.Id}}"])
    if result.returncode != 0:
        return ""
    return result.stdout.strip()


def _docker_container_image_ids() -> set[str]:
    ps = _run_text(["docker", "ps", "-aq"])
    if ps.returncode != 0:
        return set()
    container_ids = [line.strip() for line in ps.stdout.splitlines() if line.strip()]
    if not container_ids:
        return set()
    inspect = _run_text(["docker", "inspect", "--format", "{{.Image}}", *container_ids])
    if inspect.returncode != 0:
        return set()
    return {line.strip() for line in inspect.stdout.splitlines() if line.strip()}


def _image_refs_from_manifest(manifest: dict) -> set[str]:
    refs: set[str] = set()
    for value in _manifest_images(manifest).values():
        if isinstance(value, dict):
            ref = str(value.get("image") or "").strip()
        else:
            ref = str(value or "").strip()
        if ref:
            refs.add(ref)
    return refs


def _active_image_refs(layout: RuntimeLayout) -> set[str]:
    refs = set(_rendered_compose_images(layout))
    refs.update(_image_refs_from_manifest(_read_json(layout.release_manifest_path, {})))
    return refs


def _record_current_image_set(layout: RuntimeLayout, manifest: dict) -> dict[str, object]:
    refs = _image_refs_from_manifest(manifest) or _active_image_refs(layout)
    images: dict[str, dict[str, str]] = {}
    service_refs = _manifest_service_image_refs(manifest)
    if service_refs:
        for service, ref in service_refs.items():
            if not ref:
                continue
            image_id = _docker_image_id(ref)
            images[service] = {"ref": ref, "id": image_id}
    else:
        for index, ref in enumerate(sorted(refs)):
            image_id = _docker_image_id(ref)
            images[f"image_{index + 1}"] = {"ref": ref, "id": image_id}

    entry = {
        "version": str(manifest.get("version") or ""),
        "recordedAt": utc_now(),
        "images": images,
    }
    state = _read_json(layout.deployment_state_path, {})
    retention = state.setdefault("imageRetention", {})
    history = retention.setdefault("history", [])
    if not isinstance(history, list):
        history = []
    version_value = str(entry.get("version") or "")
    history = [
        item
        for item in history
        if not (isinstance(item, dict) and version_value and str(item.get("version") or "") == version_value)
    ]
    history.append(entry)
    retention["history"] = history[-12:]
    retention["updatedAt"] = utc_now()
    _write_json(layout.deployment_state_path, state)
    return entry


def _protected_image_ids(layout: RuntimeLayout, *, keep_deployments: int) -> tuple[set[str], int]:
    protected: set[str] = set(_docker_container_image_ids())
    for ref in _active_image_refs(layout):
        image_id = _docker_image_id(ref)
        if image_id:
            protected.add(image_id)

    state = _read_json(layout.deployment_state_path, {})
    history = ((state.get("imageRetention") or {}).get("history") or []) if isinstance(state, dict) else []
    if not isinstance(history, list):
        history = []
    history_keep = max(0, int(keep_deployments)) + 1
    retained_history = [item for item in history if isinstance(item, dict)][-history_keep:]
    for item in retained_history:
        images = item.get("images") if isinstance(item.get("images"), dict) else {}
        for image in images.values():
            if isinstance(image, dict):
                image_id = str(image.get("id") or "").strip()
                if image_id:
                    protected.add(image_id)
    return protected, len([item for item in history if isinstance(item, dict)])


def _parse_docker_size(value: object) -> int:
    raw = str(value or "").strip()
    if not raw:
        return 0
    match = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?B)$", raw, flags=re.IGNORECASE)
    if not match:
        return 0
    amount = float(match.group(1))
    unit = match.group(2).upper()
    multiplier = {"B": 1, "KB": 1000, "MB": 1000**2, "GB": 1000**3, "TB": 1000**4}.get(unit, 1)
    return int(amount * multiplier)


def _image_repository(ref: object) -> str:
    value = str(ref or "").strip()
    if not value or value == "<none>":
        return ""
    value = value.split("@", 1)[0]
    slash = value.rfind("/")
    colon = value.rfind(":")
    if colon > slash:
        value = value[:colon]
    return value


def _managed_docker_repositories(layout: RuntimeLayout) -> set[str]:
    refs = set(_active_image_refs(layout))
    state = _read_json(layout.deployment_state_path, {})
    history = ((state.get("imageRetention") or {}).get("history") or []) if isinstance(state, dict) else []
    if isinstance(history, list):
        for entry in history:
            images = entry.get("images") if isinstance(entry, dict) else {}
            if not isinstance(images, dict):
                continue
            for image in images.values():
                if isinstance(image, dict):
                    ref = str(image.get("ref") or "").strip()
                    if ref:
                        refs.add(ref)
    return {repository for ref in refs if (repository := _image_repository(ref))}


def _managed_docker_images(layout: RuntimeLayout) -> list[dict[str, object]]:
    repositories = _managed_docker_repositories(layout)
    if not repositories:
        return []
    result = _run_text(["docker", "image", "ls", "--no-trunc", "--digests", "--format", "{{json .}}"])
    if result.returncode != 0:
        return []
    rows_by_id: dict[str, dict[str, object]] = {}
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        image_id = str(parsed.get("ID") or "").strip()
        repository = _image_repository(parsed.get("Repository"))
        if not image_id or repository not in repositories:
            continue
        row = rows_by_id.setdefault(
            image_id,
            {
                "id": image_id,
                "repositories": [],
                "tags": [],
                "digests": [],
                "createdAt": str(parsed.get("CreatedAt") or ""),
                "createdSince": str(parsed.get("CreatedSince") or ""),
                "size": str(parsed.get("Size") or ""),
                "sizeBytes": _parse_docker_size(parsed.get("Size")),
            },
        )
        for key, value in (
            ("repositories", repository),
            ("tags", str(parsed.get("Tag") or "")),
            ("digests", str(parsed.get("Digest") or "")),
        ):
            values = row[key]
            if isinstance(values, list) and value and value != "<none>" and value not in values:
                values.append(value)
    return list(rows_by_id.values())


def _docker_all_image_ids() -> set[str]:
    result = _run_text(["docker", "image", "ls", "-aq", "--no-trunc"])
    if result.returncode != 0:
        return set()
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


def _docker_layer_reclaim_estimate(candidate_ids: set[str], retained_ids: set[str]) -> dict[str, object]:
    if not candidate_ids:
        return {"status": "exact", "method": "overlay2-layerdb", "bytes": 0, "size": _format_bytes(0)}
    all_ids = sorted(candidate_ids | retained_ids)
    inspect = _run_text(["docker", "image", "inspect", *all_ids])
    info = _run_text(["docker", "info", "--format", "{{json .}}"])
    if inspect.returncode != 0 or info.returncode != 0:
        return {"status": "unavailable", "method": "docker-inspect", "bytes": None, "size": "unknown"}
    try:
        images = json.loads(inspect.stdout)
        docker_info = json.loads(info.stdout)
    except json.JSONDecodeError:
        return {"status": "unavailable", "method": "docker-inspect", "bytes": None, "size": "unknown"}
    if str(docker_info.get("Driver") or "") != "overlay2":
        return {
            "status": "unavailable",
            "method": str(docker_info.get("Driver") or "unknown"),
            "bytes": None,
            "size": "unknown",
        }

    candidate_layers: set[str] = set()
    retained_layers: set[str] = set()
    for image in images if isinstance(images, list) else []:
        if not isinstance(image, dict):
            continue
        image_id = str(image.get("Id") or "")
        layers = {
            str(value or "").strip()
            for value in ((image.get("RootFS") or {}).get("Layers") or [])
            if str(value or "").strip()
        }
        if image_id in candidate_ids:
            candidate_layers.update(layers)
        else:
            retained_layers.update(layers)

    docker_root = Path(str(docker_info.get("DockerRootDir") or "/var/lib/docker"))
    layerdb = docker_root / "image" / "overlay2" / "layerdb" / "sha256"
    sizes: dict[str, int] = {}
    try:
        for entry in layerdb.iterdir():
            diff_path = entry / "diff"
            size_path = entry / "size"
            if not diff_path.is_file() or not size_path.is_file():
                continue
            diff_id = diff_path.read_text(encoding="utf-8").strip()
            sizes[diff_id] = max(0, int(size_path.read_text(encoding="utf-8").strip() or 0))
    except (OSError, ValueError):
        return {"status": "unavailable", "method": "overlay2-layerdb", "bytes": None, "size": "unknown"}

    reclaimable_layers = candidate_layers - retained_layers
    unknown_layers = sorted(reclaimable_layers - sizes.keys())
    reclaimable_bytes = sum(sizes.get(layer, 0) for layer in reclaimable_layers)
    return {
        "status": "exact" if not unknown_layers else "partial",
        "method": "overlay2-layerdb",
        "bytes": reclaimable_bytes,
        "size": _format_bytes(reclaimable_bytes),
        "candidateLayerCount": len(candidate_layers),
        "reclaimableLayerCount": len(reclaimable_layers),
        "unknownLayerCount": len(unknown_layers),
    }


def docker_image_retention_health(layout: RuntimeLayout, *, keep_deployments: int = DEFAULT_IMAGE_RETENTION_KEEP_DEPLOYMENTS) -> dict[str, object]:
    if shutil.which("docker") is None:
        return {"ok": True, "skipped": True, "reason": "docker_missing", "candidates": []}
    keep = max(0, int(keep_deployments))
    protected, recorded_deployments = _protected_image_ids(layout, keep_deployments=keep)
    managed = _managed_docker_images(layout)
    candidates = [row for row in managed if str(row.get("id") or "") not in protected]
    candidate_ids = {str(row.get("id") or "") for row in candidates if str(row.get("id") or "")}
    all_image_ids = _docker_all_image_ids() or set(protected)
    reclaim = _docker_layer_reclaim_estimate(candidate_ids, all_image_ids - candidate_ids)
    virtual_bytes = sum(int(row.get("sizeBytes") or 0) for row in candidates)
    reclaim_bytes = reclaim.get("bytes") if isinstance(reclaim.get("bytes"), int) else None
    safe_to_prune = recorded_deployments >= keep + 1
    return {
        "ok": not candidates,
        "managedImageCount": len(managed),
        "candidateCount": len(candidates),
        "candidateBytes": reclaim_bytes,
        "candidateSize": reclaim.get("size") or "unknown",
        "candidateVirtualBytes": virtual_bytes,
        "candidateVirtualSize": _format_bytes(virtual_bytes),
        "reclaimEstimate": reclaim,
        "keepDeployments": keep,
        "recordedDeployments": recorded_deployments,
        "safeToPrune": safe_to_prune,
        "message": (
            f"{len(candidates)} unprotected PacketSafari images can be removed while keeping the current plus last {keep} recorded deployments."
            if candidates and safe_to_prune
            else (
                f"{len(candidates)} unprotected PacketSafari images were found, but packetsafari-ops has only {recorded_deployments} recorded deployment image sets; recording more upgrades before automatic pruning is safer."
                if candidates
                else "No unprotected PacketSafari images need cleanup."
            )
        ),
        "candidateIds": [str(row.get("id") or "") for row in candidates if str(row.get("id") or "")],
        "candidates": candidates[:50],
    }


def prune_old_docker_images(layout: RuntimeLayout, *, keep_deployments: int = DEFAULT_IMAGE_RETENTION_KEEP_DEPLOYMENTS) -> dict[str, object]:
    health = docker_image_retention_health(layout, keep_deployments=keep_deployments)
    if not health.get("candidateCount"):
        return {"status": "noop", **health}
    if not health.get("safeToPrune"):
        return {"status": "blocked", **health}
    ids = [str(value or "") for value in health.get("candidateIds", []) if str(value or "")]
    if not ids:
        return {"status": "noop", **health}
    result = _run_text(["docker", "image", "rm", *ids])
    return {
        "status": "ok" if result.returncode == 0 else "failed",
        **health,
        "removedIds": ids,
        "stdout": result.stdout.strip(),
        "stderr": result.stderr.strip(),
    }


def maybe_offer_docker_image_prune(args, layout: RuntimeLayout) -> dict[str, object]:
    if bool(getattr(args, "skip_image_retention_check", False)):
        return {"skipped": True, "reason": "disabled"}
    keep = max(0, int(getattr(args, "image_retention_keep", DEFAULT_IMAGE_RETENTION_KEEP_DEPLOYMENTS) or 0))
    health = docker_image_retention_health(layout, keep_deployments=keep)
    if bool(getattr(args, "prune_old_images", False)):
        return prune_old_docker_images(layout, keep_deployments=keep)
    if not health.get("candidateCount"):
        return health
    return health


def healthcheck_deployment(args) -> dict[str, object]:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    profile = str(getattr(args, "profile", "") or _active_deployment_profile(layout))
    setattr(args, "profile", profile)
    doctor = doctor_deployment(args)
    image_retention = maybe_offer_docker_image_prune(args, layout)
    ok = bool(doctor.get("ok")) and not (image_retention.get("status") == "failed")
    return {
        "ok": ok,
        "profile": profile,
        "runtimeRoot": str(layout.runtime_root),
        "doctor": doctor,
        "imageRetention": image_retention,
    }


def format_healthcheck_report(payload: dict[str, object]) -> str:
    lines = [
        "PacketSafari healthcheck",
        f"Profile: {payload.get('profile')}",
        f"Runtime root: {payload.get('runtimeRoot')}",
        "",
    ]
    doctor = payload.get("doctor") if isinstance(payload.get("doctor"), dict) else {}
    checks = doctor.get("checks") if isinstance(doctor.get("checks"), list) else []
    lines.append("Checks:")
    for check in checks:
        if not isinstance(check, dict):
            continue
        marker = (
            "fail"
            if not check.get("ok")
            else ("warn" if check.get("warning") else "ok")
        )
        detail = str(check.get("message") or check.get("error") or "").strip()
        suffix = f" - {detail}" if detail else ""
        lines.append(f"  [{marker}] {check.get('name')}{suffix}")
    image_retention = payload.get("imageRetention") if isinstance(payload.get("imageRetention"), dict) else {}
    lines.append("")
    lines.append("Docker image retention:")
    lines.append(f"  {image_retention.get('message') or 'No image retention data.'}")
    if image_retention.get("candidateCount"):
        lines.append(f"  Candidates: {image_retention.get('candidateCount')} ({image_retention.get('candidateSize')})")
        lines.append(f"  Keep policy: current + last {image_retention.get('keepDeployments')} recorded deployments")
        if not image_retention.get("safeToPrune"):
            lines.append("  Action: report only until enough deployment image history has been recorded.")
    lines.append("")
    lines.append(f"Overall: {'ok' if payload.get('ok') else 'needs attention'}")
    return "\n".join(lines)


def ensure_ecr_credential_helper_ready(layout: RuntimeLayout) -> None:
    ecr_registries = sorted(
        registry
        for registry in {_image_registry(image) for image in _rendered_compose_images(layout)}
        if ECR_REGISTRY_RE.match(registry)
    )
    if not ecr_registries:
        return

    docker_config_path = Path(os.getenv("DOCKER_CONFIG") or "/root/.docker") / "config.json"
    if shutil.which("docker-credential-ecr-login") is None:
        raise RuntimeError(
            "SaaS image pull requires Docker ECR authentication, but docker-credential-ecr-login is not installed. "
            "Install the amazon-ecr-credential-helper package and configure /root/.docker/config.json before retrying."
        )
    if not docker_config_path.exists():
        raise RuntimeError(
            f"SaaS image pull requires Docker ECR authentication for {', '.join(ecr_registries)}, but "
            f"{docker_config_path} is missing. Install amazon-ecr-credential-helper and configure "
            '/root/.docker/config.json with {"credsStore":"ecr-login"} or per-registry credHelpers.'
        )
    try:
        docker_config = json.loads(docker_config_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"SaaS image pull requires Docker ECR authentication, but {docker_config_path} is not valid JSON. "
            "Install amazon-ecr-credential-helper and fix /root/.docker/config.json before retrying."
        ) from exc

    cred_helpers = docker_config.get("credHelpers")
    if str(docker_config.get("credsStore") or "").strip() == "ecr-login":
        return
    if isinstance(cred_helpers, dict):
        missing = [registry for registry in ecr_registries if str(cred_helpers.get(registry) or "").strip() != "ecr-login"]
    else:
        missing = ecr_registries
    if missing:
        raise RuntimeError(
            "SaaS image pull requires Docker ECR authentication via amazon-ecr-credential-helper. "
            f"Configure /root/.docker/config.json with credsStore=ecr-login or credHelpers for: {', '.join(missing)}."
        )


_TRANSIENT_DOCKER_ERRORS = (
    "unexpected eof",
    "eof",
    "connection reset",
    "broken pipe",
    "cannot connect to the docker daemon",
    "temporarily unavailable",
    "context deadline exceeded",
    "client.timeout",
    "connection refused",
)


def _run_docker_compose_with_retry(
    command: list[str],
    *,
    cwd: Path | None = None,
    attempts: int = 3,
    backoff_seconds: float = 3.0,
) -> None:
    last_exc: subprocess.CalledProcessError | None = None
    for attempt in range(1, max(1, attempts) + 1):
        result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
        if result.stdout:
            sys.stdout.write(result.stdout)
            sys.stdout.flush()
        if result.stderr:
            sys.stderr.write(result.stderr)
            sys.stderr.flush()
        if result.returncode == 0:
            return
        last_exc = subprocess.CalledProcessError(result.returncode, command, output=result.stdout, stderr=result.stderr)
        combined = f"{result.stderr or ''}\n{result.stdout or ''}".lower()
        transient = any(token in combined for token in _TRANSIENT_DOCKER_ERRORS)
        if not transient or attempt >= attempts:
            raise last_exc
        delay = backoff_seconds * attempt
        print(
            f"Transient Docker daemon error during compose command (attempt {attempt}/{attempts}); retrying in {delay:.0f}s...",
            file=sys.stderr,
            flush=True,
        )
        time.sleep(delay)
    if last_exc is not None:
        raise last_exc


def docker_compose_up(layout: RuntimeLayout, *, services: list[str] | None = None, pull_policy: str | None = None,
                      force_recreate: bool = False) -> None:
    if layout.kind == "local-data-root":
        repo_root = app_repo_root()
        if repo_root is None:
            raise RuntimeError("Unable to locate the PacketSafari app repo for local dev compose operations.")
        command = [
            "docker",
            "compose",
            "--env-file",
            str(layout.runtime_env_path),
            "--profile",
            "production",
            "-f",
            str(repo_root / "docker-compose-dev.yml"),
            "up",
            "-d",
        ]
        if pull_policy:
            command.extend(["--pull", pull_policy])
        if force_recreate:
            command.extend(["--force-recreate", *(["--no-deps"] if services else [])])
        if services:
            command.extend(services)
        _run_docker_compose_with_retry(command, cwd=repo_root)
        return
    command = [*_compose_base_command(layout), "up", "-d"]
    if pull_policy:
        command.extend(["--pull", pull_policy])
    if force_recreate:
        command.extend(["--force-recreate", *(["--no-deps"] if services else [])])
    if services:
        command.extend(services)
    if not services or any(service in ("packet-engine", "packet-gateway") for service in services):
        retire_stale_engine_containers(layout)
    if not services or any(service in ("app", "app-init", "backend", "worker") for service in services):
        retire_other_service_set_containers(layout)
    retire_egress_helpers(layout)
    ensure_journald_retention_config()
    _run_docker_compose_with_retry(command)
    if not services:
        retire_unrendered_containers(layout, reason="compose up of the whole rendered set")


RETIRED_EGRESS_SERVICES = ("egress-dns", "egress-firewall")
RETIRED_EGRESS_CHAIN = "PACKETSAFARI_EGRESS_ENFORCE"


def _app_network_needs_recreate(layout: RuntimeLayout) -> bool:
    result = subprocess.run([*_compose_base_command(layout), "config", "--format", "json"],
                            check=False, capture_output=True, text=True)
    if getattr(result, "returncode", 1) != 0:
        return False
    try:
        network = (json.loads(result.stdout).get("networks") or {}).get("packetsafari") or {}
    except (TypeError, ValueError):
        return False
    if not network.get("internal") or not network.get("name"):
        return False
    probe = subprocess.run(["docker", "network", "inspect", "--format", "{{.Internal}}", str(network["name"])],
                           check=False, capture_output=True, text=True)
    return getattr(probe, "returncode", 1) == 0 and str(getattr(probe, "stdout", "")).strip() == "false"


def retire_egress_helpers(layout: RuntimeLayout) -> list[str]:
    if layout.kind == "local-data-root":
        return []
    if any(service in _rendered_compose_services(layout) for service in RETIRED_EGRESS_SERVICES):
        return []
    retired: list[str] = []
    for service in RETIRED_EGRESS_SERVICES:
        container = f"packetsafari-{service}"
        probe = subprocess.run(
            ["docker", "container", "inspect", "--format", '{{ index .Config.Labels "com.docker.compose.service" }}', container],
            check=False, capture_output=True, text=True,
        )
        if getattr(probe, "returncode", 1) != 0 or str(getattr(probe, "stdout", "")).strip() != service:
            continue
        subprocess.run(["docker", "rm", "-f", container], check=True, stdout=subprocess.DEVNULL)
        retired.append(container)
    if shutil.which("iptables") and subprocess.run(["iptables", "-n", "-L", RETIRED_EGRESS_CHAIN], check=False,
                                                   capture_output=True).returncode == 0:
        for _ in range(8):
            if subprocess.run(["iptables", "-D", "DOCKER-USER", "-j", RETIRED_EGRESS_CHAIN], check=False,
                              capture_output=True).returncode != 0:
                break
        subprocess.run(["iptables", "-F", RETIRED_EGRESS_CHAIN], check=False, capture_output=True)
        subprocess.run(["iptables", "-X", RETIRED_EGRESS_CHAIN], check=False, capture_output=True)
        retired.append(f"iptables chain {RETIRED_EGRESS_CHAIN}")
    if _app_network_needs_recreate(layout):
        subprocess.run([*_compose_base_command(layout), "down", "--remove-orphans"], check=True)
        retired.append("network packetsafari (recreated as internal)")
    if retired:
        print(f"PacketSafari: network isolation replaces the egress DNS and firewall helpers; removed {', '.join(retired)}.",
              file=sys.stderr)
    return retired


def retire_stale_engine_containers(layout: RuntimeLayout) -> list[str]:
    """Stop and remove engine service containers under the name the rendered Compose file no longer uses.

    The rename packet-gateway -> packet-engine (and a rollback across it) changes the service
    and container name but keeps the static address (172.20.0.23, green 172.20.0.31). Compose
    does not touch a container of a service its file no longer declares, so the old one would
    keep the address and the new service could not start. Only containers Compose created for
    that service are removed; they hold no state (the storage volume stays).
    """
    from .compose_defaults import ENGINE_SERVICES

    if layout.kind == "local-data-root":
        return []
    present = [service for service in ENGINE_SERVICES if service in _rendered_compose_services(layout)]
    if len(present) != 1:
        return []
    stale = next(service for service in ENGINE_SERVICES if service != present[0])
    removed: list[str] = []
    for service in (stale, f"{stale}-green"):
        container = f"packetsafari-{service}"
        probe = subprocess.run(
            ["docker", "container", "inspect", "--format", '{{ index .Config.Labels "com.docker.compose.service" }}', container],
            check=False, capture_output=True, text=True,
        )
        if getattr(probe, "returncode", 1) != 0 or str(getattr(probe, "stdout", "")).strip() != service:
            continue
        subprocess.run(["docker", "stop", "--time", "15", container], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["docker", "rm", container], check=True, stdout=subprocess.DEVNULL)
        removed.append(container)
    if removed:
        print(f"PacketSafari: removed {', '.join(removed)}; the engine service now runs as {present[0]}.", file=sys.stderr)
    return removed


UNRENDERED_RECORD = "unrendered-containers.json"


def _project_containers(layout: RuntimeLayout) -> list[dict]:
    """Containers of this host's Compose project (same project label as a container of a rendered service)."""
    rendered = _compose_service_names(layout)
    listing = subprocess.run(["docker", "ps", "-a", "--filter", "name=^packetsafari-", "--format", "{{.Names}}"],
                             check=False, capture_output=True, text=True)
    names = [n for n in str(getattr(listing, "stdout", "")).split() if n]
    if not names:
        return []
    fmt = ('{{.Name}}|{{ index .Config.Labels "com.docker.compose.project" }}|{{ index .Config.Labels "com.docker.compose.service" }}'
           '|{{.State.Running}}|{{.HostConfig.RestartPolicy.Name}}|{{.Config.Image}}')
    probe = subprocess.run(["docker", "container", "inspect", "--format", fmt, *names], check=False, capture_output=True, text=True)
    rows = []
    for line in str(getattr(probe, "stdout", "")).splitlines():
        parts = line.split("|")
        if len(parts) != 6 or not parts[1] or not parts[2]:
            continue
        rows.append({"name": parts[0].lstrip("/"), "project": parts[1], "service": parts[2], "running": parts[3] == "true",
                     "restart": parts[4] or "no", "image": parts[5], "rendered": parts[2] in rendered})
    projects = {row["project"] for row in rows if row["rendered"]}
    return [row for row in rows if row["project"] in projects] if len(projects) == 1 else []


def unrendered_containers(layout: RuntimeLayout) -> list[dict]:
    """Project containers whose service the rendered Compose file no longer declares."""
    if layout.kind == "local-data-root" or not layout.compose_file.exists():
        return []
    return [row for row in _project_containers(layout) if not row["rendered"]]


def retire_unrendered_containers(layout: RuntimeLayout, *, reason: str) -> list[dict]:
    """ng hosts, after every update, rollback or layout change: a container the new release no longer renders (the
    split worker after a switch to role all, a frontend after the edge change, redis from older lines) still exists
    with its restart policy and would come back after a host or Docker restart and act next to the new set.
    Stop it with restart off and record it. Nothing is removed here: the record keeps it through the rollback
    window (a rollback renders it again and Compose recreates or starts it)."""
    if host_release_line(layout) != "ng":
        return []
    retired = []
    for row in unrendered_containers(layout):
        if not row["running"] and row["restart"] == "no":
            continue
        subprocess.run(["docker", "update", "--restart=no", row["name"]], check=False, capture_output=True)
        if row["running"]:
            grace = "150" if row["service"].split("-green")[0] in ("worker", "agent-runner") else "30"
            subprocess.run(["docker", "stop", "--time", grace, row["name"]], check=False, capture_output=True)
        retired.append({**row, "stoppedAt": datetime.now(timezone.utc).isoformat(), "reason": reason,
                        "release": _current_release_version(layout)})
    if retired:
        record = layout.state_dir / UNRENDERED_RECORD
        data = _read_json(record, {"containers": []})
        data.setdefault("containers", []).extend(retired)
        _write_json(record, data)
        print("PacketSafari: stopped containers this release no longer runs (restart off, kept through the rollback "
              f"window): {', '.join(row['name'] for row in retired)}.", file=sys.stderr)
    return retired


def retire_other_service_set_containers(layout: RuntimeLayout) -> list[str]:
    """Stop and remove the containers of the service set the rendered Compose file no longer uses.

    A release that switches between the Python set (backend, worker, agent-stream-gateway,
    redis) and the Go set (app, app-init, worker, agent-runner), or a rollback
    across that switch, leaves the other set's containers out of the file: Compose stop and
    up no longer reach them, and an old worker would keep taking jobs. Only containers
    Compose created for those services are removed; volumes stay (the Redis volume is kept
    for a rollback to a Python release).
    """
    from .compose_defaults import GO_ONLY_SERVICES, PYTHON_ONLY_SERVICES

    if layout.kind == "local-data-root":
        return []
    rendered = _compose_service_names(layout)
    # Both sets call their worker "worker": Compose recreates that container with the new set's definition.
    if "app" in rendered and "backend" not in rendered:
        stale = PYTHON_ONLY_SERVICES
    elif "backend" in rendered and "app" not in rendered:
        stale = GO_ONLY_SERVICES
    else:
        return []
    removed: list[str] = []
    for service in stale:
        for name in (service, f"{service}-green"):
            container = f"packetsafari-{name}"
            probe = subprocess.run(
                ["docker", "container", "inspect", "--format", '{{ index .Config.Labels "com.docker.compose.service" }}', container],
                check=False, capture_output=True, text=True,
            )
            if getattr(probe, "returncode", 1) != 0 or str(getattr(probe, "stdout", "")).strip() != name:
                continue
            grace = "150" if service in ("worker", "agent-runner") else "15"
            subprocess.run(["docker", "stop", "--time", grace, container], check=True, stdout=subprocess.DEVNULL)
            subprocess.run(["docker", "rm", container], check=True, stdout=subprocess.DEVNULL)
            removed.append(container)
    if removed:
        print(f"PacketSafari: removed {', '.join(removed)}; this release runs the "
              f"{'Go' if stale is PYTHON_ONLY_SERVICES else 'Python'} service set.", file=sys.stderr)
    return removed


def docker_compose_pull(layout: RuntimeLayout) -> None:
    if layout.kind == "local-data-root":
        return
    subprocess.run([*_compose_base_command(layout), "pull"], check=True)


def _rendered_compose_services(layout: RuntimeLayout) -> set[str]:
    if not layout.compose_file.exists():
        return set()
    services: set[str] = set()
    in_services = False
    for raw_line in layout.compose_file.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if raw_line == "services:":
            in_services = True
            continue
        if in_services and raw_line and not raw_line.startswith(" "):
            break
        if not in_services:
            continue
        match = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", raw_line)
        if match:
            services.add(match.group(1))
    return services


def _compose_service_names(layout: RuntimeLayout) -> set[str]:
    """Service names of the active Compose file: the rendered YAML, or the JSON file a host with
    generation updates serves (rolling_update.Runtime.render)."""
    if not isinstance(getattr(layout, "compose_file", None), Path):
        return set()
    services = _rendered_compose_services(layout)
    if services or not layout.compose_file.exists():
        return services
    try:
        rendered = json.loads(layout.compose_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    return set(rendered.get("services") or {}) if isinstance(rendered, dict) else set()


def _runs_go_set(layout: RuntimeLayout) -> bool:
    """True when the active Compose file runs the Go set (app, no Python backend)."""
    services = _compose_service_names(layout)
    return "app" in services and "backend" not in services


def _present_compose_services(layout: RuntimeLayout, services: list[str] | None) -> list[str] | None:
    if not services or layout.kind == "local-data-root":
        return services
    present = _rendered_compose_services(layout)
    if not present:
        return services
    return [service for service in services if service in present]


def docker_compose_stop(layout: RuntimeLayout, *, services: list[str] | None = None, timeout: int = 120) -> None:
    services = _present_compose_services(layout, services)
    if services == []:
        return
    cwd: Path | None = None
    if layout.kind == "local-data-root":
        repo_root = app_repo_root()
        if repo_root is None:
            raise RuntimeError("Unable to locate the PacketSafari app repo for local dev compose operations.")
        compose_command = [
            "docker",
            "compose",
            "--env-file",
            str(layout.runtime_env_path),
            "--profile",
            "production",
            "-f",
            str(repo_root / "docker-compose-dev.yml"),
        ]
        cwd = repo_root
    else:
        compose_command = _compose_base_command(layout)

    # Do not pass `docker compose stop -t` here. That option overrides each
    # service's stop_grace_period, which made a non-responsive service delay an
    # upgrade for the full 120-second host watchdog instead of its configured
    # five seconds. Keep `timeout` solely as a guard against Compose or Docker
    # itself hanging; normal container termination follows the rendered
    # service-specific grace periods.
    command = [*compose_command, "stop"]
    if services:
        command.extend(services)
    try:
        subprocess.run(command, check=True, timeout=timeout, cwd=cwd)
    except subprocess.TimeoutExpired:
        kill_command = [*compose_command, "kill"]
        if services:
            kill_command.extend(services)
        subprocess.run(kill_command, check=True, cwd=cwd)


class UpgradeProcessNotStopped(RuntimeError):
    """Automatic restore is unsafe while a one-off may still mutate data."""


def docker_compose_run(
    layout: RuntimeLayout,
    service: str,
    args: list[str],
    *,
    extra_volumes: list[str] | None = None,
    stdin_path: Path | None = None,
    stdout_path: Path | None = None,
    log_output: bool = False,
    compose_command: list[str] | None = None,
    container_name: str | None = None,
    entrypoint: str | None = None,
) -> None:
    container_name = container_name or f"packetsafari-ops-{os.getpid()}-{secrets.token_hex(4)}"
    command = [
        *(compose_command if compose_command is not None else _compose_base_command(layout)),
        "run",
        "--rm",
        "--name", container_name,
        "--no-deps",
        "--pull",
        "never",
    ]
    if entrypoint:
        command.extend(["--entrypoint", entrypoint])
    for volume in extra_volumes or []:
        command.extend(["-v", volume])
    command.extend([service, *args])
    stdin = stdin_path.open("rb") if stdin_path else None
    stdout = _open_private_write(stdout_path) if stdout_path else None
    try:
        subprocess.run(command, check=True, stdin=stdin,
                       stdout=stdout if stdout is not None else (sys.stderr if log_output else None))
    except (Exception, KeyboardInterrupt):
        # Killing the attached Docker CLI does not prove the one-off stopped.
        # In particular a migration must stop before rollback touches its DB.
        try:
            subprocess.run(["docker", "rm", "-f", container_name], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
            remaining = subprocess.run(
                ["docker", "ps", "-a", "--filter", f"name=^/{container_name}$", "--format", "{{.ID}}"],
                check=True, capture_output=True, text=True, timeout=10,
            )
            if remaining.stdout.strip():
                raise RuntimeError("container is still present")
        except Exception as cleanup_exc:
            raise UpgradeProcessNotStopped(
                f"Cannot verify one-off {container_name} stopped; automatic restore refused."
            ) from cleanup_exc
        raise
    finally:
        if stdin:
            stdin.close()
        if stdout:
            stdout.close()


def docker_compose_exec(
    layout: RuntimeLayout,
    service: str,
    args: list[str],
    *,
    stdout_path: Path | None = None,
    stdin_path: Path | None = None,
    env: dict[str, str] | None = None,
) -> None:
    # exec-ok: generic helper; every caller is checked at its own call site
    command = [*_compose_base_command(layout), "exec", "-T"]
    for key, value in (env or {}).items():
        command.extend(["-e", f"{key}={value}"])
    command.extend([service, *args])
    stdin = stdin_path.open("rb") if stdin_path else None
    stdout = _open_private_write(stdout_path) if stdout_path else None
    try:
        subprocess.run(command, check=True, stdin=stdin, stdout=stdout)
    finally:
        if stdin:
            stdin.close()
        if stdout:
            stdout.close()


def docker_compose_restart(layout: RuntimeLayout, *, services: list[str] | None = None) -> None:
    if layout.kind == "local-data-root":
        repo_root = app_repo_root()
        if repo_root is None:
            raise RuntimeError("Unable to locate the PacketSafari app repo for local dev compose operations.")
        command = [
            "docker",
            "compose",
            "--env-file",
            str(layout.runtime_env_path),
            "--profile",
            "production",
            "-f",
            str(repo_root / "docker-compose-dev.yml"),
            "restart",
        ]
        if services:
            command.extend(services)
        subprocess.run(command, check=True, cwd=repo_root)
        return
    command = [
        "docker",
        "compose",
        "--env-file",
        str(layout.runtime_env_path),
        *_compose_file_args(layout),
        *_compose_logging_args(layout.runtime_env_path),
        "restart",
    ]
    if services:
        command.extend(services)
    subprocess.run(command, check=True)


def docker_exec_backend(layout: RuntimeLayout, args: list[str]) -> None:
    # exec-ok: Python set only helper (set_password uses app-init on the Go set)
    subprocess.run([*_compose_base_command(layout), "exec", "-T", active_backend_service(layout), *args], check=True)


def write_runtime_env(
    layout: RuntimeLayout,
    logging_values: dict[str, str],
    *,
    onboarding_mode: bool,
    connectivity_policy: str = "connected",
) -> None:
    connectivity_policy = str(connectivity_policy or "connected").strip().lower()
    if connectivity_policy not in CONNECTIVITY_POLICIES:
        raise RuntimeError(f"Unsupported connectivity policy: {connectivity_policy}")
    if connectivity_policy == "airgapped" and layout.license_token_path.exists():
        verify_license(layout.license_token_path, layout.license_public_key_path, layout=layout)
        claims = _license_payload(layout.license_token_path)
        if claims.get("schema_version") == 4 and claims.get("edition") != "onprem_airgapped":
            raise RuntimeError("This product license does not include the Air-Gapped edition.")
    onboarding_value = quote_env_value("true" if onboarding_mode else "false")
    postgres_db = "packetsafari"
    postgres_user = "packetsafari"
    postgres_password = secrets.token_urlsafe(32)
    redis_password = secrets.token_urlsafe(32)
    jwt_secret = secrets.token_urlsafe(64)
    mfa_secret_key = secrets.token_urlsafe(64)
    organization_secret_key = secrets.token_urlsafe(64)
    agent_stream_ticket_secret = secrets.token_urlsafe(64)
    packet_engine_token_secret = secrets.token_urlsafe(64)
    lines = [
        "# Managed by PacketSafari on-prem Python operations.",
        "# Finalize onboarding writes the managed runtime env, then the first admin is created manually from inside the backend container.",
        f'PACKETSAFARI_ONPREM_ENABLED="true"',
        f"PACKETSAFARI_ONPREM_ONBOARDING_ENABLED={onboarding_value}",
        f'PACKETSAFARI_ONPREM_RUNTIME_DIR={quote_env_value(str(layout.container_runtime_root))}',
        f'PACKETSAFARI_ONPREM_STATE_PATH={quote_env_value(str(layout.container_runtime_root / "state" / "deployment-state.json"))}',
        f'PACKETSAFARI_ONPREM_ENV_PATH={quote_env_value(str(layout.container_runtime_root / "env" / "runtime.env"))}',
        f'PACKETSAFARI_ONPREM_SECRETS_DIR={quote_env_value(str(layout.container_runtime_root / "secrets"))}',
        f'PACKETSAFARI_ONPREM_RELEASE_MANIFEST_PATH={quote_env_value(str(layout.container_runtime_root / "state" / "release-manifest.json"))}',
        f'PACKETSAFARI_ONPREM_TARGET_RELEASE_MANIFEST_PATH={quote_env_value(str(layout.container_runtime_root / "state" / "target-release-manifest.json"))}',
        f'PACKETSAFARI_ONPREM_LICENSE_PATH={quote_env_value(str(layout.container_runtime_root / "state" / "license-token.json"))}',
        f'PACKETSAFARI_ONPREM_LICENSE_PUBLIC_KEY_PATH={quote_env_value(str(layout.container_runtime_root / "state" / "license-public.pem"))}',
        f'PACKETSAFARI_ONPREM_HELPER_STATUS_PATH={quote_env_value(str(layout.container_runtime_root / "state" / "helper-status.json"))}',
        'PACKETSAFARI_ONPREM_RENEWAL_CONTACT="contact@packetsafari.com"',
        f"POSTGRES_DB={quote_env_value(postgres_db)}",
        f"POSTGRES_USER={quote_env_value(postgres_user)}",
        f"POSTGRES_PASSWORD={quote_env_value(postgres_password)}",
        'PACKETSAFARI_RUNTIME_POSTGRES_ENABLED="true"',
        f"PACKETSAFARI_RUNTIME_POSTGRES_URL={quote_env_value(f'postgresql+psycopg2://{postgres_user}:{postgres_password}@postgres:5432/{postgres_db}')}",
        f"REDIS_PASSWORD={quote_env_value(redis_password)}",
        f"PACKETSAFARI_RUNTIME_REDIS_PASSWORD={quote_env_value(redis_password)}",
        'PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_HOST="redis"',
        'PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_PORT="6379"',
        'PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_DB="0"',
        f"PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_PASSWORD={quote_env_value(redis_password)}",
        'PACKETSAFARI_RUNTIME_CACHE_REDIS_HOST="redis"',
        'PACKETSAFARI_RUNTIME_CACHE_REDIS_PORT="6379"',
        'PACKETSAFARI_RUNTIME_CACHE_REDIS_DB="0"',
        f"PACKETSAFARI_RUNTIME_CACHE_REDIS_PASSWORD={quote_env_value(redis_password)}",
        'PACKETSAFARI_RUNTIME_CHECKPOINT_REDIS_DB="0"',
        'PACKETSAFARI_PUBLIC_BASE_URL=""',
        'CORS_ALLOWED_ORIGINS=""',
        # Fresh on-prem installs commonly start over plain HTTP on an appliance
        # IP address. Secure cookies would not be sent by browsers in that mode.
        # Operators should set this to true when publishing PacketSafari behind
        # HTTPS.
        'PACKETSAFARI_AUTH_COOKIE_SECURE="false"',
        'NUXT_PUBLIC_API_BASE="/api/v2/"',
        'NUXT_PUBLIC_PACKET_WS_URL=""',
        f"PACKETSAFARI_AUTH_JWT_SECRET_KEY={quote_env_value(jwt_secret)}",
        f"PACKETSAFARI_AUTH_MFA_SECRET_KEY={quote_env_value(mfa_secret_key)}",
        f"PACKETSAFARI_ORGANIZATION_SECRET_KEY={quote_env_value(organization_secret_key)}",
        f"AI_AGENT_STREAM_TICKET_SECRET={quote_env_value(agent_stream_ticket_secret)}",
        'AI_AGENT_STREAM_GATEWAY_INTERNAL_URL="http://agent-stream-gateway:8091"',
        'AI_AGENT_STREAM_TICKET_TTL_SECONDS="30"',
        f"PACKETSAFARI_CAPTURE_SHARKD_JWT_SECRET={quote_env_value(packet_engine_token_secret)}",
        f"SHARKD_JWT_SECRET={quote_env_value(packet_engine_token_secret)}",
    ]
    for key, value in logging_values.items():
        lines.append(f"{key}={quote_env_value(value)}")
    lines.extend(
        [
        'PACKETSAFARI_FEATURE_SAAS_PAYWALL_ENABLED="false"',
        f"PACKETSAFARI_CONNECTIVITY_POLICY={quote_env_value(connectivity_policy)}",
    ]
    )
    layout.runtime_env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    grant_app_state_files(layout)
    # The compose template mounts ironproxy.env into egress-proxy (env_file); without it `compose up` fails
    # (baseline drill on gaia, 3 Dec 2026). Upstream provider secrets go here later (config prompt-env / egress).
    if not layout.ironproxy_env_path.exists():
        write_env_file(
            layout.ironproxy_env_path,
            {},
            header_lines=[
                "# Managed by PacketSafari ops.",
                "# Upstream egress proxy secrets. Mount only into egress-proxy.",
            ],
        )
        layout.ironproxy_env_path.chmod(0o600)


def _release_version(manifest_path: Path) -> str:
    manifest = _read_json(manifest_path, {})
    return str((manifest or {}).get("version") or "")


def _active_deployment_profile(layout: RuntimeLayout) -> str:
    state = _read_json(layout.deployment_state_path, {})
    deployment = state.get("deployment") if isinstance(state.get("deployment"), dict) else {}
    installed_profile = str(deployment.get("profile") or "").strip().lower()
    if installed_profile in DEPLOYMENT_PROFILES:
        return installed_profile
    mode = str(deployment.get("mode") or "").strip().lower()
    if mode == "saas":
        return "saas"
    if mode in {"normal", "onboarding", "onprem"}:
        return "onprem"
    if (layout.secrets_dir / "saas-operator-token").exists():
        return "saas"
    active_manifest = _read_json(layout.release_manifest_path, {})
    manifest_profile = str(active_manifest.get("targetProfile") or "").strip().lower()
    if manifest_profile in DEPLOYMENT_PROFILES:
        return manifest_profile
    return "onprem"


def _requested_or_active_profile(args, layout: RuntimeLayout) -> str:
    raw = str(getattr(args, "profile", "") or "").strip().lower()
    if raw:
        if raw not in DEPLOYMENT_PROFILES:
            raise RuntimeError(f"Unsupported deployment profile: {raw}")
        return raw
    return _active_deployment_profile(layout)


def _update_manifest_source(args, layout: RuntimeLayout) -> str:
    explicit = str(getattr(args, "manifest_url", "") or "").strip()
    if explicit:
        return explicit
    for key in ("PACKETSAFARI_UPDATE_MANIFEST_URL", "PACKETSAFARI_RELEASE_MANIFEST_URL"):
        value = str(os.getenv(key) or "").strip()
        if value:
            return value
    active_manifest = _read_json(layout.release_manifest_path, {})
    profile = _requested_or_active_profile(args, layout)
    line = host_release_line(layout) if profile != "saas" else "legacy"
    update_value = str((active_manifest.get("update") or {}).get("manifestUrl") or "").strip()
    if update_value:
        # Release round 1: an ng host never follows a manifest URL into the legacy channel tree.
        if line == "ng" and "/channels/onprem/" in update_value:
            raise RuntimeError(f"The installed release points updates at the legacy channel tree ({update_value}); "
                               "this ng host refuses it. Pass --manifest-url for an ng release.")
        return update_value
    if profile == "saas":
        channel = str(getattr(args, "channel", "") or "stable").strip()
        platform = str(getattr(args, "platform", "") or DEFAULT_UPDATE_PLATFORM).strip()
        bucket = str(os.getenv("PACKETSAFARI_SAAS_UPDATE_BUCKET") or DEFAULT_SAAS_UPDATE_BUCKET).strip()
        return f"s3://{bucket}/channels/{profile}/{channel}/{platform}/release-manifest.json"
    # Channel: explicit flag, else the installed release's channel (an operator on "beta" stays on beta).
    channel = str(getattr(args, "channel", "") or active_manifest.get("channel") or "stable").strip()
    platform = str(getattr(args, "platform", "") or detect_release_platform()).strip()
    if line == "ng":
        profile = f"{profile}-ng"
    base = str(
        os.getenv("PACKETSAFARI_UPDATE_BASE_URL")
        or os.getenv("PACKETSAFARI_RELEASE_CHANNEL_BASE_URL")
        or DEFAULT_UPDATE_BASE_URL
    ).strip()
    return f"{base.rstrip('/')}/channels/{profile}/{channel}/{platform}/release-manifest.json"


def release_time(value: object) -> dict:
    """Keep machine time and UTC operator display without inventing legacy dates."""
    raw = str(value or "")
    try:
        stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("missing timezone")
        stamp = stamp.astimezone(timezone.utc)
        seconds = (datetime.now(timezone.utc) - stamp).total_seconds()
        amount, unit = (int(abs(seconds) // 86400), "days") if abs(seconds) >= 86400 else (int(abs(seconds) // 3600), "hours") if abs(seconds) >= 3600 else (int(abs(seconds) // 60), "minutes")
        age = f"{amount} {unit} ago" if seconds >= 0 else f"in {amount} {unit} (check clock)"
        return {"timestamp": raw, "display": stamp.strftime("%d %b %Y %H:%M:%S UTC") + f" ({age})"}
    except (ValueError, TypeError, OverflowError):
        return {"timestamp": None, "display": "unknown (not recorded)"}


@contextmanager
def update_progress(args, label: str):
    """Progress stays on stderr, leaving JSON stdout consumable."""
    if bool(getattr(args, "quiet", False)):
        yield
        return
    started = time.monotonic()
    stopped = threading.Event()
    print(f"[update] {label}...", file=sys.stderr, flush=True)

    def heartbeat():
        while not stopped.wait(5):
            print(f"[update] {label} ({time.monotonic() - started:.0f}s elapsed)...", file=sys.stderr, flush=True)

    worker = threading.Thread(target=heartbeat, daemon=True)
    worker.start()
    try:
        yield
    except BaseException:
        print(f"[update] {label}: failed after {time.monotonic() - started:.1f}s", file=sys.stderr, flush=True)
        raise
    else:
        print(f"[update] {label}: done in {time.monotonic() - started:.1f}s", file=sys.stderr, flush=True)
    finally:
        stopped.set()
        worker.join()


def _download_update_manifest(args, layout: RuntimeLayout) -> Path:
    pending = _read_json(layout.state_dir / 'rolling/transaction.json', {})
    if pending.get('mode') in ('fleet', 'maintenance'):
        source = str(layout.state_dir / 'rolling/pinned-release.json')
        if not Path(source).is_file() or not Path(source + '.sig').is_file():
            raise RuntimeError('Pending deployment has no retained connected signature; resume with the original signed manifest/bundle using upgrade')
        args.manifest_signature = source + '.sig'
        if Path(source + pqsig.SLHDSA_SUFFIX).is_file():
            args.manifest_slhdsa_signature = source + pqsig.SLHDSA_SUFFIX
        args.manifest_url = source
        print('Resuming saved release; channel discovery is deferred until this transaction finishes.', file=sys.stderr)
    else:
        source = _update_manifest_source(args, layout)
    with update_progress(args, "Fetching release manifest and verifying signature"):
        manifest_path = materialize_verified_release_manifest(layout, source, args)
    setattr(args, "_release_signature_verified", True)
    return manifest_path


def check_for_update(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    ensure_runtime_dirs(layout)
    manifest_path = _download_update_manifest(args, layout)
    return _update_check_payload(args, layout, manifest_path)


def _default_onprem_maintenance(profile, pending):
    # Never change the controller of an already-started transaction.
    return profile == 'onprem' and pending.get('mode') != 'fleet'


def _deployment_plan(args, layout, current, target, backup_mode):
    """Explain selection only; execution still enforces all runtime checks."""
    activation = _read_json(layout.state_dir / 'rolling/activation.json', {})
    if activation:
        return {'mode': 'activation-resume', 'pending': True, 'phase': activation.get('phase'),
                'message': 'The signed application release is pinned; repeat the same maintenance and activation command.'}
    pending = _read_json(layout.state_dir / 'rolling/transaction.json', {})
    if pending.get('mode') in ('fleet', 'maintenance'):
        return {'mode': pending['mode'], 'pending': True, 'phase': pending.get('phase'),
                'message': 'Resume saved release; channel discovery and new builds wait until completion.'}
    stack = _read_json(layout.state_dir / 'rolling/stack.json', {})
    if _default_onprem_maintenance(_requested_or_active_profile(args, layout), pending):
        return {'mode': 'maintenance', 'pending': False, 'selectedBy': 'onprem-default',
                'message': 'On-prem updates use maintenance by default. Services are interrupted; '
                           'hosts without an activated fleet can interrupt jobs and connections. '
                           'The selected backup policy is preserved. No AWS or proxy activation is required.'}
    if getattr(args, 'maintenance', False):
        return {'mode': 'maintenance', 'pending': False,
                'message': 'Ingress pauses and work drains before changes.' if stack.get('fleetBases') else
                           'Initial adoption can interrupt jobs and connections.'}
    if not stack.get('fleetBases'):
        return {'mode': 'activation-required', 'pending': False,
                'message': 'Full-generation updates require one-time maintenance bootstrap and proxy activation; see deployment-proxy.md.'}
    from .fleet_update import release_images, schema_plan
    try:
        release_images(current, target, backup_mode)
    except ValueError as exc:
        return {'mode': 'maintenance-required', 'pending': False,
                'interruption': 'required',
                'message': f'{exc}. Downtime is required; this update will stop before service replacement. '
                           'Repeat the same command with --maintenance, keeping the same source and backup options.'}
    schema = schema_plan(current.get('runtimeContract'), target.get('runtimeContract'))
    return {'mode': 'fleet', 'pending': False, 'onlineMigrations': schema['migrations'],
            'interruption': 'none-planned',
            'message': ('Apply reviewed compatible schema migrations while the old API and jobs stay active; '
                        if schema['migrations'] else '') +
                       'replace the application generation, switch traffic, drain and retire old work. '
                       'No --maintenance flag is needed. Runtime checks still apply; this is not a downtime guarantee.'}


def report_update_strategy(plan):
    """Always explain interruption on stderr, including the normal JSON CLI path."""
    if plan.get('pending'):
        print(f"Update strategy: resuming {plan['mode']} at {plan.get('phase', 'saved phase')}", file=sys.stderr, flush=True)
        return
    label = 'WARNING: maintenance required' if plan['mode'] == 'maintenance-required' else f"Update strategy: {plan['mode']}"
    print(f"{label}. {plan['message']}", file=sys.stderr, flush=True)
    if plan.get('onlineMigrations'):
        print('Online schema revisions: ' + ', '.join(plan['onlineMigrations']), file=sys.stderr, flush=True)


def _activation_report(layout, manifest: dict, active_manifest: dict, backup_mode: str) -> dict:
    pending = _read_json(layout.state_dir / 'rolling/activation.json', {})
    policy_path = Path(pending.get('ingressPolicy') or layout.state_dir / 'rolling/ingress-policy.json')
    policy = _read_json(policy_path, {})
    jobs: dict[str, object] = {}
    for action in ('active', 'reserved'):
        try:
            response = subprocess.run(['docker', 'exec', 'packetsafari-worker', 'celery', '-A',
                                       'packetsafari.celery_app', 'inspect', action, '--timeout=3', '--json'],
                                      text=True, capture_output=True, timeout=15)
            values = json.loads(response.stdout) if response.returncode == 0 else None
            jobs[action] = sum(len(items or []) for items in values.values()) if isinstance(values, dict) else None
        except (OSError, ValueError, subprocess.TimeoutExpired, TypeError):
            jobs[action] = None
    from .compose_defaults import deployment_proxy_image_entry
    image = deployment_proxy_image_entry(manifest.get('images') or {})
    proxy_ref = image.get('image', '') if isinstance(image, dict) else str(image or '')
    contract = manifest.get('runtimeContract') or {}
    flags = f'--backup-mode {backup_mode}' + (' --allow-unbacked-upgrade' if backup_mode == 'skip' else '')
    command = (f'sudo env HOME=/root packetsafari-ops update --maintenance {flags} '
               f'--activate-deployment-proxy --ingress-policy {policy_path}') if policy else None
    return {
        'signedTargetVersion': manifest.get('version'),
        'installedManifestMatchesTarget': bool(active_manifest == manifest),
        'prerequisites': {'runtimeContract': bool(contract),
                          'workerDrain': contract.get('workerDrainVersion') == 1,
                          'digestPinnedProxy': '@sha256:' in proxy_ref,
                          'ingressPolicyPresent': bool(policy),
                          'ingressMode': policy.get('mode'),
                          'trustedCidrs': policy.get('trustedCidrs') or [],
                          'viewerHttpsOnly': policy.get('viewerHttpsOnly') is True},
        'jobsNow': jobs,
        'expectedInterruption': 'First adoption stops current app containers and can interrupt requests and jobs.',
        'cloudFrontOriginPeer': 'Verify current VPC origin ENI/address against trustedCidrs before activation.',
        'nextCommand': command,
        'resumePhase': pending.get('phase'),
    }


def _update_check_payload(args, layout: RuntimeLayout, manifest_path: Path) -> dict:
    manifest = _read_json(manifest_path, {})
    active_manifest = _read_json(layout.release_manifest_path, {})
    profile = _requested_or_active_profile(args, layout)
    validate_manifest_profile(manifest, expected_profile=profile)
    current = _current_release_version(layout)
    target = str(manifest.get("version") or "").strip()
    if not target:
        raise RuntimeError("Update manifest is missing version.")
    if current and current == target:
        available = False
        reason = "current"
    elif current and _version_key(target) <= _version_key(current):
        available = False
        reason = "not_newer"
    else:
        available = True
        reason = "newer"
    app = {
        "available": available,
        "reason": reason,
        "currentVersion": current,
        "targetVersion": target,
        "currentRelease": release_time(active_manifest.get("builtAt")),
        "targetRelease": release_time(manifest.get("builtAt")),
    }
    ops = tooling_update_status(manifest)
    sizing_status = sizing_state_status(layout)
    payload = {
        **app,
        "channel": str(manifest.get("channel") or ""),
        "profile": profile,
        "platform": str(getattr(args, "platform", "") or detect_release_platform()),
        "manifest": str(manifest_path),
        "source": _update_manifest_source(args, layout),
        "backupMode": resolve_backup_mode(args, profile=profile),
        "deploymentPlan": _deployment_plan(args, layout, active_manifest, manifest,
                                            resolve_backup_mode(args, profile=profile)),
        "releaseSignature": {
            "status": "verified" if bool(getattr(args, "_release_signature_verified", False)) else "unknown",
            "algorithm": "RSA-SHA256",
        },
        "changedServices": _services_with_changed_images(active_manifest, manifest),
        "app": app,
        "ops": ops,
        "tooling": ops,
        "sizingStatus": sizing_status,
    }
    if payload['deploymentPlan']['mode'] in ('activation-required', 'activation-resume'):
        payload['activation'] = _activation_report(layout, manifest, active_manifest, payload['backupMode'])
    return payload


_UPDATE_PLAN_PRINTED_ENV = "PACKETSAFARI_OPS_INTERNAL_UPDATE_PLAN_PRINTED"
_UPDATE_ORIGINAL_OPS_ENV = "PACKETSAFARI_OPS_INTERNAL_UPDATE_ORIGINAL_OPS_VERSION"


def _display_release_source(source: object) -> str:
    raw = str(source or "").strip()
    if not raw:
        return "configured release channel"
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in {"http", "https"}:
        return raw
    hostname = parsed.hostname or ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = f"{hostname}:{port}" if port else hostname
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def format_update_plan(payload: dict, host_requirements: dict[str, object]) -> str:
    app = payload.get("app") if isinstance(payload.get("app"), dict) else payload
    ops = payload.get("ops") if isinstance(payload.get("ops"), dict) else {}
    changed_services = payload.get("changedServices") if isinstance(payload.get("changedServices"), list) else []
    backup_mode = str(payload.get("backupMode") or "profile default")
    backup_note = {
        "inline": "local PostgreSQL and /storage backup",
        "require-recent": "verified recent external backup required",
        "skip": "UNBACKED — no PacketSafari data backup",
    }.get(backup_mode, "profile default")
    ops_target = str(ops.get("targetVersion") or ops.get("requiredVersion") or ops.get("currentVersion") or "unknown")
    ops_marker = "upgrade" if ops.get("available") else "current"
    app_marker = "upgrade" if app.get("available") else "current"
    signature = payload.get("releaseSignature") if isinstance(payload.get("releaseSignature"), dict) else {}
    signature_status = "verified" if signature.get("status") == "verified" else "not reported"
    lines = [
        "",
        "=" * 76,
        "PACKETSAFARI UPDATE PLAN",
        "=" * 76,
        f"Application/backend  {app.get('currentVersion') or 'not installed'} -> {app.get('targetVersion') or 'unknown'}  [{app_marker}]",
        f"Current release      {(app.get('currentRelease') or {}).get('display', 'unknown')}",
        f"Target release       {(app.get('targetRelease') or {}).get('display', 'unknown')}",
        f"Ops tooling          {ops.get('currentVersion') or version()} -> {ops_target}  [{ops_marker}]",
        f"Deployment           {payload.get('profile') or 'unknown'} / {payload.get('channel') or 'stable'} / {payload.get('platform') or DEFAULT_UPDATE_PLATFORM}",
        f"Changed services     {', '.join(str(item) for item in changed_services) if changed_services else 'no image changes detected'}",
        f"Backup policy        {backup_mode} ({backup_note})",
        f"Release source       {_display_release_source(payload.get('source'))}",
        f"Release signature    {signature_status} ({signature.get('algorithm') or 'RSA-SHA256'})",
    ]
    plan = payload.get('deploymentPlan') or {}
    if plan:
        lines.append(f"Update procedure     {plan['mode']}" + (f"; resuming {plan.get('phase')}" if plan.get('pending') else ''))
        lines.append(f"                     {plan['message']}")
        if plan.get('onlineMigrations'):
            lines.append('Online migrations    ' + ', '.join(plan['onlineMigrations']))
    warnings = [str(item) for item in host_requirements.get("warnings") or [] if str(item).strip()]
    sizing = payload.get("sizingStatus") if isinstance(payload.get("sizingStatus"), dict) else {}
    if sizing.get("stale"):
        warnings.extend(str(item) for item in sizing.get("warnings") or [] if str(item).strip())
    if warnings:
        lines.append("Warnings             " + warnings[0])
        lines.extend(f"                     {warning}" for warning in warnings[1:])
    else:
        lines.append("Preflight            host requirements and sizing look ready")
    lines.extend(["=" * 76, ""])
    return "\n".join(lines)


def _attach_update_summary(
    result: dict,
    check_payload: dict,
    host_requirements: dict[str, object],
    args,
) -> dict:
    app = check_payload.get("app") if isinstance(check_payload.get("app"), dict) else check_payload
    original_ops = str(os.getenv(_UPDATE_ORIGINAL_OPS_ENV) or ((check_payload.get("ops") or {}).get("currentVersion")) or version())
    installed_ops = version()
    backup_mode = str(result.get("backupMode") or check_payload.get("backupMode") or "")
    if result.get("status") in ("noop", "tooling-only"):
        installed_app = str(app.get("currentVersion") or "")
        verification = "not needed"
        rollback = "unchanged"
    elif result.get('status') in ('draining', 'rolled_back'):
        installed_app = str(app.get('currentVersion') or '')
        verification = 'pending drain; release not promoted' if result['status'] == 'draining' else 'failed; previous release retained'
        rollback = 'both generations retained until drain' if result['status'] == 'draining' else 'traffic restored to previous generation'
        if result.get('scope') == 'maintenance':
            rollback = 'ingress paused; old connections, jobs and dependencies retained until drain'
    elif bool(getattr(args, "skip_health_check", False)):
        installed_app = str(result.get("version") or app.get("targetVersion") or "")
        verification = "skipped by operator"
        rollback = "full local restore available" if backup_mode == "inline" else "metadata restore only"
    else:
        installed_app = str(result.get("version") or app.get("targetVersion") or "")
        verification = "passed"
        rollback = "full local restore available" if backup_mode == "inline" else "metadata restore only"
    if backup_mode == "require-recent":
        rollback += "; data restore uses the verified external backup"
    elif backup_mode == "skip":
        rollback += "; no PacketSafari data backup was captured"
    result["updateSummary"] = {
        "installedRelease": app.get("currentRelease") if result.get("status") in ("noop", "tooling-only", "draining", "rolled_back") else app.get("targetRelease"),
        "previousApplicationVersion": str(app.get("currentVersion") or ""),
        "installedApplicationVersion": installed_app,
        "previousOpsVersion": original_ops,
        "installedOpsVersion": installed_ops,
        "opsUpdated": _version_key(original_ops) < _version_key(installed_ops),
        "changedServices": check_payload.get("changedServices") or [],
        "configurationReloadedServices": result.get("configurationReloadedServices") or [],
        "verification": verification,
        "rollback": rollback,
        "hostWarnings": host_requirements.get("warnings") or [],
    }
    if result.get('status') not in ('noop', 'tooling-only', 'draining', 'rolled_back'):
        layout = runtime_layout(args.runtime_root, args.container_runtime_root)
        installed_manifest = _read_json(layout.release_manifest_path, {})
        proxy_state = _read_json(layout.state_dir / 'rolling/proxy/state.json', {})
        images = installed_manifest.get('images') or {}
        receipt = {
            'schemaVersion': 1,
            'recordedAt': utc_now(),
            'outcome': result.get('status') or 'ok',
            'application': {'version': installed_app, 'builtAt': installed_manifest.get('builtAt'),
                            'gitCommit': installed_manifest.get('gitCommit')},
            'ops': {'version': installed_ops},
            'images': {name: image_ref(images, name) for name in sorted(images)},
            'changedServices': check_payload.get('changedServices') or [],
            'bundledInputs': _bundled_input_status(installed_manifest),
            'proxy': {'generation': proxy_state.get('generation'), 'switchedAt': proxy_state.get('switchedAt'),
                      'status': proxy_state.get('status')},
            'verification': verification,
            'backup': {'policy': backup_mode, 'dataBackup': 'not_captured' if backup_mode == 'skip' else
                       'external_proof_required' if backup_mode == 'require-recent' else 'inline',
                       'snapshotMetadata': result.get('snapshot')},
            'timing': {'updateSeconds': result.get('totalSeconds', (result.get('maintenanceTiming') or {}).get('totalSeconds')),
                       'maintenance': result.get('maintenanceTiming'),
                       'readinessAndSwitchSeconds': (result.get('rollingUpdate') or result.get('activation') or {}).get('readinessAndSwitchSeconds'),
                       'trafficUnavailableSeconds': None},
            'cloudFront': {'publication': 'unverified_by_host', 'originTrust': 'unverified_by_host'},
        }
        from .deployment_proxy import atomic_write
        receipt_path = layout.state_dir / 'last-deployment-receipt.json'
        atomic_write(receipt_path, json.dumps(receipt, indent=2, sort_keys=True) + '\n')
        result['deploymentReceipt'] = receipt
        result['deploymentReceiptPath'] = str(receipt_path)
        from .component_inventory import publish
        try:
            result['componentInventory'] = publish(layout, _compose_base_command(layout), installed_ops)
        except OSError:
            result['componentInventory'] = {'status': 'unavailable'}
    return result


def _bundled_input_status(manifest: dict) -> dict:
    content = manifest.get('embeddedSecurityContent') or {}
    probes = manifest.get('captureProbes') or {}
    return {
        'securityContent': {
            'channel': content.get('channel'), 'sequence': content.get('sequence'),
            'packages': [{'id': item.get('id'), 'type': item.get('type'), 'status': 'bundled',
                          'generatedAt': item.get('generated_at'), 'version': item.get('version'),
                          'sha256': item.get('sha256'), 'components': item.get('components') or []}
                         for item in content.get('packages') or []],
            'unavailableOptionalTypes': content.get('unavailable_optional_package_types') or [],
        },
        'captureProbes': [{'os': item.get('os'), 'arch': item.get('arch'),
                           'status': item.get('status'), 'builtAt': item.get('builtAt'),
                           'sha256': item.get('sha256'), 'qualification': item.get('qualification')}
                          for item in probes.get('artifacts') or []],
        'codexReleaseChecks': manifest.get('codexReleaseChecks') or {},
        'runtimeFeedState': 'not_measured_in_release_manifest',
    }


def apply_update(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    ensure_runtime_dirs(layout)
    activation_file = layout.state_dir / "rolling" / "activation.json"
    activation = _read_json(activation_file, {})
    tooling_only = bool(getattr(args, "tooling_only", False))
    if tooling_only and getattr(args, "activate_deployment_proxy", False):
        raise ValueError("--tooling-only and --activate-deployment-proxy are separate operations")
    if activation and not tooling_only:
        if not getattr(args, "activate_deployment_proxy", False):
            raise RuntimeError("Proxy activation is pending; repeat update with --maintenance --activate-deployment-proxy and the original backup flags.")
        args.manifest_url = activation["manifest"]
        args.manifest_signature = activation["signature"]
    if getattr(args, "activate_deployment_proxy", False):
        if not getattr(args, "maintenance", False):
            raise ValueError("First proxy activation requires --maintenance")
        if not activation and not getattr(args, "ingress_policy", None):
            raise ValueError("First proxy activation requires --ingress-policy")
    human_output = bool(getattr(args, "human_output", False))
    with update_progress(args, "Checking host requirements and sizing"):
        host_requirements = host_requirements_report(layout) if human_output else warn_if_host_below_requirements(layout)
        sizing_status = sizing_state_status(layout) if human_output else warn_if_sizing_state_stale(layout)
    manifest_path = _download_update_manifest(args, layout)
    check_payload = _update_check_payload(args, layout, manifest_path)
    ops_status = check_payload.get("ops") if isinstance(check_payload.get("ops"), dict) else {}
    os.environ.setdefault(_UPDATE_ORIGINAL_OPS_ENV, str(ops_status.get("currentVersion") or version()))
    if human_output and not _truthy(os.getenv(_UPDATE_PLAN_PRINTED_ENV)):
        print(format_update_plan(check_payload, host_requirements), file=sys.stderr, flush=True)
        os.environ[_UPDATE_PLAN_PRINTED_ENV] = "true"
    manifest = _read_json(manifest_path, {})
    if tooling_only:
        pinned_version = str(activation.get('version') or _current_release_version(layout))
        if str(manifest.get('version') or '') != pinned_version:
            raise ValueError(f"Ops-only update must retain installed/pinned app version {pinned_version}")
        installed_manifest = _read_json(layout.release_manifest_path, {})
        if (manifest.get('images') or {}) != (installed_manifest.get('images') or {}):
            raise ValueError('Ops-only channel changed application image digests')
        if ops_status.get('available'):
            maybe_self_update_tooling(args, layout, manifest)
        original_ops = str(os.getenv(_UPDATE_ORIGINAL_OPS_ENV) or version())
        status = 'tooling-only' if _version_key(original_ops) < _version_key(version()) else 'noop'
        return _attach_update_summary({'status': status, **check_payload}, check_payload, host_requirements, args)
    pending_generation = _read_json(layout.state_dir / 'rolling/transaction.json', {}).get('mode') in ('fleet', 'maintenance')
    if not check_payload["available"] and not bool(getattr(args, "force", False)) and not pending_generation and not getattr(args, "activate_deployment_proxy", False):
        if ops_status.get("available"):
            maybe_self_update_tooling(args, layout, manifest)
        original_ops = str(os.getenv(_UPDATE_ORIGINAL_OPS_ENV) or version())
        status = "tooling-only" if _version_key(original_ops) < _version_key(version()) else "noop"
        return _attach_update_summary({"status": status, **check_payload}, check_payload, host_requirements, args)
    acknowledge_unbacked_upgrade(args, backup_mode=str(check_payload.get("backupMode") or ""))
    maybe_self_update_tooling(args, layout, manifest)
    setattr(args, "manifest", str(manifest_path))
    setattr(args, "bundle", None)
    setattr(args, "_host_requirements_report", host_requirements)
    setattr(args, "_sizing_status_report", sizing_status)
    if not str(getattr(args, "profile", "") or "").strip():
        setattr(args, "profile", _active_deployment_profile(layout))
    if getattr(args, "activate_deployment_proxy", False):
        from . import deployment_proxy, rolling_update
        from .rolling_update import save as save_rolling
        if args.profile != "saas" or rolling_update.activation_complete(layout) and not activation:
            raise ValueError("First-time SaaS proxy activation requires an unactivated SaaS host")
        if not activation:
            policy = deployment_proxy.ingress_policy(_read_json(args.ingress_policy, {}))
            if policy["mode"] != "cloudfront-https":
                raise ValueError("SaaS activation requires cloudfront-https ingress policy")
            directory = activation_file.parent
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            pinned = directory / "activation-release.json"
            signature = Path(str(pinned) + ".sig")
            if manifest_path != pinned:
                shutil.copy2(manifest_path, pinned)
                shutil.copy2(Path(str(manifest_path) + ".sig"), signature)
            stored_policy = directory / "activation-ingress.json"
            save_rolling(stored_policy, policy)
            activation = {"phase": "applying", "version": manifest["version"],
                          "manifest": str(pinned), "signature": str(signature),
                          "ingressPolicy": str(stored_policy)}
            save_rolling(activation_file, activation)
        installed = _release_version(layout.release_manifest_path) if layout.release_manifest_path.exists() else ""
        if installed != activation["version"]:
            result = upgrade_release(args)
            if result.get("status") in ("draining", "rolled_back"):
                return _attach_update_summary(result, check_payload, host_requirements, args)
            if result.get("version") != activation["version"]:
                raise RuntimeError("Maintenance did not install the pinned activation release; repeat the same update command")
        else:
            result = {"version": installed, "backupMode": check_payload.get("backupMode"),
                      "message": "Signed application release already installed; resuming proxy activation."}
        activation["phase"] = "app-installed"
        save_rolling(activation_file, activation)
        if rolling_update.activation_complete(layout):
            enabled = {"status": "already-enabled"}
        else:
            enable_args = copy.copy(args)
            enable_args.action = "enable"
            enable_args.manifest = activation["manifest"]
            enable_args.manifest_signature = activation["signature"]
            enable_args.ingress_policy = Path(activation["ingressPolicy"])
            enabled = rolling_update.manage_host(enable_args)
        activation_file.unlink()
        result["activation"] = enabled
    else:
        result = upgrade_release(args)
    result["hostRequirements"] = host_requirements
    result["sizingStatus"] = sizing_status
    result["imageRetention"] = maybe_offer_docker_image_prune(args, layout) if result.get('status') != 'draining' else {'status': 'deferred_until_drain'}
    result['imageCleanupRequested'] = bool(getattr(args, 'prune_old_images', False))
    return _attach_update_summary(result, check_payload, host_requirements, args)


def write_deployment_state(
    layout: RuntimeLayout,
    *,
    mode: str,
    action_type: str,
    action_status: str,
    action_message: str,
    profile: str = "onprem",
) -> None:
    payload = {
        "schemaVersion": 1,
        "deployment": {
            "mode": mode,
            "profile": profile,
            "installedVersion": _release_version(layout.release_manifest_path) if layout.release_manifest_path.exists() else "",
            "installedBuild": "",
            "installedAt": "",
        },
        "onboarding": {
            "completed": mode == "normal",
            "completedAt": utc_now() if mode == "normal" else "",
            "draftConfig": {},
        },
        "lastAction": {
            "type": action_type,
            "status": action_status,
            "message": action_message,
            "updatedAt": utc_now(),
        },
        "releaseManifest": {},
        "rollback": {},
    }
    _write_json(layout.deployment_state_path, payload)
    if profile == "onprem":
        grant_app_state_files(layout)


def install_release(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    if not supports_onprem_host_actions(layout):
        raise RuntimeError("Install is only supported for on-prem runtime roots like /opt/packetsafari, not local packetsafari-data mode.")
    ensure_runtime_dirs(layout)
    host_requirements = warn_if_host_below_requirements(layout)
    with upgrade_lock(layout):
        (layout.tmp_dir / "verified-release-key.pem").unlink(missing_ok=True)
        (layout.tmp_dir / "verified-release-slhdsa-key.pem").unlink(missing_ok=True)
        early_data_root_preflight(args)
        staging_space_preflight(layout, args, purpose="install")
        sync_bundle(layout)

        source = "bundle" if getattr(args, "bundle", None) else "manifest"
        if source == "bundle":
            prepare_offline_bundle(layout, args, manifest_destination=layout.release_manifest_path, install_license=True)
        else:
            if not str(getattr(args, "license", "") or "").strip():
                raise RuntimeError("connected install requires --license.")
            manifest_arg = str(getattr(args, "manifest", "") or "").strip()
            if not manifest_arg:
                manifest_arg = str(_download_update_manifest(args, layout))
            prepare_connected_manifest(layout, manifest_arg, args, destination=layout.release_manifest_path)
            download_dir = layout.tmp_dir / "downloads"
            license_path = materialize_source(args.license, download_dir, "license token", args, default_name="license-token.json")
            public_key_path = _materialize_license_public_key(layout, args, download_dir)
            license_slhdsa_key = _materialize_license_slhdsa_public_key(
                layout,
                args,
                download_dir,
                classical_public_key=public_key_path,
            )
            verify_license(
                license_path,
                public_key_path,
                slhdsa_public_key_path=license_slhdsa_key,
                layout=layout,
            )
            shutil.copy2(license_path, layout.license_token_path)
            shutil.copy2(public_key_path, layout.license_public_key_path)
            if license_slhdsa_key is not None and license_slhdsa_key.is_file():
                shutil.copy2(license_slhdsa_key, layout.license_slhdsa_public_key_path)

        release_public_key_path = bundle_root() / "keys" / "release-public.pem"
        if release_public_key_path.exists() and not layout.release_public_key_path.exists():
            shutil.copy2(release_public_key_path, layout.release_public_key_path)
        release_slhdsa_key_path = bundle_root() / "keys" / "release-slhdsa-public.pem"
        verified_slhdsa_key_path = layout.tmp_dir / "verified-release-slhdsa-key.pem"
        if verified_slhdsa_key_path.is_file() and not layout.release_slhdsa_public_key_path.exists():
            shutil.copy2(verified_slhdsa_key_path, layout.release_slhdsa_public_key_path)
        elif release_slhdsa_key_path.is_file() and not layout.release_slhdsa_public_key_path.exists():
            shutil.copy2(release_slhdsa_key_path, layout.release_slhdsa_public_key_path)

        install_manifest = _read_json(layout.release_manifest_path, {})
        validate_manifest_format(install_manifest)
        write_release_line_marker(layout, install_manifest)
        if manifest_release_line(install_manifest) == "ng":
            record_version_floor(layout, str(install_manifest.get("version") or ""))
            record_rollback_floor(layout, install_manifest)
            trust_set.ensure_seeded(
                layout.state_dir,
                layout.tmp_dir / "verified-release-key.pem",
                source="first install",
                slhdsa_public_key=verified_slhdsa_key_path if verified_slhdsa_key_path.is_file() else (
                    layout.release_slhdsa_public_key_path if layout.release_slhdsa_public_key_path.is_file() else None
                ),
            )
        storage = prepare_install_storage(layout, args)
        logging_values = resolve_logging_values(args)
        write_runtime_env(
            layout,
            logging_values,
            onboarding_mode=True,
            connectivity_policy=str(getattr(args, "connectivity_policy", "connected") or "connected"),
        )
        sizing = write_sizing_profile(layout, profile=str(getattr(args, "size", "auto") or "auto"))
        render_compose(layout, layout.release_manifest_path, source_root=bundle_root(), profile="onprem")
        render_logging_config(layout, source_root=bundle_root())
        write_deployment_state(
            layout,
            mode="onboarding",
            action_type="install",
            action_status="pending_restart",
            action_message="Python installer prepared the on-prem stack in onboarding mode.",
        )
        write_helper_status(layout, status="installing", message="Starting PacketSafari in onboarding mode.")
        docker_compose_up(layout, pull_policy="never" if source == "bundle" else None)
        write_helper_status(layout, status="ok", message="On-prem tooling installed.")
        return {
            "runtimeRoot": str(layout.runtime_root),
            "version": version(),
            "source": source,
            "sizing": {
                "profile": sizing.get("effectiveProfile"),
                "state": str(layout.sizing_state_path),
                "env": str(layout.runtime_sizing_env_path),
                "compose": str(layout.compose_sizing_file),
            },
            "hostRequirements": host_requirements,
            "storage": storage,
            "message": "PacketSafari on-prem installed in onboarding mode. Run `packetsafari-ops setup` to finish configuration.",
        }


def requested_data_root(args) -> Path | None:
    """`--data-root none` keeps plain Docker volumes; otherwise the default data root."""
    raw = str(getattr(args, "data_root", "") or storage_contract.DEFAULT_DATA_ROOT).strip()
    if raw.lower() in {"none", "volumes", "docker"}:
        return None
    return Path(raw).expanduser()


STAGING_FLOOR_BYTES = 8 * GIB
DOCKER_ROOT = Path("/var/lib/docker")


def staging_space_preflight(layout: RuntimeLayout, args, *, purpose: str) -> dict:
    """Free-space check that runs BEFORE anything is downloaded or extracted (release round 1).

    Staging (layout.tmp_dir) holds the downloaded bundle and its extracted images; Docker's root then holds the loaded
    images. A local bundle sizes the need (about three times the compressed file in each place); a URL bundle or a
    connected manifest uses a fixed floor. Paths on one mount are summed. --ignore-storage-preflight skips the refusal."""
    bundle = str(getattr(args, "bundle", "") or "").strip()
    local_bundle = Path(bundle).expanduser() if bundle and not _is_url(bundle) else None
    if local_bundle is not None and local_bundle.is_file():
        size = local_bundle.stat().st_size
        staging_need, docker_need = max(3 * size, STAGING_FLOOR_BYTES // 2), max(3 * size, STAGING_FLOOR_BYTES // 2)
    else:
        staging_need = docker_need = STAGING_FLOOR_BYTES
    needs: dict[int, dict] = {}
    for label, path, need in (("staging", layout.tmp_dir, staging_need), ("docker", DOCKER_ROOT, docker_need)):
        probe = path
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        entry = needs.setdefault(probe.stat().st_dev, {"paths": [], "need": 0, "free": shutil.disk_usage(probe).free})
        entry["paths"].append(f"{label} {path}")
        entry["need"] += need
    errors = [
        f"{' + '.join(e['paths'])}: {e['free'] / GIB:.1f} GiB free, {purpose} needs about {e['need'] / GIB:.1f} GiB."
        for e in needs.values() if e["free"] < e["need"]
    ]
    report = {"ok": not errors, "errors": errors, "mounts": list(needs.values())}
    if errors and not bool(getattr(args, "ignore_storage_preflight", False)):
        raise RuntimeError(
            "Disk check failed before download: " + " ".join(errors)
            + " Free space or pass --ignore-storage-preflight to continue anyway."
        )
    return report


def early_data_root_preflight(args) -> None:
    """Refuse a too-small or unusable data root before any download (warnings are printed later by the install)."""
    data_root = requested_data_root(args)
    if data_root is None or bool(getattr(args, "ignore_storage_preflight", False)):
        return
    preflight = storage_contract.preflight_data_root(data_root)
    if not preflight["ok"]:
        raise RuntimeError("Data root check failed before download: " + " ".join(preflight["errors"])
                           + " Pass --ignore-storage-preflight to continue anyway.")


def prepare_install_storage(layout: RuntimeLayout, args) -> dict:
    data_root = requested_data_root(args)
    backup_dir = str(getattr(args, "backup_dir", "") or "").strip()
    if data_root is None:
        storage_contract.write_storage_state(layout.state_dir, data_root=None, backup_dir=Path(backup_dir) if backup_dir else None)
        return {"layout": storage_contract.LAYOUT_VOLUMES, "dataRoot": ""}
    preflight = storage_contract.preflight_data_root(data_root)
    for warning in preflight["warnings"]:
        print(f"WARNING: {warning}", file=sys.stderr, flush=True)
    if not preflight["ok"] and not bool(getattr(args, "ignore_storage_preflight", False)):
        raise RuntimeError("Data root check failed: " + " ".join(preflight["errors"]) + " Pass --ignore-storage-preflight to continue anyway.")
    storage_contract.ensure_data_directories(data_root)
    storage_contract.write_storage_state(
        layout.state_dir, data_root=data_root,
        backup_dir=Path(backup_dir) if backup_dir else None, note="fresh install",
    )
    return {"layout": storage_contract.LAYOUT_DATA_ROOT, "dataRoot": str(data_root), "preflight": preflight}


def storage_show(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    return storage_contract.describe(layout.state_dir, runtime_root=layout.runtime_root, backup_dir=layout.backup_dir)


def storage_preflight(args) -> dict:
    data_root = requested_data_root(args) or Path(storage_contract.DEFAULT_DATA_ROOT)
    return storage_contract.preflight_data_root(data_root)


def _copy_volume_into_directory(layout: RuntimeLayout, volume: str, service: str, container_path: str, target: Path) -> None:
    """Copy one Docker volume's content into a host directory using the image that already mounts it."""
    # exec-ok: Go set passes storage-init (postgres image: sh, cp), see the caller
    docker_compose_run(
        layout,
        service,
        ["sh", "-c", f"cp -a {container_path}/. /packetsafari-migrate-target/"],
        extra_volumes=[f"{target}:/packetsafari-migrate-target"],
        entrypoint="",
    )


def storage_migrate(args) -> dict:
    """Move plain Docker volumes under one data root. Stops the stack while copying."""
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    if not supports_onprem_host_actions(layout):
        raise RuntimeError("Storage migration is only supported for managed runtime roots like /opt/packetsafari.")
    if layout.data_root is not None:
        return {"status": "noop", "message": f"Storage already uses the data root {layout.data_root}.", "dataRoot": str(layout.data_root)}
    data_root = requested_data_root(args) or Path(storage_contract.DEFAULT_DATA_ROOT)
    preflight = storage_contract.preflight_data_root(data_root)
    if not preflight["ok"] and not bool(getattr(args, "ignore_storage_preflight", False)):
        raise RuntimeError("Data root check failed: " + " ".join(preflight["errors"]))
    directories = storage_contract.volume_directories(data_root)
    for path in directories.values():
        if path.exists() and any(path.iterdir()):
            raise RuntimeError(f"{path} is not empty; refusing to migrate into existing data. Move it away or choose another --data-root.")
    with upgrade_lock(layout):
        write_helper_status(layout, status="migrating", message=f"Moving data volumes under {data_root}.")
        storage_contract.ensure_data_directories(data_root)
        docker_compose_stop(layout, timeout=120)
        copied: dict[str, dict] = {}
        for volume, (sub, service, container_path, _purpose) in storage_contract.VOLUME_DIRECTORIES.items():
            target = directories[volume]
            if not storage_contract.docker_volume_exists(volume):
                copied[volume] = {"hostPath": str(target), "files": 0, "bytes": 0, "skipped": "volume did not exist"}
                continue
            rendered = _rendered_compose_services(layout)
            if volume in STORAGE_INIT_VOLUMES and "app" in rendered:
                shell_service = "storage-shell" if "storage-shell" in rendered else "storage-init"
                if shell_service in rendered:
                    service = shell_service
            if service not in rendered:
                copied[volume] = {"hostPath": str(target), "files": 0, "bytes": 0, "skipped": f"service {service} not rendered"}
                continue
            _copy_volume_into_directory(layout, volume, service, container_path, target)
            files, size = storage_contract.tree_summary(target)
            copied[volume] = {"hostPath": str(target), "files": files, "bytes": size}
        # The copies are complete; switch the rendering and drop the old volumes so
        # Compose binds the new directories instead of reusing the old volumes.
        storage_contract.write_storage_state(layout.state_dir, data_root=data_root, note="migrated from Docker volumes")
        subprocess.run([*_compose_base_command(layout), "down"], check=True)
        removed = []
        for volume in storage_contract.VOLUME_DIRECTORIES:
            if storage_contract.docker_volume_exists(volume):
                subprocess.run(["docker", "volume", "rm", volume], check=True, stdout=subprocess.DEVNULL)
                removed.append(volume)
        manifest_path = layout.release_manifest_path
        render_compose(layout, manifest_path, profile=_active_deployment_profile(layout))
        docker_compose_up(layout, pull_policy="never")
        write_helper_status(layout, status="ok", message=f"Data volumes now live under {data_root}.")
    return {
        "status": "ok",
        "dataRoot": str(data_root),
        "copied": copied,
        "removedVolumes": removed,
        "message": f"Data moved under {data_root}. Check `packetsafari-ops doctor`, then `packetsafari-ops storage show`.",
    }


def backup_now(args) -> dict:
    """Explicit full backup: stop application readers and writers, dump, archive, restart."""
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    with upgrade_lock(layout):
        write_helper_status(layout, status="backing-up", message="Taking a full backup.")
        docker_compose_stop(layout, services=BACKUP_QUIESCED_SERVICES, timeout=120)
        try:
            snapshot_dir = create_full_backup(layout)
        finally:
            docker_compose_up(layout, pull_policy="never")
        write_helper_status(layout, status="ok", message=f"Backup written to {snapshot_dir}.")
    snapshot = _read_json(snapshot_dir / "snapshot.json", {})
    pruned: list[str] = []
    if getattr(args, "scheduled", False):
        snapshot["purpose"] = "scheduled"
        _write_json(snapshot_dir / "snapshot.json", snapshot)
        (snapshot_dir / "snapshot.json").chmod(0o600)
        keep = int(getattr(args, "keep", 0) or 0)
        if keep > 0:
            # Only backups the nightly schedule made; upgrade snapshots (rollback points) and manual backups stay.
            scheduled = sorted(path.parent for path in layout.backup_dir.glob("*/snapshot.json")
                               if _read_json(path, {}).get("purpose") == "scheduled")
            for old in scheduled[:-keep]:
                shutil.rmtree(old, ignore_errors=True)
                pruned.append(old.name)
    return {
        "status": "ok",
        "snapshot": str(snapshot_dir),
        "pruned": pruned,
        "artifacts": snapshot.get("dataArtifacts", {}),
        "message": f"Backup written to {snapshot_dir}. Copy that directory and {layout.runtime_root}/env off the host.",
    }


def status(layout: RuntimeLayout) -> dict:
    compose_files = [str(layout.compose_file)]
    if layout.compose_sizing_file.exists():
        compose_files.append(str(layout.compose_sizing_file))
    return {
        "layoutKind": layout.kind,
        "installerVersion": version(),
        "runtimeRoot": str(layout.runtime_root),
        "state": _read_json(layout.deployment_state_path, {}),
        "helper": _read_json(layout.helper_status_path, {}),
        "runtimeEnvPath": str(layout.runtime_env_path),
        "runtimeSizingEnvPath": str(layout.runtime_sizing_env_path),
        "composeFile": str(layout.compose_file),
        "composeSizingFile": str(layout.compose_sizing_file),
        "composeFiles": compose_files,
        "sizing": _read_json(layout.sizing_state_path, {}),
        "sizingStatus": sizing_state_status(layout),
        "storage": storage_contract.read_storage_state(layout.state_dir) if layout.kind != "local-data-root" else {"layout": "dev"},
        "backupDir": str(layout.backup_dir),
        "storageMaintenance": storage_maintenance_health(layout),
        "backups": [path.name for path in sorted(layout.backup_dir.glob("*"), reverse=True) if path.is_dir()][:10],
        "offsiteBackup": _offsite_backup_health(layout),
    }


def _offsite_backup_health(layout: RuntimeLayout) -> dict[str, object]:
    from . import offsite_backup

    return offsite_backup.health(layout)


def storage_maintenance_health(layout: RuntimeLayout) -> dict[str, object]:
    """Read the bounded application maintenance receipt through Compose."""

    if not layout.compose_file.exists() or not layout.runtime_env_path.exists():
        return {
            "healthy": False,
            "status": "unavailable",
            "warning": True,
            "message": "Storage maintenance is unavailable before the runtime is installed.",
        }

    if _runs_go_set(layout):
        # Go set: the worker writes last-maintenance.json beside the deployment state, which is the host's state
        # directory (bind-mounted); read it on the host, no exec into a shell-less image.
        receipt = layout.state_dir / "last-maintenance.json"
        try:
            d = json.loads(receipt.read_text(encoding="utf-8")) if receipt.is_file() else None
        except (OSError, json.JSONDecodeError):
            return {"healthy": False, "status": "invalid", "warning": True,
                    "message": "Storage maintenance receipt is not valid JSON."}
        if d is not None and not isinstance(d, dict):
            return {"healthy": False, "status": "invalid", "warning": True,
                    "message": "Storage maintenance receipt is not a JSON object."}
        payload = {"status": "missing"} if d is None else {
            "status": d.get("status"), "apply": d.get("apply"), "startedAt": d.get("started_at"),
            "finishedAt": d.get("finished_at"), "deleted": d.get("deleted"), "bytesReclaimed": d.get("bytes_reclaimed"),
            "failedRules": d.get("failed_rules") or [], "partialRules": d.get("partial_rules") or [],
        }
    else:
        script = """import json
import os
from pathlib import Path
state_path = Path(os.environ.get(
    'PACKETSAFARI_ONPREM_STATE_PATH',
    '/storage/onprem/state/deployment-state.json',
))
p = state_path.parent / 'last-maintenance.json'
if not p.is_file():
    print(json.dumps({'status': 'missing'}))
else:
    d = json.loads(p.read_text(encoding='utf-8'))
    print(json.dumps({
        'status': d.get('status'),
        'apply': d.get('apply'),
        'startedAt': d.get('started_at'),
        'finishedAt': d.get('finished_at'),
        'deleted': d.get('deleted'),
        'bytesReclaimed': d.get('bytes_reclaimed'),
        'failedRules': d.get('failed_rules') or [],
        'partialRules': d.get('partial_rules') or [],
    }))
"""
        try:
            result = subprocess.run(
                [
                    *_compose_base_command(layout),
                    # exec-ok: Python set only (Go set reads the receipt on the host above)
                    "exec",
                    "-T",
                    "backend",
                    "python3",
                    "-c",
                    script,
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "healthy": False,
                "status": "unavailable",
                "warning": True,
                "message": f"Storage maintenance receipt could not be read: {exc}",
            }
        if result.returncode != 0:
            return {
                "healthy": False,
                "status": "unavailable",
                "warning": True,
                "message": "Storage maintenance receipt could not be read from the backend container.",
            }
        try:
            payload = json.loads(result.stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError):
            return {
                "healthy": False,
                "status": "invalid",
                "warning": True,
                "message": "Storage maintenance receipt is not valid JSON.",
            }
        if not isinstance(payload, dict):
            return {
                "healthy": False,
                "status": "invalid",
                "warning": True,
                "message": "Storage maintenance receipt is not a JSON object.",
            }

    runtime_env = parse_env_file(layout.runtime_env_path)
    sizing_env = parse_env_file(layout.runtime_sizing_env_path)
    configured_interval = sizing_env.get(
        "PACKETSAFARI_MAINTENANCE_STORAGE_CLEANUP_INTERVAL_SECONDS",
        runtime_env.get("PACKETSAFARI_MAINTENANCE_STORAGE_CLEANUP_INTERVAL_SECONDS", "21600"),
    )
    try:
        interval_seconds = max(300, int(configured_interval or 21600))
    except (TypeError, ValueError):
        interval_seconds = 21600
    stale_after_seconds = max(18 * 60 * 60, interval_seconds * 3)
    finished_at = str(payload.get("finishedAt") or "").strip()
    age_seconds: int | None = None
    if finished_at:
        try:
            finished = datetime.fromisoformat(finished_at.replace("Z", "+00:00"))
            if finished.tzinfo is None:
                finished = finished.replace(tzinfo=timezone.utc)
            age_seconds = max(
                0,
                int((datetime.now(timezone.utc) - finished.astimezone(timezone.utc)).total_seconds()),
            )
        except ValueError:
            age_seconds = None

    receipt_status = str(payload.get("status") or "missing").strip().lower()
    failed_rules = list(payload.get("failedRules") or [])
    partial_rules = list(payload.get("partialRules") or [])
    stale = age_seconds is None or age_seconds > stale_after_seconds
    healthy = bool(
        receipt_status in {"ok", "success"}
        and payload.get("apply") is True
        and not failed_rules
        and not partial_rules
        and not stale
    )
    if receipt_status == "missing":
        message = "No applied storage-maintenance receipt has been observed yet."
    elif stale:
        message = "The last storage-maintenance receipt is stale."
    elif failed_rules or partial_rules or receipt_status not in {"ok", "success"}:
        message = "Storage maintenance needs operator attention."
    else:
        message = "Storage maintenance is current and all recorded rules succeeded."
    return {
        **payload,
        "healthy": healthy,
        "warning": not healthy,
        "ageSeconds": age_seconds,
        "staleAfterSeconds": stale_after_seconds,
        "message": message,
    }


def _configuration_display_value(value: object, *, secret: bool) -> str:
    if secret:
        return "********"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        text = json.dumps(value, separators=(",", ":"), sort_keys=True)
    else:
        text = str(value)
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme in {"http", "https"} and parsed.hostname:
        try:
            port = parsed.port
        except ValueError:
            port = None
        netloc = f"{parsed.hostname}:{port}" if port else parsed.hostname
        text = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    return text if len(text) <= 120 else text[:117] + "..."


def configuration_overview(layout: RuntimeLayout) -> dict[str, object]:
    """Return a read-only, fail-closed view of effective host configuration."""
    manifest = _read_json(layout.release_manifest_path, {})
    profile = _active_deployment_profile(layout)
    runtime_values = parse_env_file(layout.runtime_env_path)
    sizing_values = parse_env_file(layout.runtime_sizing_env_path)
    ironproxy_values = parse_env_file(layout.ironproxy_env_path)
    configured_values = dict(runtime_values)
    configured_sources = {key: "runtime.env" for key in runtime_values}
    for key, value in sizing_values.items():
        configured_values[key] = value
        configured_sources[key] = "runtime-sizing.env"
    for key, value in ironproxy_values.items():
        configured_values[key] = value
        configured_sources[key] = "ironproxy.env"

    catalog = manifest.get("configurationCatalog") if isinstance(manifest.get("configurationCatalog"), dict) else {}
    source_entries = catalog.get("entries") if isinstance(catalog.get("entries"), list) else []
    required = set(_merged_required_env_keys(manifest, profile=profile))
    entries_by_key: dict[str, dict[str, object]] = {}
    for source in source_entries:
        if not isinstance(source, dict):
            continue
        key = str(source.get("key") or "").strip()
        if key:
            entries_by_key[key] = source

    catalog_complete = bool(entries_by_key)
    for key in sorted(required | set(configured_values)):
        if key not in entries_by_key:
            entries_by_key[key] = {
                "key": key,
                "domain": "required" if key in required else "uncatalogued",
                "type": "string",
                "default": "",
                "secret": True,
                "required": key in required,
                "description": "Not described by this release manifest; value is masked by default.",
            }

    inventory: list[dict[str, object]] = []
    counts = {"configured": 0, "defaulted": 0, "unset": 0, "missingRequired": 0}
    for key, entry in entries_by_key.items():
        aliases = [str(item).strip() for item in entry.get("aliases") or [] if str(item).strip()]
        configured_key = next((candidate for candidate in [key, *aliases] if str(configured_values.get(candidate) or "").strip()), "")
        configured_value = configured_values.get(configured_key, "") if configured_key else ""
        is_required = key in required
        secret = entry.get("secret") is True or _secret_env_key(key)
        default = entry.get("default", "")
        has_default = default is not None and default != ""
        valid = bool(configured_key) and _required_env_value_is_valid(key, str(configured_value))
        if is_required and not valid:
            state = "missing-required"
            display_value = "<unset>"
            counts["missingRequired"] += 1
        elif configured_key:
            state = "configured"
            display_value = _configuration_display_value(configured_value, secret=secret)
            counts["configured"] += 1
        elif has_default:
            state = "defaulted"
            display_value = _configuration_display_value(default, secret=secret)
            counts["defaulted"] += 1
        else:
            state = "unset"
            display_value = "<unset>"
            counts["unset"] += 1
        inventory.append(
            {
                "key": key,
                "label": str(entry.get("label") or key),
                "domain": str(entry.get("domain") or "other"),
                "type": str(entry.get("type") or "string"),
                "lifecycle": str(entry.get("lifecycle") or ""),
                "required": is_required,
                "secret": secret,
                "state": state,
                "value": display_value,
                "source": configured_sources.get(configured_key, "default" if state == "defaulted" else ""),
                "configuredKey": configured_key,
                "description": str(entry.get("description") or ""),
            }
        )
    inventory.sort(key=lambda item: (str(item.get("domain") or "other"), str(item.get("key") or "")))

    allowlist = _read_json(layout.production_egress_allowlist_path, {})
    raw_destinations = allowlist.get("destinations") if isinstance(allowlist.get("destinations"), list) else []
    destinations: list[dict[str, object]] = []
    for item in raw_destinations:
        if not isinstance(item, dict):
            continue
        target = str(item.get("host") or item.get("dynamic_config") or "").strip()
        if not target:
            continue
        destinations.append(
            {
                "target": target,
                "port": item.get("port"),
                "purpose": str(item.get("purpose") or "Other"),
                "classification": str(item.get("classification") or "unknown"),
                "managed": bool(item.get("managed_by")),
            }
        )
    destinations.sort(key=lambda item: (str(item["purpose"]), str(item["target"])))
    service_modes = allowlist.get("services") if isinstance(allowlist.get("services"), dict) else {}
    upstream_proxy_keys = [key for key in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY") if str(ironproxy_values.get(key) or "").strip()]
    return {
        "profile": profile,
        "deploymentMode": str(runtime_values.get("PACKETSAFARI_DEPLOYMENT_MODE") or "unset"),
        "catalog": {
            "status": "complete" if catalog_complete else "partial",
            "version": catalog.get("version") if catalog_complete else None,
            "message": "Canonical release catalog loaded." if catalog_complete else "This older release has no configuration catalog; only required and configured variables are shown.",
        },
        "summary": {**counts, "total": len(inventory)},
        "inventory": inventory,
        "egress": {
            "allowlistLoaded": bool(allowlist),
            "monitorMode": bool(allowlist.get("monitor_mode")),
            "mode": "unrestricted" if allowlist.get("monitor_mode") is True else "allowlist",
            "ironProxyConfigured": layout.production_ironproxy_config_path.exists(),
            "upstreamProxyConfigured": bool(upstream_proxy_keys),
            "upstreamProxyKeys": upstream_proxy_keys,
            "secretVariablesConfigured": sum(
                1 for key, value in ironproxy_values.items() if str(value).strip() and _secret_env_key(key)
            ),
            "serviceModes": service_modes,
            "destinations": destinations,
        },
        "paths": {
            "runtimeEnv": str(layout.runtime_env_path),
            "ironProxyEnv": str(layout.ironproxy_env_path),
            "egressAllowlist": str(layout.production_egress_allowlist_path),
        },
    }


def _manifest_images(manifest: dict) -> dict:
    images = manifest.get("images") or {}
    return images if isinstance(images, dict) else {}


def image_ref(images: dict, key: str, default: str = "") -> str:
    value = images.get(key, default)
    if isinstance(value, dict):
        return str(value.get("image") or default)
    return str(value or default)


UPGRADE_RECREATED_IMAGE_SERVICES = [
    "frontend",
    "backend",
    "worker",
    "script-sandbox",
    "agent-stream-gateway",
    # The engine service; "packet-gateway" in releases before the rename.
    "packet-engine",
    "packet-gateway",
    "egress-proxy",
    # Go set (compose_defaults.release_runs_go); app-init runs the app image.
    "app",
    "app-init",
    "agent-runner",
]

# PostgreSQL/Redis stay up for backup; every app reader/writer is quiesced.
# Compose stop skips the services (engine name, Python or Go set) the rendered file does not have.
BACKUP_QUIESCED_SERVICES = [
    "frontend", "backend", "worker", "packet-engine", "packet-gateway", "script-sandbox",
    "agent-stream-gateway", "egress-proxy", "app", "agent-runner",
]

# Volumes the Go set's storage-init (postgres image: sh, tar, cp) mounts. The Go images
# have no shell, so storage copies, backups and restores run in storage-init there.
STORAGE_INIT_VOLUMES = ("packetsafari-storage", "packetsafari-codexruntime", "packetsafari-agent-harness-runtime")


def _manifest_service_image_refs(manifest: dict) -> dict[str, str]:
    from .compose_defaults import egress_proxy_image, engine_release, script_sandbox_image

    images = _manifest_images(manifest)
    backend_image = image_ref(images, "backend")
    # The engine service under the name the release renders it with (packet-gateway before the rename).
    engine_service, engine_image = engine_release(manifest if isinstance(manifest, dict) else {}, strict=False)
    return {
        "frontend": image_ref(images, "frontend"),
        "backend": backend_image,
        "worker": image_ref(images, "worker", backend_image),
        "script-sandbox": script_sandbox_image(images),
        "agent-stream-gateway": image_ref(images, "agent-stream-gateway", backend_image),
        engine_service: engine_image,
        "egress-proxy": egress_proxy_image(images),
        "app": image_ref(images, "app"),
        "app-init": image_ref(images, "app"),
        "agent-runner": image_ref(images, "agent-runner"),
        # The deployment proxy ("deployment-proxy" in manifests before the 2 Dec 2026 rename).
        "proxy": image_ref(images, "proxy") or image_ref(images, "deployment-proxy"),
    }


def _services_with_changed_images(active_manifest: dict, target_manifest: dict) -> list[str]:
    active_images = _manifest_service_image_refs(active_manifest)
    target_images = _manifest_service_image_refs(target_manifest)
    changed: list[str] = []
    for service in UPGRADE_RECREATED_IMAGE_SERVICES:
        target_ref = str(target_images.get(service) or "").strip()
        active_ref = str(active_images.get(service) or "").strip()
        if target_ref and target_ref != active_ref:
            changed.append(service)
    return changed


def snapshot_runtime(layout: RuntimeLayout) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    snapshot_dir = layout.backup_dir / stamp
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    layout.backup_dir.chmod(0o700)
    snapshot_dir.chmod(0o700)
    for src, prefix, suffix in (
        (layout.release_manifest_path, "release-manifest", ".json"),
        (layout.runtime_env_path, "runtime", ".env"),
        (layout.deployment_state_path, "deployment-state", ".json"),
        (layout.compose_file, "docker-compose", ".yml"),
        (layout.runtime_sizing_env_path, "runtime-sizing", ".env"),
        (layout.sizing_state_path, "sizing", ".json"),
        (layout.compose_sizing_file, "docker-compose-sizing", ".yml"),
        (layout.production_egress_allowlist_path, "egress-allowlist", ".json"),
        (layout.production_ironproxy_config_path, "ironproxy-config", ".yaml"),
    ):
        if src.exists():
            dst_snapshot = snapshot_dir / f"{prefix}{suffix}"
            dst_flat = layout.backup_dir / f"{prefix}-{stamp}{suffix}"
            shutil.copy2(src, dst_snapshot)
            shutil.copy2(src, dst_flat)
            dst_snapshot.chmod(0o600)
            dst_flat.chmod(0o600)
    from . import tls as tls_files  # certificate and key belong to the runtime.env that asks for them
    tls_copied = tls_files.snapshot_files(layout, snapshot_dir)
    _write_json(
        snapshot_dir / "snapshot.json",
        {
            "tlsFiles": tls_copied,
            "createdAt": utc_now(),
            "sourceRelease": _release_version(layout.release_manifest_path),
            "runtimeRoot": str(layout.runtime_root),
            "schemaVersion": 1,
        },
    )
    _harden_backup_tree(snapshot_dir)
    return snapshot_dir


def _postgres_env(layout: RuntimeLayout) -> dict[str, str]:
    env = parse_env_file(layout.runtime_env_path)
    return {
        "POSTGRES_DB": str(env.get("POSTGRES_DB") or "packetsafari"),
        "POSTGRES_USER": str(env.get("POSTGRES_USER") or "packetsafari"),
        "POSTGRES_PASSWORD": str(env.get("POSTGRES_PASSWORD") or env.get("PACKETSAFARI_POSTGRES_PASSWORD") or "packetsafari"),
    }


def backup_postgres(layout: RuntimeLayout, snapshot_dir: Path) -> None:
    postgres = _postgres_env(layout)
    env = {"PGPASSWORD": postgres["POSTGRES_PASSWORD"]}
    docker_compose_exec(
        layout,
        "postgres",
        ["pg_dump", "-U", postgres["POSTGRES_USER"], "-d", postgres["POSTGRES_DB"], "-Fc"],
        stdout_path=snapshot_dir / "postgres.dump",
        env=env,
    )
    docker_compose_exec(
        layout,
        "postgres",
        ["pg_dumpall", "--globals-only", "-U", postgres["POSTGRES_USER"]],
        stdout_path=snapshot_dir / "postgres-globals.sql",
        env=env,
    )


def restore_postgres(layout: RuntimeLayout, snapshot_dir: Path) -> None:
    dump_path = snapshot_dir / "postgres.dump"
    if not dump_path.exists():
        raise RuntimeError(f"Postgres backup missing from snapshot: {dump_path}")
    postgres = _postgres_env(layout)
    env = {"PGPASSWORD": postgres["POSTGRES_PASSWORD"]}
    docker_compose_up(layout, services=["postgres"], pull_policy="never")
    docker_compose_exec(
        layout,
        "postgres",
        ["dropdb", "--if-exists", "--force", "-U", postgres["POSTGRES_USER"], postgres["POSTGRES_DB"]],
        env=env,
    )
    docker_compose_exec(
        layout,
        "postgres",
        ["createdb", "-U", postgres["POSTGRES_USER"], postgres["POSTGRES_DB"]],
        env=env,
    )
    docker_compose_exec(
        layout,
        "postgres",
        ["pg_restore", "-U", postgres["POSTGRES_USER"], "-d", postgres["POSTGRES_DB"]],
        stdin_path=dump_path,
        env=env,
    )
    _align_postgres_role_password(layout, postgres)


def _align_postgres_role_password(layout: RuntimeLayout, postgres: dict[str, str]) -> None:
    """Make the database role password equal to POSTGRES_PASSWORD in the (just restored) runtime.env.

    A restore copies the backed-up runtime.env over the host's, but the role password lives in the PostgreSQL data
    directory, which a dump restore does not touch. On the same host both are equal (no-op); on a fresh host the data
    directory still has the new install's password and app-init failed with "password authentication failed"
    (gaia gate run 13, 4 Dec 2026, fresh-host restore). Runs over the container's local socket; the SQL goes through
    stdin so the password is not on a command line.
    """
    password = postgres["POSTGRES_PASSWORD"].replace("'", "''")
    role = postgres["POSTGRES_USER"].replace('"', '""')
    layout.tmp_dir.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix="role-password-", suffix=".sql", dir=layout.tmp_dir)
    path = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(f"ALTER ROLE \"{role}\" WITH PASSWORD '{password}';\n")
        docker_compose_exec(
            layout,
            "postgres",
            ["psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", postgres["POSTGRES_USER"], "-d", postgres["POSTGRES_DB"]],
            stdin_path=path,
        )
    finally:
        path.unlink(missing_ok=True)


def storage_shell_service(layout: RuntimeLayout) -> str:
    if not _runs_go_set(layout):
        return "backend"
    rendered = _compose_service_names(layout)
    return "storage-shell" if "storage-shell" in rendered else "storage-init"


def backup_storage(layout: RuntimeLayout, snapshot_dir: Path) -> None:
    docker_compose_run(
        layout,
        storage_shell_service(layout),
        ["sh", "-c", "umask 077 && tar -C /storage --exclude=./onprem -cpf /backup/storage.tar ."],
        extra_volumes=[f"{snapshot_dir}:/backup"],
    )
    archive = snapshot_dir / "storage.tar"
    if archive.exists() and not archive.is_symlink():
        archive.chmod(0o600)


def restore_storage(layout: RuntimeLayout, snapshot_dir: Path) -> None:
    storage_path = snapshot_dir / "storage.tar"
    if not storage_path.exists():
        raise RuntimeError(f"Storage backup missing from snapshot: {storage_path}")
    docker_compose_run(
        layout,
        storage_shell_service(layout),
        [
            "sh",
            "-c",
            "find /storage -mindepth 1 -maxdepth 1 ! -name onprem -exec rm -rf -- {} + && tar -C /storage --exclude=./onprem -xpf /backup/storage.tar",
        ],
        extra_volumes=[f"{snapshot_dir}:/backup"],
    )


EXTRA_DATA_ARCHIVE = "data-extra.tar"


def backup_extra_data(layout: RuntimeLayout, snapshot_dir: Path) -> bool:
    """Archive the small data-root directories that are not in storage.tar (Agent runtime login, proxy certs, workspaces)."""
    data_root = getattr(layout, "data_root", None)
    if data_root is None:
        return False
    present = [sub for sub in storage_contract.EXTRA_BACKUP_DIRECTORIES if (data_root / sub).exists()]
    if not present:
        return False
    archive = snapshot_dir / EXTRA_DATA_ARCHIVE
    subprocess.run(["tar", "-C", str(data_root), "-cpf", str(archive), *present], check=True)
    if archive.exists() and not archive.is_symlink():
        archive.chmod(0o600)
    return True


def restore_extra_data(layout: RuntimeLayout, snapshot_dir: Path) -> None:
    archive = snapshot_dir / EXTRA_DATA_ARCHIVE
    data_root = getattr(layout, "data_root", None)
    if data_root is None or not archive.exists():
        return
    for sub in storage_contract.EXTRA_BACKUP_DIRECTORIES:
        target = data_root / sub
        if target.exists():
            for child in target.iterdir():
                shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
    subprocess.run(["tar", "-C", str(data_root), "-xpf", str(archive)], check=True)


def create_full_backup(layout: RuntimeLayout) -> Path:
    snapshot_dir = snapshot_runtime(layout)
    complete_full_backup(layout, snapshot_dir)
    return snapshot_dir


def complete_full_backup(layout: RuntimeLayout, snapshot_dir: Path) -> None:
    backup_postgres(layout, snapshot_dir)
    backup_storage(layout, snapshot_dir)
    artifact_names = ["postgres.dump", "storage.tar"]
    if backup_extra_data(layout, snapshot_dir):
        artifact_names.append(EXTRA_DATA_ARCHIVE)
    _write_json(
        snapshot_dir / "snapshot.json",
        {
            **_read_json(snapshot_dir / "snapshot.json", {}),
            "backupMode": "inline",
            "postgresBackup": "postgres.dump",
            "storageBackup": "storage.tar",
            "dataRoot": str(getattr(layout, "data_root", None) or ""),
            "completedAt": utc_now(),
            "dataArtifacts": {
                name: {"sizeBytes": (snapshot_dir / name).stat().st_size,
                       "sha256": _sha256(snapshot_dir / name)}
                for name in artifact_names
            },
        },
    )
    _harden_backup_tree(snapshot_dir)


def record_external_backup_proof(snapshot_dir: Path, proof: dict[str, object]) -> None:
    _write_json(
        snapshot_dir / "snapshot.json",
        {
            **_read_json(snapshot_dir / "snapshot.json", {}),
            "externalBackupProof": proof,
            "backupMode": "require-recent",
            "completedAt": utc_now(),
        },
    )
    (snapshot_dir / "snapshot.json").chmod(0o600)


def _verified_full_backup(snapshot_dir: Path) -> bool:
    if snapshot_dir.is_symlink() or not snapshot_dir.is_dir():
        return False
    manifest_path = snapshot_dir / "snapshot.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return False
    try:
        snapshot = _read_json(manifest_path, {})
    except (OSError, ValueError):
        return False
    if not isinstance(snapshot, dict):
        return False
    if (
        not snapshot.get("completedAt")
        or str(snapshot.get("postgresBackup") or "") != "postgres.dump"
        or str(snapshot.get("storageBackup") or "") != "storage.tar"
    ):
        return False
    for name in ("postgres.dump", "storage.tar"):
        artifact = snapshot_dir / name
        if artifact.is_symlink() or not artifact.is_file() or artifact.stat().st_size <= 0:
            return False
    return True


def _full_backup_retention_keep(layout: RuntimeLayout) -> tuple[bool, int, str | None]:
    runtime_env = parse_env_file(layout.runtime_env_path)
    raw_enabled = str(
        runtime_env.get("PACKETSAFARI_BACKUP_RETENTION_ENABLED", "true")
    ).strip().lower()
    if raw_enabled not in {"1", "true", "yes", "y", "on", "0", "false", "no", "n", "off"}:
        return False, DEFAULT_FULL_BACKUP_RETENTION_KEEP, (
            "PACKETSAFARI_BACKUP_RETENTION_ENABLED must be a boolean"
        )
    enabled = raw_enabled in {"1", "true", "yes", "y", "on"}
    raw_keep = str(
        runtime_env.get(
            "PACKETSAFARI_BACKUP_RETENTION_KEEP_FULL",
            DEFAULT_FULL_BACKUP_RETENTION_KEEP,
        )
    ).strip()
    if not re.fullmatch(r"[0-9]+", raw_keep):
        return enabled, DEFAULT_FULL_BACKUP_RETENTION_KEEP, (
            "PACKETSAFARI_BACKUP_RETENTION_KEEP_FULL must be an integer"
        )
    keep = int(raw_keep)
    if keep < 2 or keep > 20:
        return enabled, DEFAULT_FULL_BACKUP_RETENTION_KEEP, (
            "PACKETSAFARI_BACKUP_RETENTION_KEEP_FULL must be between 2 and 20"
        )
    return enabled, keep, None


def prune_verified_full_backups(layout: RuntimeLayout) -> dict[str, object]:
    """Bound completed inline backups after promotion without touching evidence."""

    enabled, keep, configuration_error = _full_backup_retention_keep(layout)
    if configuration_error:
        return {
            "status": "blocked",
            "enabled": enabled,
            "keepFullBackups": keep,
            "reason": "invalid_configuration",
            "message": configuration_error,
            "removed": [],
        }
    if not enabled:
        return {
            "status": "disabled",
            "enabled": False,
            "keepFullBackups": keep,
            "removed": [],
        }

    backup_root = layout.backup_dir.resolve()
    state = _read_json(layout.deployment_state_path, {})
    rollback = state.get("rollback") if isinstance(state.get("rollback"), dict) else {}
    rollback_snapshot = str(rollback.get("latestSnapshot") or "")
    protected_rollback = Path(rollback_snapshot).resolve() if rollback_snapshot else None
    verified = sorted(
        (
            path
            for path in layout.backup_dir.iterdir()
            if BACKUP_SNAPSHOT_NAME.fullmatch(path.name)
            and path.parent.resolve() == backup_root
            and _verified_full_backup(path)
        ),
        reverse=True,
    )
    protected = {path.resolve() for path in verified[:keep]}
    if protected_rollback is not None:
        protected.add(protected_rollback)

    removed: list[str] = []
    failures: list[dict[str, str]] = []
    metadata_names = (
        ("release-manifest", ".json"),
        ("runtime", ".env"),
        ("deployment-state", ".json"),
        ("docker-compose", ".yml"),
        ("runtime-sizing", ".env"),
        ("sizing", ".json"),
        ("docker-compose-sizing", ".yml"),
        ("egress-allowlist", ".json"),
        ("ironproxy-config", ".yaml"),
    )
    for snapshot_dir in verified[keep:]:
        resolved = snapshot_dir.resolve()
        if resolved in protected:
            continue
        try:
            if (
                snapshot_dir.is_symlink()
                or snapshot_dir.parent.resolve() != backup_root
                or not BACKUP_SNAPSHOT_NAME.fullmatch(snapshot_dir.name)
                or not _verified_full_backup(snapshot_dir)
            ):
                raise RuntimeError("backup changed after retention planning")
            stamp = snapshot_dir.name
            shutil.rmtree(snapshot_dir)
            for prefix, suffix in metadata_names:
                duplicate = layout.backup_dir / f"{prefix}-{stamp}{suffix}"
                if duplicate.is_symlink():
                    failures.append(
                        {"snapshot": stamp, "error": f"refused symlink {duplicate.name}"}
                    )
                elif duplicate.is_file():
                    duplicate.unlink()
            removed.append(str(resolved))
        except Exception as exc:
            failures.append(
                {"snapshot": snapshot_dir.name, "error": f"{type(exc).__name__}: {exc}"}
            )
    return {
        "status": "partial" if failures else ("ok" if removed else "noop"),
        "enabled": True,
        "keepFullBackups": keep,
        "verifiedFullBackups": len(verified),
        "protectedRollbackSnapshot": str(protected_rollback or ""),
        "removed": removed,
        "removedCount": len(removed),
        "failures": failures,
    }


def record_backup_retention_outcome(
    layout: RuntimeLayout, outcome: dict[str, object]
) -> None:
    state = _read_json(layout.deployment_state_path, {})
    state["backupRetention"] = {
        "status": str(outcome.get("status") or "unknown"),
        "enabled": bool(outcome.get("enabled")),
        "keepFullBackups": int(
            outcome.get("keepFullBackups") or DEFAULT_FULL_BACKUP_RETENTION_KEEP
        ),
        "verifiedFullBackups": int(outcome.get("verifiedFullBackups") or 0),
        "removedCount": int(outcome.get("removedCount") or 0),
        "failureCount": len(outcome.get("failures") or []),
        "message": str(outcome.get("message") or ""),
        "updatedAt": utc_now(),
    }
    _write_json(layout.deployment_state_path, state)


def _restore_metadata_snapshot(layout: RuntimeLayout, snapshot_dir: Path) -> None:
    host_env = parse_env_file(layout.runtime_env_path) if layout.runtime_env_path.exists() else {}
    mapping = {
        "release-manifest.json": layout.release_manifest_path,
        "runtime.env": layout.runtime_env_path,
        "deployment-state.json": layout.deployment_state_path,
        "docker-compose.yml": layout.compose_file,
        "runtime-sizing.env": layout.runtime_sizing_env_path,
        "sizing.json": layout.sizing_state_path,
        "docker-compose-sizing.yml": layout.compose_sizing_file,
        "egress-allowlist.json": layout.production_egress_allowlist_path,
        "ironproxy-config.yaml": layout.production_ironproxy_config_path,
    }
    for name, dest in mapping.items():
        src = snapshot_dir / name
        if src.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
    from . import tls as tls_files  # after runtime.env: it decides whether TLS from files can start
    tls_files.restore_files(layout, snapshot_dir, host_env=host_env)


def validate_data_snapshot(layout: RuntimeLayout, snapshot_dir: Path) -> None:
    """Fail before stopping services or replacing any runtime/data state."""
    if not _verified_full_backup(snapshot_dir):
        raise RuntimeError(f"Incomplete or unverified data backup; restore refused: {snapshot_dir}")
    snapshot = _read_json(snapshot_dir / "snapshot.json", {})
    artifacts = snapshot.get("dataArtifacts")
    if artifacts is not None:
        names = ["postgres.dump", "storage.tar"]
        if isinstance(artifacts, dict) and EXTRA_DATA_ARCHIVE in artifacts:
            names.append(EXTRA_DATA_ARCHIVE)
        for name in names:
            record = artifacts.get(name, {}) if isinstance(artifacts, dict) else {}
            path = snapshot_dir / name
            if (not isinstance(record, dict)
                    or record.get("sizeBytes") != path.stat().st_size
                    or record.get("sha256") != _sha256(path)):
                raise RuntimeError(f"Backup integrity check failed for {name}; restore refused.")
    else:
        # Completed older snapshots have no digest inventory. Read both archive
        # formats fully before allowing a destructive restore, without a DB connection.
        subprocess.run(["tar", "-tf", str(snapshot_dir / "storage.tar")],
                       check=True, stdout=subprocess.DEVNULL)
        docker_compose_run(layout, "postgres",
                           ["pg_restore", "--file=/dev/null", "/backup/postgres.dump"],
                           extra_volumes=[f"{snapshot_dir}:/backup:ro"])


def restore_snapshot(layout: RuntimeLayout, snapshot_dir: Path, *, restore_data: bool,
                     restart_services: bool = True) -> None:
    if restore_data:
        validate_data_snapshot(layout, snapshot_dir)
    if restore_data or not restart_services:
        # Stop against the current Compose before restoring an older manifest
        # that may not declare newer capture readers such as Packet Lab.
        docker_compose_stop(layout, services=BACKUP_QUIESCED_SERVICES, timeout=120)
    _restore_metadata_snapshot(layout, snapshot_dir)
    render_logging_config(layout)
    if restore_data:
        restore_postgres(layout, snapshot_dir)
        restore_storage(layout, snapshot_dir)
        restore_extra_data(layout, snapshot_dir)
    if restart_services:
        docker_compose_up(layout, pull_policy="never")


def restore_local_backup(args) -> dict:
    """`backup restore [--id ID] [--yes]`: put a local snapshot back (database, captures, runtime metadata)."""
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    wanted = str(getattr(args, "id", "") or "").strip()
    if wanted:
        snapshot_dir = layout.backup_dir / wanted
        if not (snapshot_dir / "snapshot.json").exists():
            raise RuntimeError(f"No local backup {wanted} under {layout.backup_dir}. List them: ls {layout.backup_dir}")
    else:
        snapshot_dir = latest_snapshot_dir(layout)
        if snapshot_dir is None:
            raise RuntimeError(f"No local backup under {layout.backup_dir}. Take one first: packetsafari-ops backup")
    meta = _read_json(snapshot_dir / "snapshot.json", {})
    if not meta.get("dataArtifacts"):
        raise RuntimeError(f"Backup {snapshot_dir.name} holds runtime metadata only (no database/captures); "
                           "pick a full backup with --id.")
    source = str(meta.get("sourceRelease") or "")
    installed = _current_release_version(layout)
    if source and installed and _release_order_key(source) > _release_order_key(installed):
        raise RuntimeError(f"Backup {snapshot_dir.name} was taken on release {source}; this host runs {installed}. "
                           f"Install {source} or newer first, then restore.")
    print(f"Restore plan: backup {snapshot_dir.name} (release {source or 'unknown'}) replaces the database and "
          f"capture storage of this host (release {installed or 'unknown'}); services restart.")
    if not getattr(args, "yes", False):
        if not sys.stdin.isatty():
            raise RuntimeError("Not on a terminal: add --yes to confirm the restore.")
        answer = input("Restore now? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            return {"status": "cancelled", "id": snapshot_dir.name}
    with upgrade_lock(layout):
        write_helper_status(layout, status="restoring", message=f"Restoring local backup {snapshot_dir.name}.")
        restore_snapshot(layout, snapshot_dir, restore_data=True)
        wait_after_restore(layout, args)
        write_helper_status(layout, status="ok", message=f"Restored local backup {snapshot_dir.name}.")
    return {"status": "restored", "id": snapshot_dir.name, "sourceRelease": source, "snapshot": str(snapshot_dir)}


RESTORE_EDGE_HEALTH_URL = "http://127.0.0.1:3000/api/v2/health"


def wait_after_restore(layout: RuntimeLayout, args, *, timeout_seconds: int = 300) -> None:
    """The same health wait as install and upgrade, through the frontend (the edge), not only the app port.

    gaia gate 4 Dec 2026: restore printed "restored" with rc 0 while the frontend was in a restart loop.
    """
    try:
        wait_for_health(url=RESTORE_EDGE_HEALTH_URL, timeout_seconds=timeout_seconds)
        wait_for_agent_stream_gateway(layout, timeout_seconds=timeout_seconds)
        wait_for_doctor_ok(args, timeout_seconds=timeout_seconds)
    except RuntimeError as exc:
        bad = _unhealthy_containers(layout)
        raise RuntimeError(
            "The data was restored, but the system is not healthy: "
            + (f"containers not healthy: {', '.join(bad)}; " if bad else "")
            + f"{exc}. Logs: docker logs <container>; check again: packetsafari-ops doctor."
        ) from exc


def _unhealthy_containers(layout: RuntimeLayout) -> list[str]:
    try:
        result = subprocess.run([*_compose_base_command(layout), "ps", "-a", "--format", "json"],
                                check=False, text=True, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return []
    rows: list[dict] = []
    for line in (result.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        rows.extend(item if isinstance(item, list) else [item])
    bad = []
    for row in rows:
        name, state = str(row.get("Name") or row.get("Service") or "?"), str(row.get("State") or "")
        health, code = str(row.get("Health") or ""), row.get("ExitCode")
        if state == "exited" and code == 0:
            continue  # one-shot init containers
        if state != "running" or health in ("unhealthy", "starting"):
            bad.append(f"{name} ({state}{', ' + health if health else ''}{f', exit {code}' if state != 'running' else ''})")
    return bad


def latest_snapshot_dir(layout: RuntimeLayout) -> Path | None:
    snapshots = [path for path in layout.backup_dir.iterdir() if path.is_dir() and (path / "snapshot.json").exists()]
    if not snapshots:
        return None
    return sorted(snapshots, reverse=True)[0]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_checksums(path: Path) -> dict[str, str]:
    expected: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            raise RuntimeError(f"Invalid checksum line: {raw}")
        digest, rel = parts[0], parts[-1].lstrip("*")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise RuntimeError(f"Invalid sha256 digest in checksum line: {raw}")
        expected[rel] = digest.lower()
    return expected


def verify_bundle_checksums(bundle_dir: Path) -> None:
    checksums = bundle_dir / "checksums.txt"
    if not checksums.exists():
        raise RuntimeError("Offline bundle is missing checksums.txt.")
    expected = _parse_checksums(checksums)
    actual_files = {
        str(path.relative_to(bundle_dir))
        for path in bundle_dir.rglob("*")
        if path.is_file() and path.name not in {"checksums.txt", "checksums.txt.sig", "checksums.txt.slhdsa.sig"}
    }
    missing = sorted(set(expected) - actual_files)
    unlisted = sorted(actual_files - set(expected))
    if missing:
        raise RuntimeError(f"Offline bundle checksum list references missing files: {', '.join(missing)}")
    if unlisted:
        raise RuntimeError(f"Offline bundle contains files missing from checksums.txt: {', '.join(unlisted)}")
    for rel, expected_digest in expected.items():
        actual = _sha256(bundle_dir / rel)
        if actual != expected_digest:
            raise RuntimeError(f"Checksum mismatch for {rel}: expected {expected_digest}, got {actual}")


def verify_bundle_archive_signature(
    layout: RuntimeLayout,
    archive: Path,
    bundle_source: str,
    work_dir: Path,
    args,
    *,
    public_key: str | None,
    slhdsa_public_key: str | None = None,
) -> bool:
    """Release round 1: check the outer signature (<bundle>.sig) over the whole archive before anything is extracted.

    Found next to a local bundle (or its reassembled parts) or at <bundle URL>.sig. An ng host refuses a bundle
    without it; a legacy host keeps the old order (extract, then the inner checksums.txt.sig) with a warning."""
    signature: Path | None = None
    slhdsa_signature: Path | None = None
    if _is_url(bundle_source):
        try:
            signature = materialize_source(bundle_source + ".sig", work_dir / "downloads", "offline bundle signature", args,
                                           default_name=archive.name + ".sig", max_bytes=MIB)
        except Exception:
            signature = None
        try:
            slhdsa_signature = materialize_source(
                bundle_source + pqsig.SLHDSA_SUFFIX,
                work_dir / "downloads",
                "offline bundle SLH-DSA signature",
                args,
                default_name=archive.name + pqsig.SLHDSA_SUFFIX,
                max_bytes=MIB,
            )
        except Exception:
            slhdsa_signature = None
    else:
        source_path = Path(bundle_source).expanduser()
        for candidate in (source_path.with_name(archive.name + ".sig"), source_path.with_name(source_path.name + ".sig"),
                          archive.with_name(archive.name + ".sig")):
            if candidate.is_file():
                signature = candidate
                break
        for candidate in (
            source_path.with_name(archive.name + pqsig.SLHDSA_SUFFIX),
            source_path.with_name(source_path.name + pqsig.SLHDSA_SUFFIX),
            archive.with_name(archive.name + pqsig.SLHDSA_SUFFIX),
        ):
            if candidate.is_file():
                slhdsa_signature = candidate
                break
    if signature is None:
        if bool(getattr(args, "allow_unsigned_bundle", False)):
            return False
        if host_release_line(layout) == "ng":
            raise RuntimeError(f"No outer signature {archive.name}.sig next to the bundle; this ng host extracts only signed archives.")
        print(f"WARNING: no outer signature {archive.name}.sig; the archive is extracted before its signature is checked.",
              file=sys.stderr, flush=True)
        return False
    try:
        verify_release_signature(
            layout,
            archive,
            signature,
            public_key,
            context=pqsig.CONTEXT_RELEASE,
            slhdsa_signature=slhdsa_signature,
            slhdsa_public_key=slhdsa_public_key,
        )
    except subprocess.CalledProcessError as exc:
        raise RuntimeError(f"Bundle signature check failed for {archive.name}; nothing was extracted.") from exc
    return True


def verify_bundle_signature(
    layout: RuntimeLayout,
    bundle_dir: Path,
    *,
    public_key: str | None,
    allow_unsigned: bool,
    slhdsa_public_key: str | None = None,
) -> None:
    checksums = bundle_dir / "checksums.txt"
    signature = bundle_dir / "checksums.txt.sig"
    slhdsa_signature = bundle_dir / "checksums.txt.slhdsa.sig"
    if not signature.exists():
        if allow_unsigned:
            return
        raise RuntimeError("Offline bundle is missing checksums.txt.sig. Refusing unsigned bundle.")
    if allow_unsigned and trust_set.load(layout.state_dir) is None and _resolve_release_public_key(layout, public_key) is None:
        return
    verify_release_signature(
        layout,
        checksums,
        signature,
        public_key,
        context=pqsig.CONTEXT_RELEASE,
        slhdsa_signature=slhdsa_signature if slhdsa_signature.is_file() else None,
        slhdsa_public_key=slhdsa_public_key,
    )


def _bundle_parts(path: Path) -> list[Path]:
    name = path.name
    if ".part-" not in name:
        return []
    prefix = name.split(".part-", 1)[0]
    return sorted(path.parent.glob(f"{prefix}.part-*"))


def _materialize_bundle(bundle_path: Path, work_dir: Path) -> Path:
    parts = _bundle_parts(bundle_path)
    if not parts:
        return bundle_path
    combined = work_dir / parts[0].name.split(".part-", 1)[0]
    with combined.open("wb") as output:
        for part in parts:
            with part.open("rb") as handle:
                shutil.copyfileobj(handle, output, length=1024 * 1024)
    return combined


def _extract_bundle(archive: Path, work_dir: Path) -> Path:
    extract_dir = work_dir / "bundle"
    extract_dir.mkdir(parents=True, exist_ok=True)
    command = ["tar"]
    if archive.name.endswith(".zst"):
        command.append("--zstd")
    command.extend(["-xf", str(archive), "-C", str(extract_dir)])
    subprocess.run(command, check=True)
    if (extract_dir / "release-manifest.json").exists():
        return extract_dir
    children = [path for path in extract_dir.iterdir() if path.is_dir()]
    if len(children) == 1 and (children[0] / "release-manifest.json").exists():
        return children[0]
    raise RuntimeError("Offline bundle did not extract to a directory containing release-manifest.json.")


def _image_archive_service(path: Path) -> str:
    name = path.name
    for suffix in (".tar.zst", ".tar.gz", ".tgz", ".tar.xz", ".tar"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return path.stem


def _offline_image_ref(service: str, version_value: str) -> str:
    safe_version = re.sub(r"[^0-9A-Za-z_.-]+", "-", version_value.strip() or "release")
    return f"packetsafari/{service}:{safe_version}"


def _inspect_image_id(ref: str) -> str:
    result = subprocess.run(
        ["docker", "image", "inspect", ref, "--format", "{{.Id}}"],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _candidate_loaded_refs(output: str) -> list[str]:
    refs: list[str] = []
    for line in output.splitlines():
        if "Loaded image:" in line:
            refs.append(line.split("Loaded image:", 1)[1].strip())
        elif "Loaded image ID:" in line:
            refs.append(line.split("Loaded image ID:", 1)[1].strip())
    return refs


def _tag_loaded_image(service: str, archive: Path, source_ref: str, local_ref: str) -> None:
    result = subprocess.run(
        ["docker", "image", "load", "-i", str(archive)],
        check=True,
        capture_output=True,
        text=True,
    )
    candidates = [source_ref, *_candidate_loaded_refs(result.stdout + "\n" + result.stderr)]
    image_id = ""
    for candidate in [item for item in candidates if item]:
        try:
            image_id = _inspect_image_id(candidate)
            break
        except subprocess.CalledProcessError:
            continue
    if not image_id:
        raise RuntimeError(f"Docker loaded {archive.name} for {service}, but no load output image reference could be inspected.")
    subprocess.run(["docker", "image", "tag", image_id, local_ref], check=True)


def prepare_offline_bundle(
    layout: RuntimeLayout,
    args,
    *,
    manifest_destination: Path | None = None,
    install_license: bool = False,
) -> Path:
    work_parent = layout.tmp_dir
    work_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="upgrade-bundle-", dir=work_parent) as temp_name:
        work_dir = Path(temp_name)
        bundle_source = str(args.bundle)
        if _is_url(bundle_source) and ".part-" in Path(urllib.parse.urlparse(bundle_source).path).name:
            raise RuntimeError("Remote split bundles are not supported. Reassemble before hosting, or pass a local .part-* file.")
        bundle_path = materialize_source(
            bundle_source,
            work_dir / "downloads",
            "offline bundle",
            args,
            default_name="packetsafari-offline.tar.zst",
        )
        release_public_key = None
        if str(getattr(args, "bundle_public_key", "") or "").strip():
            release_public_key = materialize_source(
                args.bundle_public_key,
                work_dir / "downloads",
                "offline bundle public key",
                args,
                default_name="release-public.pem",
            )
        release_slhdsa_public_key = None
        if str(getattr(args, "bundle_slhdsa_public_key", "") or "").strip():
            release_slhdsa_public_key = materialize_source(
                args.bundle_slhdsa_public_key,
                work_dir / "downloads",
                "offline bundle SLH-DSA public key",
                args,
                default_name="release-slhdsa-public.pem",
            )
        archive = _materialize_bundle(bundle_path, work_dir)
        verify_bundle_archive_signature(
            layout, archive, bundle_source, work_dir, args,
            public_key=str(release_public_key) if release_public_key else None,
            slhdsa_public_key=str(release_slhdsa_public_key) if release_slhdsa_public_key else None,
        )
        bundle_dir = _extract_bundle(archive, work_dir)
        verify_bundle_signature(
            layout,
            bundle_dir,
            public_key=str(release_public_key) if release_public_key else None,
            allow_unsigned=bool(getattr(args, "allow_unsigned_bundle", False)),
            slhdsa_public_key=str(release_slhdsa_public_key) if release_slhdsa_public_key else None,
        )
        verify_bundle_checksums(bundle_dir)
        for bundled_pqverify in (bundle_dir / "bin" / "packetsafari-pqverify", bundle_dir / "packetsafari-pqverify"):
            if bundled_pqverify.is_file():
                _install_pqverify_binary(layout, bundled_pqverify)
                break

        manifest = _read_json(bundle_dir / "release-manifest.json", {})
        validate_manifest_profile(manifest, expected_profile=deployment_profile(args))
        guard_release_target(layout, manifest, profile=deployment_profile(args))
        maybe_self_update_tooling(args, layout, manifest, bundle_dir=bundle_dir)
        images = _manifest_images(manifest)
        version_value = str(manifest.get("version") or "release")
        image_dir = bundle_dir / "images"
        if not image_dir.exists():
            raise RuntimeError("Offline bundle is missing images/.")
        archives = sorted(
            path
            for path in image_dir.iterdir()
            if path.is_file() and path.name.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.zst"))
        )
        if not archives:
            raise RuntimeError("Offline bundle images/ does not contain Docker image archives.")

        local_images = dict(images)
        loaded_services: set[str] = set()
        for archive_path in archives:
            service = _image_archive_service(archive_path)
            source_ref = image_ref(images, service)
            local_ref = _offline_image_ref(service, version_value)
            _tag_loaded_image(service, archive_path, source_ref, local_ref)
            local_images[service] = local_ref
            loaded_services.add(service)

        from .compose_defaults import release_runs_go

        # The egress proxy image key: "egress-ironproxy" in releases before the 2 Dec 2026 rename.
        egress_key = "egress-proxy" if "egress-proxy" in images else "egress-ironproxy"
        if release_runs_go({"images": images}):
            # Go set: no backend or Redis image ("worker" is the Go worker image).
            required = ["frontend", "app", "worker", "agent-runner", "postgres", egress_key]
        else:
            if "worker" not in loaded_services and local_images.get("backend"):
                local_images["worker"] = local_images["backend"]
            required = [
                service
                for service in (
                    "frontend",
                    "backend",
                    "worker",
                    "redis",
                    "postgres",
                    egress_key,
                )
                if service in images or service != "worker"
            ]
        missing = [service for service in required if not local_images.get(service)]
        if missing:
            raise RuntimeError(f"Offline bundle missing required local image refs for: {', '.join(missing)}")

        manifest["sourceImages"] = images
        manifest["images"] = local_images
        manifest["offlineBundle"] = {
            "source": bundle_source,
            "sourcePath": str(bundle_path),
            "verifiedAt": utc_now(),
            "checksums": "checksums.txt",
        }
        target = manifest_destination or layout.target_release_manifest_path
        shutil.copy2(bundle_dir / "release-manifest.json", target.with_suffix(".source.json"))
        _write_json(target, manifest)
        bundled_profiles = bundle_dir / "model-profiles"
        if bundled_profiles.is_dir():
            # Importable AI model profiles for Admin → AI settings → Manual model onboarding.
            shutil.copytree(bundled_profiles, layout.model_profiles_dir, dirs_exist_ok=True)

        if install_license:
            explicit_license = str(getattr(args, "license", "") or "").strip()
            if explicit_license:
                license_path = materialize_source(
                    explicit_license,
                    work_dir / "downloads",
                    "license token",
                    args,
                    default_name="license-token.json",
                )
            else:
                license_path = bundle_dir / "license-token.json"
                if not license_path.exists():
                    raise RuntimeError("Install bundle is missing license-token.json. Pass --license or rebuild the bundle with a license token.")
            license_public_key = _materialize_license_public_key(layout, args, work_dir / "downloads", bundle_dir=bundle_dir)
            license_slhdsa_key = _materialize_license_slhdsa_public_key(
                layout,
                args,
                work_dir / "downloads",
                bundle_dir=bundle_dir,
                classical_public_key=license_public_key,
            )
            verify_license(
                license_path,
                license_public_key,
                slhdsa_public_key_path=license_slhdsa_key,
                layout=layout,
            )
            shutil.copy2(license_path, layout.license_token_path)
            shutil.copy2(license_public_key, layout.license_public_key_path)
            if license_slhdsa_key is not None and license_slhdsa_key.is_file():
                shutil.copy2(license_slhdsa_key, layout.license_slhdsa_public_key_path)
            if release_public_key is not None:
                shutil.copy2(release_public_key, layout.release_public_key_path)
            bundled_release_public_key = bundle_dir / "release-public.pem"
            if release_public_key is None and bundled_release_public_key.exists() and not layout.release_public_key_path.exists():
                shutil.copy2(bundled_release_public_key, layout.release_public_key_path)
            if release_slhdsa_public_key is not None:
                shutil.copy2(release_slhdsa_public_key, layout.release_slhdsa_public_key_path)
            bundled_release_slhdsa_key = bundle_dir / "release-slhdsa-public.pem"
            if release_slhdsa_public_key is None and bundled_release_slhdsa_key.exists() and not layout.release_slhdsa_public_key_path.exists():
                shutil.copy2(bundled_release_slhdsa_key, layout.release_slhdsa_public_key_path)
        else:
            if release_public_key is not None:
                shutil.copy2(release_public_key, layout.release_public_key_path)
            if release_slhdsa_public_key is not None:
                shutil.copy2(release_slhdsa_public_key, layout.release_slhdsa_public_key_path)

        return target


def prepare_connected_manifest(layout: RuntimeLayout, manifest_arg: str, args=None, *, destination: Path | None = None) -> Path:
    target = destination or layout.target_release_manifest_path
    manifest_path = materialize_verified_release_manifest(layout, manifest_arg, args)
    manifest = _read_json(manifest_path, {})
    validate_manifest_profile(manifest, expected_profile=deployment_profile(args))
    guard_release_target(layout, manifest, profile=deployment_profile(args))
    target.parent.mkdir(parents=True, exist_ok=True)
    if manifest_path.resolve() != target.resolve():
        shutil.copy2(manifest_path, target)
    signature_path = Path(str(manifest_path) + '.sig')
    if signature_path.is_file() and signature_path.resolve() != Path(str(target) + '.sig').resolve():
        shutil.copy2(signature_path, str(target) + '.sig')
    slhdsa_sig_path = Path(str(manifest_path) + pqsig.SLHDSA_SUFFIX)
    if slhdsa_sig_path.is_file() and slhdsa_sig_path.resolve() != Path(str(target) + pqsig.SLHDSA_SUFFIX).resolve():
        shutil.copy2(slhdsa_sig_path, str(target) + pqsig.SLHDSA_SUFFIX)
    return target


def run_target_migrations(layout: RuntimeLayout) -> None:
    if _runs_go_set(layout):
        # Go set: app-init applies the pending migrations and writes the seed rows (`init`);
        # no Redis to start. `compose up` runs it again later, which is a no-op.
        docker_compose_up(layout, services=["postgres"], pull_policy="never")
        docker_compose_run(layout, "app-init", ["init"], log_output=True)
        return
    docker_compose_up(layout, services=["postgres", "redis"], pull_policy="never")
    # exec-ok: Python set only (Go set: app-init init above)
    docker_compose_run(
        layout,
        "backend",
        ["sh", "-c", "PACKETSAFARI_SKIP_SERVICE_INIT=true python3 /app/scripts/sql_storage_upgrade.py upgrade"],
        log_output=True,
    )


LOCAL_HEALTH_URLS = ("http://127.0.0.1:3000/api/v2/health", "http://127.0.0.1:8080/api/v2/health")


def wait_for_health(*, url: str | None = None, timeout_seconds: int = 180) -> None:
    urls = [url] if url else list(LOCAL_HEALTH_URLS)
    deadline = time.time() + timeout_seconds
    last_error = ""
    while time.time() < deadline:
        for candidate in urls:
            try:
                with urllib.request.urlopen(candidate, timeout=5) as response:
                    if 200 <= response.status < 300:
                        return
                    last_error = f"{candidate}: HTTP {response.status}"
            except urllib.error.HTTPError as exc:
                last_error = f"{candidate}: HTTP {exc.code}"
            except Exception as exc:
                last_error = f"{candidate}: {exc}"
        time.sleep(5)
    raise RuntimeError(f"Health check failed: {last_error}")


def _go_api_health_probe(layout: RuntimeLayout) -> dict[str, object]:
    """The Go app's own health mode (`/packetsafari-api health`: GET /healthz, Postgres ping; exit 0/1).

    The Go images have no shell or Python, so the probe execs the binary itself.
    """
    try:
        result = subprocess.run(
            [*_compose_base_command(layout), "exec", "-T", active_runtime_service(layout, "app"), "/packetsafari-api", "health"],
            check=False, text=True, capture_output=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "api_probe_timeout"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if result.returncode != 0:
        return {"ok": False, "error": str(result.stderr.strip() or "api_health_failed")}
    return {"ok": True}


def _go_worker_health_probe(layout: RuntimeLayout) -> dict[str, object]:
    """The Go worker's own health mode (`/packetsafari-worker health`: GET /healthz on :8081; exit 0/1)."""
    try:
        result = subprocess.run(
            [*_compose_base_command(layout), "exec", "-T", active_runtime_service(layout, "worker"),
             "/packetsafari-worker", "health"],
            check=False, text=True, capture_output=True, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "go_worker_probe_timeout"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if result.returncode != 0:
        return {"ok": False, "error": str(result.stderr.strip() or "go_worker_health_failed")}
    return {"ok": True}


def _agent_stream_gateway_probe(layout: RuntimeLayout) -> dict[str, object]:
    if not layout.compose_file.exists():
        return {"ok": False, "error": "compose_file_missing"}
    if _runs_go_set(layout):
        # Go set: no separate agent-stream-gateway service; the api's health mode stands in.
        return _go_api_health_probe(layout)
    probe = """
import json
import urllib.request

try:
    with urllib.request.urlopen("http://127.0.0.1:8091/healthz", timeout=3) as response:
        response.read(1024)
        print(json.dumps({"ok": 200 <= response.status < 300, "status": response.status}))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)}))
    raise
"""
    result = subprocess.run(
        # exec-ok: Python set only (Go set returns the api health probe above)
        [*_compose_base_command(layout), "exec", "-T", active_runtime_service(layout, "agent-stream-gateway"), "python3", "-c", probe],
        check=False,
        text=True,
        capture_output=True,
    )
    output = result.stdout.strip().splitlines()
    payload: dict[str, object] = {}
    if output:
        try:
            parsed = json.loads(output[-1])
            if isinstance(parsed, dict):
                payload = parsed
        except Exception:
            payload = {}
    if result.returncode != 0:
        return {
            "ok": False,
            "error": str(payload.get("error") or result.stderr.strip() or "gateway_health_failed"),
        }
    return payload or {"ok": False, "error": "gateway_health_missing_result"}


def wait_for_agent_stream_gateway(layout: RuntimeLayout, *, timeout_seconds: int = 180) -> None:
    deadline = time.time() + timeout_seconds
    last_error = ""
    while time.time() < deadline:
        result = _agent_stream_gateway_probe(layout)
        if result.get("ok"):
            return
        last_error = str(result.get("error") or result.get("status") or "not ready")
        time.sleep(5)
    raise RuntimeError(f"Agent stream gateway health check failed: {last_error}")


def _http_probe(url: str, *, timeout: int = 8) -> dict[str, object]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            body = response.read(65536)
            content_type = response.headers.get("content-type", "")
            payload: object | None = None
            if "json" in content_type.lower():
                try:
                    payload = json.loads(body.decode("utf-8"))
                except Exception:
                    payload = None
            return {
                "ok": 200 <= response.status < 300,
                "status": response.status,
                "contentType": content_type,
                "payload": payload,
            }
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "status": None, "error": str(exc)}


def _frontend_probe_base(local_api_base: str, public_base_url: str) -> str:
    if public_base_url:
        return public_base_url.rstrip("/")
    parsed = urllib.parse.urlparse(local_api_base)
    if parsed.hostname in {"127.0.0.1", "localhost"} and parsed.port == 8080:
        return urllib.parse.urlunparse((parsed.scheme or "http", f"{parsed.hostname}:3000", "", "", "", "")).rstrip("/")
    return local_api_base.rstrip("/")


def _compose_service_status(layout: RuntimeLayout) -> dict[str, object]:
    if not layout.compose_file.exists():
        return {"ok": False, "error": "compose_file_missing"}
    command = [*_compose_base_command(layout), "ps", "--format", "json"]
    result = subprocess.run(command, check=False, text=True, capture_output=True)
    if result.returncode != 0:
        return {"ok": False, "error": result.stderr.strip() or result.stdout.strip() or f"docker compose ps exited {result.returncode}"}
    rows: list[dict[str, object]] = []
    raw_output = result.stdout.strip()
    try:
        parsed_output = json.loads(raw_output) if raw_output else None
        if isinstance(parsed_output, list):
            rows.extend([row for row in parsed_output if isinstance(row, dict)])
        elif isinstance(parsed_output, dict):
            rows.append(parsed_output)
    except Exception:
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except Exception:
                continue
            if isinstance(parsed, dict):
                rows.append(parsed)
    unhealthy = [
        row.get("Service") or row.get("Name")
        for row in rows
        if str(row.get("State") or row.get("Status") or "").lower() not in {"running", "healthy"}
        and "running" not in str(row.get("State") or row.get("Status") or "").lower()
    ]
    return {"ok": not unhealthy and bool(rows), "services": rows, "unhealthy": unhealthy}


def _security_queue_consumer_probe(layout: RuntimeLayout) -> dict[str, object]:
    """Verify that the running worker has a real Celery security consumer."""

    if not layout.compose_file.exists():
        return {"ok": False, "error": "compose_file_missing"}

    try:
        worker = subprocess.run(
            [*_compose_base_command(layout), "ps", "-q", active_runtime_service(layout, "worker")],
            check=False,
            text=True,
            capture_output=True,
            timeout=15,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "worker_container_probe_timeout"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    container_id = next((line.strip() for line in worker.stdout.splitlines() if line.strip()), "")
    if worker.returncode != 0 or not container_id:
        return {
            "ok": False,
            "error": worker.stderr.strip() or worker.stdout.strip() or "worker_container_not_running",
        }

    try:
        top = subprocess.run(
            ["docker", "top", container_id, "-eo", "pid,args"],
            check=False,
            text=True,
            capture_output=True,
            timeout=15,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "security_consumer_probe_timeout"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    if top.returncode != 0:
        return {"ok": False, "error": top.stderr.strip() or top.stdout.strip() or f"docker top exited {top.returncode}"}

    queue_pattern = re.compile(r"(?:--queues(?:=|\s+)|-Q\s+)[^\s]*\bsecurity\b")
    consumers = [
        line
        for line in top.stdout.splitlines()
        if "celery" in line.lower()
        and queue_pattern.search(line)
        and not any(shell in line for shell in ("/bin/bash -lc", "/bin/bash -c", "/bin/sh -lc", "/bin/sh -c"))
    ]
    return {
        "ok": bool(consumers),
        "container": container_id[:12],
        "consumerCount": len(consumers),
        "message": (
            "Security queue consumer is running."
            if consumers
            else "Worker is running without a Celery consumer for the security queue."
        ),
    }


def validate_rendered_security_consumer(layout: RuntimeLayout) -> None:
    """Fail before migrations when the target Compose omits the security queue."""

    result = subprocess.run(
        [*_compose_base_command(layout), "config", "--format", "json"],
        check=False,
        text=True,
        capture_output=True,
        timeout=30,
    )
    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip()
            or result.stdout.strip()
            or f"Could not inspect rendered target Compose: exited {result.returncode}"
        )
    try:
        payload = json.loads(result.stdout)
    except Exception as exc:
        raise RuntimeError("Rendered target Compose did not produce valid JSON") from exc

    services = payload.get("services") if isinstance(payload, dict) else {}
    if isinstance(services, dict) and "app" in services and "backend" not in services:
        # Go set: no Celery queues; the one Go worker owns every job, security jobs included.
        go_worker = services.get("worker") if isinstance(services.get("worker"), dict) else services["app"]
        environment = go_worker.get("environment") if isinstance(go_worker, dict) else {}
        tasks = str((environment or {}).get("PACKETSAFARI_GO_WORKER_TASKS") or "") if isinstance(environment, dict) else ""
        if tasks.strip() != "all":
            raise RuntimeError("Rendered target worker does not own every job (PACKETSAFARI_GO_WORKER_TASKS=all)")
        return
    worker = services.get("worker") if isinstance(services, dict) else {}
    command = worker.get("command") if isinstance(worker, dict) else None
    if isinstance(command, list):
        command_text = " ".join(str(part) for part in command)
    else:
        command_text = str(command or "")
    queue_pattern = re.compile(r"(?:--queues(?:=|\s+)|-Q\s+)[^\s]*\bsecurity\b")
    if not queue_pattern.search(command_text):
        raise RuntimeError("Rendered target worker does not declare a Celery consumer for the security queue")


def _packet_engine_probe(layout: RuntimeLayout) -> dict[str, object]:
    """The engine service answers /healthz once its engine runtime is ready."""
    from .compose_defaults import engine_service_in

    if not layout.compose_file.exists():
        return {"ok": False, "error": "compose_file_missing"}
    probe = """
import json
import urllib.request

try:
    with urllib.request.urlopen("http://127.0.0.1:8092/healthz", timeout=3) as response:
        response.read(1024)
        print(json.dumps({"ok": 200 <= response.status < 300, "status": response.status}))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)}))
    raise
"""
    # packet-gateway until the first update to a release with the renamed engine service.
    engine_service = engine_service_in(_rendered_compose_services(layout))
    container = active_runtime_service(layout, engine_service)
    if '"gateway", "--health"' in layout.compose_file.read_text(encoding="utf-8"):
        # The Rust engine service image has no Python: its own health mode does the same GET.
        command = [*_compose_base_command(layout), "exec", "-T", container, "/usr/local/bin/packet-engine", "gateway", "--health"]
        try:
            result = subprocess.run(command, check=False, text=True, capture_output=True, timeout=30)
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "probe_timeout"}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        if result.returncode != 0:
            return {"ok": False, "error": result.stderr.strip() or "packet_engine_health_failed"}
        return {"ok": True, "status": 200}
    # exec-ok: Python engine image only (Rust engine: packet-engine gateway --health above)
    command = [*_compose_base_command(layout), "exec", "-T", container, "python3", "-c", probe]
    try:
        result = subprocess.run(command, check=False, text=True, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "probe_timeout"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    payload: dict[str, object] = {}
    output = result.stdout.strip().splitlines()
    if output:
        try:
            parsed = json.loads(output[-1])
            if isinstance(parsed, dict):
                payload = parsed
        except Exception:
            payload = {}
    if result.returncode != 0:
        return {"ok": False, "error": str(payload.get("error") or result.stderr.strip() or "packet_engine_health_failed")}
    return payload or {"ok": False, "error": "packet_engine_health_missing_result"}
def _backend_intelligence_probe(layout: RuntimeLayout) -> dict[str, object]:
    if not layout.compose_file.exists():
        return {"ok": False, "error": "compose_file_missing"}
    probe = """
import json
import sys

try:
    from packetsafari.common.intelligence_updates import get_public_state

    state = get_public_state()
    health = state.get("health") if isinstance(state.get("health"), dict) else {}
    content = state.get("content_channel") if isinstance(state.get("content_channel"), dict) else {}
    active_content = content.get("active") if isinstance(content.get("active"), dict) else {}
    feeds = state.get("feeds") if isinstance(state.get("feeds"), list) else []
    print(json.dumps({
        "ok": bool(health.get("ok", False)) and str(content.get("status") or "inactive") != "error",
        "status": str(health.get("status") or "unknown"),
        "autoUpdateEnabled": bool(state.get("auto_update_enabled", False)),
        "lastSuccessAt": str(state.get("last_success_at") or ""),
        "nextRunAt": str(state.get("next_run_at") or ""),
        "problems": list(health.get("problems") or []),
        "warnings": list(health.get("warnings") or []),
        "contentChannel": {
            "status": str(content.get("status") or "inactive"),
            "channel": str(active_content.get("channel") or ""),
            "sequence": int(active_content.get("sequence") or 0),
            "version": str(active_content.get("version") or ""),
            "packages": len(active_content.get("packages") or []),
            "rollbackAvailable": bool(content.get("rollback_available", False)),
            "lastError": str(content.get("last_error") or ""),
        },
        "feeds": [
            {
                "id": str(row.get("id") or ""),
                "enabled": bool(row.get("enabled", False)),
                "status": str(row.get("last_status") or "never"),
                "updatedAt": str(row.get("last_updated_at") or ""),
                "lastAttemptAt": str(row.get("last_attempt_at") or ""),
                "lastError": str(row.get("last_error") or ""),
                "version": str(row.get("last_version") or ""),
            }
            for row in feeds
            if isinstance(row, dict)
        ],
    }))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)}))
    sys.exit(1)
""".strip()
    # exec-ok: Python set only (doctor skips it on the Go set)
    command = [*_compose_base_command(layout), "exec", "-T", active_backend_service(layout), "python3", "-c", probe]
    try:
        result = subprocess.run(command, check=False, text=True, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "probe_timeout"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

    raw_output = result.stdout.strip()
    payload: dict[str, object] = {}
    if raw_output:
        try:
            parsed = json.loads(raw_output.splitlines()[-1])
            if isinstance(parsed, dict):
                payload = parsed
        except Exception:
            payload = {"stdout": raw_output}
    if result.returncode != 0:
        return {
            **payload,
            "ok": False,
            "error": str(payload.get("error") or result.stderr.strip() or raw_output or f"probe exited {result.returncode}"),
        }
    return {**payload, "ok": bool(payload.get("ok", False))}


def _backend_python_probe(layout: RuntimeLayout, probe: str, *, timeout: int = 40) -> dict[str, object]:
    """Run a small Python probe inside the backend container and parse its last JSON line."""
    if not layout.compose_file.exists():
        return {"ok": False, "error": "compose_file_missing"}
    # exec-ok: Python set only (doctor skips its callers on the Go set)
    command = [*_compose_base_command(layout), "exec", "-T", active_backend_service(layout), "python3", "-c", probe]
    try:
        result = subprocess.run(command, check=False, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "probe_timeout"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    raw_output = result.stdout.strip()
    if raw_output:
        try:
            parsed = json.loads(raw_output.splitlines()[-1])
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {"ok": False, "error": (result.stderr or raw_output or f"exit {result.returncode}").strip()[-400:]}


def _airgapped_isolation_probe(layout: RuntimeLayout) -> dict[str, object]:
    """Prove, from inside the backend container, that public destinations are unreachable
    both directly (network isolation) and through the egress proxy (allowlist)."""
    probe = """
import json, os, socket, urllib.request
out = {"direct": "unknown", "proxy": "unknown"}
try:
    s = socket.create_connection(("1.1.1.1", 443), timeout=4); s.close()
    out["direct"] = "reachable"
except Exception as exc:
    out["direct"] = "blocked: " + exc.__class__.__name__
proxy = os.environ.get("PACKETSAFARI_EGRESS_PROXY_URL") or "http://egress-proxy:10000"
try:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    with opener.open("https://example.com/", timeout=6) as r:
        out["proxy"] = "reachable: HTTP %s" % r.status
except Exception as exc:
    out["proxy"] = "blocked: " + (getattr(exc, "code", None) and ("HTTP %s" % exc.code) or exc.__class__.__name__)
out["ok"] = out["direct"].startswith("blocked") and out["proxy"].startswith("blocked")
print(json.dumps(out))
""".strip()
    payload = _backend_python_probe(layout, probe, timeout=30)
    payload.setdefault("message", "Direct and proxied access to public hosts must both be refused on an air-gapped deployment.")
    return payload


GO_ISOLATION_PROBE = r"""
d=blocked; timeout 4 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443' 2>/dev/null && d=reachable
p="blocked: proxy unreachable"
if exec 3<>"/dev/tcp/$PROXY_HOST/$PROXY_PORT" 2>/dev/null; then
  printf 'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n' >&3
  line=""; read -r -t 8 line <&3 || true; line=$(printf '%s' "$line" | tr -d '\r"\\')
  case "$line" in *" 200"*) p="reachable: $line" ;; "") p="blocked: no answer" ;; *) p="blocked: $line" ;; esac
fi
printf '{"direct":"%s","proxy":"%s"}\n' "$d" "$p"
"""


def _go_airgapped_isolation_probe(layout: RuntimeLayout, runtime_env: dict[str, str]) -> dict[str, object]:
    """Go service set: the same proof as the Python probe, run in the app container's own network namespace by a
    throwaway container from the running postgres image (bash /dev/tcp; the app image has no shell). Direct TCP to a
    public address and a CONNECT through the egress proxy to a public host must both be refused."""
    proxy = urllib.parse.urlparse(str(runtime_env.get("PACKETSAFARI_EGRESS_PROXY_URL") or "http://egress-proxy:10000"))
    try:
        image = subprocess.run(["docker", "inspect", "-f", "{{.Config.Image}}", "packetsafari-postgres"],
                               check=True, capture_output=True, text=True, timeout=20).stdout.strip()
        result = subprocess.run(
            # exec-ok: bash from the postgres image in the app's network namespace
            ["docker", "run", "--rm", "--network", "container:packetsafari-app", "--entrypoint", "bash",
             "--user", "999:999", "--cap-drop", "ALL", "--read-only", "--security-opt", "no-new-privileges",
             "-e", f"PROXY_HOST={proxy.hostname or 'egress-proxy'}", "-e", f"PROXY_PORT={proxy.port or 10000}",
             image, "-c", GO_ISOLATION_PROBE],
            check=True, capture_output=True, text=True, timeout=45,
        )
        out = json.loads(result.stdout.strip().splitlines()[-1])
    except Exception as exc:  # fail closed
        return {"ok": False, "error": f"probe failed: {exc.__class__.__name__}: {str(exc)[:200]}",
                "message": "Direct and proxied access to public hosts must both be refused on an air-gapped deployment."}
    out["ok"] = str(out.get("direct", "")).startswith("blocked") and str(out.get("proxy", "")).startswith("blocked")
    out["probe"] = "go-netns"
    out["message"] = "Direct and proxied access to public hosts must both be refused on an air-gapped deployment."
    return out


IDP_PROXY_PROBE = r"""
while [ "$#" -ge 4 ]; do
  scheme=$1 host=$2 port=$3 path=$4; shift 4
  if [ "$scheme" = https ]; then
    out=$(printf 'GET %s HTTP/1.0\r\nHost: %s\r\nAccept: application/json, application/xml, text/xml\r\nUser-Agent: packetsafari-ops-doctor\r\n\r\n' "$path" "$host" \
      | timeout 15 openssl s_client -brief -ign_eof -proxy "$PROXY_HOST:$PROXY_PORT" -connect "$host:$port" -servername "$host" 2>&1 | head -c 262144)
  else
    out=$( { exec 3<>"/dev/tcp/$PROXY_HOST/$PROXY_PORT" \
      && printf 'GET http://%s:%s%s HTTP/1.0\r\nHost: %s\r\nUser-Agent: packetsafari-ops-doctor\r\n\r\n' "$host" "$port" "$path" "$host" >&3 \
      && timeout 15 cat <&3; } 2>&1 | head -c 262144)
  fi
  printf '%s' "$out" | base64 | tr -d '\n'; printf '\n'
done
"""

IDENTITY_SYNC_COMMAND = "packetsafari-ops egress sync-identity-hosts"


def _identity_host_is_internal(host: str) -> bool:
    host = host.strip().lower().rstrip(".")
    return host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".svc.packetsafari.internal") or (
        bool(host) and "." not in host and ":" not in host)


def configured_identity_endpoint(runtime_env: dict[str, str]) -> tuple[str, str]:
    """(protocol, URL) the application fetches first: the OIDC issuer or the SAML metadata URL; empty when SSO is off."""
    def first(*keys: str) -> str:
        return next((str(runtime_env[key]).strip() for key in keys if key in runtime_env), "")
    if not _truthy(first("PACKETSAFARI_IDENTITY_SSO_ENABLED", "ENTERPRISE_SSO_ENABLED")):
        return "", ""
    protocol = first("PACKETSAFARI_IDENTITY_SSO_PROTOCOL", "ENTERPRISE_SSO_PROTOCOL").lower() or "oidc"
    if protocol == "saml":
        return "saml", first("ENTERPRISE_SSO_SAML_METADATA_URL", "PACKETSAFARI_IDENTITY_SAML_METADATA_URL")
    return "oidc", first("ENTERPRISE_SSO_OIDC_ISSUER_URL", "PACKETSAFARI_IDENTITY_OIDC_ISSUER_URL")


def _identity_target(url: str) -> dict[str, object]:
    parts = urllib.parse.urlsplit(url.strip())
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port or (443 if scheme == "https" else 80)
    netloc = f"[{host}]" if ":" in host else host
    origin = f"{scheme}://{netloc}" + ("" if port == (443 if scheme == "https" else 80) else f":{port}")
    return {"url": url, "scheme": scheme, "host": host, "port": port, "path": (parts.path or "/") + (f"?{parts.query}" if parts.query else ""), "origin": origin}


def _identity_probe_urls(protocol: str, url: str) -> list[str]:
    return [url.rstrip("/") + "/.well-known/openid-configuration"] if protocol == "oidc" else [url]


def _proxy_probe(layout: RuntimeLayout, runtime_env: dict[str, str], urls: list[str]) -> list[dict[str, object]]:
    """GET each URL through the egress proxy from the app container's network namespace, using bash and openssl from
    the running egress-proxy image (the app image has no shell). Requests the proxy refused are matched to its own
    audit lines (`rejected_by` names the transform that refused them)."""
    proxy = urllib.parse.urlparse(str(runtime_env.get("PACKETSAFARI_EGRESS_PROXY_URL") or "http://egress-proxy:10000"))
    targets = [_identity_target(url) for url in urls]
    app = "packetsafari-app" if _runs_go_set(layout) else "packetsafari-backend"
    started = int(time.time()) - 1
    image = subprocess.run(["docker", "inspect", "-f", "{{.Config.Image}}", "packetsafari-egress-proxy"],
                           check=True, capture_output=True, text=True, timeout=20).stdout.strip()
    argv = [str(value) for target in targets for value in (target["scheme"], target["host"], target["port"], target["path"])]
    result = subprocess.run(
        # exec-ok: bash and openssl from the egress-proxy image in the app's network namespace
        ["docker", "run", "--rm", "--network", f"container:{app}", "--entrypoint", "bash",
         "--cap-drop", "ALL", "--read-only", "--security-opt", "no-new-privileges",
         "-e", f"PROXY_HOST={proxy.hostname or 'egress-proxy'}", "-e", f"PROXY_PORT={proxy.port or 10000}",
         image, "-c", IDP_PROXY_PROBE, "probe", *argv],
        check=True, capture_output=True, text=True, timeout=30 + 20 * len(targets),
    )
    outputs = result.stdout.splitlines()
    logs = subprocess.run(["docker", "logs", "--since", str(started), "packetsafari-egress-proxy"],
                          check=False, capture_output=True, text=True, timeout=20)
    refusals: dict[str, str] = {}
    for line in (logs.stdout + "\n" + logs.stderr).splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        audit = entry.get("audit") if isinstance(entry, dict) else None
        if isinstance(audit, dict) and entry.get("rejected_by"):
            authority = str(audit.get("host") or "").lower()
            if authority.startswith("["):
                authority = authority[1:].split("]", 1)[0]
            elif authority.count(":") == 1:
                authority = authority.split(":", 1)[0]
            refusals[authority] = str(entry["rejected_by"])
    reports = []
    for index, target in enumerate(targets):
        raw = outputs[index] if index < len(outputs) else ""
        try:
            text = base64.b64decode(raw).decode("utf-8", "replace")
        except ValueError:
            text = ""
        start = text.find("CONNECTION ESTABLISHED") if target["scheme"] == "https" else 0
        status_at = text.find("HTTP/1.", start) if start >= 0 else -1
        head, _, body = text[status_at:].replace("\r\n", "\n").partition("\n\n") if status_at >= 0 else ("", "", "")
        status_line = head.split("\n", 1)[0]
        status = int(status_line.split()[1]) if len(status_line.split()) > 1 and status_line.split()[1].isdigit() else 0
        rule = refusals.get(str(target["host"]))
        report: dict[str, object] = {"url": target["url"], "host": target["host"], "port": target["port"], "status": status}
        if rule:
            report.update(reachable=False, refusedBy=rule)
        elif status:
            report.update(reachable=True, body=body)
        else:
            detail = [line.strip() for line in text.splitlines() if line.strip() and "verify error" not in line]
            report.update(reachable=False, error=(detail[-1] if detail else "no answer")[:200])
        reports.append(report)
    return reports


def _discovered_identity_urls(body: object) -> list[str]:
    try:
        document = json.loads(str(body or ""))
    except ValueError:
        return []
    if not isinstance(document, dict):
        return []
    return [str(document[key]).strip() for key in ("jwks_uri", "token_endpoint")
            if isinstance(document.get(key), str) and str(document[key]).strip().lower().startswith(("https://", "http://"))]


def _identity_registry_has(layout: RuntimeLayout, target: dict[str, object]) -> bool:
    return any((str(entry.get("host") or "").lower(), int(entry.get("port") or 443), entry.get("scheme", "https"))
               == (target["host"], target["port"], target["scheme"])
               for entry in _load_endpoint_egress_registry(layout, "identity")["approved_hosts"])


def _no_proxy_bypasses(runtime_env: dict[str, str]) -> list[str]:
    """Entries of the operator's NO_PROXY override that are not compose-internal (loopback, single-label service or
    container names, *.svc.packetsafari.internal): such entries would let the app reach a host around the proxy."""
    value = str(runtime_env.get("PACKETSAFARI_EGRESS_NO_PROXY") or "")
    return [item for item in (part.strip() for part in value.split(","))
            if item and not _identity_host_is_internal(item.lstrip("."))
            and not ("." + item.lstrip(".")).endswith(".svc.packetsafari.internal")]


def sync_identity_egress(args, urls: list[str] | None = None, *, approved_by: str = "") -> dict[str, object]:
    """Approve the configured IdP hosts for the egress proxy: the issuer or SAML metadata host from the SSO settings
    (or `urls`), then, when the stack runs, the JWKS and token endpoint hosts named by the OIDC discovery document
    fetched through the proxy. Idempotent: hosts already in the identity registry are left alone (no proxy restart)."""
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    runtime_env = _effective_required_env_values(layout) if layout.runtime_env_path.exists() else {}
    protocol, configured = configured_identity_endpoint(runtime_env)
    pending = [str(url) for url in urls] if urls is not None else ([configured] if configured else [])
    protocol = protocol or "oidc"
    approved: list[str] = []
    kept: list[str] = []

    def approve(url: str) -> None:
        target = _identity_target(url)
        if not target["host"] or _identity_host_is_internal(str(target["host"])):
            return
        if _identity_registry_has(layout, target):
            kept.append(str(target["origin"]))
            return
        _operate_endpoint_egress(argparse.Namespace(
            action="approve-identity-host", url=str(target["origin"]), organization_id="",
            approved_by=approved_by or getattr(args, "approved_by", "") or getpass.getuser(),
            notes=getattr(args, "notes", "") or "derived from the SSO settings",
        ), layout, "identity")
        approved.append(str(target["origin"]))

    for url in pending:
        approve(url)
    discovery: dict[str, object] = {"status": "not_checked"}
    if pending and protocol == "oidc":
        for attempt in range(3):
            try:
                report = _proxy_probe(layout, runtime_env, _identity_probe_urls("oidc", pending[0]))[0]
            except (OSError, subprocess.SubprocessError, ValueError) as exc:
                discovery = {"status": "not_checked", "error": str(exc)[:200]}
                break
            if report.get("reachable") and 200 <= int(report.get("status") or 0) < 300:
                derived = _discovered_identity_urls(report.get("body"))
                for url in derived:
                    approve(url)
                discovery = {"status": "checked", "endpoints": derived}
                break
            discovery = {key: value for key, value in report.items() if key != "body"} | {"status": "unreachable"}
            time.sleep(3)
    return {"ok": True, "action": "sync-identity-hosts", "approved": approved, "alreadyApproved": kept,
            "discovery": discovery, "changed": bool(approved)}


def identity_egress_check(layout: RuntimeLayout, runtime_env: dict[str, str]) -> dict[str, object] | None:
    """Doctor: the configured IdP answers through the egress proxy. Visible, never blocking (an IdP outage must not
    stop an upgrade). A proxy refusal names the proxy transform that refused it and the host it refused."""
    protocol, url = configured_identity_endpoint(runtime_env)
    if not url:
        return None
    out: dict[str, object] = {"protocol": protocol, "url": url}
    bypass = _no_proxy_bypasses(runtime_env)
    if bypass:
        return out | {"ok": False, "noProxyBypass": bypass,
                      "message": "PACKETSAFARI_EGRESS_NO_PROXY lists non-internal entries that bypass the egress proxy: "
                                 + ", ".join(bypass) + ". Keep only compose service names."}
    target = _identity_target(url)
    if _identity_host_is_internal(str(target["host"])):
        return out | {"ok": True, "message": f"Identity endpoint {target['host']} is compose-internal; it is not proxied."}
    try:
        reports = _proxy_probe(layout, runtime_env, _identity_probe_urls(protocol, url))
        discovered = (_discovered_identity_urls(reports[0].get("body")) if protocol == "oidc" and reports[0].get("reachable")
                      and 200 <= int(reports[0].get("status") or 0) < 300 else [])
        if discovered:
            reports += _proxy_probe(layout, runtime_env, discovered)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return out | {"ok": False, "error": f"probe failed: {exc.__class__.__name__}: {str(exc)[:200]}",
                      "message": "Could not probe the identity provider through the egress proxy."}
    problems: list[str] = []
    for index, report in enumerate(reports):
        report.pop("body", None)
        if report.get("refusedBy"):
            approved = _identity_registry_has(layout, _identity_target(str(report["url"])))
            problems.append(f"egress proxy rule '{report['refusedBy']}' refused {report['host']}:{report['port']}"
                            + ("" if approved else f" (not in the identity allowlist; run `{IDENTITY_SYNC_COMMAND}`)"))
        elif not report.get("reachable"):
            problems.append(f"{report['url']}: {report.get('error')}")
        elif index == 0 and not 200 <= int(report.get("status") or 0) < 300:
            problems.append(f"{report['url']} answered HTTP {report.get('status')}")
    out["targets"] = reports
    if problems:
        refused = [report for report in reports if report.get("refusedBy")]
        if refused:
            out["refusedBy"] = refused[0]["refusedBy"]
            out["proxyConfig"] = str(layout.production_ironproxy_config_path)
        return out | {"ok": False, "message": "IdP not reachable through the proxy: " + "; ".join(problems)}
    return out | {"ok": True, "message": f"IdP reachable through the proxy ({len(reports)} endpoint(s))."}


def _go_ai_endpoint_probe(layout: RuntimeLayout, runtime_env: dict[str, str]) -> dict[str, object]:
    provider_type = str(runtime_env.get("PACKETSAFARI_AI_PROVIDER_TYPE") or "").strip().lower()
    base_url = str(runtime_env.get("PACKETSAFARI_AI_PROVIDER_BASE_URL") or "").strip().rstrip("/")
    probe_url = ""
    if base_url:
        if provider_type == "ollama":
            probe_url = f"{base_url}/api/tags"
        elif base_url.endswith("/v1"):
            probe_url = f"{base_url}/models"
        else:
            probe_url = f"{base_url}/v1/models"
    elif provider_type == "anthropic_bedrock":
        region = str(runtime_env.get("PACKETSAFARI_BEDROCK_REGION") or runtime_env.get("AWS_REGION") or "eu-central-1").strip()
        probe_url = f"https://bedrock-runtime.{region}.amazonaws.com"
    elif provider_type == "anthropic":
        probe_url = "https://api.anthropic.com/v1/models"
    elif provider_type == "openai":
        probe_url = "https://api.openai.com/v1/models"
    if not probe_url:
        return {"ok": True, "providerType": provider_type or "unconfigured", "status": "not_configured",
                "message": "No external AI endpoint configured in runtime.env."}
    try:
        reports = _proxy_probe(layout, runtime_env, [probe_url])
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return {"ok": False, "providerType": provider_type, "baseUrl": probe_url,
                "error": f"probe failed: {exc.__class__.__name__}: {str(exc)[:200]}"}
    report = reports[0] if reports else {}
    report.pop("body", None)
    if report.get("refusedBy"):
        return {"ok": False, "providerType": provider_type, "baseUrl": probe_url,
                "refusedBy": report["refusedBy"],
                "error": f"egress proxy rule '{report['refusedBy']}' refused {report.get('host')}:{report.get('port')}"}
    if not report.get("reachable"):
        return {"ok": False, "providerType": provider_type, "baseUrl": probe_url,
                "error": str(report.get("error") or "endpoint unreachable through egress proxy")}
    return {"ok": True, "providerType": provider_type, "baseUrl": probe_url,
            "httpStatus": report.get("status"),
            "message": f"AI endpoint reachable through the egress proxy ({probe_url})."}


def _ai_endpoint_probe(layout: RuntimeLayout) -> dict[str, object]:
    """Run the application's own provider connection test (same code as Admin → Test connection)."""
    probe = """
import json
try:
    from packetsafari.common.admin_ai_settings import test_provider_connection
    result = test_provider_connection(timeout_seconds=8)
    models = result.get("models") or []
    print(json.dumps({"ok": bool(result.get("ok")), "baseUrl": result.get("baseUrl"), "providerType": result.get("providerType"),
                      "modelCount": len(models), "error": result.get("error")}))
except Exception as exc:
    print(json.dumps({"ok": False, "error": str(exc)}))
""".strip()
    return _backend_python_probe(layout, probe, timeout=40)


def connectivity_policy_check(runtime_env: dict[str, str], *, profile: str) -> dict[str, object]:
    policy = str(runtime_env.get("PACKETSAFARI_CONNECTIVITY_POLICY") or "connected").strip().lower()
    violations: list[dict[str, str]] = []
    if policy not in CONNECTIVITY_POLICIES:
        violations.append({
            "key": "PACKETSAFARI_CONNECTIVITY_POLICY",
            "reason": "Connectivity policy must be connected, restricted, or airgapped.",
        })
    elif policy == "airgapped":
        if profile != "onprem":
            violations.append({
                "key": "PACKETSAFARI_CONNECTIVITY_POLICY",
                "reason": "The SaaS deployment profile cannot declare an air-gapped runtime.",
            })
        ai_disabled = _truthy(runtime_env.get("PACKETSAFARI_FEATURE_DISABLE_ALL_AI"))
        if not ai_disabled:
            provider_type = str(runtime_env.get("PACKETSAFARI_AI_PROVIDER_TYPE") or "openai").strip().lower()
            auth_mode = str(runtime_env.get("PACKETSAFARI_AI_PROVIDER_AUTH_MODE") or "environment").strip().lower()
            if provider_type not in AIRGAPPED_LOCAL_AI_PROVIDERS:
                violations.append({
                    "key": "PACKETSAFARI_AI_PROVIDER_TYPE",
                    "reason": "Air-gapped deployments require a local AI provider or all AI disabled.",
                })
            if auth_mode in {"bring_your_own", "chatgpt_login"}:
                violations.append({
                    "key": "PACKETSAFARI_AI_PROVIDER_AUTH_MODE",
                    "reason": "Air-gapped deployments cannot use browser or user-supplied public AI authentication.",
                })
        for key, reason in AIRGAPPED_FORBIDDEN_TRUE_SETTINGS.items():
            if _truthy(runtime_env.get(key)):
                violations.append({"key": key, "reason": reason})
    return {
        "ok": not violations,
        "policy": policy,
        "violations": violations,
    }


def doctor_deployment(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    profile = deployment_profile(args)
    manifest_arg = str(
        getattr(args, "doctor_manifest", "")
        or getattr(args, "_doctor_manifest_path", "")
        or getattr(args, "manifest", "")
        or ""
    ).strip()
    manifest = _read_json(Path(manifest_arg), {}) if manifest_arg else _read_json(layout.release_manifest_path, {})
    runtime_env = _effective_required_env_values(layout) if layout.runtime_env_path.exists() else {}
    checks: list[dict[str, object]] = []

    def add_check(name: str, check_ok: bool, **details: object) -> None:
        details.pop("ok", None)
        checks.append({"name": name, "ok": bool(check_ok), **details})

    host_requirements = host_requirements_report(layout)
    add_check(
        "host_requirements",
        True,
        **host_requirements,
        warning=not bool(host_requirements.get("ok")),
    )

    offsite_backup = _offsite_backup_health(layout)
    if offsite_backup.get("configured"):
        # A stale backup must be visible but must not block an upgrade or a
        # health gate: the upgrade has its own backup policy.
        add_check("offsite_backup", True, **{key: value for key, value in offsite_backup.items() if key != "configured"})

    if profile == "onprem":
        # Visible, never blocking: a certificate problem must not stop the upgrade that may be needed to fix it.
        # `packetsafari-ops tls status` is the command that fails on an unusable certificate.
        from . import tls as tls_support

        tls_report = tls_support.health(layout)
        add_check("tls", True, usable=bool(tls_report.get("ok")),
                  **{key: value for key, value in tls_report.items() if key not in {"ok", "warning"}},
                  warning=bool(tls_report.get("warning")) or not tls_report.get("ok"))
        bind = str(runtime_env.get("PACKETSAFARI_PLAIN_HTTP_BIND") or "").strip().lower()
        if bind == "all" and not tls_report.get("ok"):
            add_check("plain_http_bind", True, warning=True, bind="all",
                      message="Plain HTTP is served on all addresses (recorded lab choice). Production: `packetsafari-ops tls enable`.")
        elif bind:
            add_check("plain_http_bind", True, bind=bind)
        from . import license_install

        license_report = license_install.doctor_check(layout)
        add_check("license", bool(license_report.get("ok")), **license_report)
        if host_release_line(layout) == "ng":
            trust_report = trust_set.describe(layout.state_dir)
            active = [k for k in trust_report.get("keys", []) if k.get("active")]
            active_pq = [k for k in active if k.get("algorithm") == pqsig.ALG_SLHDSA]
            add_check(
                "release_trust",
                bool(active),
                activeKeys=len(active),
                activePqKeys=len(active_pq),
                revokedKeys=len(trust_report.get("revoked", [])),
                pqVerifierPresent=pqsig.find_pqverify(extra_dirs=_pqverify_search_dirs(layout)) is not None,
                **({} if active else {"error": "no active release key in the trust set"}),
            )

    try:
        validate_manifest_profile(manifest, expected_profile=profile)
        add_check("manifest_profile", True, targetProfile=str(manifest.get("targetProfile") or "legacy"))
    except Exception as exc:
        add_check("manifest_profile", False, error=str(exc))

    connectivity = connectivity_policy_check(runtime_env, profile=profile)
    add_check("connectivity_policy", bool(connectivity.get("ok")), **connectivity)

    try:
        required = _merged_required_env_keys(manifest, profile=profile)
        missing = [key for key in required if not _required_env_value_is_valid(key, str(runtime_env.get(key, "")))]
        add_check("required_env", not missing, required=required, missing=missing)
    except Exception as exc:
        add_check("required_env", False, error=str(exc))

    # D37: the Go API's Python fallback proxy forwards unported routes to a Python backend without the Go route
    # guard. No release has a Python backend, so the variable must be unset on every profile (on-prem, dedicated
    # and shared SaaS). The value is not reported, only whether it is set.
    python_fallback = str(runtime_env.get("PACKETSAFARI_GO_PYTHON_BACKEND_URL") or "").strip()
    add_check(
        "no_python_fallback",
        not python_fallback,
        configured=bool(python_fallback),
        message="Unset PACKETSAFARI_GO_PYTHON_BACKEND_URL: it routes requests past the API's access checks.",
    )

    public_base_url = str(runtime_env.get("PACKETSAFARI_PUBLIC_BASE_URL") or "").strip().rstrip("/")
    cookie_secure = str(runtime_env.get("PACKETSAFARI_AUTH_COOKIE_SECURE") or "true").strip().lower() not in {"0", "false", "no", "off"}
    if profile == "saas":
        add_check("saas_public_base_url", public_base_url.startswith(("https://", "http://")), value=public_base_url)
        add_check(
            "saas_secure_cookie_scheme",
            (public_base_url.startswith("https://") and cookie_secure) or not public_base_url,
            publicBaseUrl=public_base_url,
            cookieSecure=cookie_secure,
            message="SaaS should use HTTPS with secure cookies. Use HTTP only on disposable development hosts.",
        )

    static_frontend = profile == "saas" and _profile_uses_static_frontend(manifest, profile)
    default_api_base = "http://127.0.0.1:8080" if static_frontend else DEFAULT_API_BASE_URL
    local_api_base = str(getattr(args, "api_base_url", "") or default_api_base).rstrip("/")
    health = _http_probe(f"{local_api_base}/api/v2/health")
    add_check("backend_health", bool(health.get("ok")), **health)

    config_info = _http_probe(f"{local_api_base}/api/v2/config/info")
    add_check("backend_config_info", bool(config_info.get("ok")), **config_info)

    if static_frontend:
        add_check(
            "frontend_runtime_config",
            True,
            skipped=True,
            reason="static_frontend_profile",
            publicBaseUrl=public_base_url,
            message="Static frontend is validated after S3/CloudFront publishing.",
        )
    else:
        # The frontend container's own listener first (plain HTTP on 127.0.0.1:3000, published on every on-prem
        # profile): the host often cannot resolve its own public name (internal DNS, name not set up yet) and a
        # self-signed certificate fails verification; TLS validity is the `tls` check's job.
        runtime_config = _http_probe("http://127.0.0.1:3000/runtime-config.json")
        runtime_config["probed"] = "http://127.0.0.1:3000"
        if not runtime_config.get("ok"):
            frontend_base = _frontend_probe_base(local_api_base, public_base_url)
            public_probe = _http_probe(f"{frontend_base}/runtime-config.json")
            public_probe["probed"] = frontend_base
            public_probe["localError"] = runtime_config.get("error") or runtime_config.get("status")
            runtime_config = public_probe
        add_check("frontend_runtime_config", bool(runtime_config.get("ok")), **runtime_config)

    compose = _compose_service_status(layout)
    add_check("compose_services", bool(compose.get("ok")), **compose)

    if layout.kind != "local-data-root" and layout.compose_file.exists():
        stale_network = _app_network_needs_recreate(layout)
        stale_helpers = sorted(service for service in RETIRED_EGRESS_SERVICES if service in _rendered_compose_services(layout))
        add_check("network_isolation", not stale_network and not stale_helpers, staleAppNetwork=stale_network,
                  retiredHelpersRendered=stale_helpers,
                  message="App containers have no route out; only egress-proxy reaches outside networks.")
        if host_release_line(layout) == "ng":
            stray = unrendered_containers(layout)
            running = sorted(row["name"] for row in stray if row["running"])
            revivable = sorted(row["name"] for row in stray if not row["running"] and row["restart"] != "no")
            add_check("unrendered_containers", not running, running=running, warning=bool(revivable), revivable=revivable,
                      message="Only containers of the rendered release run; others are stopped with restart off "
                              "(`packetsafari-ops` stops them after an update; a running one acts next to the new set).")
        if profile == "onprem":
            ports = published_ports_report()
            add_check("published_ports", bool(ports.get("ok")), **ports)
            modes = secret_mode_report(layout)
            add_check("secret_file_modes", bool(modes.get("ok")), **modes)
            restricted = userns_restricted()
            loaded = apparmor_profile_loaded(AGENT_RUNNER_APPARMOR_PROFILE)
            add_check("agent_sandbox_apparmor", loaded or not restricted, userNamespacesRestricted=restricted,
                      profileLoaded=loaded, grants="unconfined + userns (agent-runner container only)",
                      message=("Agent sandbox: user namespaces allowed by the packetsafari-agent-runner profile." if restricted and loaded
                               else "Agent sandbox: host does not restrict user namespaces; no profile needed." if not restricted
                               else "This host restricts user namespaces and the packetsafari-agent-runner profile is not loaded: "
                                    "run `sudo packetsafari-ops upgrade` (it installs and loads the profile)."))

    maintenance = storage_maintenance_health(layout)
    add_check(
        "storage_maintenance",
        True,
        **{
            **maintenance,
            "warning": not bool(maintenance.get("healthy")),
        },
    )

    go = _runs_go_set(layout)
    if go:
        # Go set: one worker process takes every job (PACKETSAFARI_GO_WORKER_TASKS=all); its own
        # health mode stands in for the Celery security queue check.
        security_consumer = _go_worker_health_probe(layout)
        add_check("go_worker", bool(security_consumer.get("ok")), **security_consumer)
    else:
        security_consumer = _security_queue_consumer_probe(layout)
        add_check("security_queue_consumer", bool(security_consumer.get("ok")), **security_consumer)

    gateway = _agent_stream_gateway_probe(layout)
    add_check("agent_stream_gateway", bool(gateway.get("ok")), **gateway)

    packet_engine = _packet_engine_probe(layout)
    add_check("packet_engine", bool(packet_engine.get("ok")), **packet_engine)

    if go:
        try:
            content = _content_backend_command(layout, ["status"])
            active = content.get("active") if isinstance(content.get("active"), dict) else {}
            sequence = int(active.get("sequence") or 0)
            content_ok = str(content.get("status") or "") != "error" and sequence > 0
            add_check("security_content", content_ok, sequence=sequence, version=str(active.get("version") or ""),
                      channel=str(active.get("channel") or ""), rollbackAvailable=bool(content.get("rollback_available")),
                      message=(f"Security content sequence {sequence}, version {active.get('version') or '?'}"
                               if content_ok else f"No active security content ({content.get('last_error') or content.get('status')})"))
            add_check("intelligence_updates", True, status="active" if content_ok else "inactive",
                      warning=not content_ok, source="security_content", sequence=sequence,
                      version=str(active.get("version") or ""),
                      message=(f"Security content active (sequence {sequence}, version {active.get('version') or '?'})"
                               if content_ok else "No active security content pack loaded."))
        except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
            add_check("security_content", False, error=str(exc)[:300])
            add_check("intelligence_updates", True, status="error", warning=True, source="security_content",
                      error=str(exc)[:300])
    else:
        intelligence = _backend_intelligence_probe(layout)
        add_check("intelligence_updates", bool(intelligence.get("ok")), **intelligence)

    policy = str(runtime_env.get("PACKETSAFARI_CONNECTIVITY_POLICY") or "connected").strip().lower()
    onboarding = _truthy(runtime_env.get("PACKETSAFARI_ONPREM_ONBOARDING_ENABLED"))
    if profile == "onprem" and policy == "airgapped" and not onboarding:
        if go:
            isolation = _go_airgapped_isolation_probe(layout, runtime_env)
            add_check("airgapped_isolation", bool(isolation.get("ok")), **isolation)
        else:
            isolation = _airgapped_isolation_probe(layout)
            add_check("airgapped_isolation", bool(isolation.get("ok")), **isolation)
    if profile == "onprem" and not onboarding and not _truthy(runtime_env.get("PACKETSAFARI_FEATURE_DISABLE_ALL_AI")):
        ai_probe = _go_ai_endpoint_probe(layout, runtime_env) if go else _ai_endpoint_probe(layout)
        add_check("ai_endpoint", True, **{**ai_probe, "warning": not bool(ai_probe.get("ok"))})
    if profile == "onprem":
        identity = identity_egress_check(layout, runtime_env)
        if identity is not None:
            add_check("idp_reachable_through_proxy", True, **{**identity, "warning": not bool(identity.get("ok"))})

    ok = all(bool(check.get("ok")) for check in checks)
    return {
        "ok": ok,
        "profile": profile,
        "runtimeRoot": str(layout.runtime_root),
        "manifest": manifest_arg or str(layout.release_manifest_path),
        "checks": checks,
    }


def verify_deployment(args) -> dict:
    """Read-only route, generation and signed-image verification after an update."""
    from . import deployment_proxy, fleet_update
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    manifest = _read_json(layout.release_manifest_path, {})
    stack = _read_json(layout.state_dir / 'rolling/stack.json', {})
    proxy_state = _read_json(layout.state_dir / 'rolling/proxy/state.json', {})
    checks = []

    def add(name, ok, **details):
        checks.append({'name': name, 'ok': bool(ok), **details})

    doctor = doctor_deployment(args)
    add('doctor', doctor['ok'], failed=[check['name'] for check in doctor['checks'] if not check['ok']])
    runtime_intelligence = next((check for check in doctor['checks'] if check['name'] == 'intelligence_updates'), {})
    feed_warnings = [{'id': feed.get('id'), 'status': feed.get('status'),
                      'updatedAt': feed.get('updatedAt'), 'lastAttemptAt': feed.get('lastAttemptAt'),
                      'lastError': feed.get('lastError'), 'provenance': 'runtime_update'}
                     for feed in runtime_intelligence.get('feeds') or []
                     if feed.get('enabled') and feed.get('status') in ('error', 'never')]
    if stack.get('fleetBases'):
        try:
            live_generation = deployment_proxy.generation(stack['proxyName'])
            expected = proxy_state.get('generation')
            add('proxy_generation', bool(expected) and live_generation == expected,
                expected=expected, observed=live_generation)
        except Exception as exc:
            add('proxy_generation', False, error=str(exc))
        active = stack['active']
        base_services = stack['fleetBases'][active]['services']
        names = {service: fleet_update.name(base_services[service].get('container_name', service), active)
                 for service in (fleet_update.front(base_services)['service'], fleet_update.front(base_services)['worker'],
                                 fleet_update.engine_service_in(base_services))}
        names['proxy'] = stack['proxyName']
        for service, container in names.items():
            expected_image = (_manifest_service_image_refs(manifest).get(service)
                              or image_ref(manifest.get('images') or {}, service))
            try:
                observed = deployment_proxy.inspect(container)['Config']['Image']
                add(f'image_{service}', bool(expected_image) and observed == expected_image,
                    expected=expected_image, observed=observed)
            except Exception as exc:
                add(f'image_{service}', False, expected=expected_image, error=str(exc))
    else:
        add('proxy_generation', False, error='full-generation deployment proxy is not active')
    public_base = str(getattr(args, 'public_url', '') or '').rstrip('/')
    if not public_base:
        runtime_env = _effective_required_env_values(layout) if layout.runtime_env_path.exists() else {}
        public_base = str(runtime_env.get('PACKETSAFARI_PUBLIC_BASE_URL') or '').rstrip('/')
    if public_base:
        api = _http_probe(public_base + '/api/v2/health')
        add('public_api', api.get('ok') and api.get('status') == 200, status=api.get('status'), error=api.get('error'))
        request = urllib.request.Request(public_base + '/packet-ws', headers={
            'Connection': 'Upgrade', 'Upgrade': 'websocket', 'Sec-WebSocket-Version': '13',
            'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ=='})
        try:
            with urllib.request.urlopen(request, timeout=8) as response:
                ws_status = response.status
        except urllib.error.HTTPError as exc:
            ws_status = exc.code
        except Exception as exc:
            add('public_packet_ws_auth_boundary', False, error=str(exc))
            ws_status = None
        if ws_status is not None:
            add('public_packet_ws_auth_boundary', ws_status == 401, status=ws_status,
                scope='unauthenticated_upgrade_only')
    else:
        add('public_api', False, error='public URL unavailable')
        add('public_packet_ws_auth_boundary', False, error='public URL unavailable')
    policy = proxy_state.get('ingressPolicy') or {}
    peer = str(getattr(args, 'origin_peer_ip', '') or '')
    if policy.get('mode') == 'cloudfront-https':
        if peer:
            try:
                address = ipaddress.ip_address(peer)
                expected_cidr = str(ipaddress.ip_network(f'{address}/32'))
                trusted = policy.get('trustedCidrs') or []
                add('cloudfront_origin_peer', address.version == 4 and trusted == [expected_cidr], observed=peer,
                    expectedCidrs=[expected_cidr],
                    trustedCidrs=policy.get('trustedCidrs') or [])
            except ValueError as exc:
                add('cloudfront_origin_peer', False, error=str(exc))
        else:
            add('cloudfront_origin_peer', False, error='Supply the freshly observed VPC origin ENI IP with --origin-peer-ip')
    return {'ok': all(check['ok'] for check in checks), 'profile': manifest.get('targetProfile'),
            'applicationVersion': manifest.get('version'), 'opsVersion': version(),
            'releaseBuiltAt': manifest.get('builtAt'), 'checkedAt': utc_now(), 'checks': checks,
            'bundledInputs': _bundled_input_status(manifest), 'runtimeIntelligence': runtime_intelligence,
            'feedWarnings': feed_warnings,
            'limits': ['Unauthenticated /packet-ws WebSocket upgrade checks routing/auth only; an authenticated session is still required.',
                       'CloudFront publication and VPC origin identity must be checked with AWS evidence.']}


def _doctor_failure_message(payload: dict) -> str:
    failures: list[str] = []
    checks = payload.get("checks") if isinstance(payload.get("checks"), list) else []
    for check in checks:
        if not isinstance(check, dict) or check.get("ok"):
            continue
        name = str(check.get("name") or "unknown")
        details: list[str] = []
        for key in ("error", "message", "status"):
            value = str(check.get(key) or "").strip()
            if value and value not in details:
                details.append(value)
        problems = check.get("problems") if isinstance(check.get("problems"), list) else []
        details.extend(str(problem) for problem in problems if str(problem).strip())
        failures.append(f"{name} ({'; '.join(details)})" if details else name)
    return f"Deployment readiness checks failed: {', '.join(failures) or 'unknown'}"


def assert_upgrade_preflight_doctor(args) -> dict:
    """Block hard current-release failures while allowing target worker repair."""

    payload = doctor_deployment(args)
    checks = payload.get("checks") if isinstance(payload.get("checks"), list) else []
    blocking = [
        check
        for check in checks
        if isinstance(check, dict)
        and not check.get("ok")
        and str(check.get("name") or "unknown") not in DOCTOR_STARTUP_GRACE_CHECKS
    ]
    if blocking:
        raise RuntimeError(_doctor_failure_message({"checks": blocking}))
    return payload


def assert_doctor_ok(args) -> dict:
    payload = doctor_deployment(args)
    if not payload.get("ok"):
        raise RuntimeError(_doctor_failure_message(payload))
    return payload


def wait_for_doctor_ok(args, *, timeout_seconds: int, poll_seconds: float = 5.0) -> dict:
    """Allow target startup to recover only checks backed by asynchronous workers."""

    deadline = time.monotonic() + max(1, int(timeout_seconds))
    last_payload: dict = {}
    while True:
        last_payload = doctor_deployment(args)
        if last_payload.get("ok"):
            return last_payload

        checks = last_payload.get("checks") if isinstance(last_payload.get("checks"), list) else []
        failed_names = {
            str(check.get("name") or "unknown")
            for check in checks
            if isinstance(check, dict) and not check.get("ok")
        }
        if not failed_names or not failed_names.issubset(DOCTOR_STARTUP_GRACE_CHECKS):
            raise RuntimeError(_doctor_failure_message(last_payload))

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(_doctor_failure_message(last_payload))
        time.sleep(min(max(0.0, float(poll_seconds)), remaining))


def _promote_release(layout: RuntimeLayout, manifest: dict, snapshot_dir: Path, *, source: str, profile: str, backup_mode: str) -> dict:
    shutil.copy2(layout.target_release_manifest_path, layout.release_manifest_path)
    state = _read_json(layout.deployment_state_path, {})
    deployment = state.setdefault("deployment", {})
    deployment["installedVersion"] = str(manifest.get("version") or "")
    if profile != "saas":
        record_version_floor(layout, deployment["installedVersion"])
        record_rollback_floor(layout, manifest)
    deployment["mode"] = "normal" if profile == "onprem" else "saas"
    deployment["profile"] = profile
    deployment["installedAt"] = utc_now()
    state["lastAction"] = {
        "type": "upgrade",
        "status": "ok",
        "message": f"Applied release {deployment['installedVersion']}.",
        "updatedAt": utc_now(),
    }
    if backup_mode == "inline":
        rollback_note = "If migrations ran, rollback restores the saved Postgres and storage backup before restarting the previous release."
    elif backup_mode == "require-recent":
        rollback_note = (
            "This upgrade used an external backup proof. Automatic rollback restores runtime metadata only; "
            "restore data from the external backup if migrations must be undone."
        )
    else:
        rollback_note = (
            "This upgrade did not capture a PacketSafari data backup. Automatic rollback restores runtime metadata only; "
            "restore Postgres and /storage from a separately managed backup if migrations must be undone."
        )
    state["rollback"] = {
        "latestSnapshot": str(snapshot_dir),
        "rollbackMode": "restore" if backup_mode == "inline" else "external-data-restore",
        "backupMode": backup_mode,
        "note": rollback_note,
    }
    _write_json(layout.deployment_state_path, state)
    image_set = _record_current_image_set(layout, manifest)
    write_helper_status(layout, status="ok", message=f"Upgrade to {deployment['installedVersion']} applied.")
    return {
        "message": "Upgrade applied.",
        "version": deployment["installedVersion"],
        "source": source,
        "profile": profile,
        "backupMode": backup_mode,
        "snapshot": str(snapshot_dir),
        "imageSet": image_set,
    }


def record_upgrade_rollback_state(layout: RuntimeLayout, *, phase: str, mode: str, snapshot_dir: Path) -> None:
    state = _read_json(layout.deployment_state_path, {})
    state["lastAction"] = {
        "type": "upgrade",
        "status": "rolled_back",
        "message": f"Upgrade failed during {phase}; restored previous release with {mode}.",
        "updatedAt": utc_now(),
    }
    rollback = state.setdefault("rollback", {})
    rollback["latestSnapshot"] = str(snapshot_dir)
    rollback["rollbackMode"] = "restore"
    rollback["lastFailurePhase"] = phase
    rollback["lastRestoreMode"] = mode
    _write_json(layout.deployment_state_path, state)


def upgrade_release(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    profile = deployment_profile(args)
    backup_mode = resolve_backup_mode(args, profile=profile)
    acknowledge_unbacked_upgrade(args, backup_mode=backup_mode)
    if not supports_upgrade_host_actions(layout, profile=profile):
        raise RuntimeError(f"Upgrade profile {profile!r} is only supported for managed runtime roots like /opt/packetsafari.")
    host_requirements = getattr(args, "_host_requirements_report", None)
    if not isinstance(host_requirements, dict):
        host_requirements = warn_if_host_below_requirements(layout)
    sizing_status = getattr(args, "_sizing_status_report", None)
    if not isinstance(sizing_status, dict):
        sizing_status = warn_if_sizing_state_stale(layout)
    with upgrade_lock(layout), upgrade_cancellation_guard():
        ensure_runtime_dirs(layout)
        report_backup_storage_preflight(layout, backup_mode=backup_mode)
        staging_space_preflight(layout, args, purpose="upgrade")
        sync_bundle(layout)
        source = "bundle" if getattr(args, "bundle", None) else "manifest"
        snapshot_dir: Path | None = None
        phase = "preflight"
        generated_runtime_env_keys: list[str] = []
        try:
            if source == "bundle":
                target_manifest_path = prepare_offline_bundle(layout, args)
            else:
                manifest_arg = str(getattr(args, "manifest", "") or "").strip()
                if not manifest_arg:
                    manifest_arg = str(_download_update_manifest(args, layout))
                target_manifest_path = prepare_connected_manifest(layout, manifest_arg, args)
            pending_update = _read_json(layout.state_dir / 'rolling/transaction.json', {})
            # Pending controllers own phase-specific identity/readiness checks.
            # The installed-release doctor would reject an intentionally drained
            # worker or the new active image before metadata promotion.
            if layout.compose_file.exists() and pending_update.get('mode') not in ('fleet', 'maintenance'):
                setattr(args, "_doctor_manifest_path", str(layout.release_manifest_path))
                assert_upgrade_preflight_doctor(args)
            setattr(args, "_doctor_manifest_path", str(target_manifest_path))
            maybe_fail_upgrade_simulation(layout, args, "preflight")

            manifest = _read_json(target_manifest_path, {})
            validate_manifest_profile(manifest, expected_profile=profile)
            maybe_self_update_tooling(args, layout, manifest)
            validate_tooling_requirement(manifest)
            validate_manifest_format(manifest)
            validate_release_line(layout, manifest, profile=profile)
            validate_upgrade_path(layout, manifest, profile=profile)
            validate_upgrade_contract(layout, manifest, profile=profile, backup_mode=backup_mode)
            if profile == "onprem" and host_release_line(layout) == "ng":
                confirm_upgrade_plan(layout, manifest, args, backup_mode=backup_mode)
            if profile != "saas":
                with tempfile.TemporaryDirectory(prefix="trust-", dir=layout.tmp_dir) as trust_work:
                    rotation = trust_set.apply_manifest_rotation(layout.state_dir, manifest, Path(trust_work))
                if rotation["added"] or rotation["revoked"]:
                    print(f"Release trust set updated: added {rotation['added']}, revoked {rotation['revoked']}.", file=sys.stderr, flush=True)
            if profile == "onprem":
                verify_license_allows_release(layout, manifest)
            else:
                verify_saas_operator_authorization(layout, args, manifest)
            generated_runtime_env_keys = ensure_generated_upgrade_env(
                layout,
                manifest,
                profile=profile,
            )
            if generated_runtime_env_keys:
                generated_names = ", ".join(generated_runtime_env_keys)
                message = (
                    "Generated missing managed internal runtime secret(s): "
                    f"{generated_names}. Existing values were preserved; secret values were not logged."
                )
                print(f"PacketSafari update: {message}", file=sys.stderr)
                write_helper_status(layout, status="upgrading", message=message)
            validate_required_env(layout, manifest, profile=profile)
            external_backup_proof = None
            if backup_mode == "require-recent":
                external_backup_proof = verify_external_backup_proof(
                    layout,
                    args,
                    max_age_minutes=int(getattr(args, "max_backup_age_minutes", 180) or 180),
                )

            default_maintenance = _default_onprem_maintenance(profile, pending_update)
            if default_maintenance:
                print('PacketSafari update: on-prem maintenance selected by default; service interruption '
                      'is expected. Unactivated hosts may interrupt jobs and connections. '
                      f'Backup policy: {backup_mode}. No AWS or proxy activation is required.', file=sys.stderr)
            maintenance = getattr(args, 'maintenance', False) or default_maintenance
            from . import rolling_update
            if rolling_update.enabled(layout):
                plan = _deployment_plan(args, layout, _read_json(layout.release_manifest_path, {}), manifest, backup_mode)
                report_update_strategy(plan)
                if plan['mode'] == 'maintenance-required':
                    raise ValueError(plan['message'])
                import sys as _sys
                if maintenance or pending_update.get('mode') == 'maintenance':
                    from . import maintenance_update
                    return maintenance_update.upgrade(layout, args, manifest, source=source,
                        backup_mode=backup_mode, backup_proof=external_backup_proof,
                        ops=_sys.modules[__name__])
                return rolling_update.upgrade(layout, args, manifest, source=source,
                    backup_mode=backup_mode, backup_proof=external_backup_proof,
                    ops=_sys.modules[__name__])

            if manifest.get('runtimeContract') and not maintenance:
                raise ValueError('This host has not activated full-generation updates. Bootstrap the drain-capable release once with --maintenance (interrupts work), then verify ingress policy and enable deployment-proxy. Normal updates must not silently kill jobs.')

            backup_message = {
                "inline": "creating pre-upgrade backup",
                "require-recent": "recording verified external backup proof",
                "skip": "continuing without a data backup",
            }[backup_mode]
            services_to_recreate: list[str] = []
            had_active_compose = layout.compose_file.exists()
            if had_active_compose:
                services_to_recreate = _services_with_changed_images(_read_json(layout.release_manifest_path, {}), manifest)
            snapshot_dir = snapshot_runtime(layout)
            # Round 2: tie the snapshot to the generation it protects, so rollback restores exactly this one.
            _write_json(snapshot_dir / "snapshot.json", {**_read_json(snapshot_dir / "snapshot.json", {}),
                                                        "purpose": "upgrade", "targetRelease": str(manifest.get("version") or "")})

            phase = "compose"
            sizing_refresh = refresh_managed_sizing_profile(layout)
            render_result = render_compose(layout, target_manifest_path, profile=profile) or {}
            ironproxy_config_changed = bool(render_result.get("ironProxyConfigChanged"))
            ironproxy_config_reload_required = (
                had_active_compose
                and ironproxy_config_changed
                and "egress-proxy" in _rendered_compose_services(layout)
            )
            if ironproxy_config_reload_required and "egress-proxy" not in services_to_recreate:
                services_to_recreate.append("egress-proxy")
            render_logging_config(layout)
            validate_rendered_security_consumer(layout)
            if profile == "saas" and manifest.get("runtimeContract") and not rolling_update.enabled(layout):
                rolling_update.preflight_activation(layout, manifest, sys.modules[__name__])
            maybe_fail_upgrade_simulation(layout, args, "compose")
            if source == "manifest" and not bool(getattr(args, "skip_image_pull", False)):
                write_helper_status(layout, status="upgrading", message="Pulling target release images before stopping running services.")
                if profile == "saas":
                    ensure_ecr_credential_helper_ready(layout)
                docker_compose_pull(layout)
            elif source == "manifest":
                write_helper_status(layout, status="upgrading", message="Skipping image pull; using images already present on this host.")

            if had_active_compose:
                if backup_mode == "inline":
                    services_to_recreate = list(dict.fromkeys([*services_to_recreate, *BACKUP_QUIESCED_SERVICES]))
                if services_to_recreate:
                    write_helper_status(
                        layout,
                        status="upgrading",
                        message=(
                            f"Stopping services for upgrade/backup "
                            f"({', '.join(services_to_recreate)}) and "
                            f"{backup_message}."
                        ),
                    )
                    docker_compose_stop(layout, services=services_to_recreate, timeout=120)
                else:
                    write_helper_status(
                        layout,
                        status="upgrading",
                        message=f"No running service images changed; leaving app services up and {backup_message}.",
                    )
                # The first update across the engine service rename: the old container is no longer in
                # the rendered file, so the stop above cannot reach it. Retire it before the backup.
                retire_stale_engine_containers(layout)
                # Likewise the first update across the Python -> Go switch (or a rollback across it):
                # the other set's backend/redis or app/agent-runner are no longer in the file.
                retire_other_service_set_containers(layout)
            else:
                write_helper_status(layout, status="upgrading", message=f"No active Compose file found; treating this as a fresh deployment and {backup_message}.")
            if backup_mode == "inline":
                complete_full_backup(layout, snapshot_dir)
            elif backup_mode == "require-recent" and external_backup_proof is not None:
                record_external_backup_proof(snapshot_dir, external_backup_proof)
            else:
                _write_json(
                    snapshot_dir / "snapshot.json",
                    {
                        **_read_json(snapshot_dir / "snapshot.json", {}),
                        "backupMode": "skip",
                        "warning": "No data backup was captured by packetsafari-ops for this upgrade.",
                    },
                )

            phase = "migration"
            write_helper_status(layout, status="upgrading", message="Running target database migrations.")
            run_target_migrations(layout)
            maybe_fail_upgrade_simulation(layout, args, "migration")

            phase = "healthcheck"
            write_helper_status(layout, status="upgrading", message="Starting target release and running health checks.")
            docker_compose_up(layout, pull_policy="never")
            maybe_fail_upgrade_simulation(layout, args, "healthcheck")
            if not bool(getattr(args, "skip_health_check", False)):
                health_timeout = int(getattr(args, "health_timeout", 180) or 180)
                wait_for_health(timeout_seconds=health_timeout)
                wait_for_agent_stream_gateway(layout, timeout_seconds=health_timeout)
                wait_for_doctor_ok(args, timeout_seconds=health_timeout)

            phase = "promote"
            maybe_fail_upgrade_simulation(layout, args, "promote")
            result = _promote_release(layout, manifest, snapshot_dir, source=source, profile=profile, backup_mode=backup_mode)
            if profile == "onprem" and backup_mode == "inline":
                try:
                    backup_retention = prune_verified_full_backups(layout)
                except Exception as cleanup_exc:
                    backup_retention = {
                        "status": "failed",
                        "enabled": True,
                        "keepFullBackups": DEFAULT_FULL_BACKUP_RETENTION_KEEP,
                        "message": f"{type(cleanup_exc).__name__}: {cleanup_exc}",
                        "removed": [],
                        "failures": [],
                    }
                    print(
                        f"PacketSafari backup retention failed after successful promotion: {cleanup_exc}",
                        file=sys.stderr,
                    )
                try:
                    record_backup_retention_outcome(layout, backup_retention)
                except Exception as state_exc:
                    backup_retention["stateRecordError"] = (
                        f"{type(state_exc).__name__}: {state_exc}"
                    )
                    print(
                        f"PacketSafari could not record backup retention health: {state_exc}",
                        file=sys.stderr,
                    )
                result["backupRetention"] = backup_retention
            result["hostRequirements"] = host_requirements
            result["sizingStatus"] = sizing_state_status(layout) if sizing_refresh is not None else sizing_status
            result["sizingRefreshed"] = sizing_refresh is not None
            result["generatedRuntimeEnvKeys"] = generated_runtime_env_keys
            result["configurationReloadedServices"] = ["egress-proxy"] if ironproxy_config_reload_required else []
            return result
        except UpgradeDryRun as exc:
            write_helper_status(layout, status="ok", message=str(exc))
            print(str(exc), file=sys.stderr, flush=True)
            return {"status": "dry-run", "message": str(exc)}
        except (Exception, KeyboardInterrupt) as exc:
            # Recovery can itself replace data. A subsequent Ctrl+C/SIGTERM
            # must not interrupt it halfway through; the guard restores handlers.
            for sig in (signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, signal.SIG_IGN)
            write_helper_status(layout, status="failed", message=f"Upgrade failed during {phase}: {exc}")
            if isinstance(exc, UpgradeProcessNotStopped):
                raise
            if snapshot_dir is not None:
                data_restore_required = phase in {"migration", "healthcheck", "promote"}
                restore_data = backup_mode == "inline" and data_restore_required
                mode = "full data restore" if restore_data else "metadata restore"
                try:
                    restore_snapshot(layout, snapshot_dir, restore_data=restore_data,
                                     restart_services=not (data_restore_required and backup_mode != "inline"))
                    record_upgrade_rollback_state(layout, phase=phase, mode=mode, snapshot_dir=snapshot_dir)
                    write_helper_status(layout, status="rolled_back", message=f"Upgrade failed during {phase}; restored previous release with {mode}.")
                except Exception as restore_exc:
                    raise RuntimeError(
                        f"Upgrade failed during {phase}: {exc}. Automatic restore also failed: {restore_exc}. Snapshot: {snapshot_dir}"
                    ) from restore_exc
                if data_restore_required and backup_mode != "inline":
                    raise RuntimeError(
                        f"Upgrade failed during {phase}: {exc}. Restored previous runtime metadata only. "
                        f"Restore Postgres and storage from the external backup before serving traffic. Snapshot: {snapshot_dir}"
                    ) from exc
                raise RuntimeError(f"Upgrade failed during {phase}: {exc}. Restored previous release with {mode}. Snapshot: {snapshot_dir}") from exc
            raise RuntimeError(f"Upgrade failed during {phase}: {exc}") from exc


def rollback_generation_snapshot(layout: RuntimeLayout) -> Path:
    """Round 2: the snapshot taken by the upgrade that produced the running release (newest first, not yet rolled
    back). Snapshots from older tooling carry no target: the newest whose source release differs from the running one
    and that was not rolled back counts. A manual backup of the running release is never a rollback target."""
    current = _current_release_version(layout)
    snapshots = sorted((p for p in layout.backup_dir.iterdir() if p.is_dir() and (p / "snapshot.json").exists()), reverse=True) \
        if layout.backup_dir.exists() else []
    for path in snapshots:
        meta = _read_json(path / "snapshot.json", {})
        if meta.get("rolledBackAt"):
            continue
        target = str(meta.get("targetRelease") or "")
        if meta.get("purpose") == "upgrade" and target == current:
            return path
        if not meta.get("purpose") and str(meta.get("sourceRelease") or "") not in ("", current):
            return path
    raise RuntimeError(f"No rollback snapshot belongs to the running release {current or 'unknown'} "
                       "(rollback undoes the last upgrade once; a full backup is restored with `backup offsite restore` "
                       "or by hand).")


class UpgradeDryRun(RuntimeError):
    """`upgrade --dry-run`: every check passed and the plan was printed; nothing changed."""


def confirm_upgrade_plan(layout: RuntimeLayout, manifest: dict, args, *, backup_mode: str) -> None:
    """ng hosts: show what the upgrade will do, then ask (Enter = yes). Without a terminal --yes is needed;
    --dry-run stops here after every check passed."""
    current = _current_release_version(layout) or "unknown"
    target = str(manifest.get("version") or "unknown")
    backup = {"inline": "a full backup first (the app pauses ~20 s)", "skip": "NO backup (--backup-mode skip)",
              "require-recent": "a recent external backup (proof checked)"}.get(backup_mode, backup_mode)
    print(f"Upgrade plan: {current} -> {target}; {backup}; images load and services restart (about 1-2 min of downtime); "
          f"`packetsafari-ops rollback` returns to {current} from the pre-upgrade snapshot.", file=sys.stderr, flush=True)
    if bool(getattr(args, "dry_run", False)):
        raise UpgradeDryRun(f"Dry run: all checks passed for {current} -> {target}; nothing changed.")
    if bool(getattr(args, "yes", False)):
        return
    if not sys.stdin.isatty():
        raise RuntimeError("Upgrade needs a confirmation; pass --yes when running without a terminal (or --dry-run to only check).")
    if input("  Upgrade now? [Y/n]: ").strip().lower() not in {"", "y", "yes"}:
        raise RuntimeError("Upgrade cancelled; nothing changed.")


def confirm_rollback_plan(layout: RuntimeLayout, snapshot_dir: Path, args) -> None:
    meta = _read_json(snapshot_dir / "snapshot.json", {})
    current = _current_release_version(layout)
    print(f"Rollback plan: running {current or 'unknown'} -> {meta.get('sourceRelease') or 'unknown'} from snapshot "
          f"{snapshot_dir.name} (taken {meta.get('createdAt') or 'unknown'}, before that upgrade). Database and capture "
          "storage return to that moment; uploads and changes made since then are lost. The AppArmor profile stays.",
          file=sys.stderr, flush=True)
    if bool(getattr(args, "yes", False)):
        return
    if not sys.stdin.isatty():
        raise RuntimeError("Rollback replaces live data; pass --yes to confirm when running without a terminal.")
    if input("  Roll back now? [y/N]: ").strip().lower() not in {"y", "yes"}:
        raise RuntimeError("Rollback cancelled; nothing changed.")


def rollback_release(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    profile = deployment_profile(args)
    if not supports_upgrade_host_actions(layout, profile=profile):
        raise RuntimeError(f"Rollback profile {profile!r} is only supported for managed runtime roots like /opt/packetsafari.")
    from .rolling_update import enabled
    if enabled(layout):
        raise RuntimeError("Rolling deployments use a signed compatible rollback release; use deployment-proxy recover for an unfinished update")
    with upgrade_lock(layout):
        if profile == "onprem":
            snapshot_dir = rollback_generation_snapshot(layout)
            guard_rollback_floor(layout, snapshot_dir)
            confirm_rollback_plan(layout, snapshot_dir, args)
        else:
            snapshot_dir = latest_snapshot_dir(layout)
        if snapshot_dir is not None:
            snapshot = _read_json(snapshot_dir / "snapshot.json", {})
            has_inline_data = bool(snapshot.get("postgresBackup")) and bool(snapshot.get("storageBackup"))
            restore_data = profile == "onprem" or has_inline_data
            restore_snapshot(layout, snapshot_dir, restore_data=restore_data)
            message = (
                "Rollback restored latest full snapshot."
                if restore_data
                else "Rollback restored latest runtime metadata snapshot. Restore data from the external backup if schema migrations were applied."
            )
            write_helper_status(layout, status="ok", message=message)
            if profile == "onprem":
                _write_json(snapshot_dir / "snapshot.json", {**_read_json(snapshot_dir / "snapshot.json", {}), "rolledBackAt": utc_now()})
                if apparmor_profile_loaded("packetsafari-agent-runner"):
                    print("AppArmor profile packetsafari-agent-runner kept as installed (rollback never downgrades a host security profile).",
                          file=sys.stderr, flush=True)
            return {
                "message": message,
                "snapshot": str(snapshot_dir),
                "profile": profile,
                "restoredData": restore_data,
            }

    backups = {
        "manifest": sorted(layout.backup_dir.glob("release-manifest-*.json"), reverse=True),
        "env": sorted(
            [path for path in layout.backup_dir.glob("runtime-*.env") if not path.name.startswith("runtime-sizing-")],
            reverse=True,
        ),
        "state": sorted(layout.backup_dir.glob("deployment-state-*.json"), reverse=True),
        "compose": sorted(
            [path for path in layout.backup_dir.glob("docker-compose-*.yml") if not path.name.startswith("docker-compose-sizing-")],
            reverse=True,
        ),
    }
    if not all(backups.values()):
        raise RuntimeError("No rollback backup found.")

    shutil.copy2(backups["manifest"][0], layout.release_manifest_path)
    shutil.copy2(backups["env"][0], layout.runtime_env_path)
    shutil.copy2(backups["state"][0], layout.deployment_state_path)
    shutil.copy2(backups["compose"][0], layout.compose_file)
    stamp = backups["compose"][0].name.removeprefix("docker-compose-").removesuffix(".yml")
    optional_backups = {
        layout.backup_dir / f"runtime-sizing-{stamp}.env": layout.runtime_sizing_env_path,
        layout.backup_dir / f"sizing-{stamp}.json": layout.sizing_state_path,
        layout.backup_dir / f"docker-compose-sizing-{stamp}.yml": layout.compose_sizing_file,
    }
    for src, dest in optional_backups.items():
        if src.exists():
            shutil.copy2(src, dest)
    render_logging_config(layout)
    docker_compose_up(layout, pull_policy="never")
    write_helper_status(layout, status="ok", message="Rollback restored latest snapshot.")
    return {
        "message": "Rollback restored latest metadata snapshot. No Postgres or storage backup was available in the legacy snapshot format.",
        "manifest": str(backups["manifest"][0]),
        "env": str(backups["env"][0]),
        "state": str(backups["state"][0]),
        "compose": str(backups["compose"][0]),
        "restoredData": False,
    }


def tune_runtime(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    if not supports_onprem_host_actions(layout):
        raise RuntimeError("Sizing is only supported for on-prem runtime roots like /opt/packetsafari, not local packetsafari-data mode.")
    host_requirements = warn_if_host_below_requirements(layout)
    previous_sizing_status = warn_if_sizing_state_stale(layout)
    plan = write_sizing_profile(layout, profile=str(getattr(args, "profile", "auto") or "auto"))
    current_sizing_status = sizing_state_status(layout)
    applied = False
    if bool(getattr(args, "apply", False)):
        docker_compose_up(layout)
        applied = True
    profile = str(plan.get("effectiveProfile") or "none")
    write_helper_status(
        layout,
        status="ok",
        message=(
            f"Sizing profile {profile} generated and applied."
            if applied
            else f"Sizing profile {profile} generated. Run tune --apply to recreate containers with the new limits."
        ),
    )
    return {
        "message": "Sizing profile generated." if not applied else "Sizing profile generated and applied.",
        "applied": applied,
        "profile": profile,
        "requestedProfile": plan.get("requestedProfile"),
        "state": str(layout.sizing_state_path),
        "env": str(layout.runtime_sizing_env_path),
        "compose": str(layout.compose_sizing_file),
        "hostRequirements": host_requirements,
        "previousSizingStatus": previous_sizing_status,
        "sizingStatus": current_sizing_status,
        "plan": plan,
    }


def diagnostics_restart(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    services = [args.service] if getattr(args, "service", None) else None
    docker_compose_restart(layout, services=services)
    write_helper_status(layout, status="ok", message="Restart completed.")
    return {"message": "Restart completed.", "service": args.service or "all"}


def diagnostics_logs(args) -> int:
    command = ["docker", "logs", f"--since={args.since}"]
    if args.tail:
        command.append(f"--tail={args.tail}")
    command.append(args.container)
    return subprocess.run(command, check=False).returncode


_SUPPORT_REDACT_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*:\s*)(bearer\s+)?[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-+/=]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"\b(psapi_|pssvc_|sk-ant-|sk-proj-|sk-)[A-Za-z0-9._\-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|secret|api_key|apikey|token|totp_secret)(\s*[=:]\s*)([^\s\"',;}]+)"), r"\1\2[REDACTED]"),
]


def _redact_support_text(text: str) -> str:
    out = str(text or "")
    for pattern, repl in _SUPPORT_REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    return out


LLM_POST_PROXY_PROBE = r"""
scheme=$1 host=$2 port=$3 path=$4 body_b64=$5
body=$(printf '%s' "$body_b64" | base64 -d)
len=$(printf '%s' "$body" | wc -c | tr -d ' ')
if [ "$scheme" = https ]; then
  out=$(printf 'POST %s HTTP/1.0\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %s\r\nUser-Agent: packetsafari-ops-support\r\n\r\n%s' "$path" "$host" "$len" "$body" \
    | timeout 20 openssl s_client -brief -ign_eof -proxy "$PROXY_HOST:$PROXY_PORT" -connect "$host:$port" -servername "$host" 2>&1 | head -c 65536)
else
  out=$( { exec 3<>"/dev/tcp/$PROXY_HOST/$PROXY_PORT" \
    && printf 'POST http://%s:%s%s HTTP/1.0\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %s\r\nUser-Agent: packetsafari-ops-support\r\n\r\n%s' "$host" "$port" "$path" "$host" "$len" "$body" >&3 \
    && timeout 20 cat <&3; } 2>&1 | head -c 65536)
fi
printf '%s' "$out" | base64 | tr -d '\n'; printf '\n'
"""


def _proxy_post_json(layout: RuntimeLayout, runtime_env: dict[str, str], url: str, payload: dict[str, object]) -> dict[str, object]:
    proxy = urllib.parse.urlparse(str(runtime_env.get("PACKETSAFARI_EGRESS_PROXY_URL") or "http://egress-proxy:10000"))
    target = _identity_target(url)
    app = "packetsafari-app" if _runs_go_set(layout) else "packetsafari-backend"
    started = int(time.time()) - 1
    image = subprocess.run(["docker", "inspect", "-f", "{{.Config.Image}}", "packetsafari-egress-proxy"],
                           check=True, capture_output=True, text=True, timeout=20).stdout.strip()
    body_b64 = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
    # exec-ok: runs bash inside egress-proxy image sharing app netns
    result = subprocess.run(
        ["docker", "run", "--rm", "--network", f"container:{app}", "--entrypoint", "bash",
         "--cap-drop", "ALL", "--read-only", "--security-opt", "no-new-privileges",
         "-e", f"PROXY_HOST={proxy.hostname or 'egress-proxy'}", "-e", f"PROXY_PORT={proxy.port or 10000}",
         image, "-c", LLM_POST_PROXY_PROBE, "probe",
         str(target["scheme"]), str(target["host"]), str(target["port"]), str(target["path"]), body_b64],
        check=True, capture_output=True, text=True, timeout=35,
    )
    raw = (result.stdout.splitlines() or [""])[0]
    try:
        text = base64.b64decode(raw).decode("utf-8", "replace")
    except ValueError:
        text = ""
    start = text.find("CONNECTION ESTABLISHED") if target["scheme"] == "https" else 0
    status_at = text.find("HTTP/1.", start) if start >= 0 else -1
    head, _, body = text[status_at:].replace("\r\n", "\n").partition("\n\n") if status_at >= 0 else ("", "", "")
    status_line = head.split("\n", 1)[0]
    status = int(status_line.split()[1]) if len(status_line.split()) > 1 and status_line.split()[1].isdigit() else 0
    logs = subprocess.run(["docker", "logs", "--since", str(started), "packetsafari-egress-proxy"],
                          check=False, capture_output=True, text=True, timeout=15)
    refused_by = ""
    for line in (logs.stdout + "\n" + logs.stderr).splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        audit = entry.get("audit") if isinstance(entry, dict) else None
        if isinstance(audit, dict) and entry.get("rejected_by"):
            authority = str(audit.get("host") or "").lower().split(":", 1)[0].strip("[]")
            if authority == str(target["host"]):
                refused_by = str(entry["rejected_by"])
    out: dict[str, object] = {"url": url, "status": status}
    if refused_by:
        out.update(reachable=False, refusedBy=refused_by)
    elif status:
        snippet = _redact_support_text(" ".join(body.split()))[:260]
        out.update(reachable=True, ok=(200 <= status < 300), snippet=snippet)
    else:
        detail = [line.strip() for line in text.splitlines() if line.strip() and "verify error" not in line]
        out.update(reachable=False, ok=False, error=_redact_support_text((detail[-1] if detail else "no answer")[:200]))
    return out


def _probe_local_llm_support(layout: RuntimeLayout, runtime_env: dict[str, str], llm_url: str = "", model: str = "") -> dict[str, object]:
    base = str(llm_url or runtime_env.get("PACKETSAFARI_AI_PROVIDER_BASE_URL") or "").strip().rstrip("/")
    provider_type = str(runtime_env.get("PACKETSAFARI_AI_PROVIDER_TYPE") or "").strip().lower()
    if not base:
        return {"configured": False, "message": "No local LLM base URL configured or passed via --llm-url."}
    v1_base = base if base.endswith("/v1") else f"{base}/v1"
    models_url = f"{base}/api/tags" if provider_type == "ollama" and not llm_url else f"{v1_base}/models"
    out: dict[str, object] = {"configured": True, "baseUrl": base, "modelsUrl": models_url}
    discovered: list[str] = []
    try:
        reports = _proxy_probe(layout, runtime_env, [models_url])
        rep = reports[0] if reports else {}
        body = str(rep.pop("body", "") or "")
        out["modelsProbe"] = {
            "status": rep.get("status", 0),
            "reachable": bool(rep.get("reachable")),
            **({"refusedBy": rep["refusedBy"]} if rep.get("refusedBy") else {}),
            **({"error": _redact_support_text(str(rep["error"]))} if rep.get("error") else {}),
        }
        try:
            doc = json.loads(body)
            if isinstance(doc, dict):
                rows = doc.get("data") or doc.get("models") or []
                if isinstance(rows, list):
                    for item in rows[:10]:
                        if isinstance(item, dict):
                            mid = str(item.get("id") or item.get("name") or "").strip()
                            if mid:
                                discovered.append(mid)
        except ValueError:
            if body and rep.get("status", 0) >= 400:
                out["modelsProbe"]["snippet"] = _redact_support_text(" ".join(body.split()))[:220]
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        out["modelsProbe"] = {"reachable": False, "error": f"{exc.__class__.__name__}: {str(exc)[:180]}"}
    out["discoveredModels"] = discovered
    target_model = str(model or runtime_env.get("PACKETSAFARI_AI_DEFAULT_MODEL") or (discovered[0] if discovered else "")).strip()
    out["testedModel"] = target_model
    if not target_model or not bool((out.get("modelsProbe") or {}).get("reachable")):
        return out
    ping_tool_resp = {
        "type": "function",
        "name": "ping",
        "description": "Health check tool",
        "parameters": {"type": "object", "properties": {"echo": {"type": "string"}}, "required": ["echo"]},
    }
    ping_tool_chat = {
        "type": "function",
        "function": {
            "name": "ping",
            "description": "Health check tool",
            "parameters": {"type": "object", "properties": {"echo": {"type": "string"}}, "required": ["echo"]},
        },
    }
    try:
        out["responsesProbe"] = _proxy_post_json(
            layout, runtime_env, f"{v1_base}/responses",
            {"model": target_model, "input": "Reply with OK.", "tools": [ping_tool_resp], "max_output_tokens": 16},
        )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        out["responsesProbe"] = {"reachable": False, "ok": False, "error": f"{exc.__class__.__name__}: {str(exc)[:180]}"}
    try:
        out["chatCompletionsProbe"] = _proxy_post_json(
            layout, runtime_env, f"{v1_base}/chat/completions",
            {"model": target_model, "messages": [{"role": "user", "content": "Reply with OK."}], "tools": [ping_tool_chat], "max_tokens": 16},
        )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        out["chatCompletionsProbe"] = {"reachable": False, "ok": False, "error": f"{exc.__class__.__name__}: {str(exc)[:180]}"}
    return out


def _collect_recent_support_errors(since: str = "15m", limit: int = 15) -> list[str]:
    lines: list[str] = []
    error_re = re.compile(r"(?i)\b(error|fatal|panic|refused|rejected_by|status=[45]\d\d|unauthorized|forbidden|timeout|oom)\b")
    for container in ("packetsafari-app", "packetsafari-egress-proxy", "packetsafari-packet-engine"):
        res = subprocess.run(["docker", "logs", f"--since={since}", "--tail=120", container],
                             check=False, capture_output=True, text=True, timeout=15)
        if res.returncode != 0:
            continue
        combined = (res.stdout + "\n" + res.stderr).splitlines()
        matched = [line.strip() for line in combined if line.strip() and error_re.search(line)]
        for item in matched[-6:]:
            lines.append(f"[{container}] {_redact_support_text(item)[:220]}")
    return lines[-limit:]


def diagnostics_report(args) -> dict[str, object]:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    runtime_env = parse_env_file(layout.runtime_env_path) if layout.runtime_env_path.exists() else {}
    manifest = _read_json(layout.release_manifest_path) if layout.release_manifest_path.exists() else {}
    try:
        doctor = doctor_deployment(args)
    except Exception as exc:
        doctor = {"ok": False, "checks": [{"name": "doctor_error", "ok": False, "error": str(exc)[:200]}]}
    compact_checks = []
    for chk in doctor.get("checks") or []:
        if not isinstance(chk, dict):
            continue
        compact_checks.append({
            "name": chk.get("name"),
            "ok": bool(chk.get("ok")),
            "warning": bool(chk.get("warning")),
            "summary": _redact_support_text(str(chk.get("error") or chk.get("message") or chk.get("status") or ""))[:180],
        })
    containers: list[str] = []
    ps = subprocess.run(["docker", "ps", "-a", "--filter", "name=packetsafari-", "--format", "{{.Names}} | {{.Status}} | {{.Image}}"],
                        check=False, capture_output=True, text=True, timeout=15)
    if ps.returncode == 0:
        containers = [line.strip() for line in ps.stdout.splitlines() if line.strip()]
    approved_ai_hosts: list[str] = []
    try:
        registry = _load_endpoint_egress_registry(layout, "ai")
        for entry in registry.get("approved_hosts") or []:
            if isinstance(entry, dict):
                host_val = str(entry.get("host") or "").strip()
                port_val = entry.get("port")
                if host_val:
                    approved_ai_hosts.append(f"{host_val}:{port_val}" if port_val else host_val)
            elif isinstance(entry, str) and entry.strip():
                approved_ai_hosts.append(entry.strip())
    except Exception:
        pass
    llm_url = str(getattr(args, "llm_url", "") or "").strip()
    model = str(getattr(args, "model", "") or "").strip()
    since = str(getattr(args, "since", "15m") or "15m").strip()
    return {
        "generatedAtUtc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "platform": f"{os.uname().sysname} {os.uname().release} ({os.uname().machine})",
            "runtimeRoot": str(layout.runtime_root),
        },
        "release": {
            "version": str(manifest.get("version") or "unknown"),
            "profile": str(runtime_env.get("PACKETSAFARI_DEPLOYMENT_PROFILE") or "onprem"),
            "connectivityPolicy": str(runtime_env.get("PACKETSAFARI_CONNECTIVITY_POLICY") or "connected"),
            "goRuntime": _runs_go_set(layout),
        },
        "doctorOk": bool(doctor.get("ok")),
        "checks": compact_checks,
        "containers": containers,
        "approvedAiHosts": approved_ai_hosts,
        "llmProbe": _probe_local_llm_support(layout, runtime_env, llm_url=llm_url, model=model),
        "recentErrors": _collect_recent_support_errors(since=since),
    }


def format_diagnostics_report(report: dict[str, object]) -> str:
    rel = report.get("release") if isinstance(report.get("release"), dict) else {}
    host = report.get("host") if isinstance(report.get("host"), dict) else {}
    lines = [
        "=== BEGIN PACKETSAFARI SUPPORT REPORT ===",
        f"Generated: {report.get('generatedAtUtc')} | Version: {rel.get('version')} | Profile: {rel.get('profile')} | Connectivity: {rel.get('connectivityPolicy')}",
        f"Host: {host.get('platform')} | RuntimeRoot: {host.get('runtimeRoot')}",
        f"Doctor overall OK: {report.get('doctorOk')}",
        "",
        "[Doctor checks]",
    ]
    for chk in report.get("checks") or []:
        if not isinstance(chk, dict):
            continue
        state = "FAIL" if not chk.get("ok") else ("WARN" if chk.get("warning") else "OK")
        summary = f" - {chk.get('summary')}" if chk.get("summary") else ""
        lines.append(f"  {state:4s} {chk.get('name')}{summary}")
    lines.append("")
    lines.append("[Containers]")
    for row in report.get("containers") or ["(none found)"]:
        lines.append(f"  {row}")
    lines.append("")
    lines.append(f"[Approved AI egress hosts] {', '.join(report.get('approvedAiHosts') or []) or '(none)'}")
    llm = report.get("llmProbe") if isinstance(report.get("llmProbe"), dict) else {}
    lines.append("[Local LLM probe]")
    if not llm.get("configured"):
        lines.append(f"  {llm.get('message') or 'Not configured.'}")
    else:
        mp = llm.get("modelsProbe") if isinstance(llm.get("modelsProbe"), dict) else {}
        lines.append(f"  Base URL: {llm.get('baseUrl')} | Models endpoint status={mp.get('status')} reachable={mp.get('reachable')}"
                     + (f" refusedBy={mp.get('refusedBy')}" if mp.get("refusedBy") else "")
                     + (f" error={mp.get('error')}" if mp.get("error") else ""))
        lines.append(f"  Discovered models: {', '.join(llm.get('discoveredModels') or []) or '(none)'}")
        if llm.get("testedModel"):
            lines.append(f"  Tested model: {llm.get('testedModel')}")
        for label, key in (("POST /v1/responses (tool ping)", "responsesProbe"), ("POST /v1/chat/completions (tool ping)", "chatCompletionsProbe")):
            p = llm.get(key)
            if isinstance(p, dict):
                detail = p.get("refusedBy") or p.get("error") or (p.get("snippet") if not p.get("ok") else "OK")
                lines.append(f"  {label}: HTTP {p.get('status', 0)} ok={p.get('ok')} ({detail})")
    errs = report.get("recentErrors") or []
    lines.append("")
    lines.append(f"[Recent error/warn lines ({len(errs)})]")
    if not errs:
        lines.append("  (none)")
    else:
        for e in errs:
            lines.append(f"  {e}")
    lines.append("=== END PACKETSAFARI SUPPORT REPORT ===")
    return "\n".join(lines)


def show_runtime_env(layout: RuntimeLayout) -> str:
    if not layout.runtime_env_path.exists():
        return ""
    return layout.runtime_env_path.read_text(encoding="utf-8")


def show_initial_admin_command(*, email: str = "admin@example.com", layout: RuntimeLayout | None = None) -> str:
    if layout is not None and _runs_go_set(layout):
        # Go set: the app binary's own subcommand (prompts for the password without echo).
        return f"docker exec -it packetsafari-app /packetsafari-api create-admin -email {email}"
    return (
        "docker exec -it packetsafari-backend "
        f"python3 /app/scripts/create_initial_admin.py --email {email}"
    )


def set_password(args) -> dict:
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    if _runs_go_set(layout):
        # Go set: `packetsafari-api set-password` in a one-off app-init container; the password goes over stdin,
        # never onto a command line inside the container. Every session of the user is signed out.
        result = subprocess.run(
            [*_compose_base_command(layout), "run", "--rm", "-T", "--no-deps", "--pull", "never",
             "--name", f"packetsafari-ops-password-{os.getpid()}-{secrets.token_hex(4)}",
             "app-init", "set-password", "-username", str(args.username), "-password-stdin"],
            input=f"{args.password}\n", check=False, capture_output=True, text=True, timeout=120,
        )
        if result.returncode != 0:
            raise RuntimeError((result.stderr.strip() or result.stdout.strip() or "set-password failed").splitlines()[-1])
        return {"message": f"Password updated for {args.username}; all sessions signed out."}
    # exec-ok: Python set only (Go set: app-init set-password above)
    docker_exec_backend(
        layout,
        [
            "python3",
            "/app/packetsafari/maintenance/set_new_password.py",
            args.username,
            args.password,
        ],
    )
    return {"message": f"Password updated for {args.username}."}


def refresh_component_inventory(args) -> dict:
    """Refresh the UI's observation file without changing running services."""
    from .component_inventory import publish
    layout = runtime_layout(args.runtime_root, args.container_runtime_root)
    return publish(layout, _compose_base_command(layout), version())
