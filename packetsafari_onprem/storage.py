"""One data root for everything stateful.

Fresh on-prem installs keep all persistent data under one host directory
(default ``/var/lib/packetsafari``).  Each Docker volume the stack uses is
rendered as a named volume bound to a subdirectory of that root, so the
services, the volume names and the sizing overlay stay unchanged while the
data lives where an operator can mount a disk, back it up and inspect it.

Installs made before this contract (the PacketSafari-operated SaaS host, local
development layouts) keep plain Docker named volumes until ``storage migrate``
copies them over.  ``state/storage.json`` records which layout is active.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

DEFAULT_DATA_ROOT = "/var/lib/packetsafari"
LAYOUT_VOLUMES = "volumes"
LAYOUT_DATA_ROOT = "data-root"
STORAGE_STATE_SCHEMA = 1

# Docker volume name -> (subdirectory under the data root, compose service that
# mounts it, mount path inside that service, what it holds).
VOLUME_DIRECTORIES: dict[str, tuple[str, str, str, str]] = {
    "packetsafari-storage": ("storage", "backend", "/storage", "captures, analysis output, intelligence, deployment state mirror"),
    "packetsafari-postgres": ("postgres", "postgres", "/var/lib/postgresql", "PostgreSQL database (18: cluster in 18/docker)"),
    "packetsafari-redis": ("redis", "redis", "/data", "task queue and cache (rebuilt automatically)"),
    "packetsafari-codexruntime": ("codex", "backend", "/var/lib/packetsafari/codex", "Agent runtime state and provider login"),
    "packetsafari-agentcli-runtime": ("agent-cli/runtime", "worker", "/run/packetsafari-cli", "Agent CLI socket (transient)"),
    "packetsafari-agentcli-workspaces": ("agent-cli/workspaces", "script-sandbox", "/workspaces", "evidence script sandbox workspaces"),
    "packetsafari-agent-harness-runtime": ("agent-harness/runtime", "agent-runner", "/run/packetsafari-harness", "agent-runner socket (transient, Go set)"),
    "packetsafari-egress-proxy-certs": ("egress/certs", "egress-proxy", "/var/lib/packetsafari/egress-proxy", "egress proxy certificates"),
    "packetsafari-egress-monitor": ("egress/monitor", "egress-proxy", "/var/log/packetsafari/iron-proxy", "egress proxy log"),
}

# Volumes only one service set uses. The Go set has no Redis; the Python set has no
# agent-runner. Each set's compose file declares only its own volumes.
PYTHON_ONLY_VOLUMES = ("packetsafari-redis",)
GO_ONLY_VOLUMES = ("packetsafari-agent-harness-runtime",)

# Subdirectories copied into the "data-extra.tar" backup artifact in addition
# to the PostgreSQL dump and the storage tar.  Redis and the CLI socket are
# transient and are rebuilt by the application.
EXTRA_BACKUP_DIRECTORIES = ("codex", "egress/certs", "agent-cli/workspaces")

SUPPORTED_FILESYSTEMS = {"ext4", "xfs", "btrfs", "zfs"}
MINIMUM_FREE_BYTES = 20 * 1024**3
RECOMMENDED_FREE_BYTES = 100 * 1024**3


def storage_state_path(state_dir: Path) -> Path:
    return state_dir / "storage.json"


def read_storage_state(state_dir: Path) -> dict:
    path = storage_state_path(state_dir)
    if not path.exists():
        return {"schemaVersion": STORAGE_STATE_SCHEMA, "layout": LAYOUT_VOLUMES, "dataRoot": ""}
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise RuntimeError(f"Invalid storage state: {path}")
    payload.setdefault("layout", LAYOUT_DATA_ROOT if payload.get("dataRoot") else LAYOUT_VOLUMES)
    payload.setdefault("dataRoot", "")
    return payload


def write_storage_state(state_dir: Path, *, data_root: Path | None, backup_dir: Path | None = None, note: str = "") -> dict:
    payload = {
        "schemaVersion": STORAGE_STATE_SCHEMA,
        "layout": LAYOUT_DATA_ROOT if data_root else LAYOUT_VOLUMES,
        "dataRoot": str(data_root) if data_root else "",
        "backupDir": str(backup_dir) if backup_dir else "",
        "volumes": {name: str(data_root / sub) for name, (sub, *_rest) in VOLUME_DIRECTORIES.items()} if data_root else {},
        "note": note,
    }
    state_dir.mkdir(parents=True, exist_ok=True)
    storage_state_path(state_dir).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return payload


def data_root_from_state(state_dir: Path) -> Path | None:
    state = read_storage_state(state_dir)
    if state.get("layout") == LAYOUT_DATA_ROOT and state.get("dataRoot"):
        return Path(str(state["dataRoot"]))
    return None


def volume_directories(data_root: Path) -> dict[str, Path]:
    return {name: data_root / sub for name, (sub, *_rest) in VOLUME_DIRECTORIES.items()}


def ensure_data_directories(data_root: Path) -> list[Path]:
    created: list[Path] = []
    data_root.mkdir(parents=True, exist_ok=True)
    for path in volume_directories(data_root).values():
        if not path.exists():
            path.mkdir(parents=True, exist_ok=True)
            created.append(path)
    # Only root and the container users need these; keep others out.
    for path in [data_root, *volume_directories(data_root).values()]:
        try:
            os.chmod(path, 0o750 if path == data_root else 0o770)
        except PermissionError:
            pass
    return created


def render_volume_block(data_root: Path | None, *, go: bool = False) -> str:
    """The ``volumes:`` block of the compose file for the active layout and service set."""
    lines = ["volumes:"]
    skipped = PYTHON_ONLY_VOLUMES if go else GO_ONLY_VOLUMES
    for name in VOLUME_DIRECTORIES:
        if name in skipped:
            continue
        if data_root is None:
            lines.append(f"  {name}:")
            continue
        device = data_root / VOLUME_DIRECTORIES[name][0]
        lines.extend([
            f"  {name}:",
            "    driver: local",
            "    driver_opts:",
            "      type: none",
            "      o: bind",
            f'      device: "{device}"',
        ])
    return "\n".join(lines) + "\n"


def _mount_for(path: Path) -> dict[str, str]:
    """The /proc/mounts entry that holds ``path`` (longest matching mount point)."""
    best: dict[str, str] = {}
    best_len = -1
    try:
        entries = Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}
    resolved = str(path.resolve()) if path.exists() else str(path)
    for entry in entries:
        parts = entry.split()
        if len(parts) < 4:
            continue
        device, mount_point, fstype, options = parts[0], parts[1].replace("\\040", " "), parts[2], parts[3]
        if resolved == mount_point or resolved.startswith(mount_point.rstrip("/") + "/") or mount_point == "/":
            if len(mount_point) > best_len:
                best_len = len(mount_point)
                best = {"device": device, "mountPoint": mount_point, "fstype": fstype, "options": options}
    return best


def preflight_data_root(data_root: Path, *, minimum_free_bytes: int = MINIMUM_FREE_BYTES) -> dict:
    """Check the mount that will hold the data root. Returns ok/warnings/errors."""
    warnings: list[str] = []
    errors: list[str] = []
    probe = data_root
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    usage = shutil.disk_usage(probe)
    mount = _mount_for(probe)
    fstype = mount.get("fstype", "")
    options = set(str(mount.get("options", "")).split(","))
    if usage.free < minimum_free_bytes:
        errors.append(
            f"{data_root} has {usage.free / 1024**3:.0f} GiB free; at least {minimum_free_bytes / 1024**3:.0f} GiB is required. "
            "Mount a larger disk there first."
        )
    elif usage.free < RECOMMENDED_FREE_BYTES:
        warnings.append(
            f"{data_root} has {usage.free / 1024**3:.0f} GiB free; {RECOMMENDED_FREE_BYTES / 1024**3:.0f} GiB or more is recommended for captures."
        )
    if "noexec" in options:
        errors.append(f"The filesystem holding {data_root} is mounted noexec; the Agent runtime executes from it. Remount without noexec.")
    if fstype and fstype not in SUPPORTED_FILESYSTEMS:
        warnings.append(f"The filesystem holding {data_root} is {fstype}; ext4 or xfs is recommended. Network filesystems are supported only for {data_root}/storage.")
    if mount.get("mountPoint") == "/" and not errors:
        warnings.append(f"{data_root} is on the root filesystem. Mount a dedicated data disk there for production use.")
    return {
        "ok": not errors,
        "dataRoot": str(data_root),
        "mount": mount,
        "freeBytes": usage.free,
        "totalBytes": usage.total,
        "warnings": warnings,
        "errors": errors,
    }


def _du_bytes(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def describe(state_dir: Path, *, runtime_root: Path, backup_dir: Path) -> dict:
    """What lives where, what to mount and what to back up. Safe to run any time."""
    state = read_storage_state(state_dir)
    data_root = Path(str(state["dataRoot"])) if state.get("layout") == LAYOUT_DATA_ROOT and state.get("dataRoot") else None
    locations = []
    for name, (sub, service, mount_path, purpose) in VOLUME_DIRECTORIES.items():
        entry = {
            "volume": name,
            "service": service,
            "containerPath": mount_path,
            "purpose": purpose,
            "backedUp": sub == "storage" or sub == "postgres" or sub in EXTRA_BACKUP_DIRECTORIES,
        }
        if data_root is not None:
            path = data_root / sub
            entry["hostPath"] = str(path)
            entry["exists"] = path.exists()
            if path.exists():
                entry["bytes"] = _du_bytes(path)
                entry["mount"] = _mount_for(path).get("mountPoint", "")
        else:
            entry["hostPath"] = f"docker volume {name}"
        locations.append(entry)
    return {
        "layout": state.get("layout"),
        "dataRoot": str(data_root) if data_root else "",
        "runtimeRoot": str(runtime_root),
        "backupDir": str(backup_dir),
        "locations": locations,
        "mountAdvice": (
            [
                f"Mount the data disk at {data_root} before installing. Everything persistent lives under it.",
                f"For very large capture stores, a second disk or NFS export may be mounted at {data_root / 'storage'} only.",
                f"Backups are written to {backup_dir}; put them on a different disk than {data_root} when you can.",
            ]
            if data_root
            else [
                "This deployment uses plain Docker volumes under /var/lib/docker/volumes.",
                "Run `packetsafari-ops storage migrate --data-root /var/lib/packetsafari` to move them under one data root.",
            ]
        ),
        "backupAdvice": [
            "`packetsafari-ops backup` writes a PostgreSQL dump, a tar of storage/ and a tar of codex/, egress/certs and agent-cli/workspaces.",
            "redis/, agent-cli/runtime and agent-harness/runtime are rebuilt by the application and are not backed up.",
            f"Also keep a copy of {runtime_root}/env, {runtime_root}/state and {runtime_root}/configuration; they hold secrets and the license.",
        ],
    }


def format_describe(payload: dict) -> str:
    lines = [f"Storage layout   {payload['layout']}"]
    if payload.get("dataRoot"):
        lines.append(f"Data root        {payload['dataRoot']}")
    lines.append(f"Control root     {payload['runtimeRoot']}  (config, state, tooling)")
    lines.append(f"Backups          {payload['backupDir']}")
    lines.append("")
    lines.append(f"{'Host path':<48} {'Service':<18} {'Backed up':<10} Purpose")
    for entry in payload["locations"]:
        size = f" ({entry['bytes'] / 1024**3:.1f} GiB)" if isinstance(entry.get("bytes"), int) and entry["bytes"] else ""
        lines.append(f"{entry['hostPath'] + size:<48} {entry['service']:<18} {'yes' if entry['backedUp'] else 'no':<10} {entry['purpose']}")
    lines.append("")
    lines.extend(payload["mountAdvice"])
    lines.append("")
    lines.extend(payload["backupAdvice"])
    return "\n".join(lines)


def docker_volume_exists(name: str) -> bool:
    result = subprocess.run(["docker", "volume", "inspect", name], capture_output=True, text=True)
    return result.returncode == 0


def docker_volume_is_bound_to(name: str, device: Path) -> bool:
    result = subprocess.run(
        ["docker", "volume", "inspect", "--format", "{{ index .Options \"device\" }}", name],
        capture_output=True, text=True,
    )
    return result.returncode == 0 and result.stdout.strip() == str(device)


def tree_summary(path: Path) -> tuple[int, int]:
    """(file count, total bytes) used to verify a copy."""
    files = 0
    total = 0
    for root, _dirs, names in os.walk(path):
        for name in names:
            files += 1
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return files, total
