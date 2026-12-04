"""Online backups pushed to an encrypted off-site restic repository.

`packetsafari-ops backup` (operations.backup_now) stops the application and
writes a full snapshot directory on the host. That is the right tool before an
upgrade. This module is the nightly path: the application keeps running, the
data goes straight to another machine, and old backups expire by age.

One backup is two restic snapshots that share the tag ``id=<stamp>``:

* ``meta``    the snapshot directory (PostgreSQL dump, globals, runtime
              metadata, the small extra-data archive, snapshot.json) plus the
              runtime env and secrets directories
* ``storage`` the capture storage as one tar stream named ``storage.tar``;
              it is never written to the local disk

Fetching a backup rebuilds the ordinary snapshot directory, so validation and
restore reuse the path that upgrades already exercise.

Consistency: the database is dumped first and the capture files are streamed
afterwards. A file uploaded during the run can be in the archive without a
database row (a harmless leftover). A file deleted during the run can have a
row without a file; the tar exit status 1 ("file changed as we read it") is
accepted for that reason.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_KEEP_DAYS = 35
DEFAULT_TIME = "03:00"
DEFAULT_MAX_AGE_HOURS = 26
RESTIC_HOST = "packetsafari"
BASE_TAG = "packetsafari"
STORAGE_STREAM_NAME = "storage.tar"
SYSTEMD_DIR = Path("/etc/systemd/system")
SERVICE_NAME = "packetsafari-backup.service"
TIMER_NAME = "packetsafari-backup.timer"
ID_PATTERN = re.compile(r"[0-9]{8}-[0-9]{6}")
TIME_PATTERN = re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]")
SFTP_PATTERN = re.compile(r"^sftp:(?://)?(?P<user>[^@/:]+)@(?P<host>\[[^\]]+\]|[^:/]+)(?::(?P<port>[0-9]+)(?=/))?[:/](?P<path>.*)$")


def _ops():
    from . import operations

    return operations


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _read_json(path: Path) -> dict:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def config_path(layout) -> Path:
    return layout.state_dir / "offsite-backup.json"


def status_path(layout) -> Path:
    return layout.state_dir / "offsite-backup-status.json"


def verify_path(layout) -> Path:
    return layout.state_dir / "offsite-backup-verify.json"


def proof_path(layout) -> Path:
    return layout.state_dir / "latest-backup.json"


def password_path(layout) -> Path:
    return layout.secrets_dir / "offsite-backup-password"


def ssh_key_path(layout) -> Path:
    return layout.secrets_dir / "offsite-backup-ssh-key"


def extra_env_path(layout) -> Path:
    """Optional KEY=VALUE lines for the storage backend, e.g. S3 credentials."""
    return layout.secrets_dir / "offsite-backup.env"


def read_config(layout) -> dict:
    return _read_json(config_path(layout))


def is_configured(layout) -> bool:
    return bool(str(read_config(layout).get("repository") or "").strip()) and password_path(layout).is_file()


def _require_config(layout) -> dict:
    config = read_config(layout)
    if not str(config.get("repository") or "").strip() or not password_path(layout).is_file():
        raise RuntimeError("Off-site backup is not set up. Run `packetsafari-ops backup offsite setup --repository <target>` first.")
    return config


def restic_binary() -> str:
    configured = str(os.getenv("PACKETSAFARI_RESTIC_BIN") or "").strip()
    found = configured if configured and Path(configured).exists() else shutil.which("restic")
    if not found:
        raise RuntimeError("restic is not installed on this host. Install it (`sudo apt-get install -y restic`) and run the command again.")
    return found


def _redact_repository(repository: str) -> str:
    """Never echo credentials that a backend URL may carry (rest:https://user:pass@host)."""
    return re.sub(r"//([^/@:]+):[^/@]+@", r"//\1:***@", repository)


def _restic_env(layout, config: dict) -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("HOME", "/root")
    env["RESTIC_REPOSITORY"] = str(config["repository"])
    env["RESTIC_PASSWORD_FILE"] = str(password_path(layout))
    env["RESTIC_CACHE_DIR"] = str(layout.runtime_root / "cache" / "restic")
    extra = extra_env_path(layout)
    if extra.is_file():
        for raw in extra.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip().strip('"').strip("'")
    return env


def _restic_base(layout, config: dict) -> list[str]:
    command = [restic_binary()]
    match = SFTP_PATTERN.match(str(config["repository"]))
    if match:
        port = str(config.get("sshPort") or match.group("port") or "22")
        ssh = ["ssh", "-p", port, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
               "-o", "ServerAliveInterval=60", "-o", "ServerAliveCountMax=5"]
        key = ssh_key_path(layout)
        if key.is_file():
            ssh += ["-i", str(key), "-o", "IdentitiesOnly=yes"]
        ssh += [f"{match.group('user')}@{match.group('host').strip('[]')}", "-s", "sftp"]
        command += ["-o", "sftp.command=" + " ".join(ssh)]
    return command


def _restic(layout, config: dict, args: list[str], *, timeout: int | None = None) -> subprocess.CompletedProcess:
    result = subprocess.run([*_restic_base(layout, config), *args], env=_restic_env(layout, config),
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()[-6:]
        raise RuntimeError(f"restic {args[0]} failed (exit {result.returncode}): " + " | ".join(detail))
    return result


def _repository_reachable(layout, config: dict) -> tuple[bool, str]:
    result = subprocess.run([*_restic_base(layout, config), "cat", "config"], env=_restic_env(layout, config),
                            capture_output=True, text=True, timeout=120)
    if result.returncode == 0:
        return True, ""
    return False, (result.stderr or result.stdout or "").strip()


# --------------------------------------------------------------------------- setup


def setup(args) -> dict:
    ops = _ops()
    layout = ops.runtime_layout(args.runtime_root, args.container_runtime_root)
    previous = read_config(layout)
    repository = str(getattr(args, "repository", "") or previous.get("repository") or "").strip()
    if not repository:
        raise RuntimeError("Pass --repository, for example sftp:u123456@u123456.your-storagebox.de:packetsafari "
                           "or s3:https://nbg1.your-objectstorage.com/bucket/packetsafari.")
    keep_days = int(getattr(args, "keep_days", None) or previous.get("keepDays") or DEFAULT_KEEP_DAYS)
    if keep_days < 1:
        raise RuntimeError("--keep-days must be at least 1.")
    restic_binary()
    layout.secrets_dir.mkdir(parents=True, exist_ok=True)

    config = {
        **previous,
        "repository": repository,
        "keepDays": keep_days,
        "maxAgeHours": int(previous.get("maxAgeHours") or DEFAULT_MAX_AGE_HOURS),
        "configuredAt": previous.get("configuredAt") or _now(),
        "updatedAt": _now(),
    }
    ssh_port = getattr(args, "ssh_port", None)
    if ssh_port:
        config["sshPort"] = int(ssh_port)

    new_password = False
    supplied = str(getattr(args, "password_file", "") or "").strip()
    target = password_path(layout)
    if supplied:
        value = Path(supplied).expanduser().read_text(encoding="utf-8").strip()
        if not value:
            raise RuntimeError(f"Password file is empty: {supplied}")
        _write_secret(target, value + "\n")
    elif not target.is_file():
        _write_secret(target, secrets.token_urlsafe(32) + "\n")
        new_password = True

    public_key = ""
    is_sftp = bool(SFTP_PATTERN.match(repository))
    if is_sftp:
        key = ssh_key_path(layout)
        if not key.is_file():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "packetsafari-backup", "-f", str(key)], check=True)
        key.chmod(0o600)
        public = key.with_name(key.name + ".pub")
        public_key = public.read_text(encoding="utf-8").strip() if public.is_file() else ""

    _write_json(config_path(layout), config)

    payload: dict[str, object] = {
        "repository": _redact_repository(repository),
        "keepDays": keep_days,
        "passwordFile": str(target),
    }
    if new_password:
        payload["encryptionPassword"] = target.read_text(encoding="utf-8").strip()
        payload["passwordNote"] = ("Store this password outside this server now. Without it the backups cannot be "
                                   "read, and it is not shown again.")
    reachable, error = _repository_reachable(layout, config)
    if not reachable:
        looks_new = any(marker in error.lower() for marker in ("does not exist", "no such file", "is there a repository", "not found", "unable to open config"))
        if looks_new:
            try:
                _restic(layout, config, ["init"], timeout=300)
                reachable = True
                payload["initialized"] = True
            except RuntimeError as exc:
                error = str(exc)
    if not reachable:
        payload["status"] = "needs-access"
        payload["error"] = error.splitlines()[-1] if error else "repository not reachable"
        if public_key:
            payload["sshPublicKey"] = public_key
            payload["next"] = ("Add this public key to the storage account's authorized keys, then run "
                               "`packetsafari-ops backup offsite setup` again.")
        else:
            payload["next"] = (f"Check the repository address and its credentials ({extra_env_path(layout)} holds "
                               "KEY=VALUE lines such as AWS_ACCESS_KEY_ID), then run setup again.")
        return payload
    payload["status"] = "ready"
    payload["next"] = "Run `packetsafari-ops backup offsite run` once, then `packetsafari-ops backup offsite schedule`."
    return payload


def _write_secret(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(value)
    path.chmod(0o600)


# --------------------------------------------------------------------------- run


def _stream_storage(layout, config: dict, tags: list[str]) -> dict:
    """Pipe a tar of the capture storage into restic, written by the same shell service as the local backup."""
    ops = _ops()
    # The Go app image has no shell or tar (gate run 9: `exec app tar` gave restic an empty stream), so a one-off
    # container of the service that has a shell and mounts /storage (backup_storage uses it too) writes the tar.
    tar_command = [*ops._compose_base_command(layout), "run", "--rm", "-T", "--no-deps", "--pull", "never",
                   "--name", f"packetsafari-ops-offsite-{os.getpid()}-{secrets.token_hex(4)}",
                   ops.storage_shell_service(layout), "sh", "-c", "tar -C /storage --exclude=./onprem -cpf - ."]
    restic_command = [*_restic_base(layout, config), "backup", "--stdin", "--stdin-filename", STORAGE_STREAM_NAME,
                      "--host", RESTIC_HOST, "--json", *[part for tag in tags for part in ("--tag", tag)]]
    digest = hashlib.sha256()
    size = 0
    layout.tmp_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile(dir=layout.tmp_dir) as restic_out, tempfile.TemporaryFile(dir=layout.tmp_dir) as tar_err:
        tar = subprocess.Popen(tar_command, stdout=subprocess.PIPE, stderr=tar_err)
        restic = subprocess.Popen(restic_command, stdin=subprocess.PIPE, stdout=restic_out,
                                  stderr=subprocess.STDOUT, env=_restic_env(layout, config))
        broken = False
        try:
            assert tar.stdout is not None and restic.stdin is not None
            while True:
                chunk = tar.stdout.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
                try:
                    restic.stdin.write(chunk)
                except BrokenPipeError:
                    broken = True
                    break
        finally:
            try:
                if restic.stdin:
                    restic.stdin.close()
            except BrokenPipeError:
                broken = True
            if broken:
                tar.kill()
            tar_status = tar.wait()
            restic_status = restic.wait()
        restic_out.seek(0)
        restic_text = restic_out.read().decode("utf-8", errors="replace")
        tar_err.seek(0)
        tar_text = tar_err.read().decode("utf-8", errors="replace").strip()
    if restic_status != 0 or broken:
        tail = " | ".join(line for line in restic_text.strip().splitlines()[-4:])
        raise RuntimeError(f"restic could not store the capture storage (exit {restic_status}): {tail}")
    # GNU tar exits 1 when a file changed or vanished while it was read. That is
    # expected on a running system; anything above 1 is a real failure.
    if tar_status not in (0, 1):
        raise RuntimeError(f"Reading the capture storage failed (tar exit {tar_status}): {tar_text[-400:]}")
    if size <= 0:
        raise RuntimeError("The capture storage archive is empty; backup refused.")
    summary = {}
    for line in restic_text.splitlines():
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict) and item.get("message_type") == "summary":
            summary = item
    return {
        "sizeBytes": size,
        "sha256": digest.hexdigest(),
        "resticSnapshot": str(summary.get("snapshot_id") or ""),
        "dataAdded": summary.get("data_added"),
        "changedWhileReading": tar_status == 1,
        "tarWarnings": tar_text.splitlines()[-3:] if tar_status == 1 else [],
    }


def _remove_stamped_copies(layout, stamp: str) -> None:
    """snapshot_runtime also drops `<name>-<stamp>.<ext>` copies next to the snapshot directory."""
    for path in layout.backup_dir.glob(f"*-{stamp}.*"):
        if path.is_file():
            path.unlink()


def run(args) -> dict:
    ops = _ops()
    layout = ops.runtime_layout(args.runtime_root, args.container_runtime_root)
    config = _require_config(layout)
    started = _now()
    snapshot_dir: Path | None = None
    try:
        with ops.upgrade_lock(layout):
            snapshot_dir = ops.snapshot_runtime(layout)
            stamp = snapshot_dir.name
            _remove_stamped_copies(layout, stamp)
            tags = [BASE_TAG, f"id={stamp}"]

            # Database first: every file the dump refers to already exists.
            ops.backup_postgres(layout, snapshot_dir)
            artifact_names = ["postgres.dump"]
            if ops.backup_extra_data(layout, snapshot_dir):
                artifact_names.append(ops.EXTRA_DATA_ARCHIVE)
            storage = _stream_storage(layout, config, [*tags, "part=storage"])

            artifacts = {
                name: {"sizeBytes": (snapshot_dir / name).stat().st_size, "sha256": ops._sha256(snapshot_dir / name)}
                for name in artifact_names
            }
            artifacts[STORAGE_STREAM_NAME] = {"sizeBytes": storage["sizeBytes"], "sha256": storage["sha256"]}
            ops._write_json(snapshot_dir / "snapshot.json", {
                **ops._read_json(snapshot_dir / "snapshot.json", {}),
                "backupMode": "online",
                "postgresBackup": "postgres.dump",
                "storageBackup": STORAGE_STREAM_NAME,
                "storageLocation": "offsite",
                "dataRoot": str(getattr(layout, "data_root", None) or ""),
                "completedAt": ops.utc_now(),
                "dataArtifacts": artifacts,
            })
            paths = [str(snapshot_dir)]
            extras = [layout.env_dir, layout.secrets_dir]
            if layout.kind == "onprem-runtime-root":
                # Small on an installed host; on a developer data root these are not ops-owned.
                extras += [layout.state_dir, layout.configuration_dir]
            for extra in extras:
                if extra.exists():
                    paths.append(str(extra))
            _restic(layout, config, ["backup", "--host", RESTIC_HOST, "--tag", BASE_TAG, "--tag", f"id={stamp}",
                                     "--tag", "part=meta", *paths])
            forget = _restic(layout, config, ["forget", "--tag", BASE_TAG, "--keep-within", f"{int(config.get('keepDays') or DEFAULT_KEEP_DAYS)}d",
                                              "--prune", "--json"])
            removed = _count_removed(forget.stdout)
        result = {
            "status": "ok",
            "id": stamp,
            "startedAt": started,
            "completedAt": _now(),
            "repository": _redact_repository(str(config["repository"])),
            "databaseBytes": artifacts["postgres.dump"]["sizeBytes"],
            "storageBytes": storage["sizeBytes"],
            "storageChangedWhileReading": storage["changedWhileReading"],
            "expiredSnapshots": removed,
            "keepDays": int(config.get("keepDays") or DEFAULT_KEEP_DAYS),
        }
        _write_json(status_path(layout), result)
        _write_json(proof_path(layout), {
            "provider": "restic",
            "status": "ok",
            "backupId": stamp,
            "repository": result["repository"],
            "completedAt": result["completedAt"],
        })
        return result
    except BaseException as exc:
        previous = _read_json(status_path(layout))
        _write_json(status_path(layout), {
            "status": "failed",
            "startedAt": started,
            "failedAt": _now(),
            "error": str(exc) or exc.__class__.__name__,
            "lastSuccess": previous if previous.get("status") == "ok" else previous.get("lastSuccess"),
        })
        raise
    finally:
        # A snapshot directory without storage.tar must never be left behind:
        # rollback picks the newest directory in the backup folder.
        if snapshot_dir is not None and snapshot_dir.exists():
            shutil.rmtree(snapshot_dir, ignore_errors=True)


def _count_removed(forget_json: str) -> int:
    try:
        groups = json.loads(forget_json or "[]")
    except ValueError:
        return 0
    return sum(len(group.get("remove") or []) for group in groups if isinstance(group, dict))


# --------------------------------------------------------------------------- list / fetch


def list_backups(layout, config: dict | None = None) -> list[dict]:
    config = config or _require_config(layout)
    result = _restic(layout, config, ["snapshots", "--tag", BASE_TAG, "--json"], timeout=300)
    grouped: dict[str, dict] = {}
    for item in json.loads(result.stdout or "[]"):
        tags = [str(tag) for tag in item.get("tags") or []]
        stamp = next((tag[3:] for tag in tags if tag.startswith("id=")), "")
        part = next((tag[5:] for tag in tags if tag.startswith("part=")), "")
        if not ID_PATTERN.fullmatch(stamp) or part not in {"meta", "storage"}:
            continue
        entry = grouped.setdefault(stamp, {"id": stamp, "time": str(item.get("time") or ""), "parts": {}})
        entry["parts"][part] = str(item.get("id") or "")
        entry["time"] = min(entry["time"], str(item.get("time") or entry["time"]))
    backups = []
    for stamp in sorted(grouped, reverse=True):
        entry = grouped[stamp]
        entry["complete"] = set(entry["parts"]) == {"meta", "storage"}
        backups.append(entry)
    return backups


def _select(layout, config: dict, backup_id: str) -> dict:
    backups = [item for item in list_backups(layout, config) if item["complete"]]
    if not backups:
        raise RuntimeError("The off-site repository holds no complete backup.")
    if not backup_id or backup_id == "latest":
        return backups[0]
    for item in backups:
        if item["id"] == backup_id:
            return item
    raise RuntimeError(f"No complete off-site backup with id {backup_id}. Run `packetsafari-ops backup offsite list`.")


def fetch(layout, config: dict, backup: dict, destination_root: Path) -> Path:
    """Rebuild the ordinary snapshot directory for one off-site backup under destination_root."""
    ops = _ops()
    stamp = backup["id"]
    target = destination_root / stamp
    if target.exists():
        raise RuntimeError(f"{target} already exists; move it away before fetching backup {stamp}.")
    destination_root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f".fetch-{stamp}-", dir=destination_root))
    try:
        _restic(layout, config, ["restore", backup["parts"]["meta"], "--target", str(work)])
        found = [path.parent for path in work.rglob("snapshot.json") if path.parent.name == stamp]
        if len(found) != 1:
            raise RuntimeError(f"Off-site backup {stamp} does not contain exactly one snapshot directory.")
        staged = work / "snapshot"
        shutil.move(str(found[0]), staged)
        with ops._open_private_write(staged / STORAGE_STREAM_NAME) as handle:
            dump = subprocess.run([*_restic_base(layout, config), "dump", backup["parts"]["storage"], f"/{STORAGE_STREAM_NAME}"],
                                  env=_restic_env(layout, config), stdout=handle, stderr=subprocess.PIPE)
        if dump.returncode != 0:
            raise RuntimeError("restic could not read the capture storage archive: "
                               + dump.stderr.decode("utf-8", errors="replace").strip()[-400:])
        os.replace(staged, target)
        ops._harden_backup_tree(target)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    # Sizes and SHA-256 digests recorded at backup time; fails before anything is replaced.
    ops.validate_data_snapshot(layout, target)
    return target


def list_command(args) -> dict:
    ops = _ops()
    layout = ops.runtime_layout(args.runtime_root, args.container_runtime_root)
    config = _require_config(layout)
    return {"repository": _redact_repository(str(config["repository"])), "backups": list_backups(layout, config)}


def verify(args) -> dict:
    """Download one backup, check every artifact against its recorded digest, and read both archives."""
    ops = _ops()
    layout = ops.runtime_layout(args.runtime_root, args.container_runtime_root)
    config = _require_config(layout)
    backup = _select(layout, config, str(getattr(args, "id", "") or ""))
    _restic(layout, config, ["check"], timeout=3600)
    layout.tmp_dir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="offsite-verify-", dir=layout.tmp_dir))
    try:
        snapshot_dir = fetch(layout, config, backup, work)
        listing = subprocess.run(["tar", "-tf", str(snapshot_dir / STORAGE_STREAM_NAME)], capture_output=True, text=True)
        if listing.returncode != 0:
            raise RuntimeError("The capture storage archive is not a readable tar file.")
        files = sum(1 for line in listing.stdout.splitlines() if line and not line.endswith("/"))
        ops.docker_compose_run(layout, "postgres", ["pg_restore", "--file=/dev/null", "/backup/postgres.dump"],
                               extra_volumes=[f"{snapshot_dir}:/backup:ro"])
        snapshot = _read_json(snapshot_dir / "snapshot.json")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    result = {
        "status": "ok",
        "id": backup["id"],
        "verifiedAt": _now(),
        "storageFiles": files,
        "artifacts": snapshot.get("dataArtifacts") or {},
        "checks": ["repository structure", "artifact sizes and SHA-256", "capture archive readable", "database dump readable"],
    }
    _write_json(verify_path(layout), result)
    return result


def restore(args) -> dict:
    ops = _ops()
    layout = ops.runtime_layout(args.runtime_root, args.container_runtime_root)
    config = _require_config(layout)
    backup = _select(layout, config, str(getattr(args, "id", "") or ""))
    if not getattr(args, "yes", False):
        raise RuntimeError(
            f"Restoring backup {backup['id']} replaces the database and the capture storage on this host. "
            "Run the command again with --yes to confirm."
        )
    with ops.upgrade_lock(layout):
        snapshot_dir = fetch(layout, config, backup, layout.backup_dir)
        # Downgrade policy: data from a newer release never goes under an older one (its schema would be unknown).
        source = str(ops._read_json(snapshot_dir / "snapshot.json", {}).get("sourceRelease") or "")
        installed = ops._current_release_version(layout)
        if source and installed and ops._release_order_key(source) > ops._release_order_key(installed):
            raise RuntimeError(f"Backup {backup['id']} was taken on release {source}; this host runs {installed}. "
                               f"Install {source} or newer first, then restore.")
        ops.write_helper_status(layout, status="restoring", message=f"Restoring off-site backup {backup['id']}.")
        ops.restore_snapshot(layout, snapshot_dir, restore_data=True)
        ops.wait_after_restore(layout, args)
        ops.write_helper_status(layout, status="ok", message=f"Restored off-site backup {backup['id']}.")
    return {"status": "restored", "id": backup["id"], "snapshot": str(snapshot_dir),
            "message": "Database, capture storage and runtime metadata were restored; the services restarted and are healthy. "
                       f"The fetched copy stays in {snapshot_dir}; delete it once the system is confirmed healthy."}


# --------------------------------------------------------------------------- schedule / health


def schedule(args) -> dict:
    ops = _ops()
    layout = ops.runtime_layout(args.runtime_root, args.container_runtime_root)
    service = SYSTEMD_DIR / SERVICE_NAME
    timer = SYSTEMD_DIR / TIMER_NAME
    if not shutil.which("systemctl"):
        raise RuntimeError("systemd is not available on this host; schedule `packetsafari-ops backup offsite run` with your own scheduler.")
    if getattr(args, "disable", False):
        subprocess.run(["systemctl", "disable", "--now", TIMER_NAME], check=False, capture_output=True)
        for path in (timer, service):
            if path.exists():
                path.unlink()
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        config = read_config(layout)
        config.pop("schedule", None)
        _write_json(config_path(layout), config)
        return {"status": "disabled"}
    config = _require_config(layout)
    at = str(getattr(args, "time", "") or config.get("schedule") or DEFAULT_TIME).strip()
    if not TIME_PATTERN.fullmatch(at):
        raise RuntimeError("--time must be HH:MM in 24-hour form, for example 03:00.")
    wrapper = layout.wrapper_path
    service.write_text(f"""# Managed by packetsafari-ops. Change it with `packetsafari-ops backup offsite schedule`.
[Unit]
Description=PacketSafari off-site backup
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment=HOME=/root
ExecStart={wrapper} --runtime-root {layout.runtime_root} backup offsite run
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
""", encoding="utf-8")
    timer.write_text(f"""# Managed by packetsafari-ops. Change it with `packetsafari-ops backup offsite schedule`.
[Unit]
Description=PacketSafari off-site backup, daily at {at}

[Timer]
OnCalendar=*-*-* {at}:00
Persistent=true

[Install]
WantedBy=timers.target
""", encoding="utf-8")
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", TIMER_NAME], check=True)
    config["schedule"] = at
    _write_json(config_path(layout), config)
    return {"status": "scheduled", "time": at, "timezone": "host local time", "timer": str(timer),
            "next": f"`systemctl list-timers {TIMER_NAME}` shows the next run; `journalctl -u {SERVICE_NAME}` shows the output."}


LOCAL_SERVICE_NAME = "packetsafari-local-backup.service"
LOCAL_TIMER_NAME = "packetsafari-local-backup.timer"
LOCAL_DEFAULT_TIME = "02:30"
LOCAL_DEFAULT_KEEP = 7


def schedule_local(layout, *, at: str = "", keep: int = 0, disable: bool = False) -> dict:
    """Nightly full local backup (setup default: on, 02:30, keep 7). Pauses the application for the dump (about 20 s on
    the drill host). Only backups this schedule made are pruned; upgrade snapshots (the rollback point) never are."""
    service, timer = SYSTEMD_DIR / LOCAL_SERVICE_NAME, SYSTEMD_DIR / LOCAL_TIMER_NAME
    if not shutil.which("systemctl"):
        raise RuntimeError("systemd is not available on this host; schedule `packetsafari-ops backup --scheduled` yourself.")
    if disable:
        subprocess.run(["systemctl", "disable", "--now", LOCAL_TIMER_NAME], check=False, capture_output=True)
        for path in (timer, service):
            if path.exists():
                path.unlink()
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        return {"status": "disabled"}
    at = str(at or LOCAL_DEFAULT_TIME).strip()
    keep = int(keep or LOCAL_DEFAULT_KEEP)
    if not TIME_PATTERN.fullmatch(at):
        raise RuntimeError("--time must be HH:MM in 24-hour form, for example 02:30.")
    if keep < 1:
        raise RuntimeError("--keep must be at least 1.")
    service.write_text(f"""# Managed by packetsafari-ops. Change it with `packetsafari-ops backup schedule`.
[Unit]
Description=PacketSafari local backup
After=docker.service

[Service]
Type=oneshot
ExecStart={layout.wrapper_path} --runtime-root {layout.runtime_root} backup --scheduled --keep {keep}
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
""", encoding="utf-8")
    timer.write_text(f"""# Managed by packetsafari-ops. Change it with `packetsafari-ops backup schedule`.
[Unit]
Description=PacketSafari local backup, daily at {at}

[Timer]
OnCalendar=*-*-* {at}:00
Persistent=true

[Install]
WantedBy=timers.target
""", encoding="utf-8")
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "--now", LOCAL_TIMER_NAME], check=True)
    return {"status": "scheduled", "time": at, "keep": keep, "timer": str(timer)}


def local_schedule_status() -> dict:
    timer = SYSTEMD_DIR / LOCAL_TIMER_NAME
    if not timer.exists():
        return {"scheduled": False}
    match = re.search(r"OnCalendar=\*-\*-\* (\d\d:\d\d)", timer.read_text(encoding="utf-8"))
    keep = re.search(r"--keep (\d+)", (SYSTEMD_DIR / LOCAL_SERVICE_NAME).read_text(encoding="utf-8")) if (SYSTEMD_DIR / LOCAL_SERVICE_NAME).exists() else None
    return {"scheduled": True, "time": match.group(1) if match else "", "keep": int(keep.group(1)) if keep else None}


def health(layout) -> dict:
    """Summary for `status` and `doctor`. Never raises and never contacts the repository."""
    config = read_config(layout)
    if not str(config.get("repository") or "").strip():
        return {"configured": False, "healthy": True, "warning": False, "message": "Off-site backup is not set up."}
    last = _read_json(status_path(layout))
    success = last if last.get("status") == "ok" else (last.get("lastSuccess") or {})
    max_age_hours = int(config.get("maxAgeHours") or DEFAULT_MAX_AGE_HOURS)
    payload: dict[str, object] = {
        "configured": True,
        "repository": _redact_repository(str(config["repository"])),
        "keepDays": int(config.get("keepDays") or DEFAULT_KEEP_DAYS),
        "schedule": config.get("schedule") or "",
        "lastBackupId": success.get("id") or "",
        "lastCompletedAt": success.get("completedAt") or "",
        "lastVerifiedAt": _read_json(verify_path(layout)).get("verifiedAt") or "",
    }
    age_hours = None
    completed = str(success.get("completedAt") or "")
    if completed:
        try:
            moment = datetime.fromisoformat(completed.replace("Z", "+00:00"))
            age_hours = max(0.0, (datetime.now(timezone.utc) - moment).total_seconds() / 3600)
        except ValueError:
            age_hours = None
    payload["ageHours"] = round(age_hours, 1) if age_hours is not None else None
    if last.get("status") == "failed":
        payload.update(healthy=False, warning=True, lastError=str(last.get("error") or ""),
                       message=f"The last off-site backup failed at {last.get('failedAt')}: {last.get('error')}")
    elif age_hours is None:
        payload.update(healthy=False, warning=True, message="Off-site backup is set up but has never completed.")
    elif age_hours > max_age_hours:
        payload.update(healthy=False, warning=True,
                       message=f"The last off-site backup is {age_hours:.0f} hours old; the limit is {max_age_hours} hours.")
    elif not payload["schedule"]:
        payload.update(healthy=True, warning=True,
                       message="Off-site backup works but no nightly schedule is installed (`backup offsite schedule`).")
    else:
        payload.update(healthy=True, warning=False, message=f"Last off-site backup {success.get('id')} completed {age_hours:.0f} hours ago.")
    return payload


def status_command(args) -> dict:
    ops = _ops()
    return health(ops.runtime_layout(args.runtime_root, args.container_runtime_root))


def format_result(payload: dict) -> str:
    """Plain-text rendering for the terminal; --json prints the payload unchanged."""
    lines: list[str] = []
    if "backups" in payload:
        lines.append(f"Repository  {payload.get('repository')}")
        backups = payload.get("backups") or []
        if not backups:
            lines.append("No backups yet.")
        for item in backups:
            lines.append(f"  {item['id']}  {item.get('time', '')[:19]}  {'complete' if item.get('complete') else 'INCOMPLETE'}")
        return "\n".join(lines)
    for key, value in payload.items():
        if isinstance(value, (dict, list)):
            value = json.dumps(value)
        lines.append(f"{key:<28} {value}")
    return "\n".join(lines)
