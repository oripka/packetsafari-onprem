#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform as host_platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from packetsafari_onprem import pqsig

DEFAULT_DATA_ROOT = Path.home() / "packetsafari-data"
# Go set (2 Dec 2026), the same images as the main repo's scripts/release_packetsafari.mjs SERVICES.
# Service -> (Dockerfile, target or None). The manifest keys app, worker and agent-runner mark a Go release
# (packetsafari_onprem.compose_defaults.release_runs_go); app-init runs the app image, script-sandbox the
# agent-runner image. No Python image, no Redis and no Wireshark source build any more.
APP_DOCKERFILE_SERVICES = {
    "frontend": ("Dockerfile", "frontend-production"),
    "app": ("backend-go/Dockerfile", "api-production"),
    "worker": ("backend-go/Dockerfile", "worker-production"),
    "packet-engine": ("Dockerfile", "packet-engine-production"),
    "agent-runner": ("backend-go/Dockerfile", "agent-runner"),
    "postgres": ("infrastructure/postgres/Dockerfile", "postgres-lean"),
    "egress-proxy": ("configuration/iron-proxy/Dockerfile", None),
}
IMAGE_REPOSITORY_PREFIX = "packetsafari"
INFRA_IMAGES: dict[str, str] = {}
# Pulled and kept under their digest reference: the rolling update requires the deployment proxy image as
# name@sha256 (rolling_update.py). Same source as MIRRORED_IMAGES in release_packetsafari.mjs.
DIGEST_IMAGES = {
    "proxy": "nginx:1.28-alpine@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236",
}


def default_docker_platform() -> str:
    override = os.getenv("DOCKER_PLATFORM")
    if override:
        return override
    machine = host_platform.machine().lower()
    if machine in {"arm64", "aarch64"}:
        return "linux/arm64"
    return "linux/amd64"


def run(command: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    subprocess.run(command, check=True, cwd=cwd, env=env)


def capture(command: list[str], *, cwd: Path | None = None) -> str:
    result = subprocess.run(command, check=True, cwd=cwd, capture_output=True, text=True)
    return result.stdout.strip()


def require_command(command: str) -> None:
    if not shutil.which(command):
        raise SystemExit(f"Required command not found: {command}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_app_version(app_root: Path) -> str:
    version_path = app_root / "configuration" / "app-version.json"
    payload = json.loads(version_path.read_text(encoding="utf-8"))
    version = str(payload.get("version") or "").strip()
    if not version:
        raise SystemExit(f"Missing version in {version_path}")
    return version


def prepare_security_content_pack(
    app_root: Path,
    *,
    pack_override: str | None,
    build_spec: str,
    signing_key: str,
) -> Path:
    pack = Path(
        pack_override
        or DEFAULT_DATA_ROOT / "security-content" / "release" / "security-content-pack.tar.gz"
    ).expanduser().resolve()
    if not str(pack_override or "").strip():
        run(
            [
                sys.executable,
                str(app_root / "scripts" / "build_security_content_pack.py"),
                "--spec",
                str(Path(build_spec).expanduser().resolve()),
                "--signing-key",
                str(Path(signing_key).expanduser().resolve()),
                "--output",
                str(pack),
            ],
            cwd=app_root,
        )
    if not pack.is_file():
        raise SystemExit(f"Security-content pack not found: {pack}")
    return pack


def required_onprem_env(app_root: Path) -> list[str]:
    registry_path = app_root / "configuration" / "env-registry.json"
    fallback = [
        "PACKETSAFARI_AUTH_JWT_SECRET_KEY",
        "REDIS_PASSWORD",
        "AI_AGENT_STREAM_TICKET_SECRET",
        "PACKETSAFARI_CAPTURE_SHARKD_JWT_SECRET",
    ]
    if not registry_path.exists():
        return fallback
    payload = json.loads(registry_path.read_text(encoding="utf-8"))
    entries = payload.get("entries") if isinstance(payload.get("entries"), list) else []
    required: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("required") is True and entry.get("lifecycle") == "bootstrap" and isinstance(entry.get("onPrem"), dict):
            key = str(entry.get("key") or "").strip()
            if key:
                required.append(key)
    return required or fallback


def configuration_catalog(app_root: Path) -> dict[str, object]:
    registry_path = app_root / "configuration" / "env-registry.json"
    if not registry_path.exists():
        return {"version": 1, "entries": []}
    payload = json.loads(registry_path.read_text(encoding="utf-8"))
    source_entries = payload.get("entries") if isinstance(payload.get("entries"), list) else []
    entries: list[dict[str, object]] = []
    for source in source_entries:
        if not isinstance(source, dict):
            continue
        key = str(source.get("key") or "").strip()
        if not key:
            continue
        onprem = source.get("onPrem") if isinstance(source.get("onPrem"), dict) else {}
        secret = source.get("secret") is True
        entries.append(
            {
                "key": key,
                "aliases": [str(item) for item in source.get("aliases") or []],
                "domain": str(source.get("domain") or "other"),
                "type": str(source.get("type") or "string"),
                "default": "" if secret else source.get("default", ""),
                "secret": secret,
                "required": source.get("required") is True,
                "lifecycle": str(source.get("lifecycle") or ""),
                "label": str(onprem.get("label") or key),
                "description": str(source.get("description") or ""),
            }
        )
    return {"version": int(payload.get("version") or 1), "entries": entries}


def git_value(app_root: Path, args: list[str]) -> str:
    try:
        return capture(["git", *args], cwd=app_root)
    except subprocess.CalledProcessError:
        return ""


def build_app_images(app_root: Path, version: str, *, platform: str) -> dict[str, str]:
    images: dict[str, str] = {}
    docker_env = {**os.environ, "DOCKER_BUILDKIT": os.environ.get("DOCKER_BUILDKIT", "1")}
    for service, (dockerfile, target) in APP_DOCKERFILE_SERVICES.items():
        image = f"{IMAGE_REPOSITORY_PREFIX}/{service}:{version}"
        extra: list[str] = []
        # Engine release build on a host with little memory per CPU: PACKET_ENGINE_BUILD_JOBS=2 (Dockerfile ARG).
        if service == "packet-engine" and os.getenv("PACKET_ENGINE_BUILD_JOBS"):
            extra = ["--build-arg", f"PACKET_ENGINE_BUILD_JOBS={os.environ['PACKET_ENGINE_BUILD_JOBS']}"]
        print(f"Building {service} image: {image}")
        run(
            [
                "docker",
                "build",
                "--platform",
                platform,
                "-f",
                dockerfile,
                *(["--target", target] if target else []),
                *extra,
                "-t",
                image,
                ".",
            ],
            cwd=app_root,
            env=docker_env,
        )
        images[service] = image
    return images


def require_image_platform(image: str, platform: str) -> None:
    wanted = platform.split("/")[-1]
    found = subprocess.run(["docker", "image", "inspect", "--format", "{{.Architecture}}", image],
                           check=True, capture_output=True, text=True).stdout.strip()
    if found != wanted:
        raise SystemExit(f"{image} is a {found} image, the release is for {wanted}. Run without --skip-infra-pull.")


def drop_other_platform_copy(image: str, platform: str) -> None:
    found = subprocess.run(["docker", "image", "inspect", "--format", "{{.Architecture}}", image],
                           capture_output=True, text=True)
    if found.returncode == 0 and found.stdout.strip() != platform.split("/")[-1]:
        print(f"Removing the local {found.stdout.strip()} copy of {image}: a digest reference holds one platform")
        run(["docker", "image", "rm", image])


def prepare_infra_images(version: str, *, pull: bool, platform: str) -> dict[str, str]:
    images: dict[str, str] = {}
    for service, source in INFRA_IMAGES.items():
        target = f"{IMAGE_REPOSITORY_PREFIX}/{service}:{version}"
        if pull:
            print(f"Pulling {source} for {platform}")
            run(["docker", "image", "pull", "--platform", platform, source])
        require_image_platform(source, platform)
        run(["docker", "image", "tag", source, target])
        images[service] = target
    for service, source in DIGEST_IMAGES.items():
        if pull:
            drop_other_platform_copy(source, platform)
            print(f"Pulling {source} for {platform}")
            run(["docker", "image", "pull", "--platform", platform, source])
        require_image_platform(source, platform)
        images[service] = source
    return images


def database_schema_versions(app_root: Path) -> list[str]:
    """Schema versions the Go app knows: the Alembic history it accepts plus its embedded migration files."""
    sql_dir = app_root / "backend-go" / "internal" / "migrate" / "sql"
    versions: list[str] = []
    history = sql_dir / "alembic_history.txt"
    if history.exists():
        versions += [line.split()[0] for line in history.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
    versions += [path.stem.split("_", 1)[1] for path in sorted(sql_dir.glob("*.sql")) if "_" in path.stem]  # NNNN_<version>.sql
    return versions


def write_manifest(
    app_root: Path,
    output_dir: Path,
    version: str,
    channel: str,
    images: dict[str, str],
    *,
    platform: str,
    security_content: dict[str, object],
    release_line: str = "ng",
    upgrade_contract: dict | None = None,
) -> Path:
    tooling_version_path = REPO_ROOT / "VERSION"
    tooling_version = tooling_version_path.read_text(encoding="utf-8").strip() if tooling_version_path.exists() else "local"
    manifest = {
        "version": version,
        "channel": channel,
        "gitCommit": git_value(app_root, ["rev-parse", "HEAD"]),
        "gitBranch": git_value(app_root, ["branch", "--show-current"]),
        "builtAt": datetime.now(timezone.utc).isoformat(),
        "configSchemaVersion": 1,
        # Release round 1: format of this manifest (tooling refuses formats it does not know) and the release line
        # ("ng" = the new on-prem line; hosts without a line marker are legacy and are never upgraded into ng).
        "manifestFormat": 2,
        "releaseLine": release_line,
        # Upgrade contract of this release (enforced on ng hosts). Override per release with --upgrade-contract-* flags.
        # Every database schema version this release knows; a host whose database has one it does not know refuses it.
        "databaseSchema": {"versions": database_schema_versions(app_root)},
        "upgradeContract": upgrade_contract or {"minFrom": "", "requiresBackup": True, "migrations": "forward-only"},
        "platform": platform,
        "configurationCatalog": configuration_catalog(app_root),
        "requiredEnv": required_onprem_env(app_root),
        "tooling": {
            "version": tooling_version,
            "minOpsVersion": tooling_version,
        },
        "images": images,
        "embeddedSecurityContent": security_content,
    }
    wireshark_metadata_path = app_root / ".packetsafari-build" / "wireshark-source.json"
    if wireshark_metadata_path.exists():
        wireshark_metadata = json.loads(wireshark_metadata_path.read_text(encoding="utf-8"))
        manifest["wiresharkSource"] = {
            key: wireshark_metadata.get(key)
            for key in ("sourceMode", "canonicalRef", "sha", "tree", "archiveSha256")
        }
    path = output_dir / "release-manifest.json"
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def derive_public_key(private_key: Path, public_key: Path, *, require_slhdsa: bool = False) -> None:
    openssl_bin = pqsig.find_openssl(require_slhdsa=require_slhdsa)
    run([openssl_bin, "pkey", "-in", str(private_key), "-pubout", "-out", str(public_key)])


def ensure_rsa_key(private_key: Path, public_key: Path) -> None:
    private_key.parent.mkdir(parents=True, exist_ok=True)
    if not private_key.exists():
        run(["openssl", "genrsa", "-out", str(private_key), "3072"])
        private_key.chmod(0o600)
    derive_public_key(private_key, public_key)


def prepare_pqverify_binary(app_root: Path, output_dir: Path, *, platform: str, explicit: str | None = None) -> Path | None:
    target = output_dir / "packetsafari-pqverify"
    if explicit:
        source = Path(explicit).expanduser().resolve()
        if not source.is_file():
            raise SystemExit(f"packetsafari-pqverify binary not found: {source}")
        shutil.copy2(source, target)
        target.chmod(0o755)
        return target
    cmd_dir = app_root / "backend-go" / "cmd" / "packetsafari-pqverify"
    if not cmd_dir.is_dir() or not shutil.which("go"):
        return None
    parts = platform.split("/", 1)
    goos = parts[0] if len(parts) == 2 and parts[0] else "linux"
    goarch = parts[1] if len(parts) == 2 and parts[1] else "amd64"
    env = {**os.environ, "CGO_ENABLED": "0", "GOOS": goos, "GOARCH": goarch}
    run(["go", "build", "-trimpath", "-ldflags=-s -w", "-o", str(target), "./cmd/packetsafari-pqverify"],
        cwd=app_root / "backend-go", env=env)
    target.chmod(0o755)
    return target


def create_dev_license(
    output_dir: Path,
    key_dir: Path,
    version: str,
    channel: str,
    *,
    customer_email: str,
    allowed_versions: list[str] | None = None,
    private_key_override: Path | None = None,
    slhdsa_private_key: Path | None = None,
) -> tuple[Path, Path, Path | None]:
    public_key = output_dir / "license-public.pem"
    if private_key_override is not None:
        private_key = private_key_override
        derive_public_key(private_key, public_key)
    else:
        private_key = key_dir / "dev-license-private.pem"
        ensure_rsa_key(private_key, public_key)
    slhdsa_public_key: Path | None = None
    extra_args: list[str] = []
    if slhdsa_private_key is not None:
        slhdsa_public_key = output_dir / "license-slhdsa-public.pem"
        derive_public_key(slhdsa_private_key, slhdsa_public_key, require_slhdsa=True)
        extra_args.extend(["--slhdsa-private-key", str(slhdsa_private_key)])
    token = output_dir / "license-token.json"
    run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "license_create.py"),
            "--private-key",
            str(private_key),
            *extra_args,
            "--customer-id",
            "local-dev",
            "--customer-email",
            customer_email,
            "--license-id",
            f"local-dev-{version}",
            "--deployment-id",
            f"local-dev-{version}",
            "--support-tier",
            "development",
            "--max-users",
            "25",
            "--max-analysis-runs-per-month",
            "-1",
            "--max-quick-questions-per-month",
            "-1",
            "--max-prompt-coach-requests-per-month",
            "-1",
            "--channel",
            channel,
            *[arg for item in (allowed_versions or [version]) for arg in ("--allowed-version", item)],
            "--days",
            "30",
            "--notes",
            "Development-only license generated by scripts/build_local_release.py.",
            "--output",
            str(token),
        ]
    )
    return token, public_key, slhdsa_public_key


def create_onprem_archive(output_dir: Path) -> Path:
    archive_path = output_dir / "packetsafari-onprem.tar.gz"
    with tempfile.TemporaryDirectory(prefix="packetsafari-onprem-archive-") as temp_name:
        archive_root = Path(temp_name) / "packetsafari-onprem-local"
        shutil.copytree(
            REPO_ROOT,
            archive_root,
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
        with tarfile.open(archive_path, "w:gz") as tar:
            tar.add(archive_root, arcname=archive_root.name)
    return archive_path


BOOTSTRAP_KEY_PLACEHOLDER = "@@PACKETSAFARI_RELEASE_PUBLIC_KEY@@"
BOOTSTRAP_SLHDSA_KEY_PLACEHOLDER = "@@PACKETSAFARI_RELEASE_SLHDSA_PUBLIC_KEY@@"


def write_bootstrap_files(
    output_dir: Path,
    *,
    release_public_key: Path | None = None,
    release_private_key: Path | None = None,
    release_slhdsa_public_key: Path | None = None,
    release_slhdsa_private_key: Path | None = None,
    pqverify_bin: Path | None = None,
    release_version: str = "",
) -> None:
    # Release round 1: this release's public key is pinned inside bootstrap.sh, and bootstrap-manifest.json is signed,
    # so bootstrap runs nothing whose checksum does not come from a signed file.
    script = (REPO_ROOT / "bootstrap.sh").read_text(encoding="utf-8")
    if release_public_key is not None:
        script = script.replace(BOOTSTRAP_KEY_PLACEHOLDER, release_public_key.read_text(encoding="utf-8").strip())
    if release_slhdsa_public_key is not None:
        script = script.replace(
            BOOTSTRAP_SLHDSA_KEY_PLACEHOLDER,
            release_slhdsa_public_key.read_text(encoding="utf-8").strip(),
        )
    (output_dir / "bootstrap.sh").write_text(script, encoding="utf-8")
    (output_dir / "bootstrap.sh").chmod(0o755)
    version_path = REPO_ROOT / "VERSION"
    archive_path = output_dir / "packetsafari-onprem.tar.gz"
    if version_path.exists():
        shutil.copy2(version_path, output_dir / "VERSION")
        version = version_path.read_text(encoding="utf-8").strip()
    else:
        (output_dir / "VERSION").write_text("local\n", encoding="utf-8")
        version = "local"
    if release_version:
        # `--release-url` resolves the bundle name from RELEASE (VERSION is the tooling version).
        (output_dir / "RELEASE").write_text(release_version + "\n", encoding="utf-8")
    files = {
        "packetsafari-onprem.tar.gz": {
            "sha256": sha256(archive_path) if archive_path.exists() else "",
        },
        "packetsafari_onprem/cli.py": {
            "sha256": sha256(REPO_ROOT / "packetsafari_onprem" / "cli.py"),
        },
    }
    if pqverify_bin is not None and pqverify_bin.is_file():
        files["packetsafari-pqverify"] = {"sha256": sha256(pqverify_bin)}
    manifest = {
        "schemaVersion": 1,
        "toolingVersion": version,
        "releaseVersion": release_version,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "files": files,
    }
    bootstrap_manifest = output_dir / "bootstrap-manifest.json"
    bootstrap_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if release_private_key is not None:
        pqsig.sign_classical_file(
            release_private_key,
            bootstrap_manifest,
            output_dir / "bootstrap-manifest.json.sig",
        )
    if release_slhdsa_private_key is not None:
        pqsig.sign_slhdsa_file(
            release_slhdsa_private_key,
            bootstrap_manifest,
            pqsig.slhdsa_sig_path(bootstrap_manifest),
            pqsig.CONTEXT_RELEASE,
        )


def build_go_tools(app_root: Path, output_dir: Path, *, version: str, platform: str, release_public_key: Path) -> Path | None:
    go = shutil.which("go") or "/usr/local/go/bin/go"
    source = app_root / "backend-go"
    if not Path(go).exists() or not (source / "cmd" / "packetsafari-ops").is_dir():
        print("Go tools not built: no Go toolchain or no backend-go/cmd/packetsafari-ops in the app tree.")
        return None
    arch = platform.split("/")[-1] if "/" in platform else platform
    env = {**os.environ, "GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0"}
    ldflags = f"-s -w -X github.com/packetsafari/backend/internal/ops/health.Version={version}"
    for name in ("packetsafari-ops", "packetsafari"):
        target = output_dir / name
        run([go, "build", "-trimpath", f"-ldflags={ldflags}", "-o", str(target), f"./cmd/{name}"], cwd=source, env=env)
        target.chmod(0o755)
    def fingerprint(path: Path) -> str:
        body = "".join(line for line in path.read_text(encoding="ascii").splitlines() if not line.startswith("-----"))
        return "sha256:" + hashlib.sha256(base64.b64decode(body)).hexdigest()

    second = output_dir / "release-slhdsa-public.pem"
    second_line = f"Second key fingerprint:      {fingerprint(second)}\n" if second.exists() else ""
    note = output_dir / "DELIVERY-NOTE.txt"
    note.write_text(
        f"PacketSafari {version} ({platform})\n\n"
        "Send these values to the customer on a separate channel, not with the release directory.\n\n"
        f"SHA-256 of packetsafari-ops: {sha256(output_dir / 'packetsafari-ops')}\n"
        f"SHA-256 of packetsafari:     {sha256(output_dir / 'packetsafari')}\n"
        f"Release key fingerprint:     {fingerprint(release_public_key)}\n"
        f"{second_line}",
        encoding="utf-8",
    )
    return note


def write_install_notes(output_dir: Path, bundle_name: str, *, version: str, platform: str, dev_license: bool) -> Path:
    note = output_dir / "INSTALL.md"
    trust_flag = " \\\n    --allow-bundled-license-public-key" if dev_license else ""
    note.write_text(
        f"""# PacketSafari Local On-Prem Release {version}

This directory is self-contained for a local VM install test. It contains `{platform}` images, so the Ubuntu VM must use the same CPU architecture. Serve it from the Mac:

```bash
cd {output_dir}
python3 -m http.server 9000 --bind 0.0.0.0
```

On the Ubuntu Server VM, install Docker Engine and the Compose plugin first, then run:

```bash
export PACKETSAFARI_ONPREM_RAW_BASE=http://<mac-ip>:9000
export PACKETSAFARI_ONPREM_ARCHIVE_URL=http://<mac-ip>:9000/packetsafari-onprem.tar.gz
curl -fsSL http://<mac-ip>:9000/bootstrap.sh | sudo env PACKETSAFARI_ONPREM_RAW_BASE="$PACKETSAFARI_ONPREM_RAW_BASE" PACKETSAFARI_ONPREM_ARCHIVE_URL="$PACKETSAFARI_ONPREM_ARCHIVE_URL" bash -s -- install \\
  --bundle http://<mac-ip>:9000/{bundle_name} \\
  --bundle-public-key http://<mac-ip>:9000/release-public.pem{trust_flag}
```

For authenticated downloads, set `PACKETSAFARI_ONPREM_BEARER_TOKEN` before bootstrap and pass
`--download-bearer-token` to `packetsafari-ops install` or `upgrade`.

The generated dev license and signing keys are for local validation only. Do not ship them to customers.
""",
        encoding="utf-8",
    )
    return note


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a locally hosted PacketSafari on-prem release directory.")
    parser.add_argument("--app-root", default=str(REPO_ROOT.parent / "packetsafari"))
    parser.add_argument("--version")
    parser.add_argument("--channel", default="local")
    parser.add_argument("--upgrade-min-from", default="", help="upgradeContract.minFrom: oldest version this release upgrades from.")
    parser.add_argument("--min-rollback", default="", help="upgradeContract.minRollback: after this release is installed, rollback refuses any older release than this.")
    parser.add_argument("--upgrade-migrations", default="forward-only", choices=["none", "forward-only", "reversible"])
    parser.add_argument("--upgrade-backup-optional", action="store_true", help="upgradeContract.requiresBackup = false.")
    parser.add_argument("--release-line", default="ng", choices=["ng"], help="Release line recorded in the manifest (on-prem ng line).")
    parser.add_argument("--output-dir")
    parser.add_argument("--platform", default=default_docker_platform(), help="Image platform to build, defaults to native host architecture or DOCKER_PLATFORM.")
    parser.add_argument("--wireshark-cache-bust", default="local-release", help="Ignored: no image builds Wireshark any more (kept for old command lines).")
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Unsupported for signed-content releases because image provenance cannot be proven.",
    )
    parser.add_argument("--skip-infra-pull", action="store_true", help="Do not pull postgres and the proxy image (they must exist locally).")
    parser.add_argument("--no-dev-license", action="store_true", help="Do not generate a development license token.")
    parser.add_argument("--customer-email", default="local-dev@packetsafari.com")
    parser.add_argument("--dev-license-allowed-version", action="append", default=[], help="Versions the development license allows (repeat; default: this build's version). Upgrade drills list both versions.")
    parser.add_argument("--key-dir", help="Private signing key directory. Defaults outside the distributable output directory.")
    parser.add_argument(
        "--release-signing-key",
        default=os.getenv("PACKETSAFARI_RELEASE_CLASSICAL_SIGNING_KEY"),
        help="Optional classical (RSA or Ed25519) release private key.",
    )
    parser.add_argument(
        "--release-slhdsa-key",
        default=os.getenv("PACKETSAFARI_RELEASE_SLHDSA_SIGNING_KEY") or os.getenv("SLHDSA_KEY"),
        help="Optional SLH-DSA-SHA2-256s release private key for hybrid signatures.",
    )
    parser.add_argument(
        "--license-signing-key",
        default=os.getenv("PACKETSAFARI_LICENSE_CLASSICAL_SIGNING_KEY"),
        help="Optional classical (RSA or Ed25519) license private key.",
    )
    parser.add_argument(
        "--license-slhdsa-key",
        default=os.getenv("PACKETSAFARI_LICENSE_SLHDSA_SIGNING_KEY"),
        help="Optional SLH-DSA-SHA2-256s license private key for hybrid dev licence signatures.",
    )
    parser.add_argument(
        "--pqverify-bin",
        default=os.getenv("PACKETSAFARI_PQVERIFY_BIN"),
        help="Optional prebuilt packetsafari-pqverify binary for the target platform.",
    )
    parser.add_argument(
        "--security-content-pack",
        default=os.getenv("PACKETSAFARI_SECURITY_CONTENT_PACK"),
        help="Use an already-built reviewed security-content pack instead of automatic construction.",
    )
    parser.add_argument(
        "--security-content-spec",
        default=os.getenv(
            "PACKETSAFARI_SECURITY_CONTENT_SPEC",
            str(DEFAULT_DATA_ROOT / "security-content" / "release" / "content-pack-build.json"),
        ),
        help="Reviewed build spec used to create and sign the release content pack.",
    )
    parser.add_argument(
        "--security-content-signing-key",
        default=os.getenv(
            "PACKETSAFARI_RELEASE_SIGNING_KEY",
            str(DEFAULT_DATA_ROOT / "release-signing" / "packetsafari-release-private.pem"),
        ),
        help="Private release key used only when automatically building the content pack.",
    )
    parser.add_argument(
        "--security-content-public-key",
        default=os.getenv(
            "PACKETSAFARI_SECURITY_CONTENT_PUBLIC_KEY",
            str(DEFAULT_DATA_ROOT / "release-signing" / "packetsafari-release-public.pem"),
        ),
        help="Public key used to verify the security-content pack before build.",
    )
    parser.add_argument("--split-size-mb", type=int, default=0)
    args = parser.parse_args()
    # The tooling must not run shell tools inside the shell-less Go images (gate run 9): fail before building.
    check = subprocess.run([sys.executable, str(Path(__file__).resolve().parent / "check_container_exec.py")])
    if check.returncode != 0:
        return 1

    if args.skip_build:
        raise SystemExit(
            "--skip-build cannot publish embeddedSecurityContent: rebuild images to bind the verified content pack"
        )

    for command in ("docker", "openssl", "tar"):
        require_command(command)
    app_root = Path(args.app_root).expanduser().resolve()
    if not (app_root / "Dockerfile").exists():
        raise SystemExit(f"PacketSafari app Dockerfile not found under {app_root}")
    version = str(args.version or read_app_version(app_root)).strip()
    security_content_pack = prepare_security_content_pack(
        app_root,
        pack_override=args.security_content_pack,
        build_spec=args.security_content_spec,
        signing_key=args.security_content_signing_key,
    )
    security_content_public_key = Path(args.security_content_public_key).expanduser().resolve()
    if not security_content_public_key.is_file():
        raise SystemExit(f"Security-content public key not found: {security_content_public_key}")
    security_content_output = capture(
        [
            sys.executable,
            str(app_root / "scripts" / "prepare_security_content_seed.py"),
            "--pack",
            str(security_content_pack),
            "--public-key",
            str(security_content_public_key),
        ],
        cwd=app_root,
    )
    security_content = json.loads(security_content_output.splitlines()[-1])
    output_dir = Path(args.output_dir or (DEFAULT_DATA_ROOT / "releases" / "local" / version)).expanduser().resolve()
    key_dir = Path(args.key_dir or (DEFAULT_DATA_ROOT / "release-keys" / "local" / version)).expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.skip_build:
        images = {
            service: f"{IMAGE_REPOSITORY_PREFIX}/{service}:{version}"
            for service in APP_DOCKERFILE_SERVICES
        }
    else:
        images = build_app_images(app_root, version, platform=args.platform)
    images.update(prepare_infra_images(version, pull=not args.skip_infra_pull, platform=args.platform))

    manifest = write_manifest(
        app_root,
        output_dir,
        version,
        args.channel,
        images,
        platform=args.platform,
        security_content=security_content,
        release_line=args.release_line,
        upgrade_contract={"minFrom": args.upgrade_min_from, "requiresBackup": not args.upgrade_backup_optional,
                          "migrations": args.upgrade_migrations,
                          **({"minRollback": args.min_rollback} if args.min_rollback else {})},
    )
    notes = output_dir / "release-notes.md"
    if not notes.exists():
        notes.write_text(f"PacketSafari local on-prem release {version}.\n", encoding="utf-8")

    release_public_key = output_dir / "release-public.pem"
    if args.release_signing_key:
        release_private_key = Path(args.release_signing_key).expanduser().resolve()
        derive_public_key(release_private_key, release_public_key)
    else:
        release_private_key = key_dir / "release-private.pem"
        ensure_rsa_key(release_private_key, release_public_key)
    release_slhdsa_private_key = Path(args.release_slhdsa_key).expanduser().resolve() if args.release_slhdsa_key else None
    release_slhdsa_public_key: Path | None = None
    if release_slhdsa_private_key is not None:
        release_slhdsa_public_key = output_dir / "release-slhdsa-public.pem"
        derive_public_key(release_slhdsa_private_key, release_slhdsa_public_key, require_slhdsa=True)
    pqverify_bin = prepare_pqverify_binary(
        app_root,
        output_dir,
        platform=args.platform,
        explicit=args.pqverify_bin,
    ) if (release_slhdsa_private_key is not None or args.pqverify_bin) else None
    pqsig.sign_classical_file(release_private_key, manifest, manifest.with_name(manifest.name + ".sig"))
    if release_slhdsa_private_key is not None:
        pqsig.sign_slhdsa_file(
            release_slhdsa_private_key,
            manifest,
            pqsig.slhdsa_sig_path(manifest),
            pqsig.CONTEXT_MANIFEST,
        )
    tooling_archive = create_onprem_archive(output_dir)

    bundle_args = [
        sys.executable,
        str(REPO_ROOT / "scripts" / "build_offline_bundle.py"),
        "--manifest",
        str(manifest),
        "--output",
        str(output_dir / f"packetsafari-{version}-offline.tar.zst"),
        "--release-notes",
        str(notes),
        "--release-public-key",
        str(release_public_key),
        "--tooling-archive",
        str(tooling_archive),
        "--security-content-pack",
        str(security_content_pack),
        "--sign-key",
        str(release_private_key),
        "--no-pull",
    ]
    if release_slhdsa_private_key is not None and release_slhdsa_public_key is not None:
        bundle_args.extend([
            "--sign-slhdsa-key",
            str(release_slhdsa_private_key),
            "--release-slhdsa-public-key",
            str(release_slhdsa_public_key),
        ])
    if pqverify_bin is not None:
        bundle_args.extend(["--pqverify-bin", str(pqverify_bin)])
    dev_license = not args.no_dev_license
    if dev_license:
        token, license_public_key, license_slhdsa_public_key = create_dev_license(
            output_dir,
            key_dir,
            version,
            args.channel,
            customer_email=args.customer_email,
            allowed_versions=args.dev_license_allowed_version or None,
            private_key_override=Path(args.license_signing_key).expanduser().resolve() if args.license_signing_key else None,
            slhdsa_private_key=Path(args.license_slhdsa_key).expanduser().resolve() if args.license_slhdsa_key else None,
        )
        bundle_args.extend(["--license", str(token), "--license-public-key", str(license_public_key)])
        if license_slhdsa_public_key is not None:
            bundle_args.extend(["--license-slhdsa-public-key", str(license_slhdsa_public_key)])
    if args.split_size_mb:
        bundle_args.extend(["--split-size-mb", str(args.split_size_mb)])
    # D46: build records travel beside the manifest in the bundle (sbom/), not inside the product images.
    sbom_dir = app_root / "documentation" / "legal" / "evidence" / "sbom"
    if sbom_dir.is_dir():
        bundle_args.extend(["--sbom-dir", str(sbom_dir)])
    run(bundle_args)

    write_bootstrap_files(
        output_dir,
        release_public_key=release_public_key,
        release_private_key=release_private_key,
        release_slhdsa_public_key=release_slhdsa_public_key,
        release_slhdsa_private_key=release_slhdsa_private_key,
        pqverify_bin=pqverify_bin,
        release_version=version,
    )
    install_notes = write_install_notes(output_dir, f"packetsafari-{version}-offline.tar.zst", version=version, platform=args.platform, dev_license=dev_license)
    delivery_note = build_go_tools(app_root, output_dir, version=version, platform=args.platform, release_public_key=release_public_key)

    print(json.dumps({
        "outputDir": str(output_dir),
        "bundle": str(output_dir / f"packetsafari-{version}-offline.tar.zst"),
        "manifest": str(manifest),
        "bootstrap": str(output_dir / "bootstrap.sh"),
        "installNotes": str(install_notes),
        "deliveryNote": str(delivery_note) if delivery_note else "",
        "privateKeyDir": str(key_dir),
        "devLicenseIncluded": dev_license,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
