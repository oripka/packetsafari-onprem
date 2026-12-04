#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from packetsafari_onprem.storage import render_volume_block  # noqa: E402
from packetsafari_onprem.compose_defaults import (  # noqa: E402
    ENGINE_SERVICE,
    LEGACY_ENGINE_SERVICE,
    GO_SERVICES,
    PYTHON_ONLY_SERVICES,
    PYTHON_WORKER_TEMPLATE_SERVICE,
    REDIS_PLAIN_IMAGE,
    REDIS_STACK_IMAGE,
    engine_release,
    egress_proxy_image,
    engine_service_runs_rust,
    redis_command,
    release_runs_go,
    script_sandbox_image,
)


def image_ref(images: dict, key: str, default: str = "") -> str:
    value = images.get(key, default)
    if isinstance(value, dict):
        return str(value.get("image") or default)
    return str(value or default)


def _truthy(value: object) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "y", "on"}


def _profile_config(manifest: dict, profile: str) -> dict:
    profiles = manifest.get("deploymentProfiles")
    if isinstance(profiles, dict):
        config = profiles.get(profile)
        if isinstance(config, dict):
            return config
    return {}


def _omit_frontend(manifest: dict, profile: str) -> bool:
    if profile != "saas":
        return False
    config = _profile_config(manifest, profile)
    return _truthy(config.get("staticFrontend")) or _truthy(config.get("omitFrontendService"))


def _packet_engine_network_exposure(manifest: dict, profile: str) -> str:
    """Only the frontend and the deployment proxy publish host ports; the browser
    packet endpoint is the frontend's /packet-ws or the deployment proxy's 4448."""
    return 'expose:\n      - "8092"'


ACME_DEFAULT_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"


def _runtime_env(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip().removeprefix("export ").strip()] = value.strip().strip("'\"")
    return values


def acme_enabled(runtime_env: dict[str, str]) -> bool:
    return str(runtime_env.get("PACKETSAFARI_TLS_MODE") or "").strip().lower() == "acme"


def _frontend_acme_values(runtime_env: dict[str, str], go: bool = False) -> dict[str, str]:
    if not acme_enabled(runtime_env):
        return {"frontend_acme_environment": "", "frontend_acme_volume": "", "frontend_acme_network": ""}
    return {
        "frontend_acme_environment": (
            '      HTTPS_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"\n'
            '      HTTP_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"\n'
            f'      NO_PROXY: "localhost,127.0.0.1,::1,{"app" if go else "backend,agent-stream-gateway"},packet-engine,packet-gateway,.svc.packetsafari.internal"\n'
            "      PACKETSAFARI_TLS_ACME_PROXY_CA_FILE: /etc/packetsafari/egress-proxy/ca.crt"
        ),
        "frontend_acme_volume": "      - packetsafari-egress-proxy-certs:/etc/packetsafari/egress-proxy:ro",
        "frontend_acme_network": "      egressclients: {}",
    }


_PYTHON_ENGINE_ENVIRONMENT = (
    "      PYTHONPATH: /app\n"
    "      PACKETSAFARI_RUNTIME_ROLE: packet_gateway\n"
)
_PYTHON_ENGINE_PROCESS = {
    "engine_command": json.dumps(["python3", "-m", "packetsafari.packet_gateway"]),
    "engine_healthcheck": json.dumps([
        "CMD-SHELL",
        "python3 -c \"import http.client,sys; c=http.client.HTTPConnection('127.0.0.1',8092,timeout=3); "
        "c.request('GET','/healthz'); r=c.getresponse(); r.read(1024); sys.exit(0 if 200 <= r.status < 300 else 1)\"",
    ]),
    "engine_hardening": "",
}
# `packet-engine gateway` (image FROM scratch): no shell, so the health check is the
# binary's own GET /healthz mode (3 s timeout, exit 0/1).
_RUST_ENGINE_PROCESS = {
    "engine_command": json.dumps(["/usr/local/bin/packet-engine", "gateway"]),
    "engine_healthcheck": json.dumps(["CMD", "/usr/local/bin/packet-engine", "gateway", "--health"]),
    # Hardening (2 Dec 2026): read-only root; large temp data (inflated captures, maps) on a per-container
    # disk volume at /tmp, not tmpfs.
    "engine_hardening": (
        "    read_only: true\n"
        "    cap_drop: [ALL]\n"
        "    security_opt: [\"no-new-privileges:true\"]"
    ),
}


def _engine_topology(
    engine_service: str,
    rust: bool = False,
    capture_access_url: str = "http://backend:80",
    host_runtime_root: str = "/opt/packetsafari",
    container_runtime_root: str = "/storage/onprem",
) -> dict[str, str]:
    """Service settings that differ between a release after the rename (standalone
    engine service, worker forwards to it) and one before it (unchanged topology).
    `rust`: the packet-engine image runs `packet-engine gateway` instead of the Python
    service (compose_defaults.engine_service_runs_rust)."""
    extra_volumes = (
        "      - /tmp"
        if rust
        else f'      - "{host_runtime_root}:{container_runtime_root}"'
    )
    if engine_service == LEGACY_ENGINE_SERVICE:
        return {
            "worker_engine_environment": "",
            "worker_engine_dependency": "",
            "engine_environment": (
                _PYTHON_ENGINE_ENVIRONMENT
                + '      PACKETSAFARI_SKIP_SERVICE_INIT: "true"\n'
                '      PACKETSAFARI_RUNTIME_POSTGRES_ENABLED: "true"'
            ),
            **_PYTHON_ENGINE_PROCESS,
            "engine_extra_volumes": extra_volumes,
            "engine_postgres_dependency": "      postgres:\n        condition: service_healthy",
            "engine_network_aliases": "",
        }
    return {
        "worker_engine_environment": (
            "      # The worker image has no packet engine: its engine requests run on the engine service.\n"
            f'      PACKETSAFARI_ENGINE_REMOTE_URL: "http://{ENGINE_SERVICE}:8092"'
        ),
        "worker_engine_dependency": f"      {ENGINE_SERVICE}:\n        condition: service_healthy",
        "engine_environment": (
            "      # No backend package and no database. Capture access is checked\n"
            "      # with the front (backend or Go api) over signed HTTP.\n"
            f'      PACKETSAFARI_CAPTURE_ACCESS_URL: "{capture_access_url}"'
        ) if rust else (
            _PYTHON_ENGINE_ENVIRONMENT
            + "      # Standalone: no backend package and no database. Capture access is checked\n"
            "      # with the backend over signed HTTP.\n"
            '      PACKETSAFARI_GATEWAY_STANDALONE: "1"\n'
            f'      PACKETSAFARI_CAPTURE_ACCESS_URL: "{capture_access_url}"'
        ),
        **(_RUST_ENGINE_PROCESS if rust else _PYTHON_ENGINE_PROCESS),
        "engine_extra_volumes": extra_volumes,
        "engine_postgres_dependency": "",
        # The old host name stays for one release (NO_PROXY lists name both); remove
        # the alias after the first release that ships the rename to packet-engine.
        "engine_network_aliases": (
            "        # Old host name, kept for one release; remove after the first release that ships the rename.\n"
            "        aliases:\n"
            f"          - {LEGACY_ENGINE_SERVICE}"
        ),
    }


_PYTHON_FRONT_DEPENDENCIES = (
    "      backend:\n        condition: service_started\n"
    "      agent-stream-gateway:\n        condition: service_healthy"
)
_GO_FRONT_DEPENDENCIES = "      app:\n        condition: service_healthy"
# Postgres connections: app (20) + worker (16) per generation, two generations during
# a generation update, plus psql/maintenance headroom.
_GO_POSTGRES_COMMAND = '    command: ["postgres", "-c", "max_connections=200"]'


def _service_set_values(go: bool) -> dict[str, str]:
    """Template values that differ between the Go set and the Python set."""
    if go:
        return {
            # The frontend's server-side /api proxy defaults to http://backend.
            "frontend_front_environment": '      NUXT_INTERNAL_API_BASE: "http://app:8080"',
            "frontend_front_dependencies": _GO_FRONT_DEPENDENCIES,
            "postgres_command": _GO_POSTGRES_COMMAND,
        }
    return {
        "frontend_front_environment": "",
        "frontend_front_dependencies": _PYTHON_FRONT_DEPENDENCIES,
        "postgres_command": "",
    }


def _select_service_set(compose_text: str, go: bool) -> str:
    """Keep only the services of the release's set (Go or Python)."""
    if go:
        for service in (*PYTHON_ONLY_SERVICES, PYTHON_WORKER_TEMPLATE_SERVICE, "storage-init"):
            compose_text = _remove_service_block(compose_text, service)
        return compose_text.replace("\n  storage-init-go:\n", "\n  storage-init:\n", 1)
    # Both sets name their worker "worker": the template keeps the Python one as worker-python.
    for service in (*GO_SERVICES, "storage-init-go", "storage-shell"):
        compose_text = _remove_service_block(compose_text, service)
    return compose_text.replace(f"\n  {PYTHON_WORKER_TEMPLATE_SERVICE}:\n", "\n  worker:\n", 1)


def _remove_service_block(compose_text: str, service: str) -> str:
    lines = compose_text.splitlines()
    output: list[str] = []
    skipping = False
    service_header = f"  {service}:"
    for line in lines:
        if line == service_header:
            skipping = True
            continue
        if skipping and line.startswith("  ") and not line.startswith("    ") and line.strip().endswith(":"):
            skipping = False
        if not skipping:
            output.append(line)
    return "\n".join(output) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--template", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--runtime-env-path", default="/opt/packetsafari/env/runtime.env")
    parser.add_argument("--ironproxy-env-path", default="/opt/packetsafari/env/ironproxy.env")
    parser.add_argument("--host-runtime-root", default="/opt/packetsafari")
    parser.add_argument("--container-runtime-root", default="/storage/onprem")
    parser.add_argument("--profile", choices=["onprem", "saas"], default="onprem")
    parser.add_argument("--data-root", default="", help="Bind every data volume to a subdirectory of this host path. Empty keeps plain Docker volumes.")
    parser.add_argument("--agent-runner-apparmor", default="unconfined", help="AppArmor setting for agent-runner (unconfined, or the packetsafari-agent-runner profile where user namespaces are restricted).")
    args = parser.parse_args(argv)

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    template = Path(args.template).read_text(encoding="utf-8")
    images = manifest.get("images") or {}
    backend_image = image_ref(images, "backend")
    sandbox_image = script_sandbox_image(images)
    try:
        engine_service, engine_image = engine_release(manifest)
        go = release_runs_go(manifest)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    rust_engine = engine_service_runs_rust(manifest, engine_service)
    if go and not rust_engine:
        raise SystemExit("A Go release needs the Rust engine service (packet-engine image, `packet-engine gateway`); "
                         "this manifest's engine would run the Python service, which the Go set does not carry.")
    values = {
        "frontend_image": image_ref(images, "frontend"),
        "backend_image": backend_image,
        "agent_stream_gateway_image": image_ref(images, "agent-stream-gateway", backend_image),
        "worker_image": image_ref(images, "worker", backend_image),
        # "packet-engine" from the rename on, "packet-gateway" before it; releases before the
        # own engine image ran it from the worker image (compose_defaults.engine_release).
        "engine_service": engine_service,
        "packet_engine_image": engine_image,
        **_engine_topology(
            engine_service,
            rust_engine,
            "http://app:8080" if go else "http://backend:80",
            host_runtime_root=args.host_runtime_root,
            container_runtime_root=args.container_runtime_root,
        ),
        "app_image": image_ref(images, "app"),
        # Quoted YAML scalar: version-bounded checks in the Go set read PACKETSAFARI_VERSION (no app-version.json in the image).
        "release_version": json.dumps(str(manifest.get("version") or "")),
        "go_worker_image": image_ref(images, "worker") if go else "",
        "agent_runner_image": image_ref(images, "agent-runner"),
        **_service_set_values(go),
        "script_sandbox_image": sandbox_image,
        "script_sandbox_dependency": (
            "      script-sandbox:\n        condition: service_healthy" if sandbox_image else ""
        ),
        # The agent-runner image answers its own ping; an older agent-cli-runner image only has the socket.
        "script_sandbox_healthcheck": json.dumps(
            ["CMD", "/agent-runner", "--health", "--socket", "/run/packetsafari-cli/runner.sock"]
            if image_ref(images, "agent-runner") else ["CMD", "test", "-S", "/run/packetsafari-cli/runner.sock"]),
        "redis_image": image_ref(images, "redis", REDIS_STACK_IMAGE if args.profile == "saas" else REDIS_PLAIN_IMAGE),
        "postgres_image": image_ref(images, "postgres", "postgres:16"),
        "egress_proxy_image": egress_proxy_image(images),
        "vector_image": image_ref(images, "vector", "timberio/vector:0.39.0-alpine"),
        "agent_runner_apparmor": args.agent_runner_apparmor,
        "runtime_env_path": args.runtime_env_path,
        "runtime_env_dir": str(Path(args.runtime_env_path).parent),
        "runtime_env_name": Path(args.runtime_env_path).name,
        "ironproxy_env_path": args.ironproxy_env_path,
        "host_runtime_root": args.host_runtime_root,
        "container_runtime_root": args.container_runtime_root,
        "packet_engine_network_exposure": _packet_engine_network_exposure(manifest, args.profile),
        **_frontend_acme_values(_runtime_env(args.runtime_env_path), go),
        "volume_definitions": render_volume_block(Path(args.data_root) if str(args.data_root or "").strip() else None,
                                                  go=go),
        "redis_command": redis_command(args.profile),
        "worker_supervisor_init": (
            "source /app/scripts/worker_supervisor.sh" if (manifest.get('runtimeContract') or {}).get('workerDrainVersion') == 1 else
            'PIDS=(); shutdown() { kill -TERM "$${PIDS[@]}" 2>/dev/null || true; }; trap shutdown TERM INT'),
        "worker_supervisor_wait": (
            'worker_wait' if (manifest.get('runtimeContract') or {}).get('workerDrainVersion') == 1 else
            'wait -n "$${PIDS[@]}"; EXIT_CODE=$$?; shutdown; wait || true; exit "$$EXIT_CODE"'),
    }
    required_image_keys = [
        "app_image",
        "go_worker_image",
        "agent_runner_image",
        "postgres_image",
        "egress_proxy_image",
    ] if go else [
        "backend_image",
        "worker_image",
        "redis_image",
        "postgres_image",
        "egress_proxy_image",
    ]
    if not _omit_frontend(manifest, args.profile):
        required_image_keys.insert(0, "frontend_image")
    missing = [key for key in required_image_keys if not values[key]]
    if missing:
        raise SystemExit(f"Manifest missing required image entries: {', '.join(missing)}")
    for key, value in values.items():
        template = template.replace(f"{{{{ {key} }}}}", str(value))
    template = _select_service_set(template, go)
    if _omit_frontend(manifest, args.profile):
        template = _remove_service_block(template, "frontend")
    # Historical signed manifests predate Packet Lab. Preserve their rollback
    # rendering; new release builders always publish the pinned runner image.
    if not sandbox_image:
        template = _remove_service_block(template, "script-sandbox")
    Path(args.output).write_text(template, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
