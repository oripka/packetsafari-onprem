#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from packetsafari_onprem.storage import render_volume_block  # noqa: E402
from packetsafari_onprem.compose_defaults import REDIS_PLAIN_IMAGE, REDIS_STACK_IMAGE, redis_command  # noqa: E402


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


def _packet_gateway_network_exposure(manifest: dict, profile: str) -> str:
    """Static SaaS publishes the browser packet endpoint (host 4448) itself; a
    frontend container proxies /sharkd to the gateway's internal port."""
    if profile == "saas" and _omit_frontend(manifest, profile):
        return 'ports:\n      - "4448:8092"'
    return 'expose:\n      - "8092"'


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
    args = parser.parse_args(argv)

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    template = Path(args.template).read_text(encoding="utf-8")
    images = manifest.get("images") or {}
    backend_image = image_ref(images, "backend")
    agent_cli_image = image_ref(images, "agent-cli-runner")
    values = {
        "frontend_image": image_ref(images, "frontend"),
        "backend_image": backend_image,
        "agent_stream_gateway_image": image_ref(images, "agent-stream-gateway", backend_image),
        "worker_image": image_ref(images, "worker", backend_image),
        # Releases before the slim gateway image ship no "packet-gateway" entry; the gateway then runs from the worker image.
        "packet_gateway_image": image_ref(images, "packet-gateway", image_ref(images, "worker", backend_image)),
        "agent_cli_runner_image": agent_cli_image,
        "agent_cli_runner_dependency": (
            "      agent-cli-runner:\n        condition: service_healthy" if agent_cli_image else ""
        ),
        "redis_image": image_ref(images, "redis", REDIS_STACK_IMAGE if args.profile == "saas" else REDIS_PLAIN_IMAGE),
        "postgres_image": image_ref(images, "postgres", "postgres:16"),
        "egress_dns_image": image_ref(
            images,
            "egress-dns",
            "coredns/coredns:1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26",
        ),
        "egress_ironproxy_image": image_ref(images, "egress-ironproxy"),
        "egress_firewall_image": image_ref(images, "egress-firewall"),
        "vector_image": image_ref(images, "vector", "timberio/vector:0.39.0-alpine"),
        "runtime_env_path": args.runtime_env_path,
        "ironproxy_env_path": args.ironproxy_env_path,
        "host_runtime_root": args.host_runtime_root,
        "container_runtime_root": args.container_runtime_root,
        "packet_gateway_network_exposure": _packet_gateway_network_exposure(manifest, args.profile),
        "volume_definitions": render_volume_block(Path(args.data_root) if str(args.data_root or "").strip() else None),
        "redis_command": redis_command(args.profile),
        "worker_supervisor_init": (
            "source /app/scripts/worker_supervisor.sh" if (manifest.get('runtimeContract') or {}).get('workerDrainVersion') == 1 else
            'PIDS=(); shutdown() { kill -TERM "$${PIDS[@]}" 2>/dev/null || true; }; trap shutdown TERM INT'),
        "worker_supervisor_wait": (
            'worker_wait' if (manifest.get('runtimeContract') or {}).get('workerDrainVersion') == 1 else
            'wait -n "$${PIDS[@]}"; EXIT_CODE=$$?; shutdown; wait || true; exit "$$EXIT_CODE"'),
    }
    required_image_keys = [
        "backend_image",
        "worker_image",
        "redis_image",
        "postgres_image",
        "egress_dns_image",
        "egress_ironproxy_image",
        "egress_firewall_image",
    ]
    if not _omit_frontend(manifest, args.profile):
        required_image_keys.insert(0, "frontend_image")
    missing = [key for key in required_image_keys if not values[key]]
    if missing:
        raise SystemExit(f"Manifest missing required image entries: {', '.join(missing)}")
    for key, value in values.items():
        template = template.replace(f"{{{{ {key} }}}}", str(value))
    if _omit_frontend(manifest, args.profile):
        template = _remove_service_block(template, "frontend")
    # Historical signed manifests predate Packet Lab. Preserve their rollback
    # rendering; new release builders always publish the pinned runner image.
    if not agent_cli_image:
        template = _remove_service_block(template, "agent-cli-runner")
    Path(args.output).write_text(template, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
