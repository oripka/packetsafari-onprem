"""Compose defaults shared by the base renderer and the sizing overlay."""
from __future__ import annotations

# Plain Redis for customer deployments: Celery broker, cache and Agent stream
# channels need no modules and must never evict.
REDIS_PLAIN_IMAGE = "redis:8.2.9-bookworm@sha256:7d1e4ce8b9395088377ab382d1f6cfdbd13b3690795198a0399ab8d683064d6d"
# The PacketSafari-operated SaaS host keeps redis-stack with its modules until the
# stored data is confirmed free of module-typed keys; see docs/upgrade-runbook.md.
REDIS_STACK_IMAGE = "redis/redis-stack-server:latest"

REDIS_COMMAND_PREFIX = (
    "sh -ec 'REDIS_PASSWORD=\"$${REDIS_PASSWORD:-$${PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_PASSWORD:-$${PACKETSAFARI_RUNTIME_CACHE_REDIS_PASSWORD:-}}}\"; "
    "test -n \"$$REDIS_PASSWORD\"; "
)
REDIS_COMMON_FLAGS = "--dir /data --save \"3600 1 300 100 60 10000\" --loglevel warning --protected-mode no --requirepass \"$$REDIS_PASSWORD\""
# Plain Redis: Celery broker, cache and Agent stream channels need no modules and must not evict.
REDIS_PLAIN_COMMAND = (
    REDIS_COMMAND_PREFIX
    + "exec \"$$(command -v redis-server || echo /opt/redis-stack/bin/redis-server)\" "
    + REDIS_COMMON_FLAGS + " --maxmemory-policy noeviction'"
)
# The PacketSafari-operated SaaS host still loads the redis-stack modules until its
# stored data is confirmed free of module-typed keys; see docs/upgrade-runbook.md.
REDIS_STACK_COMMAND = (
    REDIS_COMMAND_PREFIX
    + "exec /opt/redis-stack/bin/redis-server " + REDIS_COMMON_FLAGS
    + " --loadmodule /opt/redis-stack/lib/rediscompat.so --loadmodule /opt/redis-stack/lib/redisearch.so "
    + "MAXSEARCHRESULTS 10000 MAXAGGREGATERESULTS 10000 --loadmodule /opt/redis-stack/lib/rejson.so'"
)

# The engine service: the only container with packet engines. Releases before the
# rename call it "packet-gateway" and run it with the backend package and Postgres
# settings; from the rename on it runs standalone and the worker forwards to it.
ENGINE_SERVICE = "packet-engine"
LEGACY_ENGINE_SERVICE = "packet-gateway"
ENGINE_SERVICES = (ENGINE_SERVICE, LEGACY_ENGINE_SERVICE)
# The release script publishes an own engine image (first as "packet-gateway")
# since main-repo commit e51049cf82 (2026-11-28 12:14:11 CET). A manifest built
# earlier that names no engine image ran the engine from the worker image.
OWN_ENGINE_IMAGE_SINCE = "2026-11-28T11:14:11+00:00"


def _manifest_image(images: dict, key: str) -> str:
    value = images.get(key)
    if isinstance(value, dict):
        return str(value.get("image") or "")
    return str(value or "")


def _built_after_own_engine_image(built_at: str) -> bool:
    from datetime import datetime, timezone

    try:
        built = datetime.fromisoformat(built_at.strip().replace("Z", "+00:00"))
    except ValueError:
        return True  # An unreadable build time proves nothing about the worker image.
    if built.tzinfo is None:
        built = built.replace(tzinfo=timezone.utc)
    return built >= datetime.fromisoformat(OWN_ENGINE_IMAGE_SINCE)


def engine_release(manifest: dict, *, strict: bool = True) -> tuple[str, str]:
    """Engine service name and image of a release manifest.

    - "packet-engine" image: a release after the rename (standalone engine
      service, worker without engine).
    - "packet-gateway" image: a release before the rename; its topology stays.
    - neither: only a manifest built before the release script published an
      own engine image (builtAt earlier than OWN_ENGINE_IMAGE_SINCE, or no
      builtAt) ran the engine from the worker image. A later manifest without
      an engine image is malformed: strict callers refuse it, the others get
      an empty image.
    """
    images = manifest.get("images") if isinstance(manifest.get("images"), dict) else {}
    for service in ENGINE_SERVICES:
        image = _manifest_image(images, service)
        if image:
            return service, image
    built_at = str(manifest.get("builtAt") or "")
    if built_at and _built_after_own_engine_image(built_at):
        if strict:
            raise ValueError(
                "Release manifest names no engine image (neither packet-engine nor packet-gateway) although it "
                f"was built at {built_at}, after releases started to ship their own engine image; such a "
                "release's worker image has no packet engine to fall back on. Republish it with its packet-engine image."
            )
        return LEGACY_ENGINE_SERVICE, ""
    return LEGACY_ENGINE_SERVICE, _manifest_image(images, "worker") or _manifest_image(images, "backend")


# The packet-engine image runs the Rust engine service (`packet-engine gateway`, image
# FROM scratch: no shell, no Python) from the main-repo image switch on; earlier
# packet-engine images ran `python3 -m packetsafari.packet_gateway`. Rule: a manifest
# whose builtAt is at or after this instant gets the Rust command and health check; an
# earlier, missing or unreadable builtAt keeps the Python ones. Set this to the commit
# time of the image switch before the first release that contains it.
RUST_ENGINE_SERVICE_SINCE = "2026-11-30T22:42:20+00:00"


def engine_service_runs_rust(manifest: dict, engine_service: str) -> bool:
    """True when the release's engine image runs `packet-engine gateway` (no Python inside)."""
    if engine_service != ENGINE_SERVICE:
        return False
    from datetime import datetime, timezone

    try:
        built = datetime.fromisoformat(str(manifest.get("builtAt") or "").strip().replace("Z", "+00:00"))
    except ValueError:
        return False
    if built.tzinfo is None:
        built = built.replace(tzinfo=timezone.utc)
    return built >= datetime.fromisoformat(RUST_ENGINE_SERVICE_SINCE)


def engine_service_in(services) -> str:
    """The engine service name a Compose base, its service mapping or a name list uses."""
    if ENGINE_SERVICE not in services and LEGACY_ENGINE_SERVICE in services:
        return LEGACY_ENGINE_SERVICE
    return ENGINE_SERVICE


PYTHON_FRONT = {"mode": "python", "service": "backend", "worker": "worker", "init": "init", "port": 80,
                "healthPath": "/api/v2/health", "greenIp": "172.20.0.27", "drainMarker": True}
# Go set names since the 2 Dec 2026 rename (api -> app, api-init -> app-init, go-worker -> worker,
# agent-harness-runner -> agent-runner). Both sets call their worker "worker".
GO_FRONT = {"mode": "go", "service": "app", "worker": "worker", "init": "app-init", "port": 8080,
            "healthPath": "/healthz", "greenIp": "172.20.0.63", "drainMarker": False}
GO_SERVICES = ("app", "app-init", "worker", "agent-runner")
# Go services the Python set does not have under the same name (stale when a Python release is rendered).
GO_ONLY_SERVICES = ("app", "app-init", "agent-runner")
# Release manifest image keys of the Go set (app-init runs the app image with `init`; script-sandbox runs the
# agent-runner image). A manifest is a Go release when it names an "app" image.
GO_IMAGE_KEYS = ("app", "worker", "agent-runner")
# Services only the Python set renders; the Go set has no Redis, no separate stream gateway and serves
# from app instead of backend. "worker" exists in both sets.
PYTHON_ONLY_SERVICES = ("backend", "agent-stream-gateway", "redis")
# The Python worker's block name in the on-prem template; rendered as "worker" for a Python release.
PYTHON_WORKER_TEMPLATE_SERVICE = "worker-python"


def release_runs_go(manifest: dict) -> bool:
    """True when a release manifest carries the Go service set (app, worker, agent-runner images).

    Signed releases from before the Go cut-over name no "app" image and keep the Python
    set (their "worker" image is the Celery worker), so a rollback to one renders exactly
    what it shipped with. A manifest naming "app" without the rest of the Go set is malformed
    and refused.
    """
    images = manifest.get("images") if isinstance(manifest, dict) and isinstance(manifest.get("images"), dict) else {}
    if not _manifest_image(images, "app"):
        return False
    missing = [key for key in GO_IMAGE_KEYS if not _manifest_image(images, key)]
    if missing:
        raise ValueError("Release manifest names part of the Go service set; missing image entries: " + ", ".join(missing))
    return True


def front(services) -> dict:
    """The service the deployment proxy serves: the Go app when the base has one, else the Python backend."""
    if isinstance(services, dict) and isinstance(services.get("services"), dict):
        services = services["services"]
    if "app" not in services:
        return dict(PYTHON_FRONT)
    serving = dict(GO_FRONT)
    if "worker" not in services:
        # One app container runs the jobs as well (PACKETSAFARI_APP_ROLE=all, Go D24): drain it.
        serving["worker"] = "app"
    return serving


def egress_proxy_image(images: dict) -> str:
    """The egress proxy image of a release manifest ("egress-ironproxy" in releases before the rename)."""
    return _manifest_image(images, "egress-proxy") or _manifest_image(images, "egress-ironproxy")


def deployment_proxy_image_entry(images: dict):
    """The deployment proxy image entry of a release manifest ("deployment-proxy" before the rename)."""
    return images.get("proxy") or images.get("deployment-proxy")


def script_sandbox_image(images: dict) -> str:
    """The evidence script sandbox image: the agent-runner image, or the agent-cli-runner image of older releases."""
    return _manifest_image(images, "agent-runner") or _manifest_image(images, "agent-cli-runner")


def redis_command(profile: str, *, maxmemory_env: str = "") -> str:
    if profile == "saas":
        command = REDIS_STACK_COMMAND
        if maxmemory_env:
            command = command.replace(REDIS_COMMON_FLAGS, REDIS_COMMON_FLAGS + f" --maxmemory \"$${{{maxmemory_env}:-1g}}\" --maxmemory-policy allkeys-lru")
        return command
    return REDIS_PLAIN_COMMAND
