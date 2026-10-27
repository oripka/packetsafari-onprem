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

def redis_command(profile: str, *, maxmemory_env: str = "") -> str:
    if profile == "saas":
        command = REDIS_STACK_COMMAND
        if maxmemory_env:
            command = command.replace(REDIS_COMMON_FLAGS, REDIS_COMMON_FLAGS + f" --maxmemory \"$${{{maxmemory_env}:-1g}}\" --maxmemory-policy allkeys-lru")
        return command
    return REDIS_PLAIN_COMMAND
