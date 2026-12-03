x-packetsafari-journald-logging: &packetsafari-journald-logging
  driver: journald
  options:
    tag: "packetsafari/{{.Name}}/{{.ID}}"

services:
  egress-proxy:
    image: "{{ egress_proxy_image }}"
    container_name: packetsafari-egress-proxy
    restart: always
    # Hardening (2 Dec 2026): read-only root; root user owns its state volume, no capability needed.
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs:
      - /tmp:size=64m,mode=1777
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ ironproxy_env_path }}"
    environment:
      PACKETSAFARI_EGRESS_PROFILE: production
      IRON_PROXY_CONFIG: /etc/iron-proxy/proxy.yaml
      IRON_PROXY_STATE_DIR: /var/lib/packetsafari/egress-proxy
      IRON_PROXY_LOG_DIR: /var/log/packetsafari/iron-proxy
    volumes:
      - "{{ host_runtime_root }}/configuration/iron-proxy/proxy.production.generated.yaml:/etc/iron-proxy/proxy.yaml:ro"
      - "{{ host_runtime_root }}/configuration/custom-ca:/usr/local/share/ca-certificates:ro"
      - packetsafari-egress-monitor:/var/log/packetsafari/iron-proxy
      - packetsafari-egress-proxy-certs:/var/lib/packetsafari/egress-proxy
    healthcheck:
      test: ["CMD-SHELL", "test -s /var/lib/packetsafari/egress-proxy/ca.crt && /bin/bash -lc 'exec 3<>/dev/tcp/127.0.0.1/10000'"]
      interval: 5s
      timeout: 5s
      retries: 20
    networks:
      egressclients: {}
      egressmon: {}

  frontend:
    image: "{{ frontend_image }}"
    container_name: packetsafari-frontend
    restart: always
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    environment:
      NUXT_PUBLIC_API_BASE: "${NUXT_PUBLIC_API_BASE:-/api/v2/}"
      NUXT_PUBLIC_PACKET_WS_URL: "${NUXT_PUBLIC_PACKET_WS_URL:-}"
{{ frontend_front_environment }}
{{ frontend_acme_environment }}
    # TLS in this container (PACKETSAFARI_TLS_MODE=files|acme in the runtime env, docs/tls.md): set
    # PACKETSAFARI_TLS_HTTP_PUBLISH=80 and PACKETSAFARI_TLS_HTTPS_PUBLISH=443 to publish it, and
    # PACKETSAFARI_FRONTEND_PUBLISH=127.0.0.1:3000 to keep the plain port for the host only. The defaults
    # change nothing for an install without TLS: 3000 stays public, 80/443 sit unused on localhost ports.
    ports:
      - "${PACKETSAFARI_FRONTEND_PUBLISH:-3000}:3000"
      - "${PACKETSAFARI_TLS_HTTP_PUBLISH:-127.0.0.1:3080}:80"
      - "${PACKETSAFARI_TLS_HTTPS_PUBLISH:-127.0.0.1:3443}:443"
    volumes:
      - "{{ host_runtime_root }}/configuration/tls:/etc/packetsafari/tls:ro"
      - "{{ host_runtime_root }}/state/acme:/var/lib/packetsafari-acme"
{{ frontend_acme_volume }}
    depends_on:
{{ frontend_front_dependencies }}
      {{ engine_service }}:
        condition: service_healthy
    networks:
      packetsafari:
        ipv4_address: 172.20.0.30
      edge: {}
{{ frontend_acme_network }}

  storage-init:
    image: "{{ backend_image }}"
    container_name: packetsafari-storage-init
    user: "0:0"
    restart: "no"
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    environment:
      PACKETSAFARI_STORAGE_EXTERNAL_DIR: /storage
      PACKETSAFARI_STORAGE_SUBDIRS: "upload upload/archive colorrules temporary avatars uploadchunk capture-agent anoncap agent-visual-reports admin intelligence intelligence/ja4 intelligence/suricata intelligence/suricata/rules intelligence/suricata/update runtime logs analysis analysis/runtime analysis/runtime/primary analysis/runtime/typed analysis/runtime/typed-securityscan analysis/runtime/typed-shared analysis/runtime/match-bitsets analysis/runtime/sql-artifacts analysis/runtime/ids-alerts analysis/runtime/packetstats-checkpoints analysis/runtime/native-analysis analysis/runtime/.native-fact-staging analysis/runtime/.capture-generation-quarantine onprem onprem/state onprem/env onprem/secrets"
      PACKETSAFARI_STORAGE_REPAIR_SUBDIRS: "uploadchunk upload/archive capture-agent anoncap agent-visual-reports analysis/runtime/primary analysis/runtime/typed analysis/runtime/typed-securityscan analysis/runtime/typed-shared analysis/runtime/match-bitsets analysis/runtime/sql-artifacts analysis/runtime/ids-alerts analysis/runtime/packetstats-checkpoints analysis/runtime/native-analysis analysis/runtime/.native-fact-staging analysis/runtime/.capture-generation-quarantine"
    command:
      - /bin/bash
      - -lc
      - |
        set -euo pipefail
        /usr/local/bin/setvolumepermissions.sh /
        PACKETSAFARI_STORAGE_EXTERNAL_DIR=/var/lib/packetsafari/codex PACKETSAFARI_STORAGE_SUBDIRS="sqlite" PACKETSAFARI_STORAGE_REPAIR_SUBDIRS="." /usr/local/bin/setvolumepermissions.sh /
        PACKETSAFARI_SKIP_SERVICE_INIT=true python3 /app/scripts/bootstrap_embedded_security_content.py
        PACKETSAFARI_STORAGE_EXTERNAL_DIR=/storage PACKETSAFARI_STORAGE_REPAIR_SUBDIRS="intelligence" /usr/local/bin/setvolumepermissions.sh /
    volumes:
      - packetsafari-storage:/storage
      - packetsafari-codexruntime:/var/lib/packetsafari/codex
      - "{{ host_runtime_root }}:{{ container_runtime_root }}"
    networks:
      packetsafari:
        ipv4_address: 172.20.0.24

  storage-init-go:
    # Go set: rendered as "storage-init" in place of the block above (scripts/render_compose.py).
    # Directory setup only, like setvolumepermissions.sh in the Python set: create the storage
    # directories, give them to the app user (backendu 4242, backendg 4141) and repair ownership
    # in the bounded runtime trees. The Go images have no shell, so it runs in the postgres
    # image (sh, find, chown). The embedded security content is activated by app-init
    # (`packetsafari-api init`, D23). Not ported: the capture-probe release seed (probe off in builds).
    image: "{{ postgres_image }}"
    container_name: packetsafari-storage-init
    user: "0:0"
    restart: "no"
    logging: *packetsafari-journald-logging
    environment:
      PACKETSAFARI_STORAGE_SUBDIRS: "upload upload/archive colorrules temporary avatars uploadchunk capture-agent anoncap agent-visual-reports admin intelligence intelligence/ja4 intelligence/suricata intelligence/suricata/rules intelligence/suricata/update runtime logs analysis analysis/runtime analysis/runtime/primary analysis/runtime/typed analysis/runtime/typed-securityscan analysis/runtime/typed-shared analysis/runtime/match-bitsets analysis/runtime/sql-artifacts analysis/runtime/ids-alerts analysis/runtime/packetstats-checkpoints analysis/runtime/native-analysis analysis/runtime/.native-fact-staging analysis/runtime/.capture-generation-quarantine onprem onprem/state onprem/env onprem/secrets"
      PACKETSAFARI_STORAGE_REPAIR_SUBDIRS: "uploadchunk upload/archive capture-agent anoncap agent-visual-reports intelligence analysis/runtime/primary analysis/runtime/typed analysis/runtime/typed-securityscan analysis/runtime/typed-shared analysis/runtime/match-bitsets analysis/runtime/sql-artifacts analysis/runtime/ids-alerts analysis/runtime/packetstats-checkpoints analysis/runtime/native-analysis analysis/runtime/.native-fact-staging analysis/runtime/.capture-generation-quarantine"
    command:
      - /bin/sh
      - -ec
      - |
        prepare() {
          root="$$1"; subdirs="$$2"; repair="$$3"
          for d in "" $$subdirs; do
            mkdir -p "$$root/$$d"
            chown 4242:4141 "$$root/$$d"
            chmod u+rwx,g+rwx "$$root/$$d"
          done
          for d in $$repair; do
            case "$$d" in /*|*..*) echo "Invalid storage repair subdirectory: $$d" >&2; exit 1 ;; esac
            if [ -d "$$root/$$d" ]; then
              find "$$root/$$d" -xdev \( ! -uid 4242 -o ! -gid 4141 \) -exec chown -h 4242:4141 {} +
            fi
          done
        }
        prepare /storage "$$PACKETSAFARI_STORAGE_SUBDIRS" "$$PACKETSAFARI_STORAGE_REPAIR_SUBDIRS"
        prepare /var/lib/packetsafari/codex "sqlite" "."
        # agent-runner (4242) creates its socket here; a new named volume is root-owned.
        prepare /run/packetsafari-harness "" "."
        # script-sandbox runs as 4242 since 3 Dec 2026; volumes created by the old root sandbox are root-owned.
        prepare /workspaces "" "."
        # The embedded security content is activated by app-init (`packetsafari-api init`, D23).
    volumes:
      - packetsafari-storage:/storage
      - packetsafari-codexruntime:/var/lib/packetsafari/codex
      - packetsafari-agent-harness-runtime:/run/packetsafari-harness
      - packetsafari-agentcli-workspaces:/workspaces
      - "{{ host_runtime_root }}:{{ container_runtime_root }}"
    network_mode: none

  agent-stream-gateway:
    image: "{{ agent_stream_gateway_image }}"
    container_name: packetsafari-agent-stream-gateway
    user: backendu
    init: true
    restart: always
    stop_grace_period: 40s
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    environment:
      PYTHONPATH: /app
      PACKETSAFARI_RUNTIME_ROLE: agent_stream_gateway
      PACKETSAFARI_SKIP_SERVICE_INIT: "true"
      PACKETSAFARI_RUNTIME_CACHE_REDIS_HOST: redis
      PACKETSAFARI_RUNTIME_CACHE_REDIS_PORT: "6379"
      PACKETSAFARI_RUNTIME_CACHE_REDIS_DB: "0"
      AI_AGENT_STREAM_TICKET_SECRET: "${AI_AGENT_STREAM_TICKET_SECRET:?required}"
      AI_AGENT_STREAM_TICKET_TTL_SECONDS: "${AI_AGENT_STREAM_TICKET_TTL_SECONDS:-30}"
    command:
      - uvicorn
      - packetsafari.agent_stream_gateway:app
      - --host
      - 0.0.0.0
      - --port
      - "8091"
      - --workers
      - "1"
      - --timeout-graceful-shutdown
      - "30"
      - --no-access-log
    expose:
      - "8091"
    healthcheck:
      test:
        [
          "CMD-SHELL",
          "python3 -c \"import http.client,sys; c=http.client.HTTPConnection('127.0.0.1',8091,timeout=3); c.request('GET','/healthz'); r=c.getresponse(); r.read(1024); sys.exit(0 if 200 <= r.status < 300 else 1)\""
        ]
      interval: 10s
      timeout: 5s
      retries: 6
      start_period: 20s
    depends_on:
      redis:
        condition: service_started
    networks:
      packetsafari:
        ipv4_address: 172.20.0.22

  backend:
    image: "{{ backend_image }}"
    container_name: packetsafari-backend
    # supervisord starts as root: nginx binds port 80, opens its logs and switches to www-data;
    # uWSGI switches to backendu. Nothing else is needed.
    cap_drop: [ALL]
    cap_add: [CHOWN, SETUID, SETGID, NET_BIND_SERVICE, DAC_OVERRIDE]
    security_opt: ["no-new-privileges:true"]
    restart: always
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    environment:
      PYTHONPATH: /app
      PACKETSAFARI_STORAGE_EXTERNAL_DIR: /storage
      PACKETSAFARI_RUNTIME_POSTGRES_ENABLED: "true"
      POSTGRES_AUTO_RUN_MIGRATIONS: "false"
      PACKETSAFARI_RUNTIME_ES_DISABLED: "true"
      PACKETSAFARI_SKIP_LEGACY_INDEX_BOOTSTRAP: "true"
      PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_HOST: redis
      PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_PORT: "6379"
      PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_DB: "0"
      PACKETSAFARI_RUNTIME_CACHE_REDIS_HOST: redis
      PACKETSAFARI_RUNTIME_CACHE_REDIS_PORT: "6379"
      PACKETSAFARI_RUNTIME_CACHE_REDIS_DB: "0"
      PACKETSAFARI_RUNTIME_CHECKPOINT_REDIS_DB: "0"
      AI_AGENT_STREAM_GATEWAY_INTERNAL_URL: "${AI_AGENT_STREAM_GATEWAY_INTERNAL_URL:-http://agent-stream-gateway:8091}"
      # The backend image has no packet engine: its engine requests run on the engine service.
      PACKETSAFARI_ENGINE_REMOTE_URL: "http://{{ engine_service }}:8092"
      AI_AGENT_STREAM_TICKET_SECRET: "${AI_AGENT_STREAM_TICKET_SECRET:?required}"
      AI_AGENT_STREAM_TICKET_TTL_SECONDS: "${AI_AGENT_STREAM_TICKET_TTL_SECONDS:-30}"
      APP_BASE_URL: "${APP_BASE_URL:-}"
      NEWSLETTER_FROM_EMAIL: "${NEWSLETTER_FROM_EMAIL:-contact@packetsafari.com}"
      NEWSLETTER_FROM_NAME: "${NEWSLETTER_FROM_NAME:-PacketSafari}"
      AWS_ACCESS_KEY_ID: "${PACKETSAFARI_PROXY_TOKEN_AWS_ACCESS_KEY_ID:-ps_proxy_aws_access_key_id}"
      AWS_SECRET_ACCESS_KEY: "${PACKETSAFARI_PROXY_TOKEN_AWS_SECRET_ACCESS_KEY:-ps_proxy_aws_secret_access_key}"
      PACKETSAFARI_EGRESS_PROFILE: production
      PACKETSAFARI_EGRESS_PROXY_URL: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTP_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTPS_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      NO_PROXY: "${PACKETSAFARI_EGRESS_NO_PROXY:-localhost,127.0.0.1,::1,backend,agent-stream-gateway,worker,postgres,redis,packet-engine,packet-gateway,storage-init,egress-proxy,.svc.packetsafari.internal,172.20.0.0/24}"
      SSL_CERT_FILE: /etc/packetsafari/egress-proxy/ca.crt
      REQUESTS_CA_BUNDLE: /etc/packetsafari/egress-proxy/ca.crt
      CURL_CA_BUNDLE: /etc/packetsafari/egress-proxy/ca.crt
    healthcheck:
      test:
        [
          "CMD-SHELL",
          "python3 - <<'PY'\nimport http.client, sys\nconn = http.client.HTTPConnection('127.0.0.1', 80, timeout=3)\nconn.request('GET', '/api/v2/system/live', headers={'Connection': 'close'})\nresp = conn.getresponse()\nresp.read(1024)\nsys.exit(0 if 200 <= resp.status < 300 else 1)\nPY"
        ]
      interval: 15s
      timeout: 5s
      retries: 3
      start_period: 30s
    volumes:
      - packetsafari-storage:/storage
      - packetsafari-codexruntime:/var/lib/packetsafari/codex
      - "{{ host_runtime_root }}:{{ container_runtime_root }}"
      - "{{ host_runtime_root }}/configuration/iron-proxy:/app/configuration/iron-proxy"
      - "{{ host_runtime_root }}/configuration/egress-allowlist.production.yaml:/app/configuration/egress-allowlist.production.yaml"
      - "{{ host_runtime_root }}/configuration/approved-ai-egress-hosts.json:/app/configuration/approved-ai-egress-hosts.json"
      - "{{ host_runtime_root }}/configuration/approved-identity-egress-hosts.json:/app/configuration/approved-identity-egress-hosts.json"
      - "{{ host_runtime_root }}/configuration/approved-intelligence-egress-hosts.json:/app/configuration/approved-intelligence-egress-hosts.json"
      - packetsafari-egress-proxy-certs:/etc/packetsafari/egress-proxy:ro
    depends_on:
      storage-init:
        condition: service_completed_successfully
      postgres:
        condition: service_healthy
      redis:
        condition: service_started
      egress-proxy:
        condition: service_healthy
      agent-stream-gateway:
        condition: service_healthy
    networks:
      packetsafari:
        ipv4_address: 172.20.0.20
      egressclients: {}

  worker-python:
    # Python set: rendered as "worker" (scripts/render_compose.py); the Go set renders its own worker below.
    image: "{{ worker_image }}"
    container_name: packetsafari-worker
    # Runs as backendu and needs no capability.
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: always
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    environment:
{{ worker_engine_environment }}
      PACKETSAFARI_VANILLA_CLI_SOCKET: /run/packetsafari-cli/runner.sock
      PACKETSAFARI_STORAGE_EXTERNAL_DIR: /storage
      PACKETSAFARI_RUNTIME_POSTGRES_ENABLED: "true"
      POSTGRES_AUTO_RUN_MIGRATIONS: "false"
      PACKETSAFARI_RUNTIME_ES_DISABLED: "true"
      PACKETSAFARI_SKIP_LEGACY_INDEX_BOOTSTRAP: "true"
      PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_HOST: redis
      PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_PORT: "6379"
      PACKETSAFARI_RUNTIME_TASK_QUEUE_REDIS_DB: "0"
      PACKETSAFARI_RUNTIME_CACHE_REDIS_HOST: redis
      PACKETSAFARI_RUNTIME_CACHE_REDIS_PORT: "6379"
      PACKETSAFARI_RUNTIME_CACHE_REDIS_DB: "0"
      PACKETSAFARI_RUNTIME_CHECKPOINT_REDIS_DB: "0"
      CELERY_AICHAT_CONCURRENCY: "${CELERY_AICHAT_CONCURRENCY:-2}"
      CELERY_INDEX_CONCURRENCY: "${CELERY_INDEX_CONCURRENCY:-auto}"
      CELERY_AICHAT_LOGLEVEL: "${CELERY_AICHAT_LOGLEVEL:-info}"
      CELERY_INDEX_LOGLEVEL: "${CELERY_INDEX_LOGLEVEL:-info}"
      PACKETSAFARI_AI_CONTEXT_LOGGING_ENABLED: "false"
      APP_BASE_URL: "${APP_BASE_URL:-}"
      NEWSLETTER_FROM_EMAIL: "${NEWSLETTER_FROM_EMAIL:-contact@packetsafari.com}"
      NEWSLETTER_FROM_NAME: "${NEWSLETTER_FROM_NAME:-PacketSafari}"
      AWS_ACCESS_KEY_ID: "${PACKETSAFARI_PROXY_TOKEN_AWS_ACCESS_KEY_ID:-ps_proxy_aws_access_key_id}"
      AWS_SECRET_ACCESS_KEY: "${PACKETSAFARI_PROXY_TOKEN_AWS_SECRET_ACCESS_KEY:-ps_proxy_aws_secret_access_key}"
      PACKETSAFARI_EGRESS_PROFILE: production
      PACKETSAFARI_EGRESS_PROXY_URL: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTP_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTPS_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      NO_PROXY: "${PACKETSAFARI_EGRESS_NO_PROXY:-localhost,127.0.0.1,::1,backend,agent-stream-gateway,worker,postgres,redis,packet-engine,packet-gateway,storage-init,egress-proxy,.svc.packetsafari.internal,172.20.0.0/24}"
      SSL_CERT_FILE: /etc/packetsafari/egress-proxy/ca.crt
      REQUESTS_CA_BUNDLE: /etc/packetsafari/egress-proxy/ca.crt
      CURL_CA_BUNDLE: /etc/packetsafari/egress-proxy/ca.crt
    command:
      - /bin/bash
      - -c
      - |
        set -euo pipefail
        {{ worker_supervisor_init }}
        python3 /app/scripts/wait_for_backend_startup.py \
          --timeout-seconds "$${PACKETSAFARI_WORKER_BACKEND_STARTUP_WAIT_SECONDS:-45}"
        CELERY_AICHAT_CONCURRENCY="$$(python3 /app/scripts/resolve_worker_concurrency.py aichat)"
        CELERY_INDEX_CONCURRENCY="$$(python3 /app/scripts/resolve_worker_concurrency.py index)"
        export CELERY_AICHAT_CONCURRENCY CELERY_INDEX_CONCURRENCY
        echo "Resolved Celery worker concurrency: aichat=$$CELERY_AICHAT_CONCURRENCY index=$$CELERY_INDEX_CONCURRENCY"

        PACKETSAFARI_CELERY_TASK_PROFILE=aichat celery -A packetsafari.celery_app worker \
          --loglevel="$${CELERY_AICHAT_LOGLEVEL:-info}" \
          --without-gossip --without-mingle \
          --concurrency="$${CELERY_AICHAT_CONCURRENCY:-2}" \
          --queues=aichat \
          --hostname=aichat@%h &
        AICHAT_PID=$$!
        PIDS+=("$$AICHAT_PID")

        CELERY_PRIORITY_AGENT_CONCURRENCY="$${PACKETSAFARI_CELERY_PRIORITY_AGENT_CONCURRENCY:-1}"
        PACKETSAFARI_CELERY_TASK_PROFILE=aichat celery -A packetsafari.celery_app worker \
          --loglevel="$${CELERY_AICHAT_LOGLEVEL:-info}" \
          --without-gossip --without-mingle --prefetch-multiplier=1 \
          --concurrency="$$CELERY_PRIORITY_AGENT_CONCURRENCY" \
          --queues=aichat_priority --hostname=aichat-priority@%h &
        PIDS+=("$$!")

        PACKETSAFARI_CELERY_TASK_PROFILE=index PACKETSAFARI_CELERY_RUN_STARTUP_MAINTENANCE=1 celery -A packetsafari.celery_app worker \
          --loglevel="$${CELERY_INDEX_LOGLEVEL:-info}" \
          --pool=threads \
          --without-gossip --without-mingle \
          --concurrency="$${CELERY_INDEX_CONCURRENCY:-auto}" \
          --queues=index \
          --hostname=index@%h &
        INDEX_PID=$$!
        PIDS+=("$$INDEX_PID")

        CELERY_PRIORITY_ANALYSIS_CONCURRENCY="$${PACKETSAFARI_CELERY_PRIORITY_ANALYSIS_CONCURRENCY:-1}"
        PACKETSAFARI_CELERY_TASK_PROFILE=index_priority celery -A packetsafari.celery_app worker \
          --loglevel="$${CELERY_INDEX_LOGLEVEL:-info}" --pool=threads \
          --without-gossip --without-mingle --prefetch-multiplier=1 \
          --concurrency="$$CELERY_PRIORITY_ANALYSIS_CONCURRENCY" \
          --queues=index_priority --hostname=index-priority@%h &
        PIDS+=("$$!")

        # Standard Security is one bounded IDS request on a dedicated
        # durable queue, isolated from index-worker capacity and prefetch.
        PACKETSAFARI_CELERY_TASK_PROFILE=security celery -A packetsafari.celery_app worker \
          --loglevel="$${CELERY_INDEX_LOGLEVEL:-info}" --pool=solo \
          --without-gossip --without-mingle --prefetch-multiplier=1 \
          --concurrency=1 --queues=security --hostname=security@%h &
        PIDS+=("$$!")

        CELERY_RESERVED_ANALYSIS_CONCURRENCY="$${PACKETSAFARI_RESERVED_ANALYSIS_SLOTS:-0}"
        if [ "$$CELERY_RESERVED_ANALYSIS_CONCURRENCY" -gt 0 ]; then
          PACKETSAFARI_CELERY_TASK_PROFILE=aichat celery -A packetsafari.celery_app worker \
            --loglevel="$${CELERY_AICHAT_LOGLEVEL:-info}" \
            --without-gossip --without-mingle --prefetch-multiplier=1 \
            --concurrency="$$CELERY_RESERVED_ANALYSIS_CONCURRENCY" \
            --queues=aichat_reserved --hostname=aichat-reserved@%h &
          PIDS+=("$$!")

          PACKETSAFARI_CELERY_TASK_PROFILE=index_priority celery -A packetsafari.celery_app worker \
            --loglevel="$${CELERY_INDEX_LOGLEVEL:-info}" --pool=threads \
            --without-gossip --without-mingle --prefetch-multiplier=1 \
            --concurrency="$$CELERY_RESERVED_ANALYSIS_CONCURRENCY" \
            --queues=index_reserved --hostname=index-reserved@%h &
          PIDS+=("$$!")
        fi

        {{ worker_supervisor_wait }}
    volumes:
      - packetsafari-storage:/storage
      - packetsafari-codexruntime:/var/lib/packetsafari/codex
      - packetsafari-agentcli-runtime:/run/packetsafari-cli
      - "{{ host_runtime_root }}:{{ container_runtime_root }}"
      - "{{ host_runtime_root }}/configuration/iron-proxy:/app/configuration/iron-proxy"
      - "{{ host_runtime_root }}/configuration/egress-allowlist.production.yaml:/app/configuration/egress-allowlist.production.yaml"
      - "{{ host_runtime_root }}/configuration/approved-ai-egress-hosts.json:/app/configuration/approved-ai-egress-hosts.json"
      - "{{ host_runtime_root }}/configuration/approved-identity-egress-hosts.json:/app/configuration/approved-identity-egress-hosts.json"
      - "{{ host_runtime_root }}/configuration/approved-intelligence-egress-hosts.json:/app/configuration/approved-intelligence-egress-hosts.json"
      - packetsafari-egress-proxy-certs:/etc/packetsafari/egress-proxy:ro
    depends_on:
{{ script_sandbox_dependency }}
{{ worker_engine_dependency }}
      storage-init:
        condition: service_completed_successfully
      postgres:
        condition: service_healthy
      redis:
        condition: service_started
      egress-proxy:
        condition: service_healthy
    networks:
      packetsafari:
        ipv4_address: 172.20.0.21
      egressclients: {}

  script-sandbox:
    # Evidence script sandbox: model-written Python over bounded evidence files, no network. Go releases run
    # the agent-runner image here (evidence mode, owner D6); older releases their agent-cli-runner image. Both
    # accept this command.
    image: "{{ script_sandbox_image }}"
    container_name: packetsafari-script-sandbox
    command: ["--socket", "/run/packetsafari-cli/runner.sock", "--workspace-root", "/workspaces"]
    init: true
    # Sandbox user (4242), no capabilities: bwrap takes its namespaces from a user namespace (3 Dec 2026; was root
    # with SYS_ADMIN/CHOWN/SETUID/SETGID and seccomp/apparmor unconfined).
    user: "4242:4141"
    restart: always
    logging: *packetsafari-journald-logging
    network_mode: none
    read_only: true
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
      - "seccomp={{ host_runtime_root }}/configuration/security/agent-runner-seccomp.json"
      - systempaths=unconfined
      - apparmor={{ agent_runner_apparmor }}
    pids_limit: 192
    mem_limit: 9g
    tmpfs:
      - /tmp:size=256m,mode=1777
    volumes:
      - packetsafari-agentcli-workspaces:/workspaces
      - packetsafari-agentcli-runtime:/run/packetsafari-cli
    healthcheck:
      test: {{ script_sandbox_healthcheck }}
      interval: 2s
      timeout: 2s
      retries: 15
      start_period: 2s

  app-init:
    # Go set (releases whose manifest names app, worker and agent-runner images;
    # compose_defaults.release_runs_go). The Python set's backend, worker,
    # agent-stream-gateway and redis are not rendered for such a release, and app-init, app,
    # worker and agent-runner are not rendered for a Python release. The Go images (FROM scratch) have no
    # shell or Python: health checks use the binaries' own `health` modes.
    image: "{{ app_image }}"
    container_name: packetsafari-app-init
    # Same ids as the app users of the Python set (backendu 4242, backendg 4141).
    user: "4242:4141"
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: "no"
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    # Apply pending migrations, write the seed rows, create the storage tree and activate the
    # embedded signed security-content pack (D23; replaces the Python bootstrap). storage-init
    # repairs ownership of existing volumes first.
    environment:
      # Release version for the bounded security-content check at init (no app-version.json in the Go image).
      PACKETSAFARI_VERSION: {{ release_version }}
    command: ["init"]
    volumes:
      - packetsafari-storage:/storage
      # The on-prem state tree (/storage/onprem/state, env, secrets) is the runtime root, as in app; without it
      # init found only the root-owned mount point and failed with "mkdir /storage/onprem/state" (gaia drill 3 Dec 2026).
      - "{{ host_runtime_root }}:{{ container_runtime_root }}"
    depends_on:
      storage-init:
        condition: service_completed_successfully
      postgres:
        condition: service_healthy
    networks:
      packetsafari:
        ipv4_address: 172.20.0.62

  app:
    image: "{{ app_image }}"
    container_name: packetsafari-app
    user: "4242:4141"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: always
    stop_grace_period: 15s
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    environment:
      # Release version for version-bounded checks (security content compatibility); the Go images carry no app-version.json.
      PACKETSAFARI_VERSION: {{ release_version }}
      # One program, role by switch (Go D24); split: this container serves HTTP, the worker container runs jobs.
      PACKETSAFARI_APP_ROLE: api
      PACKETSAFARI_GO_LISTEN: ":8080"
      # app + worker (+ a green copy during a generation update) stay under postgres max_connections (200).
      PACKETSAFARI_GO_POSTGRES_MAX_CONNS: "${PACKETSAFARI_GO_POSTGRES_MAX_CONNS:-20}"
      # Runtime store in Postgres (go_runtime schema): no Redis in the Go set.
      PACKETSAFARI_GO_RUNTIME_STORE: postgres
      # Every job on the Go worker; app and worker must carry the same value.
      PACKETSAFARI_GO_WORKER_TASKS: all
      PACKETSAFARI_RUNTIME_POSTGRES_ENABLED: "true"
      # The Go images have no packet engine: engine requests run on the engine service.
      PACKETSAFARI_ENGINE_REMOTE_URL: "http://{{ engine_service }}:8092"
      STORAGE_ROOT: /storage
      PACKETSAFARI_STORAGE_EXTERNAL_DIR: /storage
      PACKETSAFARI_CODEX_HOME: /var/lib/packetsafari/codex
      PACKETSAFARI_NATIVE_BULK_ANALYSIS_OUTPUT_ROOT: /storage/analysis/runtime
      AI_AGENT_STREAM_TICKET_SECRET: "${AI_AGENT_STREAM_TICKET_SECRET:?required}"
      AI_AGENT_STREAM_TICKET_TTL_SECONDS: "${AI_AGENT_STREAM_TICKET_TTL_SECONDS:-30}"
      APP_BASE_URL: "${APP_BASE_URL:-}"
      NEWSLETTER_FROM_EMAIL: "${NEWSLETTER_FROM_EMAIL:-contact@packetsafari.com}"
      NEWSLETTER_FROM_NAME: "${NEWSLETTER_FROM_NAME:-PacketSafari}"
      AWS_ACCESS_KEY_ID: "${PACKETSAFARI_PROXY_TOKEN_AWS_ACCESS_KEY_ID:-ps_proxy_aws_access_key_id}"
      AWS_SECRET_ACCESS_KEY: "${PACKETSAFARI_PROXY_TOKEN_AWS_SECRET_ACCESS_KEY:-ps_proxy_aws_secret_access_key}"
      PACKETSAFARI_EGRESS_PROFILE: production
      PACKETSAFARI_EGRESS_PROXY_URL: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTP_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTPS_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      NO_PROXY: "${PACKETSAFARI_EGRESS_NO_PROXY:-localhost,127.0.0.1,::1,app,worker,postgres,packet-engine,packet-gateway,storage-init,egress-proxy,.svc.packetsafari.internal,172.20.0.0/24}"
      SSL_CERT_FILE: /etc/packetsafari/egress-proxy/ca.crt
      REQUESTS_CA_BUNDLE: /etc/packetsafari/egress-proxy/ca.crt
      CURL_CA_BUNDLE: /etc/packetsafari/egress-proxy/ca.crt
    expose:
      - "8080"
    healthcheck:
      # GET /healthz on PACKETSAFARI_GO_LISTEN, exit 0/1.
      test: ["CMD", "/packetsafari-api", "health"]
      interval: 10s
      timeout: 5s
      retries: 6
      start_period: 20s
    tmpfs:
      - /tmp
    volumes:
      - packetsafari-storage:/storage
      - packetsafari-agentcli-runtime:/run/packetsafari-cli:ro
      # Read-write: follow-up chat writes the per-thread provider binding here in api role (2 Dec 2026).
      - packetsafari-codexruntime:/var/lib/packetsafari/codex
      - "{{ host_runtime_root }}:{{ container_runtime_root }}"
      - "{{ host_runtime_root }}/configuration/iron-proxy:/app/configuration/iron-proxy"
      - "{{ host_runtime_root }}/configuration/egress-allowlist.production.yaml:/app/configuration/egress-allowlist.production.yaml"
      - "{{ host_runtime_root }}/configuration/approved-ai-egress-hosts.json:/app/configuration/approved-ai-egress-hosts.json"
      - "{{ host_runtime_root }}/configuration/approved-identity-egress-hosts.json:/app/configuration/approved-identity-egress-hosts.json"
      - "{{ host_runtime_root }}/configuration/approved-intelligence-egress-hosts.json:/app/configuration/approved-intelligence-egress-hosts.json"
      - packetsafari-egress-proxy-certs:/etc/packetsafari/egress-proxy:ro
    depends_on:
      storage-init:
        condition: service_completed_successfully
      app-init:
        condition: service_completed_successfully
      postgres:
        condition: service_healthy
      egress-proxy:
        condition: service_healthy
      {{ engine_service }}:
        condition: service_healthy
    networks:
      packetsafari:
        ipv4_address: 172.20.0.60
      egressclients: {}

  # Runs the Codex and Claude Code CLIs for the Go worker, outside the process that holds the
  # database credentials and app secrets: each CLI in its own bwrap sandbox (user
  # namespace). Only the egress network; the seccomp profile is the Docker default plus
  # mount/umount2/pivot_root and namespace-limited clone/unshare (no seccomp=unconfined).
  agent-runner:
    image: "{{ agent_runner_image }}"
    container_name: packetsafari-agent-runner
    user: "4242:4141"
    init: true
    read_only: true
    restart: always
    stop_grace_period: 130s
    logging: *packetsafari-journald-logging
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
      - "seccomp={{ host_runtime_root }}/configuration/security/agent-runner-seccomp.json"
      # /proc/sys is unmasked for the per-run sandboxes, so nothing in this container may be root.
      - systempaths=unconfined
      # unconfined, or packetsafari-agent-runner (unconfined + userns) where the host restricts user namespaces
      # (Ubuntu 24.04); packetsafari-ops loads that profile (templates/security/packetsafari-agent-runner.apparmor).
      - apparmor={{ agent_runner_apparmor }}
    pids_limit: 256
    tmpfs:
      - /tmp:size=512m,mode=1777
    environment:
      PACKETSAFARI_RUNNER_PROCESS_ROOTS: /var/lib/packetsafari/codex
      PACKETSAFARI_RUNNER_MAX_PROCESSES: "${PACKETSAFARI_RUNNER_MAX_PROCESSES:-4}"
      PACKETSAFARI_EGRESS_PROXY_URL: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTP_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTPS_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      NO_PROXY: "localhost,127.0.0.1,::1"
      SSL_CERT_FILE: /etc/packetsafari/egress-proxy/ca.crt
      NODE_EXTRA_CA_CERTS: /etc/packetsafari/egress-proxy/ca.crt
    volumes:
      - packetsafari-codexruntime:/var/lib/packetsafari/codex
      - packetsafari-agent-harness-runtime:/run/packetsafari-harness
      - packetsafari-egress-proxy-certs:/etc/packetsafari/egress-proxy:ro
    healthcheck:
      test: ["CMD", "/agent-runner", "--health", "--socket", "/run/packetsafari-harness/runner.sock"]
      interval: 5s
      timeout: 3s
      retries: 12
      start_period: 5s
    depends_on:
      storage-init:
        condition: service_completed_successfully
      egress-proxy:
        condition: service_healthy
    networks:
      egressclients: {}

  worker:
    image: "{{ go_worker_image }}"
    container_name: packetsafari-worker
    user: "4242:4141"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    restart: always
    # Jobs get PACKETSAFARI_GO_WORKER_SHUTDOWN_GRACE_SECONDS (120 s) plus 15 s to cancel.
    stop_grace_period: 150s
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    environment:
      # Release version for version-bounded checks (security content compatibility); the Go images carry no app-version.json.
      PACKETSAFARI_VERSION: {{ release_version }}
      PACKETSAFARI_APP_ROLE: worker
      PACKETSAFARI_GO_WORKER_LISTEN: ":8081"
      # CLIs run in agent-runner, never in this container.
      PACKETSAFARI_AGENT_HARNESS_PROCESS: runner
      # Claude Code gets only these placeholder AWS keys; the egress proxy injects the real ones.
      PACKETSAFARI_CLAUDE_AWS_ACCESS_KEY_ID: "${PACKETSAFARI_PROXY_TOKEN_AWS_ACCESS_KEY_ID:-ps_proxy_aws_access_key_id}"
      PACKETSAFARI_CLAUDE_AWS_SECRET_ACCESS_KEY: "${PACKETSAFARI_PROXY_TOKEN_AWS_SECRET_ACCESS_KEY:-ps_proxy_aws_secret_access_key}"
      # Cache, broker, locks and jobs share this pool in the Postgres runtime store.
      PACKETSAFARI_GO_WORKER_POSTGRES_MAX_CONNS: "${PACKETSAFARI_GO_WORKER_POSTGRES_MAX_CONNS:-16}"
      # Runtime store in Postgres (go_runtime schema): no Redis in the Go set.
      PACKETSAFARI_GO_RUNTIME_STORE: postgres
      # Every job on the Go worker; app and worker must carry the same value.
      PACKETSAFARI_GO_WORKER_TASKS: all
      PACKETSAFARI_RUNTIME_POSTGRES_ENABLED: "true"
      # The Go images have no packet engine: engine requests run on the engine service.
      PACKETSAFARI_ENGINE_REMOTE_URL: "http://{{ engine_service }}:8092"
      STORAGE_ROOT: /storage
      PACKETSAFARI_STORAGE_EXTERNAL_DIR: /storage
      PACKETSAFARI_CODEX_HOME: /var/lib/packetsafari/codex
      PACKETSAFARI_NATIVE_BULK_ANALYSIS_OUTPUT_ROOT: /storage/analysis/runtime
      AI_AGENT_STREAM_TICKET_SECRET: "${AI_AGENT_STREAM_TICKET_SECRET:?required}"
      AI_AGENT_STREAM_TICKET_TTL_SECONDS: "${AI_AGENT_STREAM_TICKET_TTL_SECONDS:-30}"
      APP_BASE_URL: "${APP_BASE_URL:-}"
      NEWSLETTER_FROM_EMAIL: "${NEWSLETTER_FROM_EMAIL:-contact@packetsafari.com}"
      NEWSLETTER_FROM_NAME: "${NEWSLETTER_FROM_NAME:-PacketSafari}"
      AWS_ACCESS_KEY_ID: "${PACKETSAFARI_PROXY_TOKEN_AWS_ACCESS_KEY_ID:-ps_proxy_aws_access_key_id}"
      AWS_SECRET_ACCESS_KEY: "${PACKETSAFARI_PROXY_TOKEN_AWS_SECRET_ACCESS_KEY:-ps_proxy_aws_secret_access_key}"
      PACKETSAFARI_EGRESS_PROFILE: production
      PACKETSAFARI_EGRESS_PROXY_URL: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTP_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      HTTPS_PROXY: "${PACKETSAFARI_EGRESS_PROXY_URL:-http://egress-proxy:10000}"
      NO_PROXY: "${PACKETSAFARI_EGRESS_NO_PROXY:-localhost,127.0.0.1,::1,app,worker,postgres,packet-engine,packet-gateway,storage-init,egress-proxy,.svc.packetsafari.internal,172.20.0.0/24}"
      SSL_CERT_FILE: /etc/packetsafari/egress-proxy/ca.crt
      REQUESTS_CA_BUNDLE: /etc/packetsafari/egress-proxy/ca.crt
      CURL_CA_BUNDLE: /etc/packetsafari/egress-proxy/ca.crt
    expose:
      - "8081"
    healthcheck:
      # GET /healthz on :8081, exit 0/1.
      test: ["CMD", "/packetsafari-worker", "health"]
      interval: 10s
      timeout: 5s
      retries: 6
      start_period: 20s
    tmpfs:
      - /tmp
    volumes:
      - packetsafari-storage:/storage
      - packetsafari-agentcli-runtime:/run/packetsafari-cli:ro
      - packetsafari-codexruntime:/var/lib/packetsafari/codex
      - packetsafari-agent-harness-runtime:/run/packetsafari-harness
      - "{{ host_runtime_root }}:{{ container_runtime_root }}"
      - "{{ host_runtime_root }}/configuration/iron-proxy:/app/configuration/iron-proxy"
      - "{{ host_runtime_root }}/configuration/egress-allowlist.production.yaml:/app/configuration/egress-allowlist.production.yaml"
      - "{{ host_runtime_root }}/configuration/approved-ai-egress-hosts.json:/app/configuration/approved-ai-egress-hosts.json"
      - "{{ host_runtime_root }}/configuration/approved-identity-egress-hosts.json:/app/configuration/approved-identity-egress-hosts.json"
      - "{{ host_runtime_root }}/configuration/approved-intelligence-egress-hosts.json:/app/configuration/approved-intelligence-egress-hosts.json"
      - packetsafari-egress-proxy-certs:/etc/packetsafari/egress-proxy:ro
    depends_on:
{{ script_sandbox_dependency }}
      storage-init:
        condition: service_completed_successfully
      app-init:
        condition: service_completed_successfully
      postgres:
        condition: service_healthy
      egress-proxy:
        condition: service_healthy
      {{ engine_service }}:
        condition: service_healthy
      agent-runner:
        condition: service_healthy
    networks:
      packetsafari:
        ipv4_address: 172.20.0.61
      egressclients: {}

  postgres:
    image: "{{ postgres_image }}"
    container_name: packetsafari-postgres
    restart: always
    # Hardening (2 Dec 2026): read-only root; the entrypoint chowns PGDATA and drops to postgres via gosu.
    read_only: true
    cap_drop: [ALL]
    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID]
    security_opt: ["no-new-privileges:true"]
    tmpfs:
      - /tmp:size=64m,mode=1777
      - /run/postgresql:size=1m,uid=999,gid=999,mode=3777
    logging: *packetsafari-journald-logging
{{ postgres_command }}
    env_file:
      - "{{ runtime_env_path }}"
    environment:
      POSTGRES_HOST_AUTH_METHOD: scram-sha-256
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U $${POSTGRES_USER:-packetsafari} -d $${POSTGRES_DB:-packetsafari}"]
      interval: 5s
      timeout: 5s
      retries: 20
    volumes:
      # PostgreSQL 18 keeps its cluster under /var/lib/postgresql/18/docker and refuses a mount at .../data.
      - packetsafari-postgres:/var/lib/postgresql
    networks:
      packetsafari:
        ipv4_address: 172.20.0.10

  redis:
    image: "{{ redis_image }}"
    container_name: packetsafari-redis
    restart: always
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    command: >-
      {{ redis_command }}
    volumes:
      - packetsafari-redis:/data
    networks:
      packetsafari:
        ipv4_address: 172.20.0.11

  # The engine service: the only container with packet engines. It answers the browser's
  # packet endpoint and the engine requests the backend and the worker forward to it.
  # Releases before the rename render it as "packet-gateway" with their old settings.
  # Command, health check and Python-only settings follow the release: the Rust engine
  # service (`packet-engine gateway`, no shell or Python in the image) or the Python one
  # (scripts/render_compose.py, compose_defaults.engine_service_runs_rust).
  {{ engine_service }}:
    image: "{{ packet_engine_image }}"
    container_name: packetsafari-{{ engine_service }}
    user: backendu
    init: true
    restart: always
    stop_grace_period: 15s
{{ engine_hardening }}
    logging: *packetsafari-journald-logging
    env_file:
      - "{{ runtime_env_path }}"
    environment:
{{ engine_environment }}
      PACKETSAFARI_STORAGE_EXTERNAL_DIR: /storage
      PACKETSAFARI_NATIVE_BULK_ANALYSIS_OUTPUT_ROOT: /storage/analysis/runtime
      PACKETSAFARI_PACKET_GATEWAY_PORT: "8092"
      # Private engine processes of the engine service; host sizing overrides this.
      PACKETSAFARI_ENGINE_MAX_PROCESSES: "8"
    command: {{ engine_command }}
    {{ packet_engine_network_exposure }}
    healthcheck:
      test: {{ engine_healthcheck }}
      interval: 10s
      timeout: 5s
      retries: 6
      start_period: 30s
    volumes:
      - packetsafari-storage:/storage
      - "{{ host_runtime_root }}:{{ container_runtime_root }}"
{{ engine_tmp_volume }}
    depends_on:
      storage-init:
        condition: service_completed_successfully
{{ engine_postgres_dependency }}
    networks:
      packetsafari:
        ipv4_address: 172.20.0.23
{{ engine_network_aliases }}

  audit-forwarder:
    image: "{{ vector_image }}"
    container_name: packetsafari-audit-forwarder
    restart: always
    logging: *packetsafari-journald-logging
    profiles: ["logging"]
    env_file:
      - "{{ runtime_env_path }}"
    command: ["--config", "/etc/vector/vector.toml"]
    volumes:
      - "{{ host_runtime_root }}:{{ container_runtime_root }}"
      - /var/run/docker.sock:/var/run/docker.sock

{{ volume_definitions }}
networks:
  packetsafari:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.20.0.0/24
  egressclients:
    driver: bridge
    internal: true
    # Fixed range: without one Docker may hand this network 172.20.0.0/16 first, which overlaps the app network.
    ipam:
      config:
        - subnet: 172.30.0.0/24
  egressmon:
    driver: bridge
  edge:
    driver: bridge
    driver_opts:
      com.docker.network.bridge.enable_ip_masquerade: "false"
    ipam:
      config:
        - subnet: 172.31.0.0/24
