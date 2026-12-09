# PacketSafari On-Prem

Customer-facing Python-native installer, operator CLI, and interactive operations cockpit for PacketSafari on-prem.

## Layout

- `bootstrap.sh` - pinned/download-host bootstrap shim that downloads the bundle and launches the Python CLI
- `packetsafari_onprem/` - Python control plane for install, status, onboarding, upgrade, rollback, diagnostics, and the interactive operator cockpit
- `scripts/license_*.py` - offline entitlement token tooling
- `docs/license-claims.md` - signed entitlement claim schema and internal issuance commands
- `docs/upgrade-runbook.md` - connected and air-gapped upgrade/rollback runbook
- `docs/deployment-proxy.md` - opt-in local blue/green API proxy and cutover verification
- `docs/ai-model-onboarding.md` - customer-managed AI endpoint, model-profile, parser, qualification, and offline onboarding workflow
- `docs/security-content-delivery.md` - included, vendor-direct, customer-provided, and unavailable security-content delivery
- `docs/passkeys.md` - canonical public URL, automatic WebAuthn configuration, and safe hostname-change procedure
- `scripts/render_compose.py` - render pinned on-prem compose files from release manifests
- `scripts/build_offline_bundle.py` - build signed USB/offline install/upgrade bundles from a release manifest
- `scripts/build_local_release.py` - build a locally hosted on-prem release directory for VM validation
- `scripts/configure_logging.py` - audit logging defaults helper
- `scripts/render_logging_config.py` - render Vector config for optional audit log forwarding
- `templates/docker-compose.onprem.yml.tpl` - compose template rendered during install and upgrade

## Bootstrap And Updates

Release manifests may declare `targetProfile=onprem` or `targetProfile=saas`.
The CLI persists the installed profile and rejects a declared mismatch before
self-updating tooling, loading bundle images, or changing the stack. Manifests
from before this contract remain compatible and retain the signed license or
SaaS operator-token authorization boundary.

Bootstrap is for first install and recovery. Once `/usr/local/bin/packetsafari-ops`
exists, normal connected and SaaS updates should use `packetsafari-ops update`;
that command can now update the ops tooling first and then continue the app
release update.

Supported customer install entrypoints:

```bash
curl -fsSLO RELEASE/bootstrap.sh && sudo bash bootstrap.sh install --release-url RELEASE --license license-token.json
```

```bash
curl -fsSL "https://<portal-presigned-url>/bootstrap.sh" | bash -s -- install --bundle ./packetsafari-10.0.1-offline.tar.zst
```

```bash
sudo env HOME=/root packetsafari-ops
```

```bash
packetsafari-ops tui
```

After `install`, the setup wizard starts automatically in an interactive terminal
(`packetsafari-ops setup` runs or resumes it later). It asks for the public URL,
connectivity policy, identity, mail, the AI model server (approving its egress
and testing the connection in the same step) and the first administrator, then
applies the configuration, restarts the stack and prints a readiness summary.
`setup --answers answers.json --non-interactive` repeats an install unattended;
`setup --export-answers answers.json` writes that file from a finished setup
with secrets blanked.

Fresh installs keep all persistent data under one data root, by default
`/var/lib/packetsafari` (`install --data-root`). `packetsafari-ops storage show`
prints what lives where and what to mount and back up; `packetsafari-ops backup`
takes a full backup; `storage migrate` moves an older install's Docker volumes
under a data root. Installs made before Ops 0.3.0 keep their Docker volumes
until migrated.

The interactive operator uses staged Consola/Clack-style prompts without an
external UI dependency. Arrow keys move, Enter opens the highlighted area or
action, and Esc returns or exits. Completed navigation and deployment context
collapse into `◇` summary rows instead of a full-screen tree.

```bash
packetsafari-ops update
```

```bash
packetsafari-ops upgrade --bundle /media/usb/packetsafari-10.0.1-offline.tar.zst
```

```bash
packetsafari-ops rollback
```

Pass environment variables to the bootstrap with `sudo env NAME=value ... bash`, not `sudo -E`: Ubuntu 26.04 ships sudo-rs, which ignores `-E`.

For recovery, or before the installed wrapper exists, the same actions can be
launched through bootstrap:

```bash
curl -fsSL "https://<portal-presigned-url>/bootstrap.sh" | sudo bash -s -- update
```

```bash
curl -fsSL "https://<portal-presigned-url>/bootstrap.sh" | sudo bash -s -- upgrade --bundle ./packetsafari-10.0.1-offline.tar.zst
```

`bootstrap.sh` first looks for `bootstrap-manifest.json` and
`packetsafari-onprem.tar.gz` next to the script. If those files are present, it
uses them without reaching GitHub or another public location. Otherwise it
downloads the full on-prem bundle, verifies the on-prem tooling archive and
Python CLI checksums from `bootstrap-manifest.json`, and launches the operator
CLI directly with `python3`.

The repository defaults point at the public GitHub repo for development and
emergency recovery. Production installers should be pinned to an authenticated
release location, not a mutable public branch. The SaaS customer portal mints
short-lived download URLs for `bootstrap.sh`, `packetsafari-onprem.tar.gz`,
release manifests, verification material, and offline bundles.

A self-contained release directory for local HTTP, private S3, or removable
media should contain at least:

```text
bootstrap.sh
bootstrap-manifest.json
packetsafari-onprem.tar.gz
release-manifest.json
release-public.pem
packetsafari-<version>-offline.tar.zst
```

Bootstrap supports private HTTP/HTTPS download sources through environment variables:

```bash
export PACKETSAFARI_ONPREM_RAW_BASE=https://downloads.example.com/packetsafari/onprem/10.0.1
export PACKETSAFARI_ONPREM_ARCHIVE_URL=https://downloads.example.com/packetsafari/onprem/10.0.1/packetsafari-onprem.tar.gz
export PACKETSAFARI_ONPREM_BOOTSTRAP_MANIFEST_URL=https://downloads.example.com/packetsafari/onprem/10.0.1/bootstrap-manifest.json
export PACKETSAFARI_ONPREM_BEARER_TOKEN="$TOKEN"
curl -fsSL "$PACKETSAFARI_ONPREM_RAW_BASE/bootstrap.sh" | sudo env PACKETSAFARI_ONPREM_RAW_BASE="$PACKETSAFARI_ONPREM_RAW_BASE" \
  PACKETSAFARI_ONPREM_ARCHIVE_URL="$PACKETSAFARI_ONPREM_ARCHIVE_URL" PACKETSAFARI_ONPREM_BOOTSTRAP_MANIFEST_URL="$PACKETSAFARI_ONPREM_BOOTSTRAP_MANIFEST_URL" \
  PACKETSAFARI_ONPREM_BEARER_TOKEN="$PACKETSAFARI_ONPREM_BEARER_TOKEN" bash -s -- install \
  --bundle https://downloads.example.com/packetsafari/releases/packetsafari-10.0.1-offline.tar.zst \
  --download-bearer-token "$TOKEN"
```

Use `PACKETSAFARI_ONPREM_BASIC_AUTH=user:pass` or `PACKETSAFARI_ONPREM_DOWNLOAD_HEADER='x-api-key: ...'` when the hosting layer uses basic auth or a custom header. The same request options are available to `packetsafari-ops install` and `upgrade` as `--download-basic`, `--download-bearer-token`, and repeatable `--download-header`.

For signed HTTP(S) URLs, set `PACKETSAFARI_ONPREM_ARCHIVE_URL` and
`PACKETSAFARI_ONPREM_BOOTSTRAP_MANIFEST_URL` to the individual signed object
URLs. The bootstrap script does not require a public bucket; production release
downloads should come from the authenticated PacketSafari portal and
CloudFront-signed URLs, not raw S3 object access.

## Host Prerequisites

- Ubuntu Server 24.04 LTS or newer
- Docker and the Docker Compose plugin installed
- `curl`, `python3`, `tar`, `openssl`, and `zstd` available on the host
- write access to the managed runtime root (default: `/opt/packetsafari`)
- network access to the authenticated release URLs for connected installs, or local/USB access to the offline bundle
- a customer-managed compatible AI endpoint, credentials, and compute for PacketSafari Agent operation
- enough disk for the bundle, image load, database, captures, and rollback snapshots

Supported single-node floor:

- CPU: 2 vCPU
- RAM: 16 GiB
- Disk: 20 GiB free on the data disk (enforced; below it the storage check refuses)
- Architecture: must match the release artifact, for example `linux-arm64` requires an ARM64 host

Recommended starting point for small production deployments:

- CPU: 4 vCPU
- RAM: 16 GiB
- Disk: 100 GiB free under `/var/lib` (below it `doctor` and the storage check warn); more if you keep many captures

Heavy PCAP ingestion benefits directly from CPU and memory. For frequent large captures or multi-user analysis, start at 4-8 vCPU and 32 GiB RAM, then use `packetsafari-ops tune --apply` after resizing so `app`, `packet-engine`, and PostgreSQL limits match the host. `packetsafari-ops status`, `update`, `upgrade`, and `tune` report a stale-sizing warning when the saved runtime sizing was generated for a different CPU or RAM shape.

Bootstrap installs these packages automatically on Ubuntu when it is run as root. To install them manually, or to disable automatic package installation with `PACKETSAFARI_ONPREM_INSTALL_HOST_DEPS=false`, use:

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 zstd tar openssl curl python3
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

Log out and back in after adding the user to the `docker` group, or run
deployment commands with `sudo`.

Expose only the ports needed for the deployment:

- `22/tcp` for operator SSH
- `80/tcp` and `443/tcp` via `proxy` when TLS is enabled (plain HTTP defaults to `127.0.0.1:3000` loopback-only unless explicitly exposed)
- `8080/tcp` and `4448/tcp` only where the deployment proxy is the ingress (static SaaS)

Only the edge `proxy` (or deployment proxy) publishes host ports. `app`, `packet-engine`, `agent-runner`, `script-sandbox`, PostgreSQL, and `egress-proxy` publish none; they sit only on internal Docker networks (`egress-proxy` is the sole outbound path).

The edge `proxy` and `app` proxy browser WebSocket traffic from the same-origin `/packet-ws`
path to the internal engine service (`packet-engine`). It is the
only container with native packet engines. Do not expose `4448/tcp` publicly. Set
`NUXT_PUBLIC_PACKET_WS_URL` only when an exceptional deployment intentionally
bypasses that proxy and provides its own externally reachable `ws://` or
`wss://` endpoint.

## Runtime Layout

The installer manages host state under `/opt/packetsafari` by default:

- `state/` - deployment state, release manifests, license token, helper status
- `env/` - managed `runtime.env`
- `compose/` - rendered compose bundle
- `secrets/` - reserved for host-managed secret material and future file-backed workflows
- `backups/` - upgrade and rollback snapshots
- `tmp/` - temporary offline bundle extraction and split-file reassembly
- `tooling/onprem/` - installed Python operator bundle
- `bin/packetsafari-ops` - stable local command that runs the installed operator tool through `python3`

That host runtime root is bind-mounted into the app containers at `/storage/onprem`, so host tooling and the running PacketSafari services operate on the same state files.

## Python CLI / Menu

Primary commands:

```bash
sudo env HOME=/root packetsafari-ops
packetsafari-ops install --license /path/to/license-token.json --non-interactive
packetsafari-ops install --bundle /media/usb/packetsafari-10.0.1-offline.tar.zst --connectivity-policy airgapped
packetsafari-ops status --json
packetsafari-ops tui
packetsafari-ops upgrade
packetsafari-ops upgrade --bundle /media/usb/packetsafari-10.0.1-offline.tar.zst
packetsafari-ops rollback
packetsafari-ops onboard schema
packetsafari-ops config show
packetsafari-ops egress list-intelligence-hosts
packetsafari-ops egress approve-intelligence-host --url https://feeds.example.com
packetsafari-ops egress list-ai-hosts
packetsafari-ops egress approve-ai-host --url https://llm.example.com/v1
packetsafari-ops egress approve-ai-host --url https://llm.example.com/v1 --organization-id TEAM_ID
packetsafari-ops egress remove-ai-host --url https://llm.example.com/v1 --organization-id TEAM_ID
packetsafari-ops egress list-identity-hosts
packetsafari-ops egress approve-identity-host --url https://identity.example.com
packetsafari-ops egress sync-identity-hosts
packetsafari-ops egress mode unrestricted
packetsafari-ops egress mode allowlist
packetsafari-ops iam show-initial-admin-command --email admin@example.com
packetsafari-ops diagnostics restart
```

The shared-SaaS egress overlay includes `disposable.github.io:443` for the
daily signup disposable-email list refresh. Rendering applies both the
security-intelligence approval baseline and the IronProxy route. On-prem and
dedicated profiles do not receive this SaaS-only destination. Existing hosts
missing it can use `egress approve-intelligence-host --url https://disposable.github.io`;
the explicit approval is preserved across subsequent configuration renders.

AI and identity approvals are host-only operations, also available to SaaS
platform operators. SaaS endpoints must use public HTTPS destinations. On-prem
endpoints may use customer-network addresses and HTTP. Metadata, loopback, and
link-local destinations are rejected. Use `--organization-id` for a SaaS AI team;
omitting it grants deployment-wide application access. Removing the last scoped
AI grant removes the destination unless another purpose or baseline retains it.
Identity approvals apply deployment-wide. `--base-url` is an alias for `--url`.
`egress sync-identity-hosts` derives the identity hosts from the SSO settings in
runtime.env (OIDC issuer or SAML metadata URL) and, when the stack runs, the JWKS
and token endpoint hosts from the OIDC discovery document read through the egress
proxy; hosts already approved are left alone, so it is safe to rerun. The setup
wizard runs it after the identity step. `doctor` reports `idp_reachable_through_proxy`
(a warning, never blocking): it fetches the discovery or metadata URL through the
proxy from the app container's network namespace and, when the proxy refuses,
names the refusing transform from the proxy's audit log (`rejected_by`, normally
`allowlist`) and the refused host. It also flags `PACKETSAFARI_EGRESS_NO_PROXY`
entries that are not compose-internal names.
The commands preserve unrelated proxy transforms and do not extend secret
injection to approved hosts. Configure the destination's own API key.

The application’s **Admin → Outbound access** page is read-only. It shows
configured policy, not confirmed runtime enforcement. After approval, use the
feature's connection test to check actual access. Updating configuration restarts
Iron Proxy only if it is running; no services are started by approval commands.

Egress mode defaults to `allowlist`. Customer-operated on-prem deployments may
explicitly select `unrestricted`; proxy-routed HTTP(S) traffic still traverses
IronProxy and remains logged, but destinations outside the allowlist are
permitted and recorded as warnings. Direct arbitrary-protocol egress remains
impossible: app containers sit only on internal Docker networks, and only
`egress-proxy` has a route out. Select `allowlist` to restore default-deny
enforcement. The selected mode is retained across upgrades. SaaS deployments
cannot select unrestricted mode.

The installed wrapper is written to `/opt/packetsafari/bin/packetsafari-ops` during install and does not require the operator to create a venv manually.

## Operator Workflow

- `install` validates the signed license token, writes runtime state under the managed root, installs the Python bundle, renders compose and logging config, and starts PacketSafari in onboarding mode.
- `install --bundle` performs a fresh air-gapped install from a signed bundle, loads image archives locally, and starts Compose with `--pull never`.
- A bare `packetsafari-ops` invocation in an interactive terminal opens the
  operator cockpit. `packetsafari-ops tui` remains an explicit alias. Bare
  non-interactive invocations print command help and exit instead of waiting
  for terminal input.
- The cockpit summarizes the detected profile, installed application and ops
  versions, backup/rollback state, and session health. It exposes connected
  update checks, profile-safe updates, explicit inline backups, guarded
  unbacked updates, signed offline bundles, rollback, readiness checks,
  bounded logs, service operations, sizing, signed security content,
  configuration, onboarding, and access helpers.
- Opening the cockpit never contacts a release channel automatically for
  customer on-prem or air-gapped profiles, preserving that deployment
  boundary. A detected PacketSafari-operated SaaS profile checks its private
  signed release channel and local deployment health in the background so the
  opening dashboard can show application and ops-tool targets without blocking
  navigation.
- External backup proofs are reported as ready or stale against the same
  180-minute default enforced by the SaaS update workflow. Restore verification
  and freshness are shown separately; an old `verifiedRestore` flag never
  appears as current update readiness.
- Mutating cockpit actions run through the existing `packetsafari-ops`
  transaction path. Tooling self-update/re-exec, manifest and bundle
  verification, entitlement, backup policy, migrations, health checks,
  promotion, rollback, and image-retention rules therefore remain identical
  to their command-line equivalents.
- Deployment rendering fingerprints IronProxy's generated startup policy. If
  the effective allowlist changes, the transaction stops and starts
  `egress-proxy` so the running in-memory policy matches the promoted file;
  the final update receipt reports the configuration reload.
- Cockpit configuration and onboarding views never print managed runtime
  secret values. Password entry is masked, signed URL query strings are
  removed from rendered summaries, and the unbacked update and rollback
  actions require explicit typed acknowledgements.
- **Configuration → Configuration overview** shows the effective deployment
  profile and application mode, enabled feature flags, configured/defaulted/
  unset variables, missing required values, IronProxy state, and the effective
  purpose-scoped egress allowlist. It is generated from the release's canonical
  environment catalog; secrets and uncatalogued values are always rendered as
  `********`. Use `packetsafari-ops config overview` for the same secret-safe
  data as JSON.
- Managed update completion screens report application and ops-tool before/after
  versions, changed services, verification outcome, and rollback capability.
  Failures retain the latest helper/recovery state instead of only displaying a
  generic command failure.
- When `PACKETSAFARI_DATA_ROOT` or `~/packetsafari-data` exists, the menu defaults to that local dev layout. Otherwise it defaults to `/opt/packetsafari`.
- The setup wizard uses the local `/api/v2/onprem/onboarding/*` APIs (schema, draft, validate, finalize, ai-test). The **Setup & access** menu runs or resumes it and offers **Approve and test AI endpoint**; `onboard schema` still prints the raw schema for support.
- Generated-capable internal deployment secrets are now registry-driven. The onboarding schema distinguishes generated-capable platform secrets from manual-only external credentials.
- Finalizing onboarding writes the managed `runtime.env` and flips the deployment out of onboarding mode on the next restart; the wizard performs that restart, waits for the doctor and creates the first administrator itself.
- The public HTTPS URL entered during onboarding automatically owns the WebAuthn origin and relying-party ID; see `docs/passkeys.md` before enrolling passkeys or changing the hostname.
- `update check` discovers the configured release-channel manifest and reports app and ops tooling availability.
  Current/target releases include their manifest bundling timestamp, UTC display
  and age; missing legacy dates remain unknown. Update preflight prints elapsed
  progress to stderr every five seconds, leaving JSON stdout intact. `--quiet`
  suppresses progress. This does not bypass signature or host checks.
- `update` downloads the configured release-channel manifest, self-updates `packetsafari-ops` when the manifest advertises newer tooling, re-execs the updated CLI, and then runs the same transaction as `upgrade --manifest`.
- In an interactive terminal, `update` prints a concise plan before mutation
  showing the application/backend and ops-tool version transitions, changed
  services, profile/channel/platform, backup policy, sanitized source, and host
  warnings. Successful OpenSSL verification is folded into one release-
  signature row instead of leaking duplicate subprocess chatter. It ends with
  an explicit succeeded/current/failed summary covering
  installed versions, health verification, rollback capability, and image
  cleanup. The final result payload remains JSON in non-interactive use; pass
  `--json` to request that payload explicitly in a terminal.
- `healthcheck` runs deployment readiness checks and Docker image-retention guidance without applying a release.
- `doctor` validates the manifest profile and the declared
  `PACKETSAFARI_CONNECTIVITY_POLICY`. Air-gapped deployments require local AI
  or all AI disabled and reject known Internet-backed runtime features.
- `install --license` and bare `upgrade` use the same default release-channel
  manifest discovery. Pass `--manifest` only for a pinned file/URL, staging
  channel, or customer-specific manifest.
- `upgrade --manifest` runs a connected upgrade: validate the manifest, verify the license, stop only services whose manifest image changed, back up PostgreSQL and `/storage`, pull the target images, render Compose, run migrations from the target backend image, start with `--pull never`, run health checks, and promote only after success.
- `upgrade --bundle` runs the same transaction without network access: verify `checksums.txt.sig`, verify all file checksums, load Docker images from the bundle, retag them as local `packetsafari/<service>:<version>` images, render Compose to those local refs, and start with `--pull never`.
- `rollback` restores the latest full snapshot, including PostgreSQL and `/storage`. Legacy metadata-only snapshots are still supported but are reported as metadata-only restores.

## Current Validation Status

As of May 12, 2026, the on-prem path has been validated on disposable Ubuntu
ARM64 EC2 hosts:

- fresh `install --bundle` from a local signed `10.0.0-beta.14` offline bundle
- automatic Ubuntu Docker/Compose host dependency installation through bootstrap
- onboarding, first admin creation, browser login, UI upload, complete indexing,
  packet stats, enriched connections, upload insights, and security scan output
- synthetic `10.0.0-beta.15` `upgrade --bundle` migration-failure simulation
  with inline backup and automatic restore of PostgreSQL and `/storage`

The `10.0.0-beta.15` bundle was generated only to exercise rollback mechanics.
It was not a product release. Repeat the failure drill for each real customer
release candidate.

## Single-Host SaaS Upgrade Profile

`packetsafari-ops` also runs the transaction engine for PacketSafari-operated
single-EC2 SaaS hosts. The normal SaaS host update is one command:

```bash
sudo env HOME=/root packetsafari-ops update
```

On a SaaS host, the command infers `profile=saas`, downloads the private release
manifest from
`s3://packetsafari-release-channels-166826692770/channels/saas/stable/linux-arm64/release-manifest.json`
and its adjacent `.sig` with the EC2 instance role, verifies the manifest with
the public release key bundled into `packetsafari-ops`, then updates the tool
from the verified `tooling.archiveUrl` and checksum when needed. Only after that
does it pull ECR images, apply migrations, restart services, health-check, and
promote.

SaaS-specific safety rules:

- `/opt/packetsafari/secrets/saas-operator-token` must be installed.
- The EC2 role must have private release-channel `s3:GetObject` access.
- No long-lived AWS keys, signing keys, or upstream API secrets should be copied to the host.
- `--backup-mode require-recent` is the default for SaaS.
- Managed SaaS `packetsafari-ops update` defaults to no local data backup, warns about the rollback limitation, and requires interactive confirmation. Non-interactive automation retains the explicit `--allow-unbacked-upgrade` acknowledgement.

Useful SaaS commands:

```bash
sudo env HOME=/root packetsafari-ops update check
sudo env HOME=/root packetsafari-ops update
sudo env HOME=/root packetsafari-ops healthcheck --profile saas
sudo env HOME=/root packetsafari-ops rollback --profile saas
```

For on-prem connected updates, the public release channel remains:

```text
https://releases.packetsafari.com/channels/<profile>/<channel>/<platform>/release-manifest.json
```

Override `PACKETSAFARI_UPDATE_MANIFEST_URL` or `PACKETSAFARI_UPDATE_BASE_URL`
only for staged/private/customer-specific manifests.

All connected manifest sources require a detached signature. The normal source
is the manifest path or URL plus `.sig`. If a private manifest URL has a query
string whose authorization does not cover the sibling object, also pass its
separately authorized URL with `--manifest-signature`.

`doctor --profile saas` checks product readiness, not just Docker liveness. It
verifies required SaaS env such as `PACKETSAFARI_PUBLIC_BASE_URL` and
`PACKETSAFARI_PADDLE_WEBHOOK_SECRET`, plus upstream OpenAI/Paddle keys from
`env/ironproxy.env`. `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, and `PACKETSAFARI_PADDLE_API_KEY` should
be real only in that ironproxy env file; backend/worker should receive proxy
placeholders from `env/runtime.env`. The doctor also probes backend
health/config, checks frontend `runtime-config.json`, and inspects Compose
service state. SaaS upgrades run this readiness check after startup and before
release promotion.

The connected egress template supports both `openrouter.ai` and the exact EU
hostname `eu.openrouter.ai`. Both substitute the existing `OPENROUTER_API_KEY`
from `env/ironproxy.env`; no second key or wildcard host rule is needed. Complete
host approval with `packetsafari-ops egress approve-ai-host --url https://eu.openrouter.ai/api/v1`
and save the application connection in PacketSafari. This network setup does not
select a default model, enable AI in an air-gapped installation, or establish
EU processing/ZDR: configure and attest the provider account controls separately.
Existing installations need the updated operations templates applied through the
normal upgrade process; editing a connection alone does not update the proxy.

For every profile, doctor also reads intelligence updater state from the backend.

Signed data-only security content is updated independently from container releases:

See `docs/security-content-delivery.md` for the hybrid distribution policy,
vendor cost/licensing boundary, customer portal path, and air-gap workflow.

```bash
packetsafari-ops content check --pack 'https://authenticated.example/security-content.tar.gz'
packetsafari-ops content apply --pack 'https://authenticated.example/security-content.tar.gz'
packetsafari-ops content status
packetsafari-ops content rollback
```

Release images also contain a verified complete baseline for disconnected
startup. On fresh storage it is activated automatically. On an upgrade, startup
activates the embedded baseline only when it is a strictly newer sequence on the
same signed channel; it never downgrades or replaces a newer/operator-selected
channel. The previous generation remains available for rollback.

For an air-gapped host, transfer the same signed pack and use `content import
--pack ./security-content.tar.gz`. The installed PacketSafari release public key
verifies the manifest; each package is size-, digest-, schema-, and compatibility-
checked again inside the backend before activation. Content activation never scans
existing captures. Automatic upstream feed updates can remain disabled in an
air-gapped deployment without making `doctor` fail.
It reports enabled feeds, active versions, last success, next run, warnings, and
failures; an overdue scheduler, failed enabled feed, or stale automatically
managed content makes readiness fail. Intentionally disabled automatic updates
remain valid for air-gapped deployments and are reported as disabled.

Successful updates also record the deployed image ids. When old dangling Docker
images are detected and enough deployment history exists, `update` explains the
space impact and asks whether to remove images outside the current plus last two
recorded deployment image sets. Pressing Enter keeps them. Non-interactive runs
only report the condition unless `--prune-old-images` is passed. Use
`packetsafari-ops healthcheck --json` for automation-friendly reporting.

Successful on-prem updates also bound local full-backup growth. After release
promotion, the tool keeps the newest two verified inline PostgreSQL plus
`/storage` backups and always preserves the snapshot named by current rollback
state. It does not prune before promotion, after a failed upgrade, or based on
an incomplete backup. Configure the keep count (2–20) with
`PACKETSAFARI_BACKUP_RETENTION_KEEP_FULL`, or disable this cleanup with
`PACKETSAFARI_BACKUP_RETENTION_ENABLED=false`.

Install the operator token at `/opt/packetsafari/secrets/saas-operator-token`
and set the expected SHA-256 digest in the manifest at
`deploymentProfiles.saas.operatorTokenSha256`, or in
`PACKETSAFARI_SAAS_OPERATOR_TOKEN_SHA256`. Do not publish this material to
customer release artifacts.

The default external backup proof path is `/opt/packetsafari/state/latest-backup.json`.
An EC2 backup job should write this file only after the backup is complete and
restorable. A minimal proof file is:

```json
{
  "provider": "aws-ebs",
  "snapshotId": "snap-0123456789abcdef0",
  "completedAt": "2026-05-11T10:30:00Z",
  "verifiedRestore": true
}
```

The upgrade refuses to proceed when the proof is missing, empty, or older than
`--max-backup-age-minutes` (default: 180). To force the ops tool to take its own
PostgreSQL and `/storage` backup instead, run:

```bash
packetsafari-ops upgrade --profile saas --backup-mode inline --manifest ./release-manifest.json
```

Failure behavior is phase-aware:

- before migrations: restore the previous manifest, env, state, and compose files, then restart the previous release
- during or after migrations: restore PostgreSQL and `/storage` from the snapshot, then restart the previous release
- after a successful migration: rollback is treated as a restore operation unless a release has an explicitly tested down-migration path

For SaaS upgrades that use `--backup-mode require-recent`, automatic rollback
after a migration restores runtime metadata only. The operator must restore
PostgreSQL and `/storage` from the external backup before serving traffic.

## First Admin Creation

The setup wizard creates the first administrator after finalize and restart.
For recovery, or when setup was skipped, create it manually from inside the
`app` container:

```bash
docker exec -it packetsafari-app /packetsafari-api create-admin --email admin@example.com
```

## License Claims

On-prem licenses are signed offline entitlement tokens. Current tokens carry explicit claims for `agent_enabled`, `max_users`, `max_analysis_runs_per_month`, `max_quick_questions_per_month`, `max_prompt_coach_requests_per_month`, `offline_expiry`, `customer_id`, `deployment_id`, and `support_tier`.

Create and verify tokens with:

```bash
python3 scripts/license_create.py --private-key keys/license-private.pem --customer-id customer-acme --customer-email security@example.com --license-id lic-acme-001 --deployment-id dep-acme-prod --support-tier enterprise --max-users 25 --max-analysis-runs-per-month 100 --max-quick-questions-per-month 100 --max-prompt-coach-requests-per-month 500 --agent-enabled --days 365 --output /tmp/packetsafari-license-token.json
python3 scripts/license_verify.py --token /tmp/packetsafari-license-token.json --public-key keys/license-public.pem
```

Set all three monthly AI limits from the signed customer contract; the values above are examples. Use `-1` only when that category is contractually unlimited. Agent operation uses the customer-managed compatible AI endpoint, credentials, and compute; neither the license token nor an offline bundle supplies upstream AI capacity. See `docs/license-claims.md` for the full claim schema. The private signing key is internal-only and must never be installed on a customer host.

## Audit Logging Modes

Supported defaults:

- `stdout_json` - default customer ingestion path
- `forwarder_profile` - starts the optional `audit-forwarder` service with a rendered Vector config
- `custom_driver` - leaves routing to customer-managed Docker logging configuration

For automated installs, pass `--non-interactive` plus the audit logging flags to `packetsafari-ops install`.

## Release Manifest Shape

The installer expects `images` to be a flat map of digest-pinned image references:

```json
{
  "version": "10.0.1",
  "images": {
    "app": "registry.example.com/packetsafari/app@sha256:...",
    "packet-engine": "registry.example.com/packetsafari/packet-engine@sha256:...",
    "agent-runner": "registry.example.com/packetsafari/agent-runner@sha256:...",
    "postgres": "registry.example.com/packetsafari/postgres@sha256:...",
    "egress-ironproxy": "registry.example.com/packetsafari/egress-ironproxy@sha256:...",
    "proxy": "registry.example.com/packetsafari/proxy@sha256:..."
  }
}
```

`scripts/render_compose.py` also accepts the richer `imageDetails.*.image` form emitted by the app release helper, but the rendered compose bundle always uses plain Docker image references.

## Offline Bundle Shape

Air-gapped upgrades use one hybrid-signed archive (`Ed25519` + `SLH-DSA-SHA2-256s` FIPS 205 on `ng` releases) copied to the customer host:

```text
packetsafari-10.0.1-offline.tar.zst
  release-manifest.json
  images/
    app.tar.zst
    packet-engine.tar.zst
    agent-runner.tar.zst
    egress-ironproxy.tar.zst
    postgres.tar.zst
    proxy.tar.zst
  image-metadata.json
  checksums.txt
  checksums.txt.sig
  checksums.txt.slhdsa.sig
  license-token.json       # optional, for fresh install bundles
  license-public.pem       # development/local bundles only, never the production trust root
  release-public.pem       # optional copy of the verification public key
  release-slhdsa-public.pem
  tooling/
    packetsafari-onprem-<ops-version>.tar.gz
  sbom/
  release-notes.md
```

Large bundles may be split and copied as `packetsafari-10.0.1-offline.tar.zst.part-aa`, `.part-ab`, and so on. Pass any local part path to `packetsafari-ops upgrade --bundle`; the tool reassembles all matching parts, verifies the signature and checksums, then proceeds. Remote HTTP/HTTPS bundle URLs must point to the complete reassembled archive.

Offline bundles embed the on-prem operator tooling under `tooling/` and record
its path and checksum in `release-manifest.json`. Existing hosts can run
`packetsafari-ops upgrade --bundle ...` directly; the installed CLI updates
itself from the signed bundle before interpreting newer bundle semantics. Keep
the adjacent `bootstrap.sh` and `packetsafari-onprem.tar.gz` files for fresh
installs and recovery when the installed wrapper is missing or broken.

Build a bundle on a connected release workstation:

```bash
python3 scripts/build_offline_bundle.py \
  --manifest ./release-manifest.json \
  --release-notes ./release-notes.md \
  --sbom-dir ./sbom \
  --sign-key /secure/internal/release-private.pem \
  --output ./packetsafari-10.0.1-offline.tar.zst
```

## Local VM Release

For a Mac-hosted Ubuntu VM validation release from the app repo `main` branch:

```bash
python3 scripts/build_local_release.py \
  --app-root ../packetsafari \
  --output-dir /Users/otr/packetsafari-data/releases/local/10.0.0-beta.14
```

The command automatically builds and signs the security-content pack from
`/Users/otr/packetsafari-data/security-content/release/content-pack-build.json`
before verifying, embedding, and adding those exact bytes to the offline bundle.
The spec must reference frozen, reviewed local inputs; it never triggers hidden
feed downloads. Pass `--security-content-pack` only to use an already-built
reviewed pack instead.

Then serve the generated directory:

```bash
cd /Users/otr/packetsafari-data/releases/local/10.0.0-beta.14
python3 -m http.server 9000 --bind 0.0.0.0
```

On the Ubuntu VM:

```bash
export PACKETSAFARI_ONPREM_RAW_BASE=http://<mac-ip>:9000
export PACKETSAFARI_ONPREM_ARCHIVE_URL=http://<mac-ip>:9000/packetsafari-onprem.tar.gz
export PACKETSAFARI_ONPREM_BOOTSTRAP_MANIFEST_URL=http://<mac-ip>:9000/bootstrap-manifest.json
curl -fsSL http://<mac-ip>:9000/bootstrap.sh | sudo env PACKETSAFARI_ONPREM_RAW_BASE="$PACKETSAFARI_ONPREM_RAW_BASE" \
  PACKETSAFARI_ONPREM_ARCHIVE_URL="$PACKETSAFARI_ONPREM_ARCHIVE_URL" PACKETSAFARI_ONPREM_BOOTSTRAP_MANIFEST_URL="$PACKETSAFARI_ONPREM_BOOTSTRAP_MANIFEST_URL" bash -s -- install \
  --bundle http://<mac-ip>:9000/packetsafari-10.0.0-beta.14-offline.tar.zst \
  --bundle-public-key http://<mac-ip>:9000/release-public.pem \
  --allow-bundled-license-public-key
```

The local release helper intentionally generates development-only license and release signing keys under `/Users/otr/packetsafari-data/release-keys` by default, outside the distributable release directory. That is suitable for VM validation only. Customer releases must use PacketSafari-controlled signing keys and a customer-specific entitlement token from an authenticated distribution channel.
