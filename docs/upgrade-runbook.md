# PacketSafari On-Prem Upgrade Runbook

## Host Prerequisites

Use Ubuntu Server 24.04 LTS or newer for fresh install and deployment drills.

Supported single-node floor:

- CPU: 2 vCPU
- RAM: 16 GiB
- Disk: 20 GiB free on the data disk (enforced; below it the storage check refuses)
- Architecture: match the release artifact, for example `linux-arm64` requires an ARM64 host

Recommended small-production baseline:

- CPU: 4 vCPU
- RAM: 16 GiB
- Disk: 100 GiB free under `/var/lib` (below it `doctor` and the storage check warn); more if you keep many captures

Large PCAP imports are CPU-bound during engine/index work (in the engine service, `packet-engine`) and memory-sensitive during worker materialization. For frequent large captures, use 4-8 vCPU and 32 GiB RAM or larger, then run `packetsafari-ops tune --apply` after host resizing. If the host was resized but tuning was not reapplied, `packetsafari-ops status`, `update`, `upgrade`, and `tune` surface a stale-sizing warning with the saved and current host shape.

Install required packages:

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
- `3000/tcp` for the frontend if accessed directly
- `8080/tcp` for backend health/API if accessed directly

The frontend proxies browser WebSocket traffic from the same-origin `/packet-ws`
path to the internal engine service (`packet-engine`; `packet-gateway` before the
rename). Do not expose `4448/tcp` publicly. Set
`NUXT_PUBLIC_PACKET_WS_URL` only when an exceptional deployment intentionally
bypasses that proxy and provides its own externally reachable `ws://` or
`wss://` endpoint.

## Customer Commands

Security-content distribution and vendor licensing are documented in
`docs/security-content-delivery.md`. The hosted customer portal is linked from
**Account → On-prem releases** at `/app/account/releases`.

```bash
sudo env HOME=/root packetsafari-ops
packetsafari-ops status
packetsafari-ops update check
packetsafari-ops update
packetsafari-ops install --license ./license-token.json
packetsafari-ops install --bundle /media/usb/packetsafari-10.0.1-offline.tar.zst
packetsafari-ops setup
packetsafari-ops storage show
packetsafari-ops backup
```

Redis: customer on-prem deployments render plain Redis 8 (`noeviction`, no
modules). The PacketSafari-operated SaaS host still renders redis-stack with its
modules because its RDB may hold module-typed keys from the retired LangGraph
checkpointer; once a maintenance pass has swept them (`storage_cleanup`
reports the count) switch the SaaS default in
`packetsafari_onprem/compose_defaults.py` and update as usual.

```bash
packetsafari-ops upgrade
packetsafari-ops upgrade --manifest ./release-manifest.json
packetsafari-ops upgrade --bundle /media/usb/packetsafari-10.0.1-offline.tar.zst
packetsafari-ops rollback
```

On an interactive terminal, bare `packetsafari-ops` opens the operator
cockpit. It loads local state immediately and offers the same connected
check/update, signed offline bundle, backup, healthcheck, rollback, and
image-retention workflows as the commands below. Use the explicit commands for
automation and recovery shells.

For a detected PacketSafari-operated SaaS profile, the cockpit checks the
private signed release channel and local deployment health in the background.
Customer on-prem and air-gapped profiles never perform that automatic release
check. The dashboard evaluates external backup proof freshness against the
normal 180-minute limit and shows the exact application and ops-tool targets
before an update is confirmed.

`update check`, `update`, `install --license`, and bare `upgrade` are the
normal connected operator flow. `update apply` remains accepted for older
runbooks, but new docs and operator habits should use `update`. The tool still
uses a release manifest internally, but operators do not need to pass one each
time.

Interactive `update` prints an update plan before mutation with the current and
target application/backend versions, current and target ops-tool versions,
changed services, deployment identity, backup policy, sanitized release source,
and host warnings. After the transaction it prints a concise success, already
current, or failure readback with installed versions, health verification,
rollback capability, snapshot, and image-cleanup outcome. The final result
payload remains JSON in non-interactive use; use `update --json` to request it
explicitly in a terminal.

`bootstrap.sh` is for first install and recovery. It can launch `update`, but
the normal post-install command is the installed wrapper:

```bash
sudo env HOME=/root packetsafari-ops update
```

For on-prem connected updates, the default release channel is:

```text
https://releases.packetsafari.com/channels/<profile>/<channel>/<platform>/release-manifest.json
```

For PacketSafari-operated SaaS hosts, the host update is:

```bash
sudo env HOME=/root packetsafari-ops update
```

The host infers the `saas` profile from the installed SaaS operator token or
release manifest and reads the private release manifest from S3 with the EC2
instance role:

```text
s3://packetsafari-release-channels-166826692770/channels/saas/stable/linux-arm64/release-manifest.json
```

This uses the EC2 instance role directly; AWS CLI is optional because
`packetsafari-ops` has built-in SigV4 S3 fetching for the private manifest. Root
Docker still needs the ECR credential helper for image pulls. Do not use
workstation AWS keys, public SaaS manifests, or copied CloudFront signing
material to simplify this path.

The manifest also advertises the matching ops tooling archive. From ops version
`0.2.21`, `update` verifies the detached manifest signature before trusting that
archive URL or checksum. During the one-time upgrade from an older ops version,
the existing HTTPS/private-S3 plus checksum path installs and re-execs `0.2.21`;
the new CLI then verifies the manifest before any application release action.
Subsequent tooling self-updates are protected before download.

Every connected manifest must have an adjacent `release-manifest.json.sig`.
Local paths, S3 URIs, and HTTP(S) URLs without query strings derive that sibling
automatically. For an object-specific signed URL, pass the independently signed
signature URL explicitly:

```bash
packetsafari-ops update \
  --manifest-url 'https://downloads.example/release-manifest.json?manifest-token' \
  --manifest-signature 'https://downloads.example/release-manifest.json.sig?signature-token'
```

Use these environment variables only when testing a private/staged channel or a
customer-specific manifest:

```bash
export PACKETSAFARI_UPDATE_MANIFEST_URL='https://<portal-presigned-url>/release-manifest.json'
# or
export PACKETSAFARI_UPDATE_BASE_URL='https://downloads.example.com/packetsafari'
```

With a custom `PACKETSAFARI_UPDATE_BASE_URL`, the tool resolves:

```text
<base>/channels/<profile>/<channel>/<platform>/release-manifest.json
```

Examples:

```bash
packetsafari-ops update check --profile onprem --channel stable
packetsafari-ops update --profile onprem --channel stable
sudo env HOME=/root packetsafari-ops update check
sudo env HOME=/root packetsafari-ops update
sudo env HOME=/root packetsafari-ops healthcheck --profile saas
```

The managed interactive SaaS update defaults to no local PostgreSQL or
`/storage` backup. It prints the rollback limitation and requires typing `yes`:

```bash
sudo env HOME=/root packetsafari-ops update
```

Confirm an external VM/EBS backup exists when rollback safety matters. If
migrations run, metadata-only automatic rollback cannot restore PostgreSQL or
`/storage`. Non-interactive automation must still pass
`--allow-unbacked-upgrade` or set
`PACKETSAFARI_ALLOW_UNBACKED_UPGRADE=true`.

The cockpit exposes this as **Update without backup** under **Updates &
recovery**. It displays the target release and rollback limitation and requires
the operator to type `UNBACKED`; it never selects this mode by default.

## Configuration overview

Open **Configuration → Configuration overview** to inspect the effective host
configuration without revealing secrets. The paginated view reports deployment
identity, enabled feature flags, configured/defaulted/unset variables, missing
required values, IronProxy and upstream-proxy state, service egress modes, and
the installed purpose-scoped destination allowlist. Secret variables and
variables absent from the signed release catalog are masked as `********`.

For automation-friendly inspection, use:

```bash
packetsafari-ops config overview
```

New release manifests embed a value-free configuration catalog generated from
PacketSafari's canonical environment registry. Older manifests are reported as
partial and show only manifest-required and locally configured variables; the
cockpit never implies that such a fallback is a complete inventory.

## Host Hygiene Checks

`packetsafari-ops healthcheck` runs deployment readiness checks and adds Docker
image retention guidance. Successful upgrades record the image ids for each
deployed release. Cleanup then protects the current deployment plus the last two
recorded deployment image sets by default.

After `packetsafari-ops update` succeeds, the tool reports PacketSafari-managed
images outside the running-container and current-plus-two-deployment keep set.
This includes digest-associated images that Docker does not label as dangling.
On overlay2 hosts, the report calculates reclaimable bytes from the exact layer
references and Docker layer database instead of summing virtual image sizes.
In an interactive shell it
asks whether to remove them; pressing Enter keeps them. Scheduled or
non-interactive updates never remove images unless `--prune-old-images` is
passed explicitly.

Useful commands:

```bash
packetsafari-ops healthcheck
packetsafari-ops healthcheck --json
packetsafari-ops healthcheck --prune-old-images
packetsafari-ops update --prune-old-images
```

Avoid blind `docker image prune -a` on managed hosts. Digest-based Compose
deployments can leave rollback images untagged, so cleanup should use the
recorded PacketSafari deployment keep set instead of Docker tags alone.

Use `upgrade --manifest` when the host can reach the image registry and you want
to apply a specific manifest manually. Use `upgrade --bundle`
when the host is air-gapped. Split bundles are accepted by passing any
local `.part-*` file. HTTP/HTTPS sources are also accepted for complete
manifest and bundle archives:

```bash
packetsafari-ops upgrade \
  --manifest https://downloads.example.com/packetsafari/release-manifest.json \
  --download-bearer-token "$TOKEN"

packetsafari-ops install \
  --bundle https://downloads.example.com/packetsafari/packetsafari-10.0.1-offline.tar.zst \
  --bundle-public-key https://downloads.example.com/packetsafari/release-public.pem \
  --download-header "x-api-key: $TOKEN"
```

The preferred customer source is the authenticated PacketSafari portal at
`/app/account/releases`. The portal returns short-lived CloudFront signed URLs
for private release artifacts; the S3 bucket remains private and blocked from
public access. Customers can download the files first and copy them to the
on-prem host, or pass the signed HTTPS URL directly to `packetsafari-ops` when
the host has outbound access. Do not use public S3 objects or a mutable GitHub
branch as the production install source.

For self-contained local HTTP, private S3 directory sync, or removable-media
installs, place `bootstrap.sh`, `bootstrap-manifest.json`, and
`packetsafari-onprem.tar.gz` next to the release files. `bootstrap.sh` prefers
those adjacent files before using configured HTTP/HTTPS URLs, so an operator can
install from a copied release directory without depending on public GitHub.
Installed hosts should still use `packetsafari-ops update` or
`packetsafari-ops upgrade --bundle`; the bundle itself carries the matching ops
tooling.

## Single-Host SaaS Commands

For the current SaaS deployment model where PacketSafari runs on one EC2 host,
the normal path is still one command:

```bash
sudo env HOME=/root packetsafari-ops update
```

Use explicit `config`, `doctor`, `upgrade --manifest`, or `rollback --profile
saas` commands only for manual recovery, staged manifests, or lower-level
debugging.

The SaaS profile skips customer license entitlement checks only after the host
proves it is a PacketSafari-operated SaaS deployment. Install a high-entropy
operator token at `/opt/packetsafari/secrets/saas-operator-token`, then put its
SHA-256 digest in either the release manifest or the host environment:

Before promotion, SaaS upgrades run `doctor --profile saas`. The doctor check
rejects missing `PACKETSAFARI_PUBLIC_BASE_URL`,
`PACKETSAFARI_PADDLE_WEBHOOK_SECRET`, and missing upstream OpenAI/Paddle API
keys. Upstream `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, and `PACKETSAFARI_PADDLE_API_KEY` belong in
`env/ironproxy.env`, which is mounted only into `egress-proxy`; the
backend/worker runtime env should contain the proxy placeholders instead. The
doctor then probes backend health/config, frontend `runtime-config.json`, and
Compose service state. All deployment profiles also verify intelligence updater
freshness and scheduling. Automatic updates that are overdue, failed, or stale
block readiness; explicitly disabled updates remain valid for air-gapped use.

Both SaaS and on-prem upgrades also verify that the target worker has a live
Celery consumer for the `security` queue before promotion. Because that
consumer starts the intelligence scheduler asynchronously, the upgrade grants
only the security-consumer and intelligence-update checks a bounded startup
grace period using the configured health timeout. Missing configuration and
unhealthy backend, gateway, or Compose checks still fail immediately.
A timeout reports the underlying feed, scheduler, or consumer details instead
of only the check name.

When an active deployment exists, the upgrade runs its doctor before replacing
Compose or running migrations. Current hard failures stop there. A missing
security consumer or overdue intelligence refresh may proceed only because the
target is required to declare that consumer before services stop and prove it
live afterward; this lets the first corrected release repair older deployments
without weakening other preflight checks.

```json
{
  "deploymentProfiles": {
    "saas": {
      "operatorTokenSha256": "<sha256-of-token>"
    }
  }
}
```

Alternatively:

```bash
export PACKETSAFARI_SAAS_OPERATOR_TOKEN_SHA256="<sha256-of-token>"
```

Do not publish that token or hash to customer artifacts. This guard prevents a
customer from selecting `--profile saas` to bypass the on-prem license path.

The lower-level manual SaaS `upgrade` command keeps the out-of-band backup
policy. By default, it requires a fresh backup proof at
`/opt/packetsafari/state/latest-backup.json` before migrations run:

```json
{
  "provider": "aws-ebs",
  "snapshotId": "snap-0123456789abcdef0",
  "completedAt": "2026-05-11T10:30:00Z",
  "verifiedRestore": true
}
```

The proof file can also be supplied explicitly:

```bash
packetsafari-ops upgrade \
  --profile saas \
  --manifest ./release-manifest.json \
  --backup-proof /var/lib/packetsafari-backups/latest.json \
  --max-backup-age-minutes 120
```

If the EC2 host does not have a recent external snapshot, use an inline backup:

```bash
packetsafari-ops upgrade --profile saas --backup-mode inline --manifest ./release-manifest.json
```

Interactive managed `update` may proceed without a local data backup after its
warning and confirmation. Manual `upgrade` and non-interactive execution retain
their explicit acknowledgement requirements.

## Offline Bundle Requirements

```text
packetsafari-10.0.1-offline.tar.zst
  release-manifest.json
  images/
    frontend.tar.zst
    backend.tar.zst
    redis.tar.zst
    postgres.tar.zst
  image-metadata.json
  checksums.txt
  checksums.txt.sig
  license-token.json       # optional, for fresh install bundles
  license-public.pem       # development/local bundles only
  release-public.pem       # optional public verification material
  tooling/
    packetsafari-onprem-<ops-version>.tar.gz
  sbom/
  release-notes.md
```

The release manifest inside the bundle includes `tooling.archivePath` and
`tooling.sha256`, so `packetsafari-ops upgrade --bundle ...` can self-update
before applying the app release.

The host must already have the PacketSafari release public key at
`/opt/packetsafari/state/release-public.pem`, `/opt/packetsafari/secrets/release-public.pem`,
or the path passed with `--bundle-public-key`.

## Transaction Flow

Fresh `install --bundle` uses the same verification and image-loading path as
`upgrade --bundle`, but writes the initial active manifest and starts the stack
in onboarding mode.

1. Acquire an exclusive upgrade lock.
2. Verify the bundle signature and checksums, or copy the connected manifest.
3. Verify license expiry and release channel/version eligibility. A refusal names the fix:
   `packetsafari-ops license install <file>` with a licence that allows the target, then upgrade again.
4. Check `minUpgradeableFrom`, `upgradeableFrom`, and required env keys.
5. Stop only running services whose target manifest image changed.
6. Back up metadata, PostgreSQL, and `/storage`.
7. Pull connected images, or load offline image archives and retag them as local `packetsafari/<service>:<version>` refs.
8. Render the target Compose file.
9. Start PostgreSQL/Redis and run migrations from the target backend image.
10. Start all services with `docker compose up -d --pull never`.
11. Poll `http://127.0.0.1:8080/api/v2/health`.
12. Promote the release manifest only after health checks pass.

For `--profile saas --backup-mode require-recent`, step 6 records the verified
external backup proof instead of taking a local PostgreSQL and `/storage` dump.
The migration and promotion gates stay the same.

After a healthy on-prem release is promoted, `packetsafari-ops` retains the two
newest completed inline backups by default. A backup qualifies only when its
snapshot metadata records completion and its non-empty `postgres.dump` and
`storage.tar` are both present. The snapshot referenced by the current rollback
state is always protected, even when it falls outside the count-based keep set.
Failed, incomplete, external-proof, and unbacked metadata snapshots are never
treated as verified full backups and are not deleted by this rule. Retention is
not run during a failed upgrade or before promotion.

Set `PACKETSAFARI_BACKUP_RETENTION_KEEP_FULL` in the managed runtime env to a
value from 2 through 20 to keep more verified full backups. Set
`PACKETSAFARI_BACKUP_RETENTION_ENABLED=false` to disable automatic full-backup
retention. Invalid settings block cleanup without failing or rolling back an
otherwise successful release; the latest outcome is recorded in deployment
state under `backupRetention` and returned by the upgrade command.

## Failure Behavior

- Before migration: restore manifest, env, state, and Compose files, then
  restart the old release.
- During or after migration: restore PostgreSQL and `/storage`, then restart
  the old release.
- After a successful upgrade: `rollback` restores the latest full snapshot.
  Do not assume old containers can safely run against a newer schema.
- During or after a SaaS migration with `--backup-mode require-recent`: restore
  runtime metadata automatically, keep traffic stopped, and restore data from
  the external backup before restarting service.

## Upgrade Failure Drills

Run these only on disposable development hosts. The simulation flag is guarded
so it cannot be triggered accidentally in customer environments.

```bash
PACKETSAFARI_ENABLE_UPGRADE_SIMULATION=true \
  packetsafari-ops upgrade \
    --bundle ./packetsafari-10.0.1-offline.tar.zst \
    --bundle-public-key ./release-public.pem \
    --backup-mode inline \
    --simulate-failure-phase migration
```

The target release must be newer than the active release. If the same manifest
or bundle is already active, the upgrade correctly exits during preflight with
`Release is already active`; create a synthetic next-version bundle only on a
disposable host when testing rollback mechanics.

Supported phases are `preflight`, `compose`, `migration`, `healthcheck`, and
`promote`. Migration, health-check, and promotion simulations create a temporary
PostgreSQL table and `/storage/upgrade-simulated-corruption.txt` before failing.
After rollback, verify both are absent and the host is serving the previous
release:

```bash
packetsafari-ops status --json
docker exec packetsafari-postgres psql -U packetsafari -d packetsafari \
  -Atc "select coalesce(to_regclass('public.packetsafari_upgrade_simulated_corruption')::text, 'absent');"
docker exec packetsafari-backend test ! -e /storage/upgrade-simulated-corruption.txt
curl -fsS http://127.0.0.1:3000/api/v2/health
```

Storage backups must not contain `/storage/onprem`; that path is the host
runtime root bind-mounted into the app containers, not customer capture data.
Check the latest snapshot with:

```bash
latest="$(find /opt/packetsafari/backups -mindepth 1 -maxdepth 1 -type d | sort | tail -1)"
tar -tf "$latest/storage.tar" | grep -E '(^|/)onprem(/|$)' && echo "invalid backup"
```

If `docker compose stop` hangs on a service, `packetsafari-ops` enforces a
120-second host-side watchdog and falls back to `docker compose kill` for the
requested services before continuing rollback or upgrade. Normal container
shutdown uses each rendered service's `stop_grace_period`; the watchdog does
not override those service-specific grace periods.

## Current Validation Status

On May 12, 2026, a disposable Ubuntu ARM64 EC2 host completed a fresh
`install --bundle` from a signed `10.0.0-beta.14` offline bundle. The same host
then ran a synthetic `10.0.0-beta.15` migration-failure drill with
`--backup-mode inline`. The simulation created both the PostgreSQL marker table
and `/storage/upgrade-simulated-corruption.txt`, failed during migration,
restored the prior data snapshot, restarted the previous release, and preserved
the already indexed PCAP and post-index artifacts.

## Bundle Build

```bash
python3 scripts/build_offline_bundle.py \
  --manifest ./release-manifest.json \
  --release-notes ./release-notes.md \
  --sbom-dir ./sbom \
  --sign-key /secure/internal/release-private.pem \
  --output ./packetsafari-10.0.1-offline.tar.zst
```

For large media constraints:

```bash
python3 scripts/build_offline_bundle.py \
  --manifest ./release-manifest.json \
  --sign-key /secure/internal/release-private.pem \
  --output ./packetsafari-10.0.1-offline.tar.zst \
  --split-size-mb 3900
```
