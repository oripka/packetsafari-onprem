# Application generation updates

`deployment_proxy.py` controls a digest-pinned NGINX proxy. `rolling_update.py`
owns shared topology, activation and retained legacy recovery. Two procedures use
that runtime and one transaction journal: `fleet_update.py` replaces backend,
Celery worker, Agent stream gateway, Agent runner and Sharkd together;
`maintenance_update.py` drains and pauses the fleet for schema/shared-service changes.
New API-only transactions are retired; historical journals remain recoverable.

## Normal release workflow integration

The operator interface remains the existing two commands:

```bash
# App repository, local workstation: builds/publishes runtime and static frontend
./packetsafari-saas-release --fast
# Production host: applies the published signed release
sudo env HOME=/root packetsafari-ops update --backup-mode skip --allow-unbacked-upgrade
```

The backup flags explicitly acknowledge proceeding without a data backup made
by the updater. They do not certify an external backup. The app-owned
[SaaS release runbook](../../packetsafari/documentation/internal/5.release-and-deployment/3.saas-build-push-and-update.md)
owns publication, signatures, frontend/CloudFront and host update procedures.
This document owns the proxy transaction and its integration boundary.

The normal builder now records an image-derived `runtimeContract` in the signed
manifest. Ops 0.2.41 selects full-generation updates for this contract on an
activated host. It refuses partial promotion or silent maintenance fallback.
This implementation has local deterministic and real Celery transaction tests.
The first SaaS host adopted the proxy on 2026-09-25 with beta.133 and Ops
0.2.47. That qualifies the observed first-adoption path on that host, not a
subsequent production generation rollout or a three-second outage target.

| Component | Implemented behavior | Boundary |
| --- | --- | --- |
| Backend API | Candidate readiness, proxy switch, connection drain, retirement. | Compatible schema and same task protocol required. |
| Worker, Agent runner, Sharkd | Both generations run; TERM stops old Celery intake and waits for every worker child. Old runner/socket/workspaces and Sharkd remain until jobs and proxy connections drain. | No forced termination on timeout. External unmanaged consumers are outside this ownership contract. |
| Agent stream gateway | Separate generation; old gateway remains while old jobs and proxy connections exist. | Real Agent model-backed continuity remains unqualified. |
| Outbound proxy, Compose networks, deployment proxy | Reused when unchanged; changed image/configuration is rejected. | No overlap contract; explicit maintenance transition required. |
| Database, Redis, migrations | Shared and unchanged; no migrations in a generation update. | Schema drift is rejected, not declared compatible automatically. |
| Static frontend / CloudFront | Published by `--fast`, separately from host update. | Not atomic with host promotion; frontend/API overlap must remain compatible. Container-fronted on-prem fleets are rejected. |

All changed application images are prepared and identity-checked before promotion;
changes outside the supported cohort fail before switching. Old job failure,
restart or OOM is not successful drain. Exit 3 means pending drain: repeat the
same update to resume, without rebuilding/replacing the retained generations.
Exit 1 with `rolled_back` means verification failed and traffic returned to the
retained generation. Neither outcome advances installed release metadata.
Signed bundled intelligence is activated through the existing idempotent content
bootstrap after drain, before metadata promotion. The full storage initializer
and migrations are not run during overlap. No three-second downtime guarantee
has been established.

Full-release blue/green must drain every replaced container that owns active
work or connections, not only the HTTP backend. Stop assigning new work to the
retiring generation, verify replacements, and keep old workers, Agent runners,
Sharkd sessions, gateway streams and their required dependencies alive until
their work completes. HTTP connection drain is not evidence that background work
has finished. Stop old containers only after service-specific drain checks pass.
A timeout leaves them running and the release pending; do not silently fall back
to maintenance or force-stop tasks. Services without a safe overlap/drain contract,
including incompatible database changes, require an explicitly separate maintenance
decision. The default dev rebuild uses this same generation transaction when
shared configuration is unchanged; shared dev changes may use maintenance.

Before production activation, qualify the normal signed release/update path,
compatible and maintenance changes, failed readiness, failed post-switch checks,
interrupted recovery, uploads/streams and real continuing jobs, plus resource
headroom and ingress trust. Keep this boundary current when those checks pass;
local transport tests do not substitute for full-release qualification.

## Development

From the app repository:

```bash
./packetsafari dev rolling-enable   # one-time port transfer; briefly interrupts API
./packetsafari dev rebuild          # build/apply all regular dev images
./packetsafari dev update           # current images, no build
./packetsafari dev update --image backend-dev:latest
./packetsafari dev rolling-status
./packetsafari dev rolling-recover  # roll back an unfinished transaction
```

The proxy owns the existing API port 8080 and, after full-generation bootstrap,
Sharkd port 4448. The frontend's normal addresses stay unchanged. A legacy
API-only dev activation gets its full-generation topology through one maintenance
`dev rebuild`. Subsequent compatible application updates exercise the same
transaction as the host updater. `dev restart` also uses the update transaction.

For dependency/image changes, use one command:

```bash
./packetsafari dev update --build        # same as dev rebuild
./packetsafari dev update --build --all  # compatibility alias; --all unnecessary
```

First bootstrap transfers ports and may interrupt existing work. Once activated,
shared-service or immutable image schema/protocol changes use the shared maintenance
procedure: build first, pause ingress with HTTP 503, drain connections/jobs, apply
resolved images and migrations, verify and reopen. Force it with
`./packetsafari dev rebuild --maintenance`. Optional fixture/test profiles are
excluded. Pinned third-party images are reused, not rebuilt. Repeat the same
command after failure to resume its saved plan. `rolling-recover` safely aborts
application updates before commit; it cannot restore a database after maintenance.
The [development guide](../../packetsafari/documentation/DEVELOPMENT.md#development-updates)
owns the command reference. On 2026-09-24, the real dev stack completed a full
rebuild/bootstrap and a five-service generation update: 405 health probes saw
zero failures, with a 1.023-second proxy switch receipt. Preparation/drain/cleanup
took 58 seconds in total. This does not qualify production workload continuity.

A normal no-flag dev rebuild uses the managed topology. Do not run
the original Compose file directly against this running project: it would bypass
the proxy topology. The generated runtime is private, mode 0600, under
`$PACKETSAFARI_DATA_ROOT/runs/deployment-proxy/dev-runtime`; it contains resolved
configuration and secrets and must not be committed or attached to reports.
Dev source mounts are shared between slots, so these trials prove deployment
mechanics, not immutable production application-version isolation.

## Transaction

1. Keep the serving slot running while the inactive image starts. Disable automatic
   schema migration and database initialization in both API slots.
2. Compare Alembic and SQL model inputs, then require a direct HTTP 200 from the
   candidate health endpoint. Redirects and failures do not qualify.
3. Validate NGINX configuration, persist pending reload state, reload gracefully,
   and read back its generation through the loopback control listener.
4. Retain both slots until old NGINX workers drain. A timeout keeps the transaction
   pending; it never forcibly terminates an upload or stream. Another replacement
   is blocked. Recovery can return to the exact retained container instance.
5. Run post-switch health/doctor checks before promoting installed release metadata.
   Failed checks roll traffic back. Stop the old slot only after successful commit.

A journal tracks preparation, worker start, switch, drain, metadata commit and
cleanup. Repeat the exact update to resume full-generation transactions, including
an interrupted metadata commit or cleanup. Pending connected updates use the saved
exact manifest bytes and detached signature, reverified on each attempt; channel
discovery is deferred until completion. Offline bundles or older transactions
without a saved detached signature require the original signed upgrade/bundle input.
Resume reuses the saved target Compose plan without pulling images again. The
original backup policy is retained. Installed-release doctor checks do not run
against a half-completed transaction; the controller's identity, drain and target
verification checks remain authoritative. `update check` includes a preliminary
`deploymentPlan` explaining adoption, maintenance, generation update or pending resume.
Before metadata commit, recovery can abort: restore original traffic, stop candidate
intake, drain its jobs/connections, then retire dependencies. This also handles
failed readiness after a candidate worker accepted a job. Repeat recovery on exit 3.
Changed container identities fail closed, with two exceptions: a retiring
worker that restarted before its TERM request is re-armed and drained as its
current instance (it must still advertise the warm-drain supervisor), and a
retired dependency that restarted is stopped once its worker and proxy
connections have drained. A restart after the TERM request still fails closed.
Once commit begins, finish the update;
use a subsequent signed release for application rollback. Failed post-switch checks
use the same drain path automatically. Drain timeout retains both generations.
Do not delete state files to bypass drift, drain or recovery checks.

There is no automatic HTTP retry, request/response buffering or forced worker
shutdown deadline. Idle stream timeouts are 3600 seconds. Proxy restart preserves
routing but interrupts live connections. This single-host setup is not HA.

## Host activation and release contract

Host activation is opt-in. Local tests do not qualify the live CloudFront path;
verify the origin peer and public routes during first adoption.
It requires the signed installed manifest to include `images.proxy` (`images.deployment-proxy` in releases before the 2 Dec 2026 rename)
with a registry digest, the image-derived runtime contract, warm-drain worker
support and the internal (network-isolated) app network. Existing SaaS hosts
use one explicitly interrupting, resumable command to install these prerequisites
and activate the proxy with a reviewed ingress policy:

```bash
sudo env HOME=/root packetsafari-ops update --maintenance --backup-mode skip --allow-unbacked-upgrade --activate-deployment-proxy --ingress-policy /opt/packetsafari/state/rolling/ingress-policy.json
```

The command pins the signed release and policy in `state/rolling/activation.json`
before maintenance. If activation fails after the app is installed, repeat the
same command; it resumes activation without another maintenance replacement.
The merged Compose configuration, including dormant profiles and sizing overlays,
is checked before maintenance stops services and again before port transfer.
Do not delete the activation journal to bypass recovery. Existing API-only host
activations require a reviewed topology migration; do not hand-edit their state.
If a later signed Ops-only channel revision is needed while activation is pinned,
run `sudo env HOME=/root packetsafari-ops update --tooling-only` first, then
repeat the maintenance-and-activation command. Tooling-only verifies the same
application version and image digests and never replaces app containers.
The API and Sharkd origin ports transfer once; subsequent updates keep them stable.

After an update, check the host and public route with a freshly observed
CloudFront VPC origin ENI address:

```bash
sudo env HOME=/root packetsafari-ops verify-deployment --origin-peer-ip <current-VPC-origin-ENI-IP>
```

This checks the host doctor, live proxy generation, backend/worker/Sharkd/proxy
container image references against the installed manifest, public API health,
the unauthenticated Sharkd WebSocket authentication boundary, and the ingress
CIDR against the supplied origin IP as an exact `/32`. The Sharkd check expects HTTP 401 without
a token; it does not prove an authenticated WebSocket session. The origin IP
must come from a fresh AWS read, not an old deployment receipt. CloudFront
frontend publication and an authenticated Sharkd transaction remain separate
checks. An update writes `state/last-deployment-receipt.json` with app/Ops
versions, image references, release time, backup semantics, proxy generation,
bundled content/probe provenance and any measured internal switch time.
`verify-deployment` also includes the runtime intelligence-feed state returned
by the host doctor, separate from what was bundled. `trafficUnavailableSeconds` stays null
until independently measured at the public path; a proxy switch timer is not
an outage measurement. Image cleanup is advisory in update JSON and happens
only when `--prune-old-images` is explicitly passed.

The beta.133 first adoption used the existing CloudFront origin ports and
completed with 15/15 host doctor checks and a public API 200. An unauthenticated
WebSocket upgrade received the expected 401 through CloudFront. A 0.25-second
public API probe bounded the first-adoption traffic interruption at 21.917
seconds (last 200 at 09:02:01.174 UTC; next 200 at 09:02:23.306 UTC). Its
proxy activation phase took 14.622 seconds. Initial app maintenance on the
same day had a separate 48.249-second last-good/next-good bound (45.836
seconds between first and last failed samples). Neither is a
measurement of a future compatible rolling release. The host is single-node,
2 vCPU below the recommended 4-vCPU baseline, and a proxy restart interrupts
existing connections.

```bash
packetsafari-ops deployment-proxy enable --profile saas --manifest /path/to/signed-installed-manifest.json --ingress-policy /path/to/ingress.json
# Full-generation recovery: repeat the exact normal update command.
# Or abort an application transaction before metadata commit (repeat on exit 3).
packetsafari-ops deployment-proxy recover --profile saas
```

The normal signature, profile, entitlement, authorization and backup gates still
run before the rolling branch. A signed target must declare:

```json
{"runtimeContract":{"protocolVersion":1,"workerDrainVersion":1,"schemaInputs":"<SHA256 of image Alembic and SQL models>"}}
```

The builder reads this from both backend and worker images and requires equality;
resuming old images without the helper fails. Maintainers must bump protocolVersion
for incompatible task/interprocess messages. Matching hashes do not prove semantic
compatibility by themselves. All five application images must be digest-pinned;
the gateway inherits backend when omitted. Changes outside this cohort, deployment
profiles, required environment, incompatible schema or frozen runtime configuration are rejected.
Inline backups and skipped health checks are rejected for overlapping application
updates. For explicit maintenance on an activated fleet, use the usual update
command plus `--maintenance` and the chosen backup policy. The controller pauses
new ingress with HTTP 503, waits for existing proxy connections and warm worker
drain, then runs the existing backup, rendering, migration and verification owners.
Inline backups are supported after drain. It retains generation mode afterward.
Timeout leaves ingress paused and dependencies alive; repeat update to resume.
Startup/migration failures retain their saved plan. Verification failure re-pauses
ingress. Maintenance never automatically rolls back database changes: resume forward
or use the established backup restoration procedure. This is an interruption, not
general on-prem full-stack zero-downtime support.

### Reviewed online schema migrations (Ops 0.2.57)

The image contract also includes `schemaMigrations`: migration file hashes,
revision/parent relationships, and a hash of the migration environment. The
signed release binds this metadata for both backend and worker. Existing history
must remain identical, with a single head and linear additions. Each new migration
must explicitly declare the literal `rolling_compatible = True`; omission requires
maintenance. This is a reviewed compatibility assertion, not an SQL safety detector.

Use expand/apply/contract: add nullable columns or independent tables that old code
tolerates, roll out code using them, then remove obsolete fields in a later release
only after verifying the retiring API **and all jobs/workers** no longer need them.
Review every intermediate revision, locking, execution time, and rollback behavior.
Do not mark table rewrites, large backfills, external side effects, manual commits,
or Alembic autocommit blocks compatible. Run backfills as separately controlled work.
Never annotate or rewrite historical migrations to bypass the check.

On an activated compatible fleet, the usual `update` command applies these migrations
from the immutable target image before starting replacement services. Old traffic
and workers remain active. `update check` lists `deploymentPlan.onlineMigrations`.
From Ops 0.2.58, both the normal JSON-output update and the human plan explain
the strategy on stderr, including the exact online revisions and that no
`--maintenance` flag is needed. `interruption: none-planned` describes intent,
not a guarantee. An incompatible signed release reports `interruption: required`,
prints `WARNING: maintenance required` with the reason, and stops before service
replacement. Repeat the same command with `--maintenance` and its existing source
and backup options only when that interruption is intended. No silent SaaS
maintenance fallback is introduced.
Unchanged migration history with model-only changes needs no SQL; model compatibility
still requires normal application review. Legacy manifests can acquire metadata only
with identical schema inputs. Changed migration environment or missing baseline
metadata requires maintenance. Installing this implementation initially requires
maintenance because it also fixes URL escaping in the migration environment.

The database must be at the signed source revision, or already at the exact target
for an idempotent retry. An advisory lock excludes concurrent upgraders; DDL uses a
100 ms lock timeout and 30 s statement timeout. These limits bound waiting, not a
universal zero-latency guarantee. A failure retains the `migrating` journal while
the old generation serves: inspect the error, resolve contention, and repeat the
same update. An existing named migration container blocks resume/abort until the
operator establishes its state; retries never replace an unknown active process.
Application rollback leaves compatible schema additions in place. Database downgrade
is never automatic. Nontransactional changes are outside this contract.

Source mounts over migration/application code are refused for online SQL. Normal
hot-reload dev rebuilds therefore use maintenance for schema migrations; immutable
local fixture images exercise the production flow. The on-prem CLI retains its
maintenance selection; this change does not enable online on-prem updates.
Shared infrastructure changes still require maintenance.

For the isolated PostgreSQL + HTTP + Celery fixture, set
`PACKETSAFARI_TEST_ONLINE_SCHEMA_IMAGE` to a locally available current worker image
and run `scripts/test_fleet_update_local.py`. It creates immutable local test images
and a disposable database without published database ports, verifies old jobs finish
before retirement, and retains results below the external data root. It never
publishes a release or modifies the development/production database.

### On-prem update default

From Ops 0.2.52, `packetsafari-ops update` and `upgrade --bundle ...` select
maintenance automatically for the onprem profile, including container-fronted
installations. No CloudFront, AWS address lookup, or proxy activation is required.
`update check` reports this choice before applying it. Inline backup remains the
default; entitlement, signatures, readiness and recovery checks still apply.
Services are interrupted. Hosts without an activated fleet can interrupt jobs
and connections; activated fleets use the existing maintenance drain controller.
An already pending fleet transaction retains its original controller when resumed.
SaaS still requires explicit `--maintenance` for interrupting application updates.

### Engine service rename (packet-gateway to packet-engine)

A release that names a `packet-engine` image renders the engine service as
`packet-engine` (container `packetsafari-packet-engine`, green copy
`packet-engine-green`): it runs standalone (no backend package, no database
settings; capture access is checked with the backend of its own generation), and
the worker, which no longer has an engine, forwards to it. The old host name
`packet-gateway` stays as a network alias of the base engine service for one
release; green copies never carry it. Releases that name a `packet-gateway`
image, or no engine image at all (built before releases shipped one; the worker
then carries the engine), keep their old topology. A manifest built after that
point without any engine image is refused.

The first update across the rename changes service definitions, so it is never a
fleet update: the strategy check reports `maintenance-required` before anything
is replaced (SaaS: repeat with `--maintenance`; on-prem selects maintenance by
default). Maintenance stops and removes the old `packet-gateway` containers while
the old Compose file still names them, then starts `packet-engine` on the same
static addresses (172.20.0.23, green 172.20.0.31). Hosts without an activated
fleet remove the old container after the target Compose file is rendered and
before the backup. A rollback across the rename removes the newer container the
same way. The doctor check is now named `packet_engine`.

## Network isolation instead of the egress DNS and firewall helpers

From 1 Dec 2026 the template has no `egress-dns` and no `egress-firewall`. The app network
`packetsafari` is `internal: true` (no route out), `egressclients` (internal) connects
`egress-proxy` with backend and worker, `egressmon` is the proxy's only outside network,
and only the frontend and the deployment proxy publish host ports; they also join `edge`, which
has no NAT. Backend, engine service, PostgreSQL and Redis publish nothing. Proxy activation therefore
no longer takes the backend's or the engine's published port: the deployment proxy publishes 8080 and
(without a frontend container) 4448 itself. A static SaaS host has no ingress until the proxy is active. Docker's embedded DNS answers service names and does not
forward outside names on internal networks. The change edits shared networks, so it is a
maintenance update. On the first `up` with the new file, `packetsafari-ops` removes the old
helper containers and their `PACKETSAFARI_EGRESS_ENFORCE` iptables chain, and, while the app
network is still the old non-internal one, runs `docker compose down --remove-orphans`
(volumes stay) so Compose recreates the networks. The doctor check `network_isolation`
fails while the old network or helpers remain. Background: the app repo's
`documentation/todo/egress-simplification.md`.

### Trusted ingress

Host activation requires an explicit JSON policy. Direct on-prem ingress uses
`{"mode":"direct","trustedCidrs":[]}`. An on-prem TLS terminator uses
`{"mode":"forwarded","trustedCidrs":["192.0.2.10/32"]}` (replace the example
with its actual immediate-peer address). That terminator must overwrite
X-Forwarded-Proto with exactly `http` or `https` and append the actual client IP
to X-Forwarded-For. Multi-hop recursive trust is deliberately not inferred.

SaaS requires `mode: "cloudfront-https"`, explicit current CloudFront
origin-facing CIDRs, and `viewerHttpsOnly: true`. Verify the distribution's
HTTPS-only/redirect-to-HTTPS viewer policy before setting that assertion. This
mode obtains the viewer IP from CloudFront's appended last X-Forwarded-For value
and normalizes the public scheme to HTTPS without depending on a new CloudFront
header policy. Preserve the viewer Host through the configured origin path.
Keep the existing origin firewall/access restrictions; trusting AWS ranges is
not authentication of a particular distribution. Review range changes before
updating the policy; no network lookup silently expands trust during deployment.

Untrusted peers cannot supply forwarded IP, scheme, host, port or alternate
client-address headers. Missing/malformed trusted addresses and invalid/missing
on-prem schemes fail with HTTP 400. No default-route trust CIDRs are accepted.
Policy is persisted with routing state and retained through cutover and recovery.
The backend's Agent gateway route preserves normalized metadata only from the
managed proxy address `.26`; include the updated backend NGINX template in the
release. Dev/direct mode needs no trusted addresses. Existing direct dev state
is upgraded safely on the next cutover; changing an existing host trust policy
requires explicit maintenance reconciliation, not hand-editing state files.

Do not enable this on production until the
[normal release integration prerequisites](#normal-release-workflow-integration)
have been met. Retaining the existing origin address/port avoids an origin-port
change in CloudFront; it does not remove the ingress-policy verification above
or establish frontend/API compatibility.

## Verification

```bash
python3 -m pytest tests/test_deployment_lifecycle.py tests/test_fleet_update.py tests/test_rolling_update.py tests/test_deployment_proxy.py tests/test_render_compose.py tests/test_update_channel.py tests/test_signed_release_manifest.py
# From the app workspace, where local test ports are allowed:
python3 ../packetsafari-onprem/scripts/test_deployment_proxy_local.py
python3 ../packetsafari-onprem/scripts/test_deployment_ingress_local.py
python3 ../packetsafari-onprem/scripts/test_workload_drain_local.py
python3 ../packetsafari-onprem/scripts/test_fleet_update_local.py
python3 -m unittest discover -s scripts/tests -p test_dev_maintenance_update.py
```

The transport fixture checks complete SSE/WebSocket sequences, a byte-verified
slow upload, readiness rejection, drain protection, retained-instance rollback
and proxy restart. The shared fleet fixture retains receipts and availability
records under the data root. It does not consume models or deploy production.

The fleet fixture runs real Celery/Redis with synthetic long jobs and separate
runner/Sharkd/gateway fixtures. It covers pending drain and resume, replacement
image identities, post-switch rollback with a candidate job in flight, and early
readiness rejection. It also checks abort after candidate worker readiness failure,
maintenance job drain/HTTP 503, and interrupted maintenance startup resume without
re-preparing. It does not execute a real Agent or Triage analysis, nor
qualify signed ECR delivery, CloudFront, on-prem ingress or production RAM headroom.

### Maintenance drain failure recovery

Ops 0.2.53 restores the old worker and verified API/Sharkd route when worker
shutdown fails before service changes or migrations. The failed transaction is
retained as `maintenance-aborted-<id>.json`; the command fails rather than claiming
a successful drain. A recovery interrupted before reopening remains in the
`restoring` phase and can be resumed. Once preparation/migrations start, this
recovery is forbidden: use forward resume or the documented backup restore.

Worker launch commands in the base template and sizing overlay use `bash -c`.
A login shell (`-lc`) executes `.bash_logout`; Debian's console-clearing hook
can change a successful drain into exit 1 under `errexit`. Local qualification
must include the actual launcher flags, not only the supervisor function.

Worker readiness allows 60 seconds for one cold Python/Celery import and ping.
A subprocess timeout means not ready; the enclosing controller retains its
readiness deadline. That deadline defaults to 600 seconds per readiness step
(`PACKETSAFARI_GENERATION_READY_TIMEOUT`), printing the pending services every
15 seconds; readiness returns as soon as services are healthy. The security consumer check excludes both login and
non-login shell wrappers, so shell command text cannot masquerade as a worker.

Maintenance timing is persisted with the transaction and returned as
`maintenanceTiming`; the deployment receipt includes it under `timing.maintenance`.
`phaseSeconds` covers quiescing, draining, preparing, starting, opening, and
committing, including waits between retries. `controllerIngressPauseSeconds`
measures pause request through reopening; it is not a public availability probe.
If verification reopens then re-pauses traffic, this aggregate is unknown.
Legacy journals without a recorded start keep unknown totals.
