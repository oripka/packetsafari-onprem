"""Two application generations sharing unchanged stateful infrastructure."""
from __future__ import annotations

import copy
import os
import re
import subprocess
import time
import uuid
import sys
import shutil

from . import deployment_proxy as proxy
from . import workload_drain
from .compose_defaults import (ENGINE_SERVICE, GO_SERVICES, LEGACY_ENGINE_SERVICE, engine_release, engine_service_in, front,
                               release_runs_go)
from .schema_upgrade import plan as schema_plan
from .rolling_update import read, save, compose_config

COHORT = ('backend', 'worker', 'agent-stream-gateway', 'script-sandbox', ENGINE_SERVICE)
GO_COHORT = ('app', 'worker', 'agent-runner', 'script-sandbox', ENGINE_SERVICE)
# The engine service of a base from before the rename keeps its old name and the same green address.
GREEN_IP = {'backend': '172.20.0.27', 'worker': '172.20.0.28',
            'agent-stream-gateway': '172.20.0.29', ENGINE_SERVICE: '172.20.0.31', LEGACY_ENGINE_SERVICE: '172.20.0.31'}
# Go generation: app .60 -> .63, worker .61 -> .64; .65 is reserved for agent-runner, which has no appnet address
# today. Both sets call their worker "worker", so the Go addresses override the Python ones for a Go base.
GO_GREEN_IP = {'app': '172.20.0.63', 'worker': '172.20.0.64', 'agent-runner': '172.20.0.65'}
SET_SWITCH_NEEDS_MAINTENANCE = ('The release switches between the Python service set (backend, worker, Redis) and the Go set '
                                '(app, worker); that needs maintenance (--maintenance)')
RENAME_NEEDS_MAINTENANCE = ('The engine service is renamed from packet-gateway to packet-engine (or back); its settings '
                            'and the worker change with it, so this update needs maintenance (--maintenance)')


def cohort(services):
    """The cohort of the base's front (Python or Go) with the engine service under the name the base uses."""
    engine = engine_service_in(services)
    members = GO_COHORT if front(services)['mode'] == 'go' else COHORT
    return tuple(engine if service == ENGINE_SERVICE else service for service in members)


def begin_worker(container, marker=True):
    return workload_drain.begin_worker(container) if marker else workload_drain.begin_worker(container, False)


def pin_release(runtime, manifest_path):
    """Retain exact verified bytes and detached signature, never reserialize them."""
    from pathlib import Path
    source = Path(manifest_path)
    signature = Path(str(source) + '.sig')
    if signature.is_file():
        shutil.copy2(source, runtime.directory / 'pinned-release.json')
        shutil.copy2(signature, runtime.directory / 'pinned-release.json.sig')


def release_images(current, target, backup_mode):
    if backup_mode == 'inline':
        raise ValueError('Full-generation updates cannot use a quiescing inline backup')
    schema_plan(current.get('runtimeContract'), target.get('runtimeContract'))
    for key in ('deploymentProfiles', 'requiredEnv', 'profileRequiredEnv', 'requiredEnvByProfile'):
        if current.get(key) != target.get(key):
            raise ValueError(f'{key} changed; no automatic maintenance fallback')
    from .rolling_update import image_ref
    engine = engine_release(target)[0]
    if engine_release(current, strict=False)[0] != engine:
        raise ValueError(RENAME_NEEDS_MAINTENANCE)
    go = release_runs_go(target)
    if release_runs_go(current) != go:
        raise ValueError(SET_SWITCH_NEEDS_MAINTENANCE)
    # cohort() picks the Go members when the service names include the Go front (app).
    names = cohort({engine, 'app'} if go else {engine})
    before = {k: image_ref(v) for k, v in current['images'].items()}
    after = {k: image_ref(v) for k, v in target['images'].items()}
    for key in set(before) | set(after):
        if key not in names and before.get(key) != after.get(key):
            raise ValueError(f'{key} image changed; no qualified overlap/drain contract')
    if not go:
        after.setdefault('agent-stream-gateway', after.get('backend'))
    for key in names:
        if not re.fullmatch(r'.+@sha256:[a-f0-9]{64}', str(after.get(key, ''))):
            raise ValueError(f'{key} must be present and pinned by digest')
    return {key: after[key] for key in names}


def upgrade(layout, args, current, manifest, *, source, backup_mode, backup_proof, ops):
    from .rolling_update import Runtime, fingerprints
    images = release_images(current, manifest, backup_mode)
    if getattr(args, 'skip_health_check', False):
        raise ValueError('Generation updates require health checks')
    directory = layout.state_dir / 'rolling'
    runtime = Runtime(directory, layout.compose_file, ops._compose_base_command(layout))
    stack = read(runtime.stack_file)
    if 'fleetBases' not in stack:
        raise ValueError('Host has API-only activation; full-generation activation is required')
    recorded = stack.get('configurationFingerprint')
    from pathlib import Path
    if not recorded or fingerprints([Path(path) for path in recorded]) != recorded:
        raise ValueError('Frozen runtime configuration changed; explicit maintenance reconciliation required')
    target = copy.deepcopy(stack['fleetBases'][stack['active']])
    go = front(target)['mode'] == 'go'
    if go != release_runs_go(manifest):
        # The serving base runs the other service set than the signed release.
        raise ValueError(SET_SWITCH_NEEDS_MAINTENANCE)
    for service, image in images.items():
        if service not in target['services']:
            # The serving base still uses the other engine service name.
            raise ValueError(RENAME_NEEDS_MAINTENANCE)
        target['services'][service]['image'] = image
    if go and 'app-init' in target['services']:
        # app-init runs the app image; it is shared (not in the cohort), so a generation update only
        # restages it for the next maintenance. Go schema migrations never run online.
        target['services']['app-init']['image'] = images['app']
    metadata = directory / 'fleet-release.json'
    if runtime.journal_file.exists():
        saved = read(metadata)
        if saved['manifest'] != manifest:
            raise RuntimeError('An earlier release is still draining; repeat its exact release before applying another')
        if saved.get('backupMode', backup_mode) != backup_mode:
            raise RuntimeError('Resume with the original backup policy')
        target = read(runtime.journal_file)['targetBase']
        print('Resuming saved application generation; images are already staged, no registry pulls.', file=sys.stderr, flush=True)
    else:
        if source == 'manifest' and not getattr(args, 'skip_image_pull', False):
            if ops.deployment_profile(args) == 'saas':
                ops.ensure_ecr_credential_helper_ready(layout)
            for image in sorted(set(images.values())):
                subprocess.run(['docker', 'pull', '--quiet', image], check=True, stdout=sys.stderr)
        pin_release(runtime, layout.target_release_manifest_path)
        snapshot = ops.snapshot_runtime(layout)
        if backup_proof:
            ops.record_external_backup_proof(snapshot, backup_proof)
        saved = {'manifest': manifest, 'snapshot': str(snapshot), 'backupMode': backup_mode}
        save(metadata, saved)
    result = {}
    def verify():
        # ng hosts: containers the target no longer renders (split worker after role all, ...) stop before doctor
        ops.retire_unrendered_containers(layout, reason=f"generation update to {manifest.get('version') or ''}".strip())
        ops.wait_for_health(timeout_seconds=getattr(args, 'health_timeout', 180))
        ops.wait_for_agent_stream_gateway(layout, timeout_seconds=getattr(args, 'health_timeout', 180))
        ops.wait_for_doctor_ok(args, timeout_seconds=getattr(args, 'health_timeout', 180))
    def commit(receipt):
        if go:
            # Go images have no shell or Python: repeat the directory setup with the Go set's
            # storage-init (postgres image), as a one-off of the generation Compose file.
            # The embedded security content is activated by app-init (`packetsafari-api init`, D23),
            # which the Go front depends on in every generation.
            runtime.dc('run', '--rm', '--no-deps', '--pull', 'never', 'storage-init')
            result.update(ops._promote_release(layout, manifest, Path(saved['snapshot']), source=source,
                          profile=ops.deployment_profile(args), backup_mode=backup_mode))
            return
        # The normal initializer also activates bundled intelligence. Do that
        # after old jobs drain, using its existing signed/idempotent content API;
        # never run the initializer's migrations against overlapping generations.
        container = runtime.container(read(runtime.stack_file)['active'])
        subprocess.run(['docker', 'exec', '--user', '0', '-e', 'PACKETSAFARI_STORAGE_SUBDIRS=capture-agent',
                        '-e', 'PACKETSAFARI_STORAGE_REPAIR_SUBDIRS=', container,
                        '/usr/local/bin/setvolumepermissions.sh', '/'], check=True, stdout=sys.stderr)
        subprocess.run(['docker', 'exec', '--user', '0', '-e', 'PACKETSAFARI_SKIP_SERVICE_INIT=true',
                        container, 'python3', '/app/scripts/bootstrap_embedded_security_content.py'], check=True, stdout=sys.stderr)
        subprocess.run(['docker', 'exec', '--user', '0', '-e', 'PACKETSAFARI_STORAGE_SUBDIRS=',
                        '-e', 'PACKETSAFARI_STORAGE_REPAIR_SUBDIRS=intelligence', container,
                        '/usr/local/bin/setvolumepermissions.sh', '/'], check=True, stdout=sys.stderr)
        result.update(ops._promote_release(layout, manifest, Path(saved['snapshot']), source=source,
                      profile=ops.deployment_profile(args), backup_mode=backup_mode))
    outcome = deploy(runtime, target, verify=verify, commit=commit, timeout=getattr(args, 'health_timeout', 180),
                     schema=schema_plan(current.get('runtimeContract'), manifest.get('runtimeContract')))
    return {**result, **outcome}


def name(service, slot):
    return service + ('-green' if slot == 'backend-green' else '')


def configuration(stack, directory):
    bases = stack['fleetBases']
    active = stack['active']
    config = compose_config(bases[active], stack, directory)
    for slot, base in bases.items():
        green = slot == 'backend-green'
        names = cohort(base['services'])
        engine = engine_service_in(base['services'])
        serving = front(base)
        green_ip = {**GREEN_IP, **(GO_GREEN_IP if serving['mode'] == 'go' else {})}
        for logical in names:
            if logical not in base['services']:
                continue
            service = copy.deepcopy(base['services'][logical])
            service.pop('build', None)
            service['container_name'] = name(service.get('container_name', logical), slot)
            service['profiles'] = [] if slot == active else ['rolling-inactive']
            service['ports'] = []
            (service.get('networks') or {}).pop('edge', None)
            service['depends_on'] = {}
            if (serving['mode'] == 'go' and logical == serving['service']
                    and serving['init'] in base['services']):
                # The one-shot init (app-init) must stay a completed dependency of the front: otherwise
                # `compose up --wait` reports its normal exit as a failure. Python's init stays reachable through
                # backend's own base dependencies, which compose keeps for the shared init service.
                service['depends_on'] = {serving['init']: {'condition': 'service_completed_successfully'}}
            if green and logical in green_ip:
                for network in service['networks'].values():
                    if isinstance(network, dict) and 'ipv4_address' in network:
                        network['ipv4_address'] = green_ip[logical]
            if green:
                # Network aliases (the engine service's old host name) belong to the base
                # generation only: a green copy must not answer them as well.
                for network in (service.get('networks') or {}).values():
                    if isinstance(network, dict):
                        network.pop('aliases', None)
            environment = service.setdefault('environment', {})
            local_names = ','.join(name(item, slot) for item in names)
            for key in ('NO_PROXY', 'no_proxy'):
                environment[key] = ','.join(filter(None, [environment.get(key) or environment.get('NO_PROXY'), local_names]))
            if serving['mode'] == 'python' and logical in ('backend', 'worker'):
                environment.update(POSTGRES_AUTO_RUN_MIGRATIONS='false',
                                   PACKETSAFARI_INITIALIZE_DATABASE_ENABLED='false',
                                   PACKETSAFARI_AGENT_GATEWAY_HOST=name('agent-stream-gateway', slot),
                                   PACKETSAFARI_WORKER_BACKEND_STARTUP_URL=f'http://{name("backend", slot)}/api/v2/system/live')
                environment['AI_AGENT_STREAM_GATEWAY_INTERNAL_URL'] = f'http://{name("agent-stream-gateway", slot)}:8091'
            if serving['mode'] == 'python' and (logical == 'backend' or (logical == 'worker' and engine == ENGINE_SERVICE)):
                # Neither has a packet engine (the worker only from the rename on): their engine
                # requests go to the engine service of their own generation.
                environment['PACKETSAFARI_ENGINE_REMOTE_URL'] = f'http://{name(engine, slot)}:8092'
            if serving['mode'] == 'go' and logical in ('app', 'worker'):
                environment['PACKETSAFARI_ENGINE_REMOTE_URL'] = f'http://{name(engine, slot)}:8092'
            if serving['mode'] == 'go' and logical == 'app':
                # The app proxies the browser's /packet-ws to the engine; it must be its own generation's engine.
                environment['PACKETSAFARI_PACKET_WS_UPSTREAM'] = f'{name(engine, slot)}:8092'
            if logical == ENGINE_SERVICE:
                # The standalone engine service checks capture access with the front of its generation.
                environment['PACKETSAFARI_CAPTURE_ACCESS_URL'] = f'http://{name(serving["service"], slot)}:{serving["port"]}'
            # Each runner owns a different Unix socket and private workspace tree.
            # The old generation retains both until all of its jobs have finished.
            for mount in service.get('volumes', []):
                if green and mount.get('type') == 'volume' and mount.get('target') in ('/run/packetsafari-cli', '/run/packetsafari-harness', '/workspaces'):
                    original = mount['source']
                    replacement = original + '-green'
                    volume = copy.deepcopy(config['volumes'][original])
                    if 'name' in volume:
                        volume['name'] += '-green'
                    config['volumes'][replacement] = volume
                    mount['source'] = replacement
            config['services'][name(logical, slot)] = service
    return config


def validate_shared(old, new):
    """No silent maintenance fallback for dependencies without an overlap contract."""
    if engine_service_in(old['services']) != engine_service_in(new['services']):
        raise ValueError(RENAME_NEEDS_MAINTENANCE)
    if front(old)['mode'] != front(new)['mode']:
        raise ValueError('The front service changes between the Python backend and the Go app; explicit maintenance required')
    members = cohort(new['services'])
    for service in set(old['services']) | set(new['services']):
        if service in members or service in (LEGACY_ENGINE_SERVICE, 'init', 'app-init', 'storage-init', 'storage-shell'):
            continue
        if old['services'].get(service) != new['services'].get(service):
            raise ValueError(f'{service} changed and has no qualified overlap/drain contract; explicit maintenance required')
    for field in ('networks', 'volumes'):
        if old.get(field) != new.get(field):
            raise ValueError(f'Shared {field} changed; explicit maintenance required')


# Slow hosts (and busy development machines) can need several minutes to start
# a generation; ready() returns as soon as services are healthy.
READY_TIMEOUT = int(os.environ.get('PACKETSAFARI_GENERATION_READY_TIMEOUT', '600'))


def ready(runtime, services, timeout=None):
    timeout = READY_TIMEOUT if timeout is None else timeout
    configured = read(runtime.compose_file)['services']
    expected = {service: proxy.inspect(configured[service]['image'])['Id'] for service in services}
    controller = read(runtime.stack_file)['proxyName']
    serving = front(configured)
    fronts = (serving['service'], name(serving['service'], 'backend-green'))
    python_workers = ('worker', 'worker-green') if serving['mode'] == 'python' else ()
    deadline = time.monotonic() + timeout
    next_progress = time.monotonic() + 15
    while True:
        pending = []
        for service in services:
            container = runtime.container(service)
            info = proxy.inspect(container)
            if info['Image'] != expected[service]:
                raise RuntimeError(f'{service} is not running the intended image')
            state = info['State']
            if state.get('OOMKilled') or state.get('Dead') or not state['Running']:
                raise RuntimeError(f'{service} failed during generation preparation')
            if state.get('Health', {}).get('Status', 'healthy') != 'healthy':
                pending.append(service)
            if service in fronts:
                endpoint = proxy.address(proxy.inspect(controller), info, serving['port'])
                response = proxy.docker('exec', controller, 'wget', '-S', '-O', '/dev/null', '-T', '2',
                                        f'http://{endpoint}{serving["healthPath"]}', check=False)
                if response.returncode or re.findall(r'HTTP/\S+\s+(\d{3})', response.stderr) != ['200']:
                    pending.append(service)
            if service in python_workers and not workload_drain.worker_ready(container):
                pending.append(service)
        if not pending:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f'Generation readiness timed out: {", ".join(pending)}')
        if time.monotonic() >= next_progress:
            print(f'Generation update: waiting for {", ".join(pending)} to become ready', file=sys.stderr, flush=True)
            next_progress = time.monotonic() + 15
        time.sleep(.25)


def migration_container(journal):
    return 'packetsafari-online-schema-' + journal['id']


def validate_migration_mounts(service):
    for volume in service.get('volumes', []):
        mount = volume.get('target', '') if isinstance(volume, dict) else ''
        if any(mount == path or path.startswith(mount.rstrip('/') + '/') or mount.startswith(path + '/')
               for path in ('/app/alembic', '/app/packetsafari', '/app/scripts', '/app/alembic.ini')):
            raise ValueError('Online migrations require immutable image code, without source mounts')


def run_online_migration(runtime, journal):
    from . import operations as ops
    schema = journal['schemaPlan']
    if front(journal['targetBase'])['mode'] != 'python':
        raise ValueError('Go schema migrations run in maintenance (app-init), not online')
    validate_migration_mounts(journal['targetBase']['services']['backend'])
    container = migration_container(journal)
    if proxy.docker('inspect', container, check=False).returncode == 0:
        raise RuntimeError('Saved migration container still exists; inspect it before resuming or aborting')
    print('Generation update: applying reviewed online migrations; old traffic and jobs stay active',
          file=sys.stderr, flush=True)
    # exec-ok: Python set only (Go migrations run in maintenance via app-init)
    ops.docker_compose_run(None, name('backend', journal['candidate']),
        ['PACKETSAFARI_SKIP_SERVICE_INIT=true', 'python3', '/app/scripts/sql_storage_upgrade.py',
         'online-upgrade', schema['targetRevision'], '--from-revision', schema['fromRevision']],
        compose_command=runtime.command, container_name=container, entrypoint='/usr/bin/env', log_output=True)


def recover_preparing(runtime):
    journal = read(runtime.journal_file)
    if journal.get('mode') != 'fleet' or journal['phase'] not in ('migrating', 'preparing'):
        raise RuntimeError('Candidate workers may own jobs; repeat the normal update to resume their drain')
    if journal['phase'] == 'migrating' and proxy.docker('inspect', migration_container(journal), check=False).returncode == 0:
        raise RuntimeError('Migration container still exists; do not abort a possibly active migration')
    slot = journal['candidate']
    configured = read(runtime.compose_file)['services']
    worker_service = front(journal['targetBase'])['worker']
    worker = name(worker_service, slot)
    if worker in configured and runtime.dc('ps', '-q', worker):
        raise RuntimeError('Candidate worker is running unexpectedly; retain its dependencies')
    unused = [name(service, slot) for service in cohort(journal['targetBase']['services'])
              if service != worker_service and name(service, slot) in configured]
    if unused:
        runtime.dc('stop', *unused)
    save(runtime.stack_file, journal['oldStack'])
    runtime.render(journal['oldStack'])
    runtime.journal_file.replace(runtime.directory / f'fleet-{journal["id"]}-aborted.json')
    return {'status': 'rolled_back', 'message': 'Candidate failed before workers started; original generation kept serving'}


def deploy(runtime, target_base, *, verify=lambda: None, commit=lambda receipt: None, timeout=None, schema=None):
    try:
        return _deploy(runtime, target_base, verify=verify, commit=commit, timeout=timeout, schema=schema)
    except BaseException:
        if runtime.journal_file.exists():
            journal = read(runtime.journal_file)
            if journal.get('mode') == 'fleet' and journal.get('phase') == 'preparing':
                recover_preparing(runtime)
        raise


def abort(runtime, timeout=None):
    """Return traffic, warm-drain candidate jobs, then use the normal retirement path."""
    if not runtime.journal_file.exists():
        return {'status': 'noop'}
    journal = read(runtime.journal_file)
    if journal.get('mode') != 'fleet':
        raise RuntimeError('This is not an application generation transaction')
    if journal['phase'] in ('migrating', 'preparing'):
        return recover_preparing(runtime)
    if journal['phase'] in ('committing', 'committed'):
        raise RuntimeError('Release commit has begun; repeat update to finish, then deploy a signed rollback release')
    if not journal.get('rollback'):
        if 'candidateContainers' not in journal:
            # The process may have died just before/after Compose started workers.
            serving = front(journal['targetBase'])
            worker = runtime.dc('ps', '-a', '-q', name(serving['worker'], journal['candidate']))
            if not worker:
                journal['phase'] = 'preparing'
                save(runtime.journal_file, journal)
                return recover_preparing(runtime)
            begin_worker(worker, serving['drainMarker'])  # Refuse unproven/failed workers.
            journal['candidateContainers'] = {s: runtime.container(name(s, journal['candidate']))
                                               for s in cohort(journal['targetBase']['services'])
                                               if s in journal['targetBase']['services']}
            journal['candidateStarts'] = {s: proxy.inspect(c)['State']['StartedAt']
                                          for s, c in journal['candidateContainers'].items()}
        for service, container in journal['candidateContainers'].items():
            current = proxy.inspect(container)
            if (proxy.inspect(name(journal['targetBase']['services'][service].get('container_name', service), journal['candidate']))['Id'] != container
                    or current['State']['StartedAt'] != journal['candidateStarts'][service]):
                raise RuntimeError('Candidate identity changed; abort cannot prove ownership')
        journal.update(phase='rollback-switching', failure=journal.get('failure', 'Operator aborted update'))
        save(runtime.journal_file, journal)
    return deploy(runtime, journal['targetBase'], timeout=timeout)


def _deploy(runtime, target_base, *, verify=lambda: None, commit=lambda receipt: None, timeout=None, schema=None):
    """Caller holds the deployment lock and verifies signed compatibility first."""
    timeout = READY_TIMEOUT if timeout is None else timeout
    serving = front(target_base)
    api, worker_service, marker = serving['service'], serving['worker'], serving['drainMarker']
    if runtime.journal_file.exists():
        journal = read(runtime.journal_file)
        if journal.get('mode') != 'fleet' or journal['targetBase'] != target_base:
            raise RuntimeError('Another transaction is pending; do not replace its retained generations')
    else:
        stack = read(runtime.stack_file)
        old_base = stack.get('fleetBases', {}).get(stack['active'], read(runtime.directory / 'base.json'))
        validate_shared(old_base, target_base)
        if 'frontend' in old_base['services']:
            raise ValueError('Frontend container overlap is not yet qualified; explicit maintenance required')
        if not stack.get('gatewayPorts') and old_base['services'].get(engine_service_in(old_base['services']), {}).get('ports'):
            raise ValueError('The engine service public port must be transferred to the deployment proxy before fleet updates')
        if set(read(runtime.directory / 'proxy/state.json').get('retiringWorkers', [])) & proxy.workers(stack['proxyName']):
            raise RuntimeError('Previous proxy connections are still draining')
        active = stack['active']
        candidate = 'backend-green' if active == 'backend' else 'backend'
        worker = begin_worker(runtime.container(name(worker_service, active)), marker)
        staged = copy.deepcopy(stack)
        staged['fleetBases'] = {active: old_base, candidate: target_base}
        for slot, base in staged['fleetBases'].items():
            staged['images'][slot] = base['services'][api]['image']
        journal = {'mode': 'fleet', 'phase': 'preparing', 'oldStack': stack, 'staged': staged,
                   'id': uuid.uuid4().hex, 'retiringSlot': active,
                   'candidate': candidate, 'oldWorker': worker, 'targetBase': target_base,
                   'oldContainers': {s: runtime.container(name(s, active)) for s in cohort(old_base['services'])
                                     if s in old_base['services']}}
        journal['schemaPlan'] = schema
        if schema and schema['migrations']:
            journal['phase'] = 'migrating'
        journal['oldStarts'] = {s: proxy.inspect(c)['State']['StartedAt'] for s, c in journal['oldContainers'].items()}
        save(runtime.journal_file, journal)
    staged, candidate = journal['staged'], journal['candidate']
    target_cohort = [s for s in cohort(target_base['services']) if s in target_base['services']]
    engine = engine_service_in(target_base['services'])
    candidate_services = [name(s, candidate) for s in target_cohort]
    schema = journal.get('schemaPlan')
    if journal['phase'] == 'migrating':
        if runtime.schema(journal['oldContainers'][api]) != schema['inputs'][0]:
            raise RuntimeError('Serving schema inputs differ from the signed migration plan')
        runtime.validate_config(configuration(staged, runtime.directory))
        save(runtime.compose_file, configuration(staged, runtime.directory))
        run_online_migration(runtime, journal)
        journal['phase'] = 'preparing'
        save(runtime.journal_file, journal)
    if journal['phase'] == 'preparing':
        print(f'Generation update: preparing {candidate}; serving generation and dependencies stay running', file=sys.stderr, flush=True)
        save(runtime.compose_file, configuration(staged, runtime.directory))
        if serving['mode'] == 'go':
            observed = [runtime.go_schema(journal['oldContainers'][api]), runtime.go_schema_service(name(api, candidate))]
            if any('\n' in value for value in observed):
                raise RuntimeError('Go schema migrations are pending; explicit maintenance (app-init) required')
            if (schema and observed != schema['inputs']) or (not schema and observed[0] != observed[1]):
                raise RuntimeError('Schema/model inputs changed; retained generations require compatible schema')
        dependencies = [s for s in candidate_services if s not in (name(api, candidate), name(worker_service, candidate))]
        if dependencies:
            runtime.dc('up', '-d', '--no-deps', '--pull', 'never', '--force-recreate', *dependencies)
            ready(runtime, dependencies, timeout)
        if api != worker_service:
            runtime.dc('up', '-d', '--no-deps', '--pull', 'never', '--force-recreate', name(api, candidate))
            ready(runtime, [name(api, candidate)], timeout)
            if serving['mode'] == 'python':
                observed = [runtime.schema(journal['oldContainers'][api]), runtime.schema(runtime.container(name(api, candidate)))]
                if (schema and observed != schema['inputs']) or (not schema and observed[0] != observed[1]):
                    raise RuntimeError('Schema/model inputs changed; retained generations require compatible schema')
        # Save intent before candidate workers can consume messages. Any failure
        # after this boundary must retain both generations rather than kill jobs.
        journal['phase'] = 'starting-workers'
        save(runtime.journal_file, journal)
    if journal['phase'] == 'starting-workers':
        if journal.get('candidateContainers'):
            for service, container in journal['candidateContainers'].items():
                info = proxy.inspect(container)
                actual = runtime.container(name(service, candidate))
                if actual != container or info['State']['StartedAt'] != journal['candidateStarts'][service]:
                    raise RuntimeError('Candidate restarted or was replaced; retain dependencies and inspect before resuming')
        else:
            runtime.dc('up', '-d', '--no-deps', '--pull', 'never', '--force-recreate', name(worker_service, candidate))
            proxy.docker('update', '--restart=' + target_base['services'][worker_service].get('restart', 'always'),
                         runtime.container(name(worker_service, candidate)))
            journal['candidateContainers'] = {s: runtime.container(name(s, candidate)) for s in target_cohort}
            journal['candidateStarts'] = {s: proxy.inspect(c)['State']['StartedAt'] for s, c in journal['candidateContainers'].items()}
            save(runtime.journal_file, journal)
        ready(runtime, candidate_services, timeout)
        begin_worker(runtime.container(name(worker_service, candidate)), marker)
        journal['phase'] = 'switching'
        save(runtime.journal_file, journal)
    if journal['phase'] == 'switching':
        receipt = proxy.switch(runtime.directory / 'proxy', staged['proxyName'], runtime.container(name(api, candidate)),
                               port=serving['port'], health_path=serving['healthPath'],
                               gateway=runtime.container(name(engine, candidate)), drain_timeout=0)
        journal.update(phase='verifying', receipt=receipt)
        staged['active'] = candidate
        save(runtime.stack_file, staged)
        save(runtime.compose_file, configuration(staged, runtime.directory))
        save(runtime.journal_file, journal)
        print('Generation update: API and engine service traffic switched; verifying before draining old jobs', file=sys.stderr, flush=True)
    if journal['phase'] == 'verifying':
        try:
            verify()
            journal['phase'] = 'draining'
        except Exception as exc:
            journal.update(phase='rollback-switching', failure=str(exc))
        save(runtime.journal_file, journal)
    if journal['phase'] == 'rollback-switching':
        original = journal['oldStack']['active']
        if not proxy.inspect(journal['oldContainers'][worker_service])['State']['Running']:
            runtime.dc('up', '-d', '--no-deps', '--pull', 'never', name(worker_service, original))
            proxy.docker('update', '--restart=always', runtime.container(name(worker_service, original)))
            ready(runtime, [name(worker_service, original)], timeout)
        receipt = proxy.switch(runtime.directory / 'proxy', staged['proxyName'], journal['oldContainers'][api],
                               port=serving['port'], health_path=serving['healthPath'],
                               gateway=journal['oldContainers'][engine_service_in(journal['oldContainers'])], drain_timeout=0)
        staged['active'] = original
        journal.update(phase='draining', rollback=True, receipt=receipt, retiringSlot=candidate,
                       oldContainers=journal['candidateContainers'],
                       oldStarts=journal['candidateStarts'],
                       oldWorker=begin_worker(journal['candidateContainers'][worker_service], marker))
        save(runtime.stack_file, staged)
        save(runtime.compose_file, configuration(staged, runtime.directory))
        save(runtime.journal_file, journal)
    if journal['phase'] == 'draining':
        def save_worker(receipt):
            journal['oldWorker'] = receipt
            save(runtime.journal_file, journal)
        retiring_worker = name(worker_service, journal['retiringSlot'])
        if journal['oldWorker'].get('status') == 'drained':
            # A resumed update waits only for retiring proxy connections: the
            # drained worker has exited and must not be looked up as running.
            result = journal['oldWorker']
        else:
            rearmed = workload_drain.rearm_worker(journal['oldWorker'], runtime.container(retiring_worker))
            if rearmed:
                print(f'Generation update: {retiring_worker} restarted before the drain request; draining its current instance',
                      file=sys.stderr, flush=True)
                save_worker(rearmed)
            receipt = workload_drain.request_worker(journal['oldWorker'], save_worker)
            result = workload_drain.wait_worker(receipt, timeout)
            save_worker(result)
        connections = set(read(runtime.directory / 'proxy/state.json').get('retiringWorkers', [])) & proxy.workers(staged['proxyName'])
        if result['status'] != 'drained' or connections:
            return {'status': 'draining', 'worker': result['status'], 'retiringProxyWorkers': sorted(connections),
                    'retainedServices': list(journal['oldContainers']),
                    'message': 'Old generation and dependencies retained. Repeat update to resume.'}
        if not journal.get('rollback'):
            try:
                verify()
            except Exception as exc:
                journal.update(phase='rollback-switching', failure=str(exc))
                save(runtime.journal_file, journal)
                return deploy(runtime, target_base, verify=verify, commit=commit, timeout=timeout)
        journal['phase'] = 'committing'
        save(runtime.journal_file, journal)
    if journal['phase'] == 'committing':
        if not journal.get('rollback'):
            commit(journal['receipt'])
        journal['phase'] = 'committed'
        save(runtime.journal_file, journal)
    for service, container in journal['oldContainers'].items():
        if service == worker_service:
            continue
        info = proxy.inspect(container)
        old_name = name(journal['staged']['fleetBases'][journal['retiringSlot']]['services'][service].get('container_name', service), journal['retiringSlot'])
        if proxy.inspect(old_name)['Id'] != container:
            raise RuntimeError('Old generation identity changed; refusing cleanup')
        if info['State']['StartedAt'] != journal['oldStarts'][service]:
            # Its worker is drained and its traffic switched away, so nothing can
            # depend on this retired container even though it restarted.
            print(f'Generation update: {old_name} restarted during the update; stopping it after the drain',
                  file=sys.stderr, flush=True)
        if info['State']['Running']:
            runtime.dc('stop', name(service, journal['retiringSlot']))
    save(runtime.directory / 'base.json', staged['fleetBases'][staged['active']])
    runtime.journal_file.replace(runtime.directory / f'fleet-{journal["id"]}.json')
    print('Generation update: old jobs and connections drained; retired application containers stopped', file=sys.stderr, flush=True)
    return {'status': 'rolled_back' if journal.get('rollback') else 'ok', 'scope': 'application-generation',
            'services': {service: {'active': name(service, staged['active']),
                                   # A retired service may be absent from the new generation (worker -> app role all).
                                   'image': staged['fleetBases'][staged['active']]['services'].get(service, {}).get('image'),
                                   'retiredContainer': container, 'retiredStatus': 'stopped'}
                         for service, container in journal['oldContainers'].items()},
            'rollingUpdate': journal['receipt'], **({'error': journal['failure']} if journal.get('rollback') else {})}
