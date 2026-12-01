"""Identity-bound warm worker shutdown; a timeout never escalates to SIGKILL."""
from __future__ import annotations

import time
import json
import sys
import subprocess

from . import deployment_proxy as proxy


def worker_ready(container: str) -> bool:
    script = '''import json,os,socket
from packetsafari.celery_app import celery
names=['aichat','aichat-priority','index','index-priority','security']
if int(os.environ.get('PACKETSAFARI_RESERVED_ANALYSIS_SLOTS','0')) > 0:
 names += ['aichat-reserved','index-reserved']
expected={name+'@'+socket.gethostname() for name in names}
replies=celery.control.ping(destination=sorted(expected), timeout=1)
actual={name for reply in replies for name,value in reply.items() if value.get('ok')=='pong'}
print('DRAIN_READY='+json.dumps(expected <= actual))
'''
    try:
        result = proxy.docker('exec', container, 'python3', '-c', script, check=False, timeout=60)
    except subprocess.TimeoutExpired:
        return False  # Startup imports can exceed one probe; caller owns readiness deadline.
    lines = [line for line in result.stdout.splitlines() if line.startswith('DRAIN_READY=')]
    return result.returncode == 0 and bool(lines) and json.loads(lines[-1].split('=', 1)[1]) is True


def begin_worker(container: str, marker: bool = True) -> dict:
    """The Go worker has no shell and no marker file: it finishes on TERM and exits 0."""
    info = proxy.inspect(container)
    if not info['State']['Running']:
        raise RuntimeError('Cannot establish a drain contract for a stopped worker')
    if marker:
        protocol = proxy.docker('exec', info['Id'], 'cat', '/tmp/packetsafari-worker-drained').stdout.strip()
        if protocol != 'running':
            raise RuntimeError('Worker does not advertise the warm-drain supervisor; maintenance bootstrap required')
    return {'containerId': info['Id'], 'startedAt': info['State']['StartedAt'],
            'imageId': info['Image'], 'restartPolicy': info['HostConfig']['RestartPolicy'],
            'status': 'prepared', **({} if marker else {'drainMarker': False})}


def poll_worker(receipt: dict) -> dict:
    info = proxy.inspect(receipt['containerId'])
    if (info['State']['StartedAt'] != receipt['startedAt'] or info['Image'] != receipt['imageId']):
        raise RuntimeError('Retiring worker identity changed; drain is not proven')
    if info['State'].get('OOMKilled') or info['State'].get('Dead'):
        raise RuntimeError('Retiring worker failed; cannot report a successful drain')
    if info['State']['Running']:
        return {**receipt, 'status': 'draining'}
    if info['State']['ExitCode'] != 0:
        raise RuntimeError('Retiring worker exited unsuccessfully; keep its dependencies for investigation')
    if receipt['status'] == 'prepared':
        raise RuntimeError('Worker exited before the drain request; completion is not proven')
    return {**receipt, 'status': 'drained'}


def rearm_worker(receipt: dict, container: str) -> dict | None:
    """Re-arm a retiring worker that restarted before any drain signal was sent.

    A drain contract is only meaningful once TERM is requested; before that the
    goal is simply to drain whatever worker currently occupies the retiring
    slot. A restart after the request still means the drain is unproven.
    """
    if receipt.get('status') != 'prepared':
        return None
    info = proxy.inspect(container)
    if (info['Id'] == receipt['containerId'] and info['State']['StartedAt'] == receipt['startedAt']
            and info['Image'] == receipt['imageId']):
        return None
    return begin_worker(container, receipt.get('drainMarker', True))


def request_worker(receipt: dict, save_receipt) -> dict:
    """Persist intent before signaling; the qualified supervisor ignores repeat TERM."""
    info = proxy.inspect(receipt['containerId'])
    if info['State']['StartedAt'] != receipt['startedAt'] or info['Image'] != receipt['imageId']:
        raise RuntimeError('Worker changed before drain request')
    if not info['State']['Running']:
        return poll_worker(receipt)
    proxy.docker('update', '--restart=no', receipt['containerId'])
    requested = {**receipt, 'status': 'requested'}
    save_receipt(requested)
    proxy.docker('kill', '--signal=TERM', receipt['containerId'])
    return requested


def wait_worker(receipt: dict, timeout: float = 120) -> dict:
    deadline = time.monotonic() + timeout
    next_progress = time.monotonic()
    while True:
        result = poll_worker(receipt)
        if result['status'] == 'drained' or time.monotonic() >= deadline:
            return result
        if time.monotonic() >= next_progress:
            print('Deployment drain: old worker is finishing work; its dependencies remain running', file=sys.stderr, flush=True)
            next_progress = time.monotonic() + 5
        time.sleep(0.25)
