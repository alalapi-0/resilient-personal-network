#!/usr/bin/env python3
"""A single maintenance tick. Only confirmed home evidence may reach the purchase gate."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import subprocess
import sys
import time

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
from lib import patrol_state, patrol_transport, vps_registry

STATE = 'maintenance-state.json'
FRESH_SECONDS = 15 * 60
GENERATION = re.compile(r'[0-9a-f]{64}')
CLOUD_STATES = {
    'previous_instance_present', 'deletion_unverified', 'candidate_adoption_pending',
    'armed', 'fresh_incident_required', 'order_accepted', 'order_uncertain', 'candidate_ready',
    'enrollment_required',
}
PREFLIGHT_REASONS = ('home_boot_preparation_required', 'home_helper_changed')
APPLY_REASONS = PREFLIGHT_REASONS + ('home_activation_unconfirmed', 'home_boot_receipt_unconfirmed',
                                     'home_boot_activation_required')
DEPLOY_STAGES = {
    'boot_trust', 'server', 'home_test', 'home_stage', 'home_apply', 'home_patrol',
    'mac', 'management', 'mac_patrol', 'home_evidence', 'device_exports', 'ready',
    'preflight', 'order', 'running', 'manual_generation', 'early_management', 'desktop_restore', 'notification_center',
    'home_heartbeat', 'heartbeat_retire',
}
HOME_COMMAND = ('test "$(id -u)" -gt 0 && test "$(hostname -s)" = lab-root && '
                'exec /usr/bin/python3 -I -B "$HOME/.local/lib/rpn-rotation/rotation_home_probe.py"')


def require(ok):
    if not ok:
        raise ValueError('unverified input')


def public_json(command, payload, seconds, limit=4096):
    """Bounded stdout, no stderr disclosure. The command and its children belong to this call."""
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True) as process:
        try:
            if payload:
                process.stdin.write(vps_registry.encode(payload))
            process.stdin.close()
            raw = bytearray()
            deadline = time.monotonic() + seconds
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while len(raw) <= limit:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise TimeoutError()
                    chunk = os.read(process.stdout.fileno(), min(4096, limit + 1 - len(raw)))
                    if not chunk:
                        require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0)
                        require(len(raw) <= limit)
                        return json.loads(raw)
                    raw.extend(chunk)
                raise ValueError('oversized response')
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def incident(snapshot, now):
    """Use the open event of the real independent Linux timer, including its original time."""
    parsed = patrol_state._remote_data(snapshot, None, now)
    if not parsed:
        return None
    stream, seq, status, tested, events = parsed
    if (not events or status != 'confirmed' or not 0 <= now - tested <= FRESH_SECONDS
            or snapshot['current'].get('category') != 'proxy_https_failed'
            or snapshot['current'].get('attempts') != 2):
        return None
    event = events[-1]
    if (event['id'] != snapshot.get('open_event') or event['seq'] != seq
            or event['category'] != 'proxy_https_failed' or event['time'] > tested):
        return None
    return event['id'], event['time']


def collect():
    from rotation_home_probe import validate_evidence
    snapshot = patrol_transport.read_export('tailscale', None, time.monotonic() + 24)
    now = int(time.time())
    if patrol_state._remote_data(snapshot, None, now) is None:
        raise ValueError('independent snapshot unavailable')
    source = incident(snapshot, now)
    if source is None:
        return None
    entry, signature = vps_registry.load()
    # The paid rotation is enabled for the adopted, unified production generation.
    ipv4 = str(ipaddress.IPv4Address(entry['endpoint']))
    generation = hashlib.sha256(ipv4.encode('ascii')).hexdigest()
    nonce = secrets.token_hex(16)
    result = public_json(patrol_transport.ssh_argv() + [HOME_COMMAND],
                         {'schema': 1, 'nonce': nonce, 'generation': generation}, 125)
    now = int(time.time())
    if validate_evidence(result, nonce, generation, now) != 'confirmed_path_failure':
        return None
    # An open incident and global projection must still be the same after retesting.
    if vps_registry.load()[1] != signature:
        return None
    latest = patrol_transport.read_export('tailscale', None, time.monotonic() + 24)
    if incident(latest, int(time.time())) != source:
        return None
    event_id, started = source
    return ({'host': 'lab-root', 'category': 'home_proxy_path_confirmed',
             'incident_id': hashlib.sha256((signature + ':' + event_id).encode('ascii')).hexdigest(),
             'started_at': started, 'confirmed_at': result['completed_at'], 'registry_sha256': signature},
            result)


def initial():
    return {'schema': 1, 'updated_at': 0, 'status': 'new', 'generation': None,
            'pending_notice': None, 'notice_time': 0, 'notified': None, 'last_deployment': None, 'fast_until': 0}


def check_state(state):
    # Previously installed banner releases stored the generation but no completion time.
    if isinstance(state, dict) and set(state) == set(initial()) - {'notice_time'}:
        state = dict(state, notice_time=state['updated_at'] if state['pending_notice'] else 0)
    require(isinstance(state, dict) and set(state) == set(initial()) and state['schema'] == 1
            and type(state['updated_at']) is int and type(state['fast_until']) is int
            and type(state['notice_time']) is int and state['notice_time'] >= 0)
    for name in ('generation', 'pending_notice', 'notified', 'last_deployment'):
        value = state[name]
        require(value is None or (isinstance(value, str) and GENERATION.fullmatch(value)))
    require(isinstance(state['status'], str) and re.fullmatch('[a-z_]{1,96}', state['status']))
    return state


def notify(generation, when):
    from lib import rotation_mail_client
    return rotation_mail_client.queue_event(generation, 'node_updated', 'lab-root+Mac', when)


def deliver(state, save, post):
    generation = state['pending_notice']
    if not generation:
        return
    try:
        queued = post(generation, state['notice_time'])
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        return
    if queued:
        state.update(pending_notice=None, notified=generation, notice_time=0)
        save(state)


def advance(generation):
    return public_json(['/usr/bin/python3', '-I', '-B', str(SCRIPTS / 'rotation_deploy.py'),
                        'advance', '--generation', generation], None, 365)


def before_purchase(generation, home):
    from rotation_home_probe import validate_evidence
    preflight = public_json(['/usr/bin/python3', '-I', '-B', str(SCRIPTS / 'rotation_deploy.py'),
                             'preflight', '--generation', generation], None, 85)
    if (preflight.get('generation') != generation or preflight.get('status') != 'ready'
            or preflight.get('stage') != 'preflight'):
        if (preflight.get('generation') == generation and preflight.get('stage') == 'preflight'
                and preflight.get('status') == 'blocked' and preflight.get('reason') in PREFLIGHT_REASONS):
            return preflight['reason']
        return 'deployment_preflight_unavailable'
    # No future permission for SIGTERM is inferred from this incident. The
    # home program binds a supported normal quit to its own fresh local proof.
    require(validate_evidence(home, home['nonce'], home['generation']) == 'confirmed_path_failure')
    def owner(action):
        answer = public_json(patrol_transport.ssh_argv() + [HOME_COMMAND + ' ' + action], home, 25)
        require(isinstance(answer, dict) and set(answer) == {'owner'}
                and answer['owner'] in ('clear', 'owner_exit_required', 'unknown'))
        return answer['owner']
    state = owner('owner-preflight')
    if state == 'owner_exit_required':
        state = owner('owner-normal-quit')
    if state != 'clear':
        return 'owner_exit_unconfirmed'
    require(validate_evidence(home, home['nonce'], home['generation']) == 'confirmed_path_failure')
    return None


def tick(state, save, cloud, evidence=collect, deploy=advance, post=notify, preflight=before_purchase):
    """The cloud journal, never a notification or a local status, decides if POST is possible."""
    def record(status, **changes):
        state.update(status=status, updated_at=int(time.time()), **changes)
        save(state)
        return status

    deliver(state, save, post)
    reply = cloud(None)
    gate = reply['state']
    require(gate in CLOUD_STATES)
    pending = state['generation']
    resuming = bool(pending and pending != state['last_deployment'])
    resume_gates = {'previous_instance_present', 'candidate_adoption_pending', 'armed', 'deletion_unverified'}
    if resuming and gate in resume_gates:
        if reply.get('generation') != pending:
            return record('deployment_generation_unverified')
    elif gate in ('armed', 'fresh_incident_required'):
        bundle = evidence()
        if bundle is None:
            return record('no_confirmed_home_incident')
        generation = reply.get('generation')
        require(isinstance(generation, str) and GENERATION.fullmatch(generation))
        fresh, home = bundle
        blocked = preflight(generation, home)
        if blocked:
            require(blocked in ('owner_exit_unconfirmed', 'deployment_preflight_unavailable') + PREFLIGHT_REASONS)
            return record(blocked)
        reply = cloud(fresh)
        gate = reply['state']
        require(gate in CLOUD_STATES)
    if gate != 'candidate_ready' and not (resuming and gate in resume_gates):
        if gate == 'order_accepted':
            generation = reply.get('generation')
            require(isinstance(generation, str) and GENERATION.fullmatch(generation))
            if generation != state['generation']:
                return record(gate, generation=generation, fast_until=int(time.time()) + 1800)
        return record(gate)
    generation = reply.get('generation')
    require(isinstance(generation, str) and GENERATION.fullmatch(generation))
    if state['last_deployment'] == generation:
        return record('completed', generation=generation)
    if resuming and pending != generation:
        return record('deployment_generation_unverified')
    accelerated = state['fast_until'] if state['generation'] == generation else int(time.time()) + 1800
    record('deploying', generation=generation, fast_until=accelerated)
    result = deploy(generation)
    require(isinstance(result, dict) and result.get('generation') == generation
            and result.get('status') in ('ready', 'pending', 'blocked')
            and result.get('stage') in DEPLOY_STAGES
            and (result['status'] != 'ready' or result['stage'] == 'ready'))
    # All current clients and both new heartbeat endpoints have passed when the
    # deployer enters heartbeat_retire. Cleanup on the former VPS can take longer.
    status = 'completed' if result['status'] == 'ready' else 'deployment_' + result['status'] + '_' + result['stage']
    if (result['status'] == 'blocked' and result['stage'] == 'home_apply'
            and result.get('reason') in APPLY_REASONS):
        status = result['reason']
    changes = {'last_deployment': generation} if status == 'completed' else {}
    if (result['stage'] in ('heartbeat_retire', 'ready')
            and generation not in (state['notified'], state['pending_notice'])):
        changes.update(notice_time=int(time.time()), pending_notice=generation)
    record(status, **changes)
    deliver(state, save, post)
    return status


def directory():
    root = vps_registry.root_directory(vps_registry.default_root())
    path = root / 'rotation-maintenance'
    path.mkdir(mode=0o700, exist_ok=True)
    return vps_registry.root_directory(path)


def resume_marker(root, value):
    queue = root / 'pending'
    queue.mkdir(mode=0o700, exist_ok=True)
    vps_registry.root_directory(queue)
    marker = queue / 'advance'
    active = (value['status'] in ('order_accepted', 'deploying')
              or value['status'].startswith('deployment_pending_'))
    if active and value['fast_until'] > int(time.time()):
        if not marker.exists():
            vps_registry.replace(queue, marker.name, b'1\n')
    elif marker.exists():
        require(vps_registry.read_public(marker) == b'1\n')
        marker.unlink()


def run(action):
    import vultr_candidate
    root = directory()
    with patrol_state.locked(root) as acquired:
        if not acquired:
            return 'already_running'
        try:
            state = check_state(json.loads(vps_registry.read_public(root / STATE)))
        except FileNotFoundError:
            state = initial()
        if action == 'status':
            return state['status']
        def save(value):
            vps_registry.replace(root, STATE, vps_registry.encode(check_state(value)))
            resume_marker(root, value)
        api = None
        def cloud(data):
            nonlocal api
            if api is None:
                api = vultr_candidate.API(vultr_candidate.token())
            return vultr_candidate.maintenance_tick(api, vps_registry.default_root(), evidence=data)
        try:
            return tick(state, save, cloud)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
            state.update(status='maintenance_unverified', updated_at=int(time.time()))
            save(state)
            return state['status']
        finally:
            try:
                public_json(['/usr/bin/python3', '-I', '-B', str(Path(__file__).resolve()),
                             'flush-mail'], None, 22)
            except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
                pass  # The durable outbox is retried independently of the purchase gate.


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('install', 'upgrade-tunnel', 'pause', 'remove', 'run', 'status', 'flush-mail'))
    args = parser.parse_args()
    os.umask(0o077)
    require(sys.platform == 'darwin' and os.getuid() != 0)
    if args.action in ('install', 'upgrade-tunnel', 'pause', 'remove'):
        from install_rotation_maintenance import manage
        return manage(args.action)
    if args.action in ('run', 'flush-mail'):
        from install_rotation_maintenance import installed_entry
        entry = installed_entry()
        if entry != Path(__file__).resolve():
            os.execv('/usr/bin/python3', ['/usr/bin/python3', '-I', '-B', str(entry), args.action])
    if args.action == 'flush-mail':
        from lib import rotation_mail_client
        print(json.dumps({'result': rotation_mail_client.flush()}))
        return
    def deadline(_signal, _frame):
        raise TimeoutError('tick deadline')
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(650)
    print(run(args.action))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        print('maintenance command unavailable', file=sys.stderr)
        sys.exit(1)
