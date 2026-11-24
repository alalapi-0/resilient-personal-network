"""Private Mac outbox. A possibly accepted event stays bound to its original VPS."""
import hashlib
import json
import re
import subprocess
import tempfile
import time

from . import patrol_state, vps_registry as registry

KINDS = {'node_updated', 'request_failed', 'egress_mismatch', 'proxy_https_failed',
         'proxy_inactive', 'delivery_test'}
HOSTS = {'lab-root', 'Mac', 'lab-root+Mac'}
TERMINAL = {'smtp_accepted', 'delivery_uncertain', 'permanent_failure', 'expired', 'event_conflict'}
REPLIES = TERMINAL | {'queued', 'queue_full'}
CAPACITY = 64
BATCH = 8
REMOTE = ('/usr/bin/sudo -n -u rpn-mail /usr/bin/python3 -I -B '
          '/usr/local/lib/resilient-personal-network/rotation_mail_server.py ')


def wire_id(event_id):
    if not isinstance(event_id, str) or not re.fullmatch(r'[A-Za-z0-9_:.\-]{1,180}', event_id):
        raise ValueError('invalid event ID')
    return hashlib.sha256(('rpn.mail.v1\n' + event_id).encode('ascii')).hexdigest()


def directory():
    root = registry.root_directory(registry.default_root()) / 'mail-outbox'
    root.mkdir(mode=0o700, exist_ok=True)
    return registry.root_directory(root)


def records(root):
    return sorted(root.glob('*.json'))


def read(path):
    obj = json.loads(registry.read_public(path))
    event = obj['event']
    if (set(obj) != {'event', 'destination', 'status', 'checked'} or
            set(event) != {'event_id', 'kind', 'host', 'when', 'test'} or
            event['event_id'] != path.stem or not re.fullmatch('[a-f0-9]{64}', path.stem) or
            event['kind'] not in KINDS or event['host'] not in HOSTS or
            type(event['when']) is not int or type(event['test']) is not bool or
            obj['status'] not in REPLIES | {'local_pending', 'awaiting_reply'} or
            type(obj['checked']) is not int or (obj['destination'] is not None and
            not re.fullmatch('[a-f0-9]{64}', obj['destination']))):
        raise ValueError('unverified mail outbox record')
    return obj


def write(root, obj):
    registry.replace(root, obj['event']['event_id'] + '.json', registry.encode(obj))


def queue_event(event_id, kind, host, when, test=False):
    if kind not in KINDS or host not in HOSTS or type(when) is not int or when <= 0 or type(test) is not bool:
        raise ValueError('invalid mail event')
    event = dict(event_id=wire_id(event_id), kind=kind, host=host, when=when, test=test)
    root = directory()
    with registry.locked(root):
        path = root / (event['event_id'] + '.json')
        if path.exists() or path.is_symlink():
            return read(path)['event'] == event
        existing = records(root)
        if len(existing) >= CAPACITY:
            # Never discard an unreported incident in order to acknowledge a new one.
            accepted = [p for p in existing if read(p)['status'] == 'smtp_accepted']
            if not accepted or len(existing) > CAPACITY:
                return False
            min(accepted, key=lambda p: read(p)['checked']).unlink()
        write(root, dict(event=event, destination=None, checked=0, status='local_pending'))
        return True


def event_status(event_id):
    path = directory() / (wire_id(event_id) + '.json')
    try:
        return read(path)['status']
    except FileNotFoundError:
        return 'not_queued'


def exchange(config, action, request=None):
    args = ['/usr/bin/ssh', '-F', str(config), '-o', 'ConnectTimeout=4', '-T',
            'rpn-vps', REMOTE + action]
    proc = subprocess.run(args, input=registry.encode(request) if request else b'',
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=9)
    if proc.returncode or len(proc.stdout) > 8192:
        raise ValueError('notification center unavailable')
    return json.loads(proc.stdout)


def flush():
    root = directory()
    with patrol_state.locked(root / 'flush-lock') as acquired:
        if not acquired:
            return 'busy'
        if not any(read(path)['status'] not in TERMINAL for path in records(root)):
            return 'idle'
        entry, generation = registry.load()
        with tempfile.NamedTemporaryFile(dir=root) as config:
            config.write(registry.render(entry))
            config.flush()
            status = exchange(config.name, 'status')
            if status.get('schema') != 1 or status.get('status') != 'ready' or status.get('smtp_ready') is not True:
                return 'waiting_for_configuration_or_worker'
            # Persist the exact destination *before* transmitting. If SSH loses the
            # reply, polling the same center is safe; another center could send twice.
            with registry.locked(root):
                rows = [read(p) for p in records(root)]
                eligible = [row for row in rows if row['status'] not in TERMINAL and
                            row['destination'] in (None, generation)]
                selected = sorted(eligible, key=lambda r: (r['checked'], r['event']['when']))[:BATCH]
                if not selected:
                    return 'previous_center_receipt_pending'
                for row in selected:
                    row.update(destination=generation, status='awaiting_reply', checked=int(time.time()))
                    write(root, row)
            expected = {r['event']['event_id']: r for r in selected}
            reply = exchange(config.name, 'enqueue', dict(schema=1, events=[r['event'] for r in selected]))
            results = reply.get('events')
            if (reply.get('schema') != 1 or not isinstance(results, list) or len(results) != len(expected)
                    or any(not isinstance(r, dict) or set(r) != {'event_id', 'status'} or
                           r['status'] not in REPLIES for r in results)
                    or {r['event_id'] for r in results} != set(expected)):
                raise ValueError('notification receipt unverified')
            with registry.locked(root):
                for result in results:
                    row = expected[result['event_id']]
                    row['status'] = result['status']
                    if row['status'] == 'queue_full':
                        row['destination'] = None
                    write(root, row)
            return 'receipts_updated'
