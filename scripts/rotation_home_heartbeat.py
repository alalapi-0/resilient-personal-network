#!/usr/bin/env python3
"""Dedicated SSH heartbeat receiver and VPS-side, two-observation contact detector."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

HOME = Path('/var/lib/rpn-home-heartbeat')
STAMP = HOME / 'received' / 'last.json'
LEDGER = Path('/var/lib/rpn-mail/home-contact.json')
GEN = HOME / 'generation'
MAIL = Path('/usr/local/lib/resilient-personal-network/rotation_mail_server.py')
INTERVAL = 15 * 60


def store(path, obj, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            os.fchmod(f.fileno(), mode)
            f.write(json.dumps(obj, separators=(',', ':')).encode())
            f.flush()
            os.fsync(f.fileno())
            os.replace(temp, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temp.unlink(missing_ok=True)


def receive():
    if os.environ.get('SSH_ORIGINAL_COMMAND') != 'heartbeat':
        raise ValueError('unexpected_command')
    req = json.loads(sys.stdin.buffer.read(129))
    if req != {'schema': 1, 'kind': 'heartbeat'} or type(req['schema']) is not int:
        raise ValueError('invalid_request')
    # Mail worker needs read access to this timestamp. Its parent is nonwritable
    # to every other account and the receive-only SSH key cannot execute a shell.
    store(STAMP, {'when': int(time.time()), 'generation': generation()}, 0o644)
    print('{"accepted":true}')


def generation():
    import re
    value = GEN.read_text().strip()
    if not re.fullmatch('[a-f0-9]{64}', value):
        raise ValueError('invalid_generation')
    return value


def advance(previous, stamp, now, gen):
    state = dict(previous or {'generation':gen, 'miss':0, 'lost':0, 'pending':[]})
    if state['generation'] != gen:
        raise ValueError('generation_changed')
    if stamp <= 0 or stamp > now or now < state['miss']:
        return state
    kind = None
    if now - stamp >= INTERVAL:
        if not state['miss']:
            state['miss'] = now
        elif not state['lost'] and now - state['miss'] >= 55:
            state['lost'] = now
            kind = 'home_contact_lost'
    elif state['miss']:
        if state['lost'] and stamp >= state['lost']:
            kind = 'home_contact_restored'
        state['miss'] = 0
    if kind:
        event_id = hashlib.sha256(f"home-contact:{gen}:{state['lost']}:{kind}".encode()).hexdigest()
        pending = [*state['pending'], dict(event_id=event_id, kind=kind,
                    host='lab-root', test=False, when=now)]
        if len(pending) > 64:
            raise ValueError('outbox_full')
        state['pending'] = pending
        if kind == 'home_contact_restored':
            state['lost'] = 0
    return state


def read_stamp(gen):
    try:
        st = STAMP.lstat()
    except FileNotFoundError:
        return 0
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > 256:
        raise ValueError('invalid_stamp')
    obj = json.loads(STAMP.read_bytes())
    if set(obj) != {'generation','when'} or obj['generation'] != gen or type(obj['when']) is not int:
        raise ValueError('invalid_stamp')
    return obj['when']


def check():
    os.umask(0o077)
    with (LEDGER.parent / 'home-contact.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        gen = generation()
        prior = json.loads(LEDGER.read_bytes()) if LEDGER.exists() else None
        state = advance(prior, read_stamp(gen), int(time.time()), gen)
        if state != prior:
            store(LEDGER, state)
        while state['pending']:
            e = state['pending'][0]
            raw = json.dumps({'schema':1, 'events':[e]}).encode()
            p = subprocess.run(['/usr/bin/python3','-I','-B',MAIL,'enqueue'],input=raw,
                               capture_output=True, timeout=10, check=True)
            record = json.loads(p.stdout)['events'][0]
            if record['event_id'] != e['event_id'] or record['status'] not in (
                    'queued','smtp_accepted','delivery_uncertain','permanent_failure'):
                raise ValueError('queue_unconfirmed')
            state['pending'].pop(0)
            store(LEDGER, state)


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['receive']:
            receive()
        elif sys.argv[1:] == ['check']:
            check()
        else:
            sys.exit(2)
    except Exception:
        sys.exit(1)
