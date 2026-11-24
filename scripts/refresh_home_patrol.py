#!/usr/bin/env python3
"""Refresh only the home patrol IPv4 egress digest after a confirmed home-node transaction."""
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time


REF = 'linux-egress.json'
MANIFEST = 'manifest.json'
UNITS = ('rpn-patrol.service', 'rpn-patrol.timer')
MODULES = ('patrol_state', 'patrol_probe', 'patrol_transport', 'vps_registry')
FILES = {REF, 'patrol.py', *UNITS, *('lib/' + n + '.py' for n in MODULES)}


def require(check, reason):
    if not check:
        raise ValueError(reason)


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file(path):
    require(path.resolve(strict=True) == path, 'UNSAFE_PATH')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                and not info.st_mode & 0o077 and info.st_size <= 256 * 1024, 'UNSAFE_FILE')
        return stream.read(256 * 1024 + 1)


def atomic(path, before, data):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if before is None:
            # Never clobber an existing generation's preimage.
            os.link(name, path)
        else:
            require(file(path) == before, 'PATROL_CAS_CHANGED')
            os.replace(name, path)
        directory = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def addresses(plan, predecessor_digest=None):
    def pair(values):
        require(type(values) is list and len(values) == 2, 'ADDRESS_PAIR_INVALID')
        pair = [ipaddress.ip_address(v) for v in values]
        require([ip.version for ip in pair] == [4, 6], 'ADDRESS_PAIR_INVALID')
        return pair
    old = pair(plan['management']['addresses'])
    new = pair(plan['addresses'])
    if predecessor_digest is not None:
        require(old == new and isinstance(predecessor_digest, str) and
                re.fullmatch('[0-9a-f]{64}', predecessor_digest) and
                predecessor_digest != digest(str(new[0]).encode()), 'PREDECESSOR_REFERENCE_INVALID')
        return predecessor_digest, digest(str(new[0]).encode())
    require(set(old).isdisjoint(new), 'CANDIDATE_EQUALS_OLD')
    return tuple(digest(str(p[0]).encode()) for p in (old, new))


def update(home, txn, action, predecessor_digest=None):
    require(re.fullmatch('[0-9a-f]{64}', txn), 'INVALID_TRANSACTION')
    stage = home / '.local/state/rpn-home-node' / txn
    raw = file(stage / 'plan.json')
    require(digest(raw) == txn, 'STAGE_DRIFT')
    old, new = addresses(json.loads(raw), predecessor_digest)
    reply = stage / 'reply/status'
    state = file(reply).decode() if reply.exists() else 'pending'
    require(state in ('pending', 'restored', 'awaiting-ipv4', 'awaiting-ipv6',
                      'confirmed-ipv4', 'confirmed-ipv6'), 'STAGE_STATUS_INVALID')
    root = home / '.local/lib/rpn-patrol'
    units = home / '.config/systemd/user'
    lock = home / '.local/state/rpn-patrol-install/installer.lock'
    file(lock)
    with os.fdopen(os.open(lock, os.O_NOFOLLOW | os.O_RDWR), 'r+b') as locked:
        fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ref, manifest = file(root / REF), file(root / MANIFEST)
        ref_obj, meta = json.loads(ref), json.loads(manifest)
        require(set(ref_obj) == {'schema', 'egress_sha256'} and type(ref_obj['schema']) is int
                and ref_obj['schema'] == 1 and ref_obj['egress_sha256'] in (old, new), 'EGRESS_DRIFT')
        require(set(meta) == {'owner', 'files'} and meta['owner'] == 'rpn.proxy-patrol.install.v1'
                and set(meta['files']) in (FILES, FILES | {'lib/patrol_notify.py'}), 'INSTALL_RECEIPT_INVALID')
        for name in set(meta['files']) - {REF}:
            location = (units if name in UNITS else root) / name
            require(digest(file(location)) == meta['files'][name], 'DEPLOYED_BUNDLE_DRIFT')
        backup = stage / 'patrol-preimage.json'
        new_ref = encode({'schema': 1, 'egress_sha256': new})
        if action == 'inspect':
            require(meta['files'][REF] == digest(ref), 'INSTALL_RECEIPT_DRIFT')
            return dict(transaction=state, reference='new' if ref_obj['egress_sha256'] == new else 'old')
        if action == 'apply':
            require(state.startswith('confirmed-'), 'HOME_TRANSACTION_NOT_CONFIRMED')
        if action == 'apply':
            require(file(reply).decode() == state, 'HOME_TRANSACTION_CHANGED')
        if not backup.exists():
            require(meta['files'][REF] == digest(ref), 'INSTALL_RECEIPT_DRIFT')
            if action == 'apply' and ref_obj['egress_sha256'] == new:
                return dict(transaction=state, reference='current')
            require(action == 'apply' and ref_obj['egress_sha256'] == old, 'OWNED_BACKUP_REQUIRED')
            atomic(backup, None, encode({'generation': txn, 'ref': ref.decode(), 'manifest': manifest.decode()}))
        saved = json.loads(file(backup))
        require(saved['generation'] == txn, 'WRONG_BACKUP')
        old_ref, old_meta = saved['ref'].encode(), saved['manifest'].encode()
        expected_meta = json.loads(old_meta)
        require(json.loads(old_ref) == {'schema': 1, 'egress_sha256': old}
                and expected_meta['files'][REF] == digest(old_ref), 'BACKUP_INVALID')
        expected_meta['files'][REF] = digest(new_ref)
        new_meta = encode(expected_meta)
        require(ref in (old_ref, new_ref) and manifest in (old_meta, new_meta), 'PATROL_CAS_CHANGED')
        target = (new_ref, new_meta) if action == 'apply' else (old_ref, old_meta)
        if (ref, manifest) == target:
            return dict(transaction=state, reference='current' if action == 'apply' else 'restored')
        for name, before, after in zip((REF, MANIFEST), (ref, manifest), target):
            if before != after:
                atomic(root / name, before, after)
        require((file(root / REF), file(root / MANIFEST)) == target, 'VERIFY_CHANGED_FILES')
        return dict(transaction=state, reference='updated' if action == 'apply' else 'restored')


def formal_sample(home):
    patrol = home / '.local/lib/rpn-patrol/patrol.py'
    def run(cmd, timeout):
        return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout, check=True).stdout
    active = ['/usr/bin/systemctl', '--user']
    exec_start = run(active + ['show', UNITS[0], '-p', 'ExecStart', '--value'], 5)
    require((str(patrol) + ' run').encode() in exec_start, 'FORMAL_ENTRY_DRIFT')
    # systemctl start can join a timer job that began under the previous digest.
    # Guarantee this observation started after the adopted reference was in place.
    for _ in range(2):
        started = int(time.time())
        boundary = time.monotonic_ns() // 1000
        run(active + ['start', UNITS[0]], 100)
        invocation_start = run(active + ['show', UNITS[0], '-p', 'ExecMainStartTimestampMonotonic',
                                         '--value'], 5)
        if int(invocation_start) >= boundary:
            break
    else:
        raise ValueError('FORMAL_START_UNCONFIRMED')
    sample = json.loads(run(['/usr/bin/python3', '-I', '-B', str(patrol), 'export'], 8))['current']
    require(sample['time'] >= started and sample['status'] in ('healthy', 'transient')
            and sample['category'] == 'egress_match', 'FORMAL_EGRESS_NOT_CONFIRMED')
    return {'status': sample['status'], 'category': 'egress_match', 'time': sample['time']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('inspect', 'apply', 'rollback'))
    parser.add_argument('generation')
    parser.add_argument('--on-home', action='store_true')
    parser.add_argument('--previous-egress-sha256')
    args = parser.parse_args()
    require(re.fullmatch('[a-f0-9]{64}', args.generation), 'INVALID_TRANSACTION')
    if args.on_home:
        require(socket.gethostname().split('.')[0] == 'lab-root' and os.getuid() > 0, 'WRONG_HOST')
        home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        result = update(home, args.generation, args.action, args.previous_egress_sha256)
        if args.action == 'apply':
            result['formal_sample'] = formal_sample(home)
    else:
        require(args.previous_egress_sha256 is None, 'OFFLINE_PREDECESSOR_VALIDATION_REQUIRED')
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from lib.patrol_transport import verified_backup_argv
        command = f'/usr/bin/python3 -I -B - {args.action} {args.generation} --on-home'
        completed = subprocess.run(verified_backup_argv() + [command], input=Path(__file__).read_bytes(),
                                   capture_output=True, timeout=135)
        if completed.returncode:
            reason = completed.stderr.decode().strip()
            raise ValueError(reason if re.fullmatch('[A-Z_]+', reason) else 'REMOTE_REFRESH_UNCONFIRMED')
        result = json.loads(completed.stdout)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        msg = str(e)
        print(msg if isinstance(e, ValueError) and re.fullmatch('[A-Z_]+', msg)
              else 'PATROL_REFRESH_UNCONFIRMED', file=sys.stderr)
        sys.exit(1)
