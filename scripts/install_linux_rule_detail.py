#!/usr/bin/env python3
"""Owner-terminal-only, one-file diagnostic adoption; never operate a service."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import types

UNIT = 'linux-agent-network.service'
MAX_SOURCE = 131072


class Rejected(Exception):
    pass


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def protected(path, owner=0, maximum=MAX_SOURCE, *, allow_empty=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise Rejected('PATH_REJECTED')
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
            or info.st_mode & 0o022 or not (0 if allow_empty else 1) <= info.st_size <= maximum):
        raise Rejected('FILE_REJECTED')
    for parent in path.parents:
        item = parent.lstat()
        if not stat.S_ISDIR(item.st_mode) or item.st_uid not in (0, owner) or item.st_mode & 0o022:
            raise Rejected('PARENT_REJECTED')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino, opened.st_size) != (info.st_dev, info.st_ino, info.st_size):
            raise Rejected('FILE_CHANGED')
        raw = os.read(fd, maximum + 1)
        after = os.fstat(fd)
        if len(raw) != info.st_size or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
                opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns):
            raise Rejected('FILE_CHANGED')
        return raw
    finally:
        os.close(fd)


def audit_delta(before, after):
    old, new = ast.parse(before), ast.parse(after)
    extra = [n for n in new.body if isinstance(n, ast.FunctionDef) and n.name == 'rule_set_detail']
    if len(extra) != 1:
        raise Rejected('DELTA_REJECTED')
    new.body.remove(extra[0])
    serves = [n for n in new.body if isinstance(n, ast.FunctionDef) and n.name == 'serve']
    if len(serves) != 1:
        raise Rejected('DELTA_REJECTED')
    points = [n for n in ast.walk(serves[0]) if isinstance(n, ast.If)
              and isinstance(n.test, ast.Name) and n.test.id == 'code']
    allowed = ast.parse("detail = rule_set_detail(bytes(tail))\n"
                        "if detail is not None:\n"
                        "    print('NETWORK_DETAIL:' + detail, file=sys.stderr)\n").body
    if (len(points) != 1 or len(points[0].body) != 3 or
            any(ast.dump(points[0].body[i]) != ast.dump(allowed[i]) for i in range(2))):
        raise Rejected('DELTA_REJECTED')
    del points[0].body[:2]
    if ast.dump(old, include_attributes=False) != ast.dump(new, include_attributes=False):
        raise Rejected('DELTA_REJECTED')


def native(args):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=6, check=False)
    if result.returncode or len(result.stdout) > 16384:
        raise Rejected('MANAGER_UNAVAILABLE')
    return result.stdout


def unit_binding():
    prefix = ['/usr/bin/busctl', '--system', '--json=short']
    dest = 'org.freedesktop.systemd1'
    obj = json.loads(native(prefix + ['call', dest, '/org/freedesktop/systemd1',
                                     dest + '.Manager', 'GetUnit', 's', UNIT]))
    if (obj.get('type') != 'o' or not isinstance(obj.get('data'), list) or len(obj['data']) != 1
            or not isinstance(obj['data'][0], str)
            or not obj['data'][0].startswith('/org/freedesktop/systemd1/unit/')):
        raise Rejected('MANAGER_BINDING_REJECTED')
    reply = json.loads(native(prefix + ['get-property', dest, obj['data'][0],
                                       dest + '.Service', 'ExecStart']))
    data = reply.get('data')
    if reply.get('type') != 'a(sasbttttuii)' or not isinstance(data, list) or len(data) != 1:
        raise Rejected('EXEC_BINDING_REJECTED')
    # get-property returns the property's value, not a call reply's outer tuple.
    row = data[0]
    if not isinstance(row, list) or len(row) != 10 or row[0] != '/usr/bin/python3' or row[2] is not False:
        raise Rejected('EXEC_BINDING_REJECTED')
    argv = row[1]
    if (not isinstance(argv, list) or len(argv) != 5 or argv[:3] != ['/usr/bin/python3', '-I', '-B']
            or argv[4] != 'run' or not isinstance(argv[3], str)):
        raise Rejected('EXEC_BINDING_REJECTED')
    target = Path(argv[3])
    if target.name != 'linux_node_runtime.py' or not target.is_absolute():
        raise Rejected('EXEC_BINDING_REJECTED')
    props = native(['/usr/bin/systemctl', '--system', 'show', UNIT, '--no-pager',
                    '--property=LoadState,NeedDaemonReload']).decode('ascii')
    values = dict(line.split('=', 1) for line in props.splitlines() if '=' in line)
    if values != {'LoadState': 'loaded', 'NeedDaemonReload': 'no'}:
        raise Rejected('EXEC_BINDING_REJECTED')
    return target


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def new_file(path, raw, mode):
    if path.resolve() != path or os.path.lexists(path):
        raise Rejected('APPEND_ONLY_PATH_EXISTS')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise Rejected('WRITE_FAILED')
            view = view[written:]
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_directory(path.parent)


def write_record(path, value):
    new_file(path, (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode(), 0o644)


def replace_exact(target, expected, replacement, temporary, owner):
    original = target.lstat()
    if digest(protected(target, owner)) != expected or stat.S_IMODE(original.st_mode) != 0o644:
        raise Rejected('TARGET_CHANGED')
    new_file(temporary, replacement, 0o644)
    current = target.lstat()
    if ((current.st_dev, current.st_ino) != (original.st_dev, original.st_ino)
            or digest(protected(target, owner)) != expected):
        raise Rejected('TARGET_CHANGED')
    # Both resolved absolute paths and their exact common parent are checked before rename.
    if (target.resolve() != target or temporary.resolve() != temporary or temporary.parent != target.parent
            or digest(protected(temporary, owner)) != digest(replacement)):
        raise Rejected('TARGET_CHANGED')
    os.replace(temporary, target)
    sync_directory(target.parent)


def registered_host(raw, target, bootstrap_sha):
    """Use the pinned native registration/host/binary gates, never lookup a credential."""
    try:
        runtime = types.ModuleType('rpn_rule_detail_registered_authority')
        runtime.__file__ = str(target)
        exec(compile(raw, str(target), 'exec'), runtime.__dict__)
        registration = runtime.validate_registration(json.loads(runtime.protected(runtime.MANIFEST)))
        if registration['bootstrap_sha256'] != bootstrap_sha:
            raise Rejected('BOOTSTRAP_BINDING_REJECTED')
        helper = runtime.load_helper(registration)
        # The approved desktop is physical; do not let the generic QEMU branch select another host.
        helper.validate_physical_host()
    except Exception:
        raise Rejected('REGISTERED_HOST_BINDING_REJECTED') from None


def record_value(path, owner):
    if not os.path.lexists(path):
        return 'absent', None
    # Empty/partial *records* are recoverable observations, not permission/link exemptions.
    raw = protected(path, owner, 4096, allow_empty=True)
    try:
        return 'complete', json.loads(raw)
    except (ValueError, UnicodeError, RecursionError):
        return 'incomplete', None


def operate(action, before_sha, after_sha, candidate=None, *, binding=unit_binding, owner=0,
            bootstrap_sha=None, authorize=registered_host):
    if not all(isinstance(v, str) and re.fullmatch('[0-9a-f]{64}', v)
               for v in (before_sha, after_sha, bootstrap_sha)):
        raise Rejected('DIGEST_REJECTED')
    if before_sha == after_sha:
        raise Rejected('DIGEST_REJECTED')
    target = binding()
    current = protected(target, owner)
    prefix = target.parent / ('rule-detail-' + before_sha)
    intent = Path(str(prefix) + '.intent.json')
    receipt = Path(str(prefix) + '.result.json')
    restored = Path(str(prefix) + '.restored.json')
    backup = Path(str(prefix) + '.preimage.py')
    temporary = Path(str(prefix) + '.temporary.py')
    record = {'schema': 'rpn.rule-detail.v1', 'before_sha256': before_sha, 'after_sha256': after_sha}
    if action == 'inspect':
        flags, states = {}, {}
        for name, path, expected in (
                ('intent', intent, record), ('receipt', receipt, dict(record, status='source_installed')),
                ('restored', restored, dict(record, status='source_restored')),
                ('restore_intent', Path(str(prefix) + '.restore-intent.json'), record)):
            status, value = record_value(path, owner)
            flags[name] = status == 'complete' and value == expected
            states[name] = 'conflict' if status == 'complete' and not flags[name] else status
        return {'action': 'inspect', 'target_state': 'before' if digest(current) == before_sha else
                'after' if digest(current) == after_sha else 'other', 'matching_records': flags,
                'record_states': states,
                'temporary_present': os.path.lexists(temporary),
                'loaded_generation_proven': False, 'service_operation_performed': False}
    if action == 'restore':
        saved = protected(backup, owner)
        intent_status, approved = record_value(intent, owner)
        receipt_status, accepted = record_value(receipt, owner)
        if (digest(saved) != before_sha or digest(current) != after_sha
                or intent_status != 'complete' or approved != record
                or receipt_status == 'complete' and accepted != dict(record, status='source_installed')):
            raise Rejected('RESTORE_BINDING_REJECTED')
        authorize(current, target, bootstrap_sha)
        # Record intent before the inverse; unknown outcomes require inspect, never blind retry.
        inverse = Path(str(prefix) + '.restore-intent.json')
        write_record(inverse, record)
        replace_exact(target, after_sha, saved, temporary, owner)
        write_record(restored, dict(record, status='source_restored'))
        return {'action': 'restore', 'status': 'source_restored',
                'loaded_generation_proven': False, 'service_operation_performed': False}
    if action != 'apply' or candidate is None or digest(current) != before_sha:
        raise Rejected('TARGET_CHANGED')
    candidate = Path(candidate)
    candidate_info = candidate.lstat()
    if candidate_info.st_mode & 0o077:
        raise Rejected('CANDIDATE_NOT_PRIVATE')
    proposed = protected(candidate, candidate_info.st_uid)
    if digest(proposed) != after_sha:
        raise Rejected('CANDIDATE_DIGEST_REJECTED')
    audit_delta(current, proposed)
    authorize(current, target, bootstrap_sha)
    # Never use a new candidate digest to escape a prior unknown attempt on the same before-image.
    write_record(intent, record)
    new_file(backup, current, 0o600)
    replace_exact(target, before_sha, proposed, temporary, owner)
    write_record(receipt, dict(record, status='source_installed'))
    return {'action': 'apply', 'status': 'source_installed',
            'loaded_generation_proven': False, 'service_operation_performed': False}


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise Rejected('CLI_REJECTED')


def main(argv=None):
    try:
        parser = SafeParser(description=__doc__)
        parser.add_argument('action', choices=('apply', 'inspect', 'restore'))
        parser.add_argument('--before-sha256', required=True)
        parser.add_argument('--candidate-sha256', required=True)
        parser.add_argument('--bootstrap-sha256', required=True)
        parser.add_argument('--candidate', type=Path)
        args = parser.parse_args(argv)
        if (sys.platform != 'linux' or any(get() != 0 for get in
                (os.getuid, os.geteuid, os.getgid, os.getegid)) or not sys.stdin.isatty()):
            raise Rejected('OWNER_NATIVE_ROOT_TERMINAL_REQUIRED')
        result = operate(args.action, args.before_sha256, args.candidate_sha256, args.candidate,
                         bootstrap_sha=args.bootstrap_sha256)
        print(json.dumps({'schema': 'rpn.rule-detail-result.v1', **result}, sort_keys=True))
        return 0
    except Exception as exc:
        category = str(exc) if isinstance(exc, Rejected) and re.fullmatch('[A-Z_]+', str(exc)) else 'OUTCOME_UNKNOWN_INSPECT_ONLY'
        print(json.dumps({'schema': 'rpn.rule-detail-result.v1', 'status': category,
                          'automatic_retry_allowed': False}), file=sys.stderr)
        return 78


if __name__ == '__main__':
    raise SystemExit(main())
