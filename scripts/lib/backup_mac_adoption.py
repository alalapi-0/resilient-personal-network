"""Adopt one approved backup release into the everyday SSH alias and its pinned doctor."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import stat
import subprocess
import tempfile
import uuid

from . import backup_release
from . import vps_registry as reg


KEYS = ('ssh', 'manifest', 'doctor')
PIN = re.compile(rb"(?m)^BACKUP_V2_MANIFEST_SHA = '([a-f0-9]{64})'$")


def _paths():
    doctor = reg.backup_doctor_root()
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    return dict(ssh=home / '.ssh/config', manifest=doctor / backup_release.MANIFEST,
                doctor=doctor / 'doctor.py')


def _hash(data):
    return hashlib.sha256(data).hexdigest()


def _snapshot(path):
    reg.safe_path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        reg.require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
                    not info.st_mode & 0o022 and info.st_nlink == 1 and
                    info.st_size <= 1024 * 1024, 'UNSAFE_MAC_ADOPTION_FILE')
        return stream.read(), stat.S_IMODE(info.st_mode)


def _effective(path):
    answer = subprocess.run(['/usr/bin/ssh', '-G', '-F', str(path), 'lab-linux-backup'],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=8)
    reg.require(answer.returncode == 0 and bool(answer.stdout), 'SSH_EXPANSION_FAILED')
    return answer.stdout


def _roles():
    # The entry points run both as scripts and as modules in fixture tests.
    if __package__ == 'lib':
        import manage_daily_ssh as roles
    else:
        from .. import manage_daily_ssh as roles
    return roles


def _verify_alias(config, approved, source):
    if _roles().managed(source):
        _roles().verify_primary(config, approved)
    else:
        reg.require(_effective(config) == _effective(approved), 'EFFECTIVE_ALIAS_DRIFT')


def daily_vps_alias():
    config = _paths()['ssh']
    source, _ = _snapshot(config)
    approved = Path(reg.current_backup_config())
    _verify_alias(config, approved, source)
    return 'lab-linux' if _roles().managed(source) else 'lab-linux-backup'


def _include(source, old_path, new_path):
    lines = source.decode().splitlines(keepends=True)
    indexes = []
    for i, line in enumerate(lines):
        if not re.match(r'^\s*Include\s+', line, re.I):
            continue
        words = shlex.split(line, comments=True)
        if len(words) == 2 and words[1] == str(old_path):
            indexes.append(i)
    reg.require(len(indexes) == 1, 'EVERYDAY_INCLUDE_DRIFT')
    i = indexes[0]
    line = lines[i]
    reg.require(line.count(str(old_path)) == 1, 'AMBIGUOUS_INCLUDE')
    if old_path != new_path:
        # Quote the new target even if the previous path contained no spaces.
        pattern = r'(?i)^(\s*include\s+)(?:"' + re.escape(str(old_path)) + r'"|' + re.escape(str(old_path)) + r')(?=\s|$)'
        lines[i], count = re.subn(pattern, lambda m: m[1] + json.dumps(str(new_path), ensure_ascii=False), line)
        reg.require(count == 1, 'UNSUPPORTED_INCLUDE')
    return ''.join(lines).encode()


def _plan(candidate):
    folder, generation = candidate
    paths = _paths()
    before = {k: _snapshot(p) for k, p in paths.items()}
    _, previous, manifest, _, _ = reg.approved_backup(paths['doctor'].parent)
    reg.require(previous in (generation['previous_manifest_sha256'], generation['manifest_sha256'])
                and _hash(before['manifest'][0]) == previous, 'PREDECESSOR_DRIFT')
    old_conf = Path(manifest['assets']['ssh_config']['path'])
    source = before['ssh'][0]
    _verify_alias(paths['ssh'], old_conf, source)
    target = _snapshot(folder / backup_release.MANIFEST)[0]
    pin = generation['manifest_sha256']
    reg.require(_hash(target) == pin, 'CANDIDATE_MANIFEST_DRIFT')
    new_conf = Path(json.loads(target)['assets']['ssh_config']['path'])
    reg.require(new_conf.parent == folder, 'CANDIDATE_PATH_DRIFT')
    reg.safe_path(new_conf)
    doctor = before['doctor'][0]
    reg.require(PIN.findall(doctor) == [previous.encode()], 'DOCTOR_PIN_DRIFT')
    if _roles().managed(source):
        source = _roles().rotate_projection(source, old_conf, new_conf)
    after = dict(ssh=_include(source, old_conf, new_conf), manifest=target,
                 doctor=PIN.sub(lambda m: m[0].replace(m[1], pin.encode()), doctor))
    expected = _hash(json.dumps([generation, [(k, _hash(data), mode) for k, (data, mode)
                                               in before.items()]], sort_keys=True).encode())
    return paths, before, after, expected, new_conf


def _checked(candidate):
    current = backup_release.current_candidate()
    reg.require(candidate == current, 'STALE_MAC_CANDIDATE')


def preflight(candidate):
    reg.require(pending() is None, 'PENDING_MAC_ROLLBACK')
    _checked(candidate)
    _, old, new, expected, _ = _plan(candidate)
    changed = any(old[k][0] != new[k] for k in KEYS)
    return {'status': 'change_required' if changed else 'current', 'expected': expected}


def _journal():
    root = reg.root_directory(reg.default_root())
    journal = root / 'backup-mac-adoption'
    journal.mkdir(mode=0o700, exist_ok=True)
    return reg.root_directory(journal)


def _sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _swap(path, expected, replacement):
    before, mode = expected
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.rpn-backup-')
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(replacement)
            os.fchmod(fd, mode)
            stream.flush()
            os.fsync(fd)
        reg.require(_snapshot(path) == (before, mode), 'MAC_FILE_CHANGED')
        os.replace(name, path)
        _sync(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def _undo(journal, receipt):
    reg.require(isinstance(receipt, str) and re.fullmatch('[0-9a-f]{64}', receipt), 'INVALID_RECEIPT')
    folder = reg.root_directory(journal / receipt)
    record = json.loads(reg.read_public(folder / 'receipt.json'))
    paths = _paths()
    originals = {}
    for k in KEYS:
        old = reg.check_file(folder / k).read_bytes()
        item = record[k]
        reg.require(_hash(old) == item['before'], 'DAMAGED_PREIMAGE')
        now, mode = _snapshot(paths[k])
        reg.require(mode == item['mode'] and _hash(now) in (item['before'], item['after']), 'ROLLBACK_DRIFT')
        originals[k] = old, now, mode
    for k in reversed(KEYS):
        old, now, mode = originals[k]
        if old != now:
            _swap(paths[k], (now, mode), old)
    if (journal / 'pending').exists():
        reg.require(reg.read_public(journal / 'pending') == receipt.encode(), 'DIFFERENT_PENDING_RECEIPT')
        (journal / 'pending').unlink()
        _sync(journal)
    return {'status': 'rolled_back'}


def pending():
    path = reg.default_root() / 'backup-mac-adoption/pending'
    return reg.read_public(path).decode() if path.exists() else None


def rollback(receipt):
    journal = _journal()
    with reg.locked(journal), reg.locked(reg.default_root()):
        active = pending()
        reg.require(active in (None, receipt), 'DIFFERENT_PENDING_RECEIPT')
        return _undo(journal, receipt)


def apply(candidate, expected):
    initial = preflight(candidate)
    reg.require(initial['expected'] == expected, 'MAC_PREFLIGHT_CHANGED')
    if initial['status'] == 'current':
        return {'status': 'current', 'receipt': None}
    journal = _journal()
    with reg.locked(journal), reg.locked(reg.default_root()) as root:
        entry, sha = reg._load(root)
        reg.require(sha == candidate[1]['vps_registry_sha256'], 'STALE_MAC_CANDIDATE')
        checked = backup_release.candidate(root, entry, sha, reg.approved_backup(),
                                           backup_release.generator(), create=False)
        reg.require(candidate == checked, 'STALE_MAC_CANDIDATE')
        reg.require(pending() is None, 'PENDING_MAC_ROLLBACK')
        paths, old, new, observed, conf = _plan(candidate)
        reg.require(observed == expected, 'MAC_PREFLIGHT_CHANGED')
        if all(old[k][0] == new[k] for k in KEYS):
            return {'status': 'current', 'receipt': None}
        receipt = uuid.uuid4().hex + uuid.uuid4().hex
        folder = journal / receipt
        folder.mkdir(mode=0o700)
        record = {}
        for k in KEYS:
            reg.replace(folder, k, old[k][0])
            record[k] = dict(before=_hash(old[k][0]), after=_hash(new[k]), mode=old[k][1])
            reg.require((folder / k).read_bytes() == old[k][0], 'PREIMAGE_VERIFY_FAILED')
        reg.replace(folder, 'receipt.json', reg.encode(record))
        reg.replace(journal, 'pending', receipt.encode())
        try:
            for k in KEYS:
                if old[k][0] != new[k]:
                    _swap(paths[k], old[k], new[k])
            _verify_alias(paths['ssh'], conf, new['ssh'])
            _, actual, _, _, _ = reg.approved_backup(paths['doctor'].parent)
            reg.require(actual == candidate[1]['manifest_sha256'], 'NEW_DOCTOR_INEFFECTIVE')
        except BaseException:
            _undo(journal, receipt)
            raise
        (journal / 'pending').unlink()
        _sync(journal)
        return {'status': 'adopted', 'receipt': receipt}
