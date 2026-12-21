#!/usr/bin/env python3
"""Explicit per-account Mac validator registration; no downloads or proxy changes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys


def manifest_path():
    return Path(pwd.getpwuid(os.getuid()).pw_dir) / 'Library/Application Support/resilient-personal-network/runtime.json'


def registration_present():
    try:
        manifest_path().lstat()
        return True
    except FileNotFoundError:
        return False


def canonical(path, *, directory=False, private=False, executable=False):
    path = Path(path)
    if not path.is_absolute() or any(c in str(path) for c in '\r\n\t') or path.resolve(strict=True) != path:
        raise ValueError('noncanonical runtime path')
    info = path.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError('runtime ownership or permissions')
    if directory and not stat.S_ISDIR(info.st_mode):
        raise ValueError('runtime directory required')
    if not directory and not stat.S_ISREG(info.st_mode):
        raise ValueError('regular runtime file required')
    if private and stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600):
        raise ValueError('private runtime permissions required')
    if executable and not os.access(path, os.X_OK):
        raise ValueError('runtime executable required')
    # No ancestor may be writable by another non-root identity.
    for parent in path.parents:
        entry = parent.stat()
        if entry.st_uid not in (0, os.getuid()) or entry.st_mode & 0o022:
            raise ValueError('unsafe runtime ancestor')
    return path


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def verify(project, requested='', manifest=None):
    manifest = manifest_path() if manifest is None else Path(manifest)
    canonical(manifest.parent, directory=True, private=True)
    canonical(manifest, private=True)
    data = json.loads(manifest.read_text())
    if not isinstance(data, dict) or set(data) != {'schema', 'uid', 'project', 'runtime', 'sha256', 'version'}:
        raise ValueError('invalid runtime manifest fields')
    if data['schema'] != 1 or data['uid'] != os.getuid():
        raise ValueError('runtime manifest identity')
    project = canonical(Path(project), directory=True)
    if data['project'] != str(project):
        raise ValueError('runtime belongs to another checkout')
    root = canonical(Path(data['runtime']), directory=True, private=True)
    binary = canonical(root / 'sing-box', executable=True)
    temp = canonical(root / 'temp', directory=True, private=True)
    cache = canonical(root / 'cache', directory=True, private=True)
    if requested not in ('', str(binary), str(project / 'scripts/external-sing-box')):
        raise ValueError('unregistered binary override')
    if not isinstance(data['sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', data['sha256']):
        raise ValueError('invalid runtime hash')
    if digest(binary) != data['sha256']:
        raise ValueError('runtime hash mismatch')
    if not isinstance(data['version'], str) or not re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?', data['version']):
        raise ValueError('invalid runtime version')
    result = subprocess.run([str(binary), 'version'], capture_output=True, text=True, timeout=10, env={'PATH': '/usr/bin:/bin'})
    if result.returncode or result.stdout.splitlines()[:1] != ['sing-box version ' + data['version']]:
        raise ValueError('runtime version mismatch')
    return root, binary, temp, cache


def register(project, root, expected_sha, version, manifest=None):
    """Called only by explicit installation; never by validation or fixture setup."""
    manifest = manifest_path() if manifest is None else Path(manifest)
    if os.path.lexists(manifest):
        raise ValueError('registration already exists; review it explicitly')
    project = canonical(Path(project), directory=True)
    root = canonical(Path(root), directory=True, private=True)
    binary = canonical(root / 'sing-box', executable=True)
    for name in ('temp', 'cache'):
        canonical(root / name, directory=True, private=True)
    if not re.fullmatch(r'[0-9a-f]{64}', expected_sha) or digest(binary) != expected_sha:
        raise ValueError('installation hash mismatch')
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?', version):
        raise ValueError('invalid requested version')
    result = subprocess.run([str(binary), 'version'], capture_output=True, text=True, timeout=10, env={'PATH': '/usr/bin:/bin'})
    if result.returncode or result.stdout.splitlines()[:1] != ['sing-box version ' + version]:
        raise ValueError('installation version mismatch')
    canonical(manifest.parent, directory=True, private=True)
    payload = dict(schema=1, uid=os.getuid(), project=str(project), runtime=str(root), sha256=expected_sha, version=version)
    fd = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(payload, stream, sort_keys=True)
        stream.write('\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('present', 'verify', 'register'))
    parser.add_argument('--project', type=Path)
    parser.add_argument('--requested', default='')
    parser.add_argument('--runtime', type=Path)
    parser.add_argument('--sha256')
    parser.add_argument('--version')
    args = parser.parse_args()
    if sys.platform != 'darwin':
        raise ValueError('registered route is Mac only')
    if args.action == 'present':
        return 0 if registration_present() else 1
    if not args.project:
        raise ValueError('explicit checkout required')
    if args.action == 'verify':
        print('\t'.join(map(str, verify(args.project, args.requested))))
    else:
        if not all((args.runtime, args.sha256, args.version)):
            raise ValueError('explicit installation parameters required')
        register(args.project, args.runtime, args.sha256, args.version)
        print('[done] Mac validator registered; no proxy started')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        print('[error] registered Mac runtime verification failed', file=sys.stderr)
        sys.exit(78)
