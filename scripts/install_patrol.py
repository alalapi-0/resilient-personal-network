#!/usr/bin/env python3
"""Install or remove only the phase-one patrol under the desktop user's account."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shlex
import stat
import subprocess
import sys
import tempfile

LABEL = 'org.resilient-personal-network.patrol'
PLIST = LABEL + '.plist'
UNITS = ('rpn-patrol.service', 'rpn-patrol.timer')
MODULES = ('patrol_state', 'patrol_probe', 'patrol_transport', 'vps_registry')
CODE = ('patrol.py',) + tuple('lib/' + name + '.py' for name in MODULES)
INSTALL = Path.home() / '.local/lib/rpn-patrol'
BACKUPS = Path.home() / '.local/state/rpn-patrol-install'
MANIFEST = 'manifest.json'
MAC_REF = 'mac-egress.json'
MAIL = 'lib/rotation_mail_client.py'
LEGACY_NOTIFY = 'lib/patrol_notify.py'
MAGIC = 'rpn.proxy-patrol.install.v1'


class InstallError(Exception):
    """Public, fixed phase name; never include subprocess arguments."""


def step(name, function, *args):
    try:
        return function(*args)
    except InstallError:
        raise
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        raise InstallError(name) from exc


def require(condition):
    if not condition:
        raise ValueError('patrol safety check')


def units(mac):
    if mac:
        return {PLIST: Path.home() / 'Library/LaunchAgents' / PLIST}
    return {name: Path.home() / '.config/systemd/user' / name for name in UNITS}


def run(*args, check=True):
    return subprocess.run(list(args), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=100, check=check)


def expected(mac):
    return set(CODE) | ({MAIL} if mac else {'linux-egress.json'}) | set(units(mac))


def check_names(mac, files):
    names = set(files)
    base = expected(mac)
    if mac:
        names.discard(MAC_REF)
    require(names == base or names == (base - {MAIL}) | {LEGACY_NOTIFY})


def read_file(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
            info.st_nlink == 1 and info.st_size <= 1024 * 1024)
    return path.read_bytes()


def secure_dir(path):
    # A user-owned 0700 ancestor blocks traversal by other accounts even
    # when an existing descendant advertises group-write permission.
    private_ancestor = False
    for parent in reversed([path, *path.parents]):
        if not parent.exists():
            parent.mkdir(mode=0o700)
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.getuid()))
        if info.st_mode & 0o022:
            require(private_ancestor and info.st_uid == os.getuid())
        if info.st_uid == os.getuid() and not info.st_mode & 0o077:
            private_ancestor = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def atomic_write(path, data):
    secure_dir(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.rpn-patrol-', delete=False) as target:
        temp = Path(target.name)
        try:
            target.write(data)
            target.flush()
            os.fsync(target.fileno())
        except BaseException:
            temp.unlink()
            raise
    try:
        os.replace(temp, path)
    finally:
        if temp.exists():
            temp.unlink()


def present(path):
    return path.exists() or path.is_symlink()


def snapshot(mac):
    unit_paths = units(mac)
    if not present(INSTALL):
        require(all(not present(path) for path in unit_paths.values()))
        if mac:
            require(run('/bin/launchctl', 'print', service_name(), check=False).returncode != 0)
        else:
            timer_link = unit_paths[UNITS[1]].parent / 'timers.target.wants' / UNITS[1]
            require(not present(timer_link))
            for name in UNITS:
                found = run('/usr/bin/systemctl', '--user', 'show', name,
                            '-p', 'LoadState', '--value', check=False)
                require(found.stdout.strip() == b'not-found')
        return None
    secure_dir(INSTALL)
    require((INSTALL / 'lib').is_dir())
    secure_dir(INSTALL / 'lib')
    raw = json.loads(read_file(INSTALL / MANIFEST))
    require(raw['owner'] == MAGIC)
    check_names(mac, raw['files'])
    required = set(raw['files']) - set(unit_paths)
    require({str(p.relative_to(INSTALL)) for p in INSTALL.rglob('*')} ==
            required | {MANIFEST, 'lib'})
    contents = {}
    for name, signature in raw['files'].items():
        path = unit_paths.get(name, INSTALL / name)
        data = read_file(path)
        require(digest(data) == signature)
        contents[name] = data
    return contents


def service_name():
    return 'gui/%d/%s' % (os.getuid(), LABEL)


def pause(mac):
    if mac:
        run('/bin/launchctl', 'disable', service_name())
        if run('/bin/launchctl', 'print', service_name(), check=False).returncode == 0:
            run('/bin/launchctl', 'bootout', service_name())
    else:
        run('/usr/bin/systemctl', '--user', 'disable', '--now', UNITS[1])
        run('/usr/bin/systemctl', '--user', 'stop', UNITS[0])


def start(mac):
    if mac:
        run('/bin/launchctl', 'enable', service_name())
        if run('/bin/launchctl', 'print', service_name(), check=False).returncode:
            run('/bin/launchctl', 'bootstrap', service_name().rsplit('/', 1)[0], str(units(mac)[PLIST]))
        run('/bin/launchctl', 'print', service_name())
    else:
        run('/usr/bin/systemctl', '--user', 'daemon-reload')
        run('/usr/bin/systemctl', '--user', 'enable', '--now', UNITS[1])
        run('/usr/bin/systemctl', '--user', 'is-active', '--quiet', UNITS[1])


def encode_files(contents):
    if contents is None:
        return None
    return {key: base64.b64encode(value).decode('ascii') for key, value in contents.items()}


def decode_files(mac, value):
    if value is None:
        return None
    check_names(mac, value)
    return {key: base64.b64decode(data, validate=True) for key, data in value.items()}


def backup(contents, mac):
    secure_dir(BACKUPS)
    path = BACKUPS / 'previous.json'
    data = encode({'owner': MAGIC, 'host': 'mac' if mac else 'linux',
                   'active': contents is not None and active(mac), 'files': encode_files(contents)})
    if present(path):
        require(json.loads(read_file(path)).get('owner') == MAGIC)
    atomic_write(path, data)
    require(read_file(path) == data)


def apply(files, mac, previous=None):
    unit_paths = units(mac)
    secure_dir(INSTALL)
    for name, data in files.items():
        atomic_write(unit_paths.get(name, INSTALL / name), data)
    for name in set(previous or {}) - set(files):
        require(name in {MAC_REF, MAIL, LEGACY_NOTIFY})
        path = INSTALL / name
        if present(path):
            require(read_file(path) == previous[name])
            path.unlink()
    atomic_write(INSTALL / MANIFEST,
                 encode({'owner': MAGIC, 'files': {n: digest(v) for n, v in files.items()}}))
    require(snapshot(mac) == files)


def erase(mac, *, partial=False):
    for path in units(mac).values():
        path.unlink(missing_ok=partial)
    for name in sorted((expected(mac) - set(units(mac))) | {LEGACY_NOTIFY}):
        (INSTALL / name).unlink(missing_ok=partial or name in {MAIL, LEGACY_NOTIFY})
    if mac:
        (INSTALL / MAC_REF).unlink(missing_ok=True)
    (INSTALL / MANIFEST).unlink(missing_ok=partial)
    if present(INSTALL / 'lib'):
        (INSTALL / 'lib').rmdir()
    if present(INSTALL):
        INSTALL.rmdir()
    if mac:
        run('/bin/launchctl', 'enable', service_name())
    else:
        run('/usr/bin/systemctl', '--user', 'daemon-reload')


def active(mac):
    if mac:
        return run('/bin/launchctl', 'print', service_name(), check=False).returncode == 0
    return run('/usr/bin/systemctl', '--user', 'is-active', '--quiet', UNITS[1],
               check=False).returncode == 0


def operate(action, payload=None):
    require(os.getuid() != 0)
    os.umask(0o077)
    secure_dir(BACKUPS)
    fd = os.open(BACKUPS / 'installer.lock', os.O_NOFOLLOW | os.O_RDWR | os.O_CREAT, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
                info.st_nlink == 1 and not info.st_mode & 0o077)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        change(action, payload)
    finally:
        os.close(fd)


def change(action, payload):
    mac = sys.platform == 'darwin'
    require(os.getuid() != 0 and (mac or sys.platform.startswith('linux')))
    if action == 'install' and not mac:
        linger = run('/usr/bin/loginctl', 'show-user', str(os.getuid()), '-p', 'Linger', '--value')
        if linger.stdout.strip() != b'yes':
            raise InstallError('user_manager_linger')
    old = step('preimage', snapshot, mac)
    if action == 'pause':
        require(old is not None)
        step('pause', pause, mac)
    elif action == 'backup':
        step('backup', backup, old, mac)
    elif action == 'remove':
        if old is not None:
            step('backup', backup, old, mac)
            step('pause', pause, mac)
            step('remove_owned_files', erase, mac)
    else:
        want_active = True
        if action == 'restore':
            saved = json.loads(read_file(BACKUPS / 'previous.json'))
            require(saved['owner'] == MAGIC and saved['host'] == ('mac' if mac else 'linux'))
            files = decode_files(mac, saved['files'])
            want_active = saved.get('active', True)
            require(type(want_active) is bool)
        else:
            files = decode_files(mac, payload)
            require(files is not None)
            if mac:
                if MAC_REF not in files:
                    default = encode({'schema': 1, 'source': 'management-registry'})
                    files[MAC_REF] = (old or {}).get(MAC_REF, default)
                plist = plistlib.loads(files[PLIST])
                plist['ProgramArguments'][3] = str(INSTALL / 'patrol.py')
                files[PLIST] = plistlib.dumps(plist)
        if old == files:
            if files is not None:
                step('schedule', start if want_active else pause, mac)
            return
        if action == 'install':
            step('backup', backup, old, mac)
        was_active = old is not None and active(mac)
        if old is not None:
            step('pause', pause, mac)
        try:
            if files is None:
                step('remove_owned_files', erase, mac)
            else:
                step('write_files', apply, files, mac, old)
                if not want_active and not mac:
                    run('/usr/bin/systemctl', '--user', 'daemon-reload')
                step('schedule', start if want_active else pause, mac)
        except Exception:
            # Only the verified old manifest, or the verified empty preimage,
            # is eligible for rollback. Keep previous.json for manual recovery.
            if old is None:
                if active(mac):
                    step('pause', pause, mac)
                erase(mac, partial=True)
            else:
                step('rollback', apply, old, mac, files)
                if was_active:
                    step('rollback_schedule', start, mac)
            raise


def repository_payload(root, mac, mac_proxy_candidate=None):
    source_files = CODE + ((MAIL,) if mac else ())
    contents = {name: (root / 'scripts' / name).read_bytes() for name in source_files}
    for name in units(mac):
        contents[name] = (root / 'templates/patrol' / name).read_bytes()
    if mac_proxy_candidate is not None:
        require(mac)
        from check_home_candidate import candidate_addresses
        from lib.patrol_probe import egress_digest
        address, _ = candidate_addresses(mac_proxy_candidate)
        contents[MAC_REF] = encode({'schema': 1, 'egress_sha256': egress_digest(address)})
    elif not mac:
        from lib.patrol_probe import linux_egress_reference
        contents['linux-egress.json'] = encode(linux_egress_reference())
    return encode_files(contents)


def remote_operation(packet):
    import socket
    if os.getuid() == 0 or socket.gethostname().split('.')[0] != 'lab-root':
        print('target_identity')
        return 1
    try:
        operate(packet['action'], packet['payload'])
    except InstallError as exc:
        print(str(exc))
        return 1
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        print('target_operation')
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['install', 'pause', 'remove', 'backup', 'restore'])
    parser.add_argument('host', choices=['mac', 'linux'])
    parser.add_argument('--mac-proxy-candidate', type=Path, metavar='PRIVATE_DUAL_STACK_JSON',
                        help='adopt the verified proxy IPv4 egress independently of management SSH')
    parser.add_argument('--deployment-transport', choices=['tailscale', 'verified-backup'],
                        default='tailscale', help='explicit management path for this Linux operation')
    args = parser.parse_args()
    if args.mac_proxy_candidate is not None and (args.action, args.host) != ('install', 'mac'):
        parser.error('--mac-proxy-candidate requires install mac')
    if args.host == 'mac' and args.deployment_transport != 'tailscale':
        parser.error('--deployment-transport is only meaningful with linux')
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / 'scripts'))
    mac = args.host == 'mac'
    payload = repository_payload(root, mac, args.mac_proxy_candidate) if args.action == 'install' else None
    if mac:
        require(sys.platform == 'darwin')
        operate(args.action, payload)
    else:
        from lib.patrol_transport import ssh_argv, verified_backup_argv
        # Fixed remote program reads a trusted installer and the bounded package on stdin.
        interpreter = '/usr/bin/python3 -I -B -c '
        bootstrap = ("import sys,json; p=json.load(sys.stdin); ns={'__name__':'patrol_installer'}; "
                     "exec(p['script'],ns); sys.exit(ns['remote_operation'](p))")
        packet = encode({'script': Path(__file__).read_text(), 'action': args.action, 'payload': payload})
        transport = ssh_argv if args.deployment_transport == 'tailscale' else verified_backup_argv
        argv = step('management_validation', transport)
        result = subprocess.run([*argv, interpreter + shlex.quote(bootstrap)], input=packet,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=115)
        if result.returncode == 255:
            raise InstallError('management_ssh_255')
        if result.returncode:
            safe = {'preimage', 'backup', 'schedule', 'write_files', 'remove_owned_files',
                    'pause', 'rollback', 'rollback_schedule', 'user_manager_linger', 'target_identity'}
            reason = result.stdout.strip().decode('ascii', 'ignore')
            raise InstallError(reason if reason in safe else 'target_operation')
    print(args.host, args.action, 'ok')


if __name__ == '__main__':
    try:
        main()
    except InstallError as error:
        print('Patrol operation failed at', str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        print('Patrol operation failed. Check ownership, manifest, manager and connectivity.', file=sys.stderr)
        sys.exit(1)
