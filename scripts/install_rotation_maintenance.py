"""Install a pinned local release for the Mac's unattended rotation LaunchAgent."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import tempfile

from lib import vps_registry as registry
from lib.patrol_state import locked
from rotation_maintenance import directory, require

LABEL = 'org.resilient-personal-network.rotation'
PLIST = LABEL + '.plist'
INSTALL_RECEIPT = 'launch-agent.json'
PROJECT = 'resilient-personal-network'

# Only project program text and placeholder templates are packaged. Runtime records are external.
REQUIRED = ('scripts/rotation_maintenance.py', 'scripts/rotation_home_probe.py',
            'scripts/rotation_deploy.py', 'scripts/rotation_deploy_transport.py', 'scripts/vultr_candidate.py',
            'scripts/rotation_mac.py', 'scripts/rotation_mac_open.swift',
            'scripts/lib/rotation_cloud_network.py', 'scripts/lib/rotation_mail_client.py',
            'scripts/notification_mail_setup.py', 'scripts/rotation_mail_deploy.py',
            'scripts/rotation_mail_server.py', 'templates/mail/rpn-mail.service',
            'scripts/home_heartbeat.py', 'scripts/rotation_home_heartbeat.py',
            'scripts/rotation_home_heartbeat_deploy.py',
            'scripts/lib/backup_family_linux.py', 'scripts/lib/secure_client.py')
SOURCE_SCRIPTS = {
    'install_rotation_maintenance', 'maintain_linux_boot', 'vultr_candidate', 'check_home_candidate', 'check_secure_node',
    'export_candidate_shadowrocket', 'stage_home_linux_node', 'adopt_home_linux_node',
    'finish_home_linux_node', 'refresh_home_patrol', 'activate_linux_node', 'switch_new_vps_backend',
    'harden_new_vps', 'register_vps', 'adopt_backup_ssh_account', 'rotate_backup_ssh',
    'manage_backup_family', 'manage_daily_ssh', 'manage_daily_doctor', 'install_patrol', 'patrol',
    'refresh_device_profiles', 'notification_mail_setup', 'home_heartbeat',
}
TEMPLATE_SUFFIXES = {'.json', '.template', '.plist', '.service', '.timer', '.txt'}


def collect_files(repo, *, legacy=False):
    contents = {}
    def include(relative, path):
        registry.safe_path(path)
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid in (0, os.getuid())
                and not info.st_mode & 0o022 and info.st_size <= 256 * 1024)
        contents[relative] = (path.read_bytes(), bool(info.st_mode & 0o100))

    for folder, suffixes in [('scripts', {'.py', '.swift'}), ('templates', TEMPLATE_SUFFIXES)]:
        base = repo / folder
        for path in sorted(base.rglob('*')):
            if path.suffix not in suffixes or any(p.startswith('.') or p == '__pycache__'
                                                  for p in path.relative_to(repo).parts):
                continue
            if folder == 'scripts':
                if path.parent == base:
                    if path.stem not in SOURCE_SCRIPTS and not path.stem.startswith('rotation_'):
                        continue
                elif path.stem == 'patrol_notify' or path.parent != base / 'lib' or not (
                    path.stem.startswith(('backup_', 'secure_', 'patrol_', 'rotation_'))
                    or path.stem in ('vps_registry', 'daily_doctor', 'registered_runtime', 'linux_node_runtime')
                ):
                    continue
            include(PROJECT + '/' + path.relative_to(repo).as_posix(), path)
    # backup_release.generator uses a sibling checkout and checks these files again.
    native = ('__init__.py', 'vps_transport_release.py', 'ssh_backup_doctor.py')
    for filename in native if legacy else (*native,'ssh_backup_runtime.py'):
        key = 'remote-project-review/native/' + filename
        include(key, repo.parent / key)
    require(all(PROJECT + '/' + key in contents for key in REQUIRED) and len(contents) <= 200)
    return contents


def signature(contents):
    return hashlib.sha256(registry.encode(
        {k: [hashlib.sha256(v).hexdigest(), executable] for k, (v, executable) in contents.items()}
    )).hexdigest()


def verify_release(target, name):
    registry.root_directory(target)
    # Old receipts commit to the original file set. An omitted file from
    # a successor still fails the full release digest and exact-tree check.
    legacy = not os.path.lexists(target/'remote-project-review/native/ssh_backup_runtime.py')
    contents = collect_files(target / PROJECT, legacy=legacy)
    require(signature(contents) == name)
    # An extra importable .so or .pyc is also a change, even if it falls
    # outside the source-file allowlist used to assemble a release.
    files = set()
    for path in target.rglob('*'):
        info = path.lstat()
        require(info.st_uid == os.getuid() and not info.st_mode & 0o077)
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        files.add(path.relative_to(target).as_posix())
    require(files == set(contents))


def release(root, contents):
    name = signature(contents)
    parent = root / 'releases'
    parent.mkdir(mode=0o700, exist_ok=True)
    registry.root_directory(parent)
    target = parent / name
    if not target.exists():
        temp = Path(tempfile.mkdtemp(dir=parent, prefix='.install-'))
        try:
            for rel, (content, executable) in contents.items():
                path = temp / rel
                path.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
                path.write_bytes(content)
                path.chmod(0o700 if executable else 0o600)
            os.rename(temp, target)
        finally:
            if temp.exists():
                shutil.rmtree(temp)
    verify_release(target, name)
    return target


def plist_for(path):
    return plistlib.dumps({'Label': LABEL, 'ProgramArguments': [
        '/usr/bin/python3', '-I', '-B', str(path / PROJECT / REQUIRED[0]), 'run'],
        'StartCalendarInterval': [{'Minute': 20}, {'Minute': 50}], 'RunAtLoad': True,
        'QueueDirectories': [str(path.parent.parent / 'pending')], 'ThrottleInterval': 60,
        'LimitLoadToSessionType': 'Aqua', 'Umask': 0o077, 'ProcessType': 'Background',
        'StandardOutPath': '/dev/null', 'StandardErrorPath': '/dev/null'})


def ctl(*args, check=True):
    return subprocess.run(['/bin/launchctl', *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=25, check=check).returncode


def stop_when_idle(root, service, disable=False):
    with locked(root) as idle:
        require(idle)
        if disable:
            ctl('disable', service)
        if ctl('print', service, check=False) == 0:
            ctl('bootout', service)


def check_receipt(raw, root, path):
    receipt = json.loads(raw)
    require(set(receipt) == {'schema', 'release', 'plist_sha256'} and receipt['schema'] == 1)
    code = receipt['release']
    require(isinstance(code, str) and re.fullmatch('[a-f0-9]{64}', code))
    want = plist_for(root / 'releases' / code)
    require(receipt['plist_sha256'] == hashlib.sha256(want).hexdigest()
            and registry.read_public(path) == want)
    return receipt


def installed_entry():
    root = directory()
    receipt = check_receipt(registry.read_public(root / INSTALL_RECEIPT), root,
                            Path.home() / 'Library' / 'LaunchAgents' / PLIST)
    target = registry.root_directory(root / 'releases' / receipt['release'])
    verify_release(target, receipt['release'])
    return target / PROJECT / REQUIRED[0]


TUNNEL_FILES = frozenset({
    'remote-project-review/native/ssh_backup_runtime.py',
    'remote-project-review/native/vps_transport_release.py',
    *(PROJECT+'/scripts/'+k for k in ('install_rotation_maintenance.py','manage_backup_family.py',
        'rotation_maintenance.py','lib/backup_family_linux.py','lib/backup_linux_adoption.py')),
})


def tunnel_files(previous, candidate):
    """Carry unrelated installed programs forward verbatim, including the purchase gate."""
    require(TUNNEL_FILES<=candidate.keys())
    baseline = 'remote-project-review/native/ssh_backup_runtime.py'
    require((TUNNEL_FILES-{baseline})<=previous.keys())
    result = dict(previous)
    for name in TUNNEL_FILES:
        result[name] = candidate[name]
    return result


def scoped_source(repo, root, receipt):
    require(receipt is not None)
    previous = root/'releases'/receipt['release']
    verify_release(previous,receipt['release'])
    base = collect_files(previous/PROJECT,legacy=not (previous/'remote-project-review/native/ssh_backup_runtime.py').exists())
    require(signature(base)==receipt['release'])
    return tunnel_files(base,collect_files(repo))


def stage_tunnel_release():
    """Prebuild the exact Mac release without activating launchd's RunAtLoad job."""
    root = registry.root_directory(registry.default_root() / 'rotation-maintenance')
    path = Path.home() / 'Library' / 'LaunchAgents' / PLIST
    service = 'gui/' + str(os.getuid()) + '/' + LABEL
    repo = Path(__file__).resolve().parents[1]
    with locked(root / 'install') as acquired:
        require(acquired)
        def snapshot():
            require(ctl('print', service, check=False) == 0)
            raw = registry.read_public(root / INSTALL_RECEIPT)
            receipt = check_receipt(raw, root, path)
            require(raw == registry.encode(receipt))
            return receipt, scoped_source(repo, root, receipt)

        before, contents = snapshot()
        target = release(root, contents)
        current, fresh = snapshot()
        require(current == before and signature(fresh) == target.name)
        verify_release(target, target.name)
        return 'current' if target.name == before['release'] else 'staged'


def manage(action):
    root = directory()
    agents = Path.home() / 'Library' / 'LaunchAgents'
    registry.safe_path(agents)
    path = agents / PLIST
    receipt_file = root / INSTALL_RECEIPT
    domain = 'gui/' + str(os.getuid())
    service = domain + '/' + LABEL

    # The agent's run-at-load uses the work lock. A separate installation lock avoids
    # dropping its initial tick while still serializing simultaneous installations.
    install_state = root / 'install'
    install_state.mkdir(mode=0o700, exist_ok=True)
    with locked(install_state) as acquired:
        require(acquired)
        before = None
        if receipt_file.exists() or receipt_file.is_symlink():
            before = check_receipt(registry.read_public(receipt_file), root, path)
        elif path.exists() or path.is_symlink() or ctl('print', service, check=False) == 0:
            raise ValueError('unowned installation')
        if action in ('install','upgrade-tunnel'):
            repo = Path(__file__).resolve().parents[1]
            def source():
                return scoped_source(repo,root,before) if action=='upgrade-tunnel' else collect_files(repo)
            if action=='upgrade-tunnel':
                require(before is not None and ctl('print',service,check=False)==0)
            target = release(root, source())
            require(signature(source()) == target.name)
            pending = root / 'pending'
            pending.mkdir(mode=0o700, exist_ok=True)
            registry.root_directory(pending)
            data = plist_for(target)
            after = {'schema': 1, 'release': target.name, 'plist_sha256': hashlib.sha256(data).hexdigest()}
            running = ctl('print', service, check=False) == 0
            if action=='upgrade-tunnel':
                require(running and registry.read_public(receipt_file)==registry.encode(before)
                        and check_receipt(registry.encode(before),root,path)==before)
            if before != after:
                if running:
                    stop_when_idle(root, service)
                try:
                    registry.replace(agents, PLIST, data)
                    registry.replace(root, INSTALL_RECEIPT, registry.encode(after))
                    ctl('enable', service)
                    ctl('bootstrap', domain, str(path))
                except BaseException:
                    if before is None:
                        if path.exists() and registry.read_public(path) == data:
                            path.unlink()
                        if receipt_file.exists() and registry.read_public(receipt_file) == registry.encode(after):
                            receipt_file.unlink()
                    else:
                        registry.replace(agents, PLIST, plist_for(root / 'releases' / before['release']))
                        registry.replace(root, INSTALL_RECEIPT, registry.encode(before))
                        if running and ctl('print', service, check=False):
                            ctl('bootstrap', domain, str(path))
                    raise
            elif not running:
                ctl('enable', service)
                ctl('bootstrap', domain, str(path))
            ctl('print', service)
            print('maintenance_schedule_installed')
        elif before is not None:
            stop_when_idle(root, service, disable=True)
            if action == 'remove':
                path.unlink()
                receipt_file.unlink()
                ctl('enable', service)
            print('maintenance_schedule_' + ('removed' if action == 'remove' else 'paused'))
        else:
            print('maintenance_schedule_absent')
