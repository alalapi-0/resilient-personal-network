"""Stage the Linux end of the existing reverse tunnel over independent management SSH."""
import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import socket
import signal
import stat
import subprocess
import tempfile
import time

UNIT = 'lab-ssh-backup.service'
OVERRIDE = '99-rpn-vps-adoption.conf'
MARKER = '# Managed by RPN backup Linux adoption\n'
HOLD = '98-rpn-vps-stale-hold.conf'
# /dev/null is a character device and cannot have this child.
HOLD_BYTES = (MARKER + '[Unit]\nConditionPathExists=/dev/null/rpn-registered-predecessor\n').encode()
HEX = re.compile(r'[a-f0-9]{64}\Z')


class LinuxAdoptionError(RuntimeError):
    """Only fixed error codes may be exposed to the caller."""


def need(ok, code):
    if not ok:
        raise LinuxAdoptionError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True) + '\n').encode()


def command(args, *, timeout=8, check=True):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    need(not check or p.returncode == 0, 'linux_command_failed')
    return p.stdout.decode()


def ctl(*args, **kwargs):
    return command(['/usr/bin/systemctl', '--user', *args], **kwargs)


def safe(path):
    path = Path(path)
    need(path.is_absolute() and path.resolve() == path, 'unsafe_linux_path')
    private = False
    for d in reversed(path.parents):
        st = d.stat()
        need(st.st_uid in (0, os.getuid()) and (not st.st_mode & 0o022 or
             private and st.st_uid == os.getuid()), 'unsafe_linux_parent')
        private |= st.st_uid == os.getuid() and not st.st_mode & 0o077
    return path


def read(path, limit=256*1024):
    path = safe(path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
             and not st.st_mode & 0o022 and st.st_size <= limit, 'unsafe_linux_file')
        raw = f.read(limit + 1)
        need(len(raw) <= limit, 'linux_file_too_large')
        return raw


def mkdir(path):
    path = Path(path)
    if not path.exists():
        mkdir(path.parent)
        safe(path).mkdir(mode=0o700, exist_ok=True)
    need(safe(path).is_dir(), 'invalid_linux_directory')


def atomic(path, raw):
    path = safe(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            tmp.unlink()
            raise
    try:
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        tmp.unlink(missing_ok=True)


def getprops():
    keys = ('LoadState', 'ActiveState', 'SubState', 'MainPID', 'FragmentPath', 'DropInPaths',
            'ExecStart', 'NeedDaemonReload', 'UnitFileState', 'LoadCredentialEncrypted')
    return dict(line.split('=', 1) for line in ctl('show', UNIT, '--property=' + ','.join(keys)).splitlines()
                if '=' in line)


def layout(home):
    state = home / '.local/share/lab-ssh-backup'
    units = home / '.config/systemd/user'
    return state, units / UNIT, units / (UNIT + '.d') / OVERRIDE


def hold_state(override):
    path = override.with_name(HOLD)
    if not path.exists() and not path.is_symlink():
        return False
    need(read(path) == HOLD_BYTES, 'linux_foreign_hold')
    return True


def launched(props, state):
    # systemd's ExecStart includes the resolved argv even for an inactive service.
    match = re.search(r'argv\[\]=([^;]+) ;', props['ExecStart'])
    need(match is not None, 'linux_exec_format')
    argv = shlex.split(match[1])
    need(len(argv) == 9 and argv[:3] == ['/usr/bin/python3', '-I', '-B']
         and argv[4:6] == ['tunnel', '--config'] and argv[7] == '--sha256'
         and HEX.fullmatch(argv[8]), 'linux_exec_unrecognized')
    runtime, conf = Path(argv[3]), Path(argv[6])
    for path in (runtime, conf):
        need(path.is_relative_to(state) and path == safe(path), 'linux_exec_location')
    return argv, runtime, conf


def family_module():
    if __package__:
        from . import backup_family_linux as family
    else:
        import rpn_backup_family as family
    return family


def original_runtime(home, packet, argv):
    if Path(argv[3]).name == 'worker.py':
        module = family_module()
        try:
            return module.family_runtime(home, packet, argv)
        except module.FamilyError:
            raise LinuxAdoptionError('linux_family_material_unverified') from None
    return Path(argv[3])


def pin_set(config, raw):
    addr = config['endpoint'] if config['ssh_port'] == 22 else '[%s]:%d' % (config['endpoint'], config['ssh_port'])
    result = subprocess.run(['/usr/bin/ssh-keygen', '-F', addr, '-f', '/dev/stdin'], input=raw,
                            capture_output=True, timeout=4)
    keys = set()
    for line in result.stdout.splitlines():
        fields = line.split()
        if fields and not fields[0].startswith(b'#') and len(fields) >= 3 and fields[1] == b'ssh-ed25519':
            keys.add(fields[2])
    need(result.returncode == 0 and len(keys) == 1, 'linux_vps_pin_unverified')
    return keys


def linux_config(old, packet, pin_path):
    # Keep the actual Linux service account, interface, routing policy, timeouts,
    # reverse port and local SSH destination. The Mac login is a different user.
    needed = {'schema', 'endpoint', 'ssh_port', 'username', 'interface', 'tcp_timeout', 'ssh_timeout',
              'alive_interval', 'alive_count', 'fallback', 'known_hosts', 'reverse_port', 'local_port'}
    need(set(old) == needed and old['schema'] == 1 and old['reverse_port'] == packet['reverse_port']
         and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', old['username'])
         and old['username'] != 'root' and 1 <= old['local_port'] <= 65535, 'linux_profile_unrecognized')
    return dict(old, endpoint=packet['endpoint'], ssh_port=packet['ssh_port'], known_hosts=str(pin_path))


def public_inputs(state, old):
    public = read(state / 'tunnel.pub', 4096).decode().strip()
    need(re.fullmatch(r'ecdsa-sha2-nistp256 [A-Za-z0-9+/]+={0,2} lab-ssh-backup', public),
         'linux_public_key_unverified')
    return dict(username=old['username'], listen_port=old['reverse_port'], public_key=public)


def inspect(home, packet):
    state, unit, override = layout(home)
    props = getprops()
    need(props['LoadState'] == 'loaded' and Path(props['FragmentPath']) == unit
         and props['UnitFileState'] == 'enabled' and props['NeedDaemonReload'] == 'no', 'linux_unit_unverified')
    drops = [Path(p) for p in shlex.split(props['DropInPaths'])]
    need(all(p.parent == override.parent for p in drops), 'linux_unrecognized_dropins')
    files = {str(p): sha(read(p)) for p in [unit, *drops] if p not in (override, override.with_name(HOLD))}
    argv, runtime, conf = launched(props, state)
    runtime = original_runtime(home, packet, argv)
    raw = read(conf)
    need(sha(raw) == argv[-1] and sha(read(runtime)) == packet['runtime_sha'], 'linux_runtime_or_config_drift')
    old = json.loads(raw)
    known = safe(old['known_hosts'])
    need(known.is_relative_to(state), 'linux_vps_pin_location')
    pins = read(known)
    files.update({str(runtime): packet['runtime_sha'], str(conf): sha(raw), str(known): sha(pins)})
    if Path(argv[3]) != runtime:
        # Preserve these bytes in the predecessor CAS even when the next
        # generation will start the original IPv4 transport first.
        for path in (Path(argv[3]), Path(argv[3]).with_name('family.json')):
            files[str(path)] = sha(read(path))
    files[str(state / 'tunnel.pub')] = sha(read(state / 'tunnel.pub', 4096))
    source = home / '.config/credstore.encrypted/lab-ssh-backup.cred'
    # Check the named encrypted reference only. Never open the credential.
    # systemctl may redact this list. Inspect the loaded fragments (after
    # NeedDaemonReload=no); a reset clears earlier values, per systemd syntax.
    credential_specs = []
    for p in [unit, *drops]:
        section = None
        for line in read(p).decode().splitlines():
            line = line.strip()
            if line.startswith('['):
                section = line
            if section == '[Service]' and re.match(r'^LoadCredentialEncrypted\s*=', line):
                spec = line.split('=', 1)[1].strip()
                if spec:
                    credential_specs.append(spec.replace('%h/', str(home) + '/'))
                else:
                    credential_specs.clear()
    need(credential_specs == ['ssh-key:' + str(source)], 'linux_credential_reference_unverified')
    meta = safe(source).lstat()
    need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid() and meta.st_nlink == 1
         and not meta.st_mode & 0o077, 'linux_credential_reference_unverified')
    need(command(['/usr/bin/loginctl', 'show-user', str(os.getuid()), '-p', 'Linger', '--value']).strip() == 'yes',
         'linux_linger_not_enabled')
    return props, argv, old, pins, files


def release_path(home, packet):
    return layout(home)[0] / 'releases' / ('vps-' + packet['registry_sha'][:20])


def build(home, packet, old, argv):
    state, _, _ = layout(home)
    folder = release_path(home, packet)
    conf = folder / 'transport.json'
    pin = folder / 'known_hosts'
    desired = linux_config(old, packet, pin)
    data = encode(desired)
    pin_bytes = base64.b64decode(packet['pins'], validate=True)
    pin_set(desired, pin_bytes)
    runtime = read(original_runtime(home, packet, argv))
    need(sha(runtime) == packet['runtime_sha'], 'linux_runtime_drift')
    args = [*argv[:3], str(folder / 'runtime.py'), 'tunnel', '--config', str(conf), '--sha256', sha(data)]
    need(all(re.fullmatch(r'[-./\w]+', x, re.ASCII) for x in args), 'linux_unsupported_exec_path')
    text = (MARKER + '[Service]\nExecStart=\nExecStart=' + ' '.join(args) + '\n').encode()
    return desired, {conf: data, pin: pin_bytes, folder / 'runtime.py': runtime}, text


def current_target(old, pins, packet):
    if old['endpoint'] != packet['endpoint'] or old['ssh_port'] != packet['ssh_port']:
        return False
    return pin_set(old, pins) == pin_set(old, base64.b64decode(packet['pins'], validate=True))


def same_release(home, packet, argv, old, pins):
    folder = release_path(home, packet)
    if not (current_target(old, pins, packet) and original_runtime(home, packet, argv) == folder / 'runtime.py'
            and Path(argv[6]) == folder / 'transport.json' and Path(old['known_hosts']) == folder / 'known_hosts'):
        return False
    if Path(argv[3]).name == 'worker.py':
        return current_family(home, packet, argv)
    return True


def current_family(home, packet, argv):
    # family_runtime already verified the content-addressed directory, pins,
    # config, worker and native runtime. Compare both full generation IDs.
    metadata = json.loads(read(Path(argv[3]).with_name('family.json')))
    return (metadata.get('vps_registry_sha256') == packet['registry_sha']
            and metadata.get('manifest_sha256') == packet['generation'])


def predecessor(old, pins, packet):
    if current_target(old, pins, packet):
        return True
    need(old['endpoint'] == packet['previous_endpoint'] and old['ssh_port'] == packet['previous_port']
         and pin_set(old, pins) == pin_set(old, base64.b64decode(packet['previous_pins'], validate=True)),
         'linux_predecessor_mismatch')
    return False


def before_override(path):
    if not path.exists() and not path.is_symlink():
        return None
    raw = read(path)
    need(raw.startswith(MARKER.encode()), 'linux_override_foreign')
    return raw


def matches_files(files):
    return all(sha(read(Path(p))) == digest for p, digest in files.items())


def socket_proof(pid, config):
    if pid <= 1:
        return False
    children = Path('/proc/%d/task/%d/children' % (pid, pid)).read_text().split()
    addresses = json.loads(command(['/usr/bin/ip', '-4', '-j', 'address', 'show', 'dev', config['interface']]))
    local = {a['local'] for dev in addresses for a in dev.get('addr_info', []) if a.get('family') == 'inet'}
    need((Path('/sys/class/net') / config['interface'] / 'device').exists(), 'linux_physical_interface_unknown')
    ss = command(['/usr/bin/ss', '-Hntp', 'state', 'established'])
    for line in ss.splitlines():
        columns = line.split()
        if len(columns) < 5 or columns[3] != '%s:%d' % (config['endpoint'], config['ssh_port']):
            continue
        owners = {p for p in re.findall(r'"ssh",pid=(\d+),fd=', line) if p in children}
        if not owners:
            continue
        src, sport = columns[2].rsplit(':', 1)
        ip, _, bound = src.partition('%')
        if ip not in local:
            continue
        if bound:
            if bound == config['interface']:
                return True
            continue
        route = json.loads(command(['/usr/bin/ip', '-4', '-j', 'route', 'get', config['endpoint'],
                   'from', ip, 'ipproto', 'tcp', 'sport', sport, 'dport', str(config['ssh_port']),
                   'uid', str(os.getuid())]))
        if len(route) == 1 and route[0].get('dev') == config['interface']:
            return True
    return False


def verify_running(home, packet):
    props, argv, old, pins, _ = inspect(home, packet)
    need(same_release(home, packet, argv, old, pins) and not hold_state(layout(home)[2])
         and props['ActiveState'] == 'active', 'linux_target_not_running')
    pid = int(props['MainPID'])
    need(pid > 1 and Path('/proc/%d' % pid).stat().st_uid == os.getuid(), 'linux_pid_unverified')
    actual = Path('/proc/%d/cmdline' % pid).read_bytes().split(b'\0')[:-1]
    need(actual == [arg.encode() for arg in argv], 'linux_main_process_stale')
    if Path(argv[3]).name == 'worker.py':
        module = family_module()
        try:
            family = module.family_socket(home, packet, argv, pid, old)
        except module.FamilyError:
            raise LinuxAdoptionError('linux_family_socket_unverified') from None
        need(family in ('ipv6', 'ipv4'), 'linux_socket_not_verified')
    else:
        need(socket_proof(pid, old), 'linux_socket_not_verified')
        family = 'ipv4'
    return {'status': 'current', 'live_exec': True, 'physical_socket': True, 'linger': True,
            'address_family': family}


def verify_soon(home, packet):
    for attempt in range(8):
        try:
            return verify_running(home, packet)
        except (LinuxAdoptionError, FileNotFoundError):
            if attempt == 7:
                raise
            time.sleep(1)


def transaction(home, packet, action):
    # A Mac restart can leave a detached same-VPS family switch and its local
    # rollback timer running. Coordinate on that worker's actual Linux lock.
    state = home / '.local/state/rpn-backup-family'
    family_lock = family_module().locked(state) if state.exists() else contextlib.nullcontext()
    with family_lock:
        receipt = state / 'receipt.json'
        if receipt.exists():
            record = json.loads(read(receipt))
            need(record.get('state') in ('prepared', 'confirmed', 'rolled_back'),
                 'linux_family_transaction_pending')
        return _transaction(home, packet, action)


def _transaction(home, packet, action):
    state, unit, override = layout(home)
    journal = home / '.local/state/rpn-backup-linux' / packet['generation']
    plan_path = journal / 'plan.json'
    if action in ('public', 'verify', 'family-enabled'):
        if action == 'verify':
            return verify_running(home, packet)
        _, argv, old, pins, _ = inspect(home, packet)
        predecessor(old, pins, packet)
        if action == 'family-enabled':
            return {'enabled': Path(argv[3]).name == 'worker.py'}
        linux_config(old, packet, state / 'vps_known_hosts')
        return public_inputs(state, old)
    mkdir(journal)
    lock = journal.parent / '.lock'
    with os.fdopen(os.open(safe(lock), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), 'r+b') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        plan = json.loads(read(plan_path)) if plan_path.exists() else None
        if action in ('prepare', 'apply'):
            props = getprops()
            if props['ActiveState'] == 'active' and props['NeedDaemonReload'] == 'no':
                # A completed transaction is not a fresh adoption by this caller.
                _, args, config, pins, _ = inspect(home, packet)
                if same_release(home, packet, args, config, pins):
                    try:
                        return verify_running(home, packet)
                    except LinuxAdoptionError as exc:
                        # The correct process may be waiting for the target VPS
                        # account. Only missing socket evidence is recoverable.
                        if str(exc) != 'linux_socket_not_verified':
                            raise
        if action == 'prepare' and plan and plan.get('applied'):
            # A later outage of a previously adopted endpoint starts a new
            # same-generation repair. Its rollback must never reuse the old
            # cutover's preimage. Preserve that earlier completed record.
            _, running_args, config, pins, _ = inspect(home, packet)
            if same_release(home, packet, running_args, config, pins):
                atomic(journal / 'previous-plan.json', encode(plan))
                plan = None
        if plan is None:
            need(action == 'prepare', 'linux_prepare_required')
            props, argv, old, pins, files = inspect(home, packet)
            previous = before_override(override)
            relevant = predecessor(old, pins, packet)
            aligned = same_release(home, packet, argv, old, pins)
            retrying = props['ActiveState'] == 'activating' and props.get('SubState') == 'auto-restart'
            need(props['ActiveState'] in ('active', 'failed', 'inactive') or retrying, 'linux_service_transition')
            plan = {'service_only': aligned, 'registered_before': relevant,
                    'was_active': props['ActiveState'] == 'active' or retrying,
                    'before': None if previous is None else previous.decode(),
                    'files': files, 'had_hold': hold_state(override)}
            if aligned:
                plan.update(after=plan['before'], assets={})
            else:
                desired, assets, dropin = build(home, packet, old, argv)
                if old['endpoint'] != desired['endpoint']:
                    need(pin_set(old, pins).isdisjoint(pin_set(desired, base64.b64decode(packet['pins']))),
                         'linux_predecessor_key_reused')
                plan.update(after=dropin.decode(), assets={str(p): sha(raw) for p, raw in assets.items()})
                for p, raw in assets.items():
                    mkdir(p.parent)
                    if p.exists() or p.is_symlink():
                        need(read(p) == raw, 'linux_release_collision')
                    else:
                        atomic(p, raw)
                folder = release_path(home, packet)
                command([*argv[:3], str(folder / 'runtime.py'), 'check', '--config',
                         str(folder / 'transport.json'), '--sha256', plan['assets'][str(folder / 'transport.json')]])
            atomic(plan_path, encode(plan))
        before = None if plan['before'] is None else plan['before'].encode()
        after = None if plan['after'] is None else plan['after'].encode()
        present = before_override(override)
        need(matches_files(plan['files']) and matches_files(plan['assets']), 'linux_preimage_drift')
        props = getprops()
        holding = hold_state(override)
        excluded = (override, override.with_name(HOLD))
        paths = {str(p) for p in [unit, *map(Path, shlex.split(props['DropInPaths']))] if p not in excluded}
        expected = {p for p in plan['files'] if Path(p) == unit or Path(p).parent == override.parent}
        need(paths == expected and (not override.parent.exists() or
             {str(p) for p in override.parent.glob('*.conf') if p not in excluded} == expected - {str(unit)}),
             'linux_unit_dropin_drift')
        need(present in (before, after), 'linux_override_changed')
        if action == 'prepare':
            return {'status': 'prepared'}
        if action == 'rollback':
            if (not plan['service_only'] and present == before and not holding
                    and props['NeedDaemonReload'] == 'no'):
                return {'status': 'unchanged'}
            if plan['service_only'] and props['ActiveState'] in ('inactive', 'failed') and holding == plan['had_hold']:
                return {'status': 'unchanged'}
            return restore(override, before, plan)
        need(action == 'apply', 'invalid_linux_action')
        try:
            mkdir(override.parent)
            if not plan['service_only'] and present == before:
                atomic(override, after)
            # Load the new target before releasing any persistent old-target hold.
            ctl('daemon-reload')
            if holding:
                need(hold_state(override), 'linux_hold_drift')
                override.with_name(HOLD).unlink()
                ctl('daemon-reload')
            _, effective, config, pins, _ = inspect(home, packet)
            need(same_release(home, packet, effective, config, pins), 'linux_effective_candidate_drift')
            # The previous target may be running. A stopped same-generation
            # service can start here after the VPS account is ready.
            ctl('restart' if props['ActiveState'] in ('active', 'activating') else 'start', UNIT, timeout=25)
            result = verify_soon(home, packet)
            plan['applied'] = True
            atomic(plan_path, encode(plan))
            return dict(result, status='adopted')
        except Exception:
            need(before_override(override) == after and matches_files(plan['files']), 'linux_rollback_conflict')
            restore(override, before, plan)
            raise LinuxAdoptionError('linux_apply_failed_rolled_back') from None


def restore(path, before, plan):
    # An old target has no right to reconnect on the next restart. Keep the
    # original enabled timer/user service intact while suppressing this unit.
    hold = path.with_name(HOLD)
    block = not plan['registered_before'] or plan['had_hold']
    if block and not hold_state(path):
        mkdir(path.parent)
        atomic(hold, HOLD_BYTES)
    ctl('stop', UNIT, timeout=25)
    if before_override(path) != before:
        if before is None:
            path.unlink()
        else:
            atomic(path, before)
    ctl('daemon-reload')
    if not block and hold_state(path):
        hold.unlink()
        ctl('daemon-reload')
    should_run = not block and plan['was_active']
    if should_run:
        ctl('start', UNIT, timeout=25)
    props = getprops()
    need(before_override(path) == before and props['NeedDaemonReload'] == 'no'
         and (hold in map(Path, shlex.split(props['DropInPaths']))) == block
         and (props['ActiveState'] == 'active' if should_run else props['ActiveState'] in ('inactive', 'failed')),
         'linux_rollback_incomplete')
    return {'status': 'rolled_back', 'service': 'stopped_stale_predecessor' if not plan['registered_before']
            else ('active' if should_run else 'stopped')}


def remote_result(packet, action):
    # A bounded response containing only our fixed reason, never an OS message
    # (which may contain addresses or full SSH arguments).
    def deadline(_signum, _frame):
        raise LinuxAdoptionError('linux_operation_deadline')
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(80)
    try:
        return {'result': remote(packet, action)}
    except LinuxAdoptionError as exc:
        return {'error': str(exc)}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return {'error': 'linux_operation_unconfirmed'}
    finally:
        signal.alarm(0)


def remote(packet, action):
    need(os.getuid() != 0 and pwd.getpwuid(os.getuid()).pw_name == packet['linux_user']
         and socket.gethostname().split('.')[0] == packet['linux_host'] and HEX.fullmatch(packet['generation'])
         and HEX.fullmatch(packet['registry_sha']),
         'linux_identity_mismatch')
    os.umask(0o077)
    return transaction(Path(pwd.getpwuid(os.getuid()).pw_dir), packet, action)


def _run(folder, generation, action, via_current_backup=False):
    from . import backup_release
    from . import patrol_transport
    from . import vps_registry
    need((Path(folder), generation) == backup_release.current_candidate(), 'stale_linux_candidate')
    _, prior_pin, _, previous, old_data = vps_registry.approved_backup()
    pin = generation['manifest_sha256']
    manifest, current, data = backup_release.generator().doctor.load(Path(folder) / backup_release.MANIFEST, pin)
    need(prior_pin in (pin, generation['previous_manifest_sha256']), 'linux_predecessor_changed')
    packet = dict(generation=pin, registry_sha=generation['vps_registry_sha256'], endpoint=current['endpoint'], ssh_port=current['ssh_port'],
                  reverse_port=current['reverse_port'], runtime_sha=sha(data['runtime']),
                  pins=base64.b64encode(data['vps_known_hosts']).decode(),
                  previous_endpoint=previous['endpoint'], previous_port=previous['ssh_port'],
                  previous_pins=base64.b64encode(old_data['vps_known_hosts']).decode(),
                  linux_user=manifest['identity']['linux_user'], linux_host=manifest['identity']['linux_host'])
    source = Path(__file__).read_bytes()
    template = Path(__file__).with_name('backup_family_linux.py').read_bytes()
    companion = backup_release.generator().linux_family_worker(template,data['runtime'])
    packet['family_worker_sha'] = sha(companion)
    launcher = ("import sys,json,types;s=sys.stdin.buffer;n=int(s.readline());"
                "m=types.ModuleType('rpn_backup_family');sys.modules[m.__name__]=m;"
                "exec(compile(s.read(n),'<rpn-backup-family>','exec'),m.__dict__);n=int(s.readline());"
                "exec(compile(s.read(n),'<rpn-linux-adoption>','exec'));"
                "a,p=json.load(s);print(json.dumps(remote_result(p,a)))")
    if via_current_backup:
        need(action in ('public', 'verify'), 'independent_management_required')
        channel = patrol_transport.verified_backup_argv()
    else:
        channel = patrol_transport.ssh_argv()
    args = channel + ['/usr/bin/python3 -I -B -c ' + shlex.quote(launcher)]
    framed = str(len(companion)).encode() + b'\n' + companion + str(len(source)).encode() + b'\n' + source
    response = subprocess.run(args, input=framed + encode([action, packet]),
                              capture_output=True, timeout=115)
    need(response.returncode == 0 and len(response.stdout) < 8192, 'linux_operation_unconfirmed')
    out = json.loads(response.stdout)
    if 'error' in out:
        need(False, out['error'] if re.fullmatch(r'[a-z_]{1,60}', out['error']) else 'linux_operation_failed')
    return out['result']


def linux_public_inputs(directory, generation, *, via_current_backup=False):
    return invoke(directory, generation, 'public', via_current_backup)


def family_enabled(directory, generation):
    return invoke(directory, generation, 'family-enabled')['enabled']


def linux_stage(directory, generation, action, *, via_current_backup=False):
    need(action in ('prepare', 'apply', 'verify', 'rollback'), 'invalid_linux_action')
    return invoke(directory, generation, action, via_current_backup)


def invoke(directory, generation, action, via_current_backup=False):
    try:
        result = _run(directory, generation, action, via_current_backup)
        if action == 'family-enabled':
            need(set(result) == {'enabled'} and type(result['enabled']) is bool, 'linux_family_state_invalid')
        elif action == 'public':
            need(set(result) == {'username', 'listen_port', 'public_key'}
                 and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', result['username'])
                 and result['username'] != 'root' and type(result['listen_port']) is int
                 and 1 <= result['listen_port'] <= 65535 and re.fullmatch(
                     r'ecdsa-sha2-nistp256 [A-Za-z0-9+/]+={0,2} lab-ssh-backup', result['public_key']),
                 'linux_public_inputs_invalid')
        else:
            need(set(result) <= {'status', 'live_exec', 'physical_socket', 'linger', 'service', 'address_family'}
                 and result['status'] in ('prepared', 'current', 'adopted', 'rolled_back', 'unchanged')
                 and all(type(result[k]) is bool for k in ('live_exec', 'physical_socket', 'linger') if k in result)
                 and result.get('address_family') in (None, 'ipv4', 'ipv6')
                 and result.get('service') in (None, 'active', 'stopped', 'stopped_stale_predecessor'),
                 'linux_stage_result_invalid')
        return result
    except LinuxAdoptionError:
        raise
    except (ValueError, OSError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        raise LinuxAdoptionError('linux_operation_unconfirmed') from None
