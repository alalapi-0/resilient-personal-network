#!/usr/bin/env python3
"""Explicitly adopt the prepared current VPS for the existing backup SSH entry."""
import argparse
import base64
from functools import partial
import inspect
import json
import os
from pathlib import Path
import re
import select
import signal
import shlex
import subprocess
import sys
import tempfile
import time
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib.backup_linux_adoption import LinuxAdoptionError, family_enabled, linux_public_inputs, linux_stage
from lib import backup_mac_adoption as mac
from lib import backup_release, patrol_transport, vps_registry as registry


class RotationError(RuntimeError):
    pass


def require(condition, code):
    if not condition:
        raise RotationError(code)


def command(source, args=()):
    encoded = base64.b64encode(zlib.compress(source.encode())).decode()
    program = f'import zlib,base64;exec(compile(zlib.decompress(base64.b64decode("{encoded}")),"<backup-adoption>","exec"))'
    return shlex.join(['/usr/bin/python3', '-I', '-B', '-c', program, *args])


def capture(args, data=None, timeout=45):
    return subprocess.run(args, input=data or b'', stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout, check=True)


def audit():
    """Runs on the registered VPS alongside the existing worker's validation functions."""
    payload = json.load(sys.stdin)
    suffix = adoption_spec(payload)
    config = Path(payload['sshd_config'])
    home = Path(payload['account_home'])
    user = payload['username']
    port = str(payload['listen_port'])
    raw = config.read_bytes()
    if os.geteuid() or config.is_symlink() or config.stat().st_uid or config.stat().st_mode & 0o022:
        raise ValueError('config')
    # Bind the proposed reload and file to the actual listener serving this SSH session.
    import shlex
    run(['/usr/bin/systemctl', 'is-active', '--quiet', payload['service']])
    daemon = int(run(['/usr/bin/systemctl', 'show', '-p', 'MainPID', '--value', payload['service']]))
    process = os.getpid()
    while process > 1 and process != daemon:
        fields = Path(f'/proc/{process}/stat').read_text().rsplit(')', 1)[1].split()
        process = int(fields[1])
    if process != daemon or daemon <= 1 or Path(f'/proc/{daemon}/exe').resolve() != Path('/usr/sbin/sshd').resolve():
        raise ValueError('service identity')
    words = Path(f'/proc/{daemon}/cmdline').read_bytes().decode().strip('\0').split('\0')
    if words and words[0].startswith('sshd: '):
        words = shlex.split(words[0][6:].split(' [listener]', 1)[0])
    if not words or Path(words[0]).name != 'sshd':
        raise ValueError('service command')
    locations = []
    for i, word in enumerate(words[1:], 1):
        if word.startswith('-o'):
            raise ValueError('command line overrides')
        if word == '-f':
            locations.append(words[i + 1])
        elif word.startswith('-f'):
            locations.append(word[2:])
    if (locations or ['/etc/ssh/sshd_config']) != [str(config)]:
        raise ValueError('service configuration')
    run(['/usr/sbin/sshd', '-t', '-f', str(config)])
    listeners = run(['/usr/bin/ss', '-H', '-ltn', '( sport = :' + port + ' )']).decode().splitlines()
    try:
        account = pwd.getpwnam(user)
    except KeyError:
        try:
            grp.getgrnam(user)
        except KeyError:
            if not os.path.lexists(home) and digest(raw) == payload['expected_sha256'] and not listeners:
                print('absent')
                return
        raise ValueError('conflict')
    authorized = home / '.ssh/authorized_keys'
    expected = 'restrict,port-forwarding,permitlisten="127.0.0.1:' + port + '" ' + payload['public_key'].strip() + '\n'
    for path in (home, authorized.parent, authorized):
        if path.is_symlink() or path.stat().st_uid or path.stat().st_mode & 0o022:
            raise ValueError('ownership')
    if (account.pw_uid == 0 or account.pw_gid != grp.getgrnam(user).gr_gid or
            account.pw_dir != str(home) or account.pw_shell != '/usr/sbin/nologin' or
            authorized.read_text() != expected or not raw.endswith(b'\n' + suffix) or
            payload['expected_sha256'] not in (digest(raw), digest(raw[:-1-len(suffix)]))):
        raise ValueError('foreign account')
    addr, _, local, sshport = os.environ['SSH_CONNECTION'].split()
    context = f'user={user},host={addr},addr={addr},laddr={local},lport={sshport}'
    effective = dict(line.split(' ', 1) for line in run(
        ['/usr/sbin/sshd', '-T', '-f', str(config), '-C', context]).decode().splitlines())
    restrictions = dict(allowtcpforwarding='remote', allowstreamlocalforwarding='no',
                        allowagentforwarding='no', x11forwarding='no', permittty='no',
                        permittunnel='no', permitlisten='127.0.0.1:' + port, permitopen='none',
                        gatewayports='no', maxsessions='0', authenticationmethods='publickey')
    if any(effective.get(k) != v for k, v in restrictions.items()):
        raise ValueError('effective policy')
    if any(line.split()[3] != '127.0.0.1:' + port for line in listeners):
        raise ValueError('listener scope')
    print('listening' if listeners else 'current')


def account_lock(username):
    # Linux abstract Unix socket. An interrupted verifier cannot accept an account
    # whose earlier worker still has time to retract its conditional installation.
    return ("import hashlib,socket\n"
            "_guard=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
            f"_guard.bind(b'\\0rpn-backup-adopt-'+hashlib.sha256({username!r}.encode()).hexdigest().encode())\n")


AUDIT_ERRORS = ('config', 'service identity', 'service command', 'command line overrides',
                'service configuration', 'conflict', 'ownership', 'foreign account',
                'effective policy', 'listener scope')


class Account:
    """One outstanding conditional adoption on a pinned management session."""
    def __init__(self, argv, payload, source):
        self.argv, self.payload, self.source = argv, payload, source
        self.proc = None
        self.pin = None
        self.buffer = b''

    def state(self):
        src = self.source.split("if __name__ == '__main__':")[0] + inspect.getsource(audit)
        src += ("\ntry:\n audit()\nexcept ValueError as e:\n"
                f" print(str(e) if str(e) in {AUDIT_ERRORS!r} else 'audit rejected')\n")
        if self.proc is None or self.proc.poll() is not None:
            src = account_lock(self.payload['username']) + src
        value = capture([*self.argv, command(src)], json.dumps(self.payload).encode()).stdout.strip()
        for code in AUDIT_ERRORS:
            if value == code.encode():
                raise RotationError('VPS_AUDIT_' + code.upper().replace(' ', '_'))
        require(value in (b'current', b'absent', b'listening'), 'VPS_AUDIT')
        return value.decode()

    def event(self, name, timeout=60):
        deadline = time.monotonic() + timeout
        while b'\n' not in self.buffer:
            remain = deadline - time.monotonic()
            require(remain > 0 and select.select([self.proc.stdout], [], [], remain)[0], 'VPS_WORKER_TIMEOUT')
            part = os.read(self.proc.stdout.fileno(), 4096)
            require(part and len(self.buffer) < 32768, 'VPS_WORKER_CHANNEL')
            self.buffer += part
        line, self.buffer = self.buffer.split(b'\n', 1)
        result = json.loads(line)
        require(result.get('event') == name, 'VPS_WORKER_RESULT')
        return result

    def begin(self):
        src = account_lock(self.payload['username']) + self.source
        self.proc = subprocess.Popen([*self.argv, command(src, ['--approved-adoption'])],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, bufsize=0)
        self.proc.stdin.write(json.dumps(self.payload).encode() + b'\n')
        self.event('backup-verified')
        self.pin = self.event('awaiting-new-tunnel-login')['candidate_sha256']
        require(re.fullmatch('[0-9a-f]{64}', self.pin), 'VPS_WORKER_DIGEST')

    def commit(self):
        self.proc.stdin.write(('commit ' + self.pin + '\n').encode())
        acknowledgement = self.event('committed', timeout=20)
        require(acknowledgement.get('candidate_sha256') == self.pin, 'VPS_COMMIT_DIGEST')

    def close(self):
        if self.proc:
            self.proc.stdin.close()
            try:
                self.proc.wait(timeout=35)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                self.proc.wait(timeout=10)
            finally:
                self.proc.stdout.close()
                self.proc = None


IDENTITY = """import hashlib,ipaddress,json,os,pwd,socket,subprocess
s=os.environ['SSH_CONNECTION'].split()
root=subprocess.check_output(['/usr/bin/findmnt','-n','-o','UUID','--target','/'],timeout=5).strip()
assert root
print(json.dumps([socket.gethostname().split('.')[0],pwd.getpwuid(os.getuid()).pw_name,hashlib.sha256(root).hexdigest(),all(ipaddress.ip_address(s[i]).is_loopback for i in (0,2))]))
"""


class Entry:
    def __init__(self, candidate):
        self.candidate = candidate
        self.directory, self.generation = candidate
        self.identity = json.loads((self.directory / backup_release.MANIFEST).read_bytes())['identity']

    def guard(self):
        require(backup_release.current_candidate() == self.candidate, 'CANDIDATE_CHANGED')

    def login(self, entry):
        if entry == 'management':
            argv = patrol_transport.ssh_argv()
        elif entry in ('candidate', 'daily'):
            conf = ['-F', str(self.directory / 'ssh.conf')] if entry == 'candidate' else []
            alias = 'lab-linux-backup' if entry == 'candidate' else mac.daily_vps_alias()
            argv = ['/usr/bin/ssh', *conf, '-T', '-o', 'BatchMode=yes', '-o', 'ControlPath=none',
                    '-o', 'ControlMaster=no', '-o', 'ForwardAgent=no', '-o', 'PermitLocalCommand=no',
                    '-o', 'RemoteCommand=none', alias]
        else:
            raise RotationError('UNKNOWN_LOGIN_ROLE')
        result = capture([*argv, command(IDENTITY)])
        host, user, volume, loop = json.loads(result.stdout)
        require((host, user) == (self.identity['linux_host'], self.identity['linux_user']) and
                re.fullmatch('[a-f0-9]{64}', volume), 'LINUX_IDENTITY')
        if entry != 'management':
            require(loop is True and b'lab-vps-connect: physical-direct' in result.stderr.splitlines(),
                    'PHYSICAL_ROUTE')
        return host, user, volume

    def doctor(self):
        result = json.loads(capture(['/usr/bin/python3', '-I', '-B', str(registry.backup_doctor_root() /
                                 'doctor.py'), '--backup', '--json'], timeout=90).stdout)
        result = result['endpoints']['lab-linux-backup']
        facts = result['backup']
        require(result['ssh']['status'] == 'ok' and facts['vps_authenticated'] is True and
                facts['linux_authenticated'] is True and facts['route'] == 'physical-direct' and
                facts['cleanup_status'] == 'completed', 'DOCTOR_TWO_HOP')


def check_linux(linux, candidate):
    observed = linux(*candidate, 'verify')
    require(observed['status'] == 'current' and all(observed.get(k) is True for k in
            ('live_exec', 'physical_socket', 'linger')), 'LINUX_VERIFY')
    return observed.get('address_family', 'unknown')


def accepted(status):
    return {'status': status, 'linux_tunnel': 'verified', 'mac_daily_login': 'verified',
            'vps_account_listener': 'verified', 'route': 'physical-direct'}


def rotate(entry, account, linux, action, *, via_current_backup=False):
    candidate = entry.candidate
    phase = 'preflight'
    mac_receipt = None
    linux_changed = linux_uncertain = fresh = committing = False
    try:
        entry.guard()
        require(not via_current_backup or action == 'verify', 'INDEPENDENT_MANAGEMENT_REQUIRED')
        baseline = entry.login('daily' if via_current_backup else 'management')
        planned = mac.preflight(candidate)
        account_state = account.state()
        if action == 'verify':
            phase = 'verify'
            require(planned['status'] == 'current' and account_state == 'listening', 'ENTRY_NOT_CURRENT')
            family = check_linux(linux, candidate)
            require(entry.login('candidate') == baseline and entry.login('daily') == baseline, 'IDENTITY')
            entry.doctor()
            entry.guard()
            return dict(accepted('verified'), home_tunnel_family=family,
                        identity_baseline='current_backup' if via_current_backup else 'independent_management')
        preparation = linux(*candidate, 'prepare')
        require(preparation['status'] in ('prepared', 'current'), 'LINUX_PREPARE')
        if action == 'prepare':
            return {'status': 'prepared', 'vps_account': account_state, 'mac': planned['status']}
        phase = 'vps'
        entry.guard()
        if account_state == 'absent':
            fresh = True
            account.begin()
        phase = 'linux'
        entry.guard()
        linux_uncertain = preparation['status'] != 'current'
        applied = linux(*candidate, 'apply')
        require(applied['status'] in ('current', 'adopted'), 'LINUX_APPLY')
        linux_changed = applied['status'] == 'adopted'
        linux_uncertain = False
        family = check_linux(linux, candidate)
        require(account.state() == 'listening', 'VPS_LISTENER')
        phase = 'candidate_login'
        require(entry.login('candidate') == baseline, 'CANDIDATE_LOGIN')
        phase = 'mac'
        entry.guard()
        mac_receipt = mac.apply(candidate, planned['expected'])['receipt']
        phase = 'daily_login'
        require(entry.login('daily') == baseline, 'DAILY_LOGIN')
        entry.doctor()
        entry.guard()
        if fresh:
            phase = 'vps_commit'
            committing = True
            account.commit()
        return dict(accepted('adopted'), home_tunnel_family=family)
    except (Exception, KeyboardInterrupt) as failure:
        if committing:
            raise RotationError('VPS_COMMIT_ACK_UNKNOWN') from None
        # An unacknowledged Linux write may still have a worker holding the
        # per-generation lock. Never reverse another caller's acknowledged adoption.
        complete = not linux_uncertain
        if linux_uncertain and isinstance(failure, LinuxAdoptionError):
            complete = str(failure) == 'linux_apply_failed_rolled_back'
        if mac_receipt:
            try:
                mac.rollback(mac_receipt)
            except Exception:
                complete = False
        elif phase == 'mac':
            try:
                complete = mac.pending() is None and mac.preflight(candidate) == planned
            except Exception:
                complete = False
        if linux_changed:
            try:
                complete &= linux(*candidate, 'rollback')['status'] in ('rolled_back', 'unchanged')
            except Exception:
                complete = False
        if fresh:
            try:
                account.close()
                complete &= account.state() == 'absent'
            except Exception:
                complete = False
        detail = str(failure) if type(failure) is RotationError else ''
        if not complete:
            raise RotationError(phase.upper() + '_RECOVERY_REQUIRED') from None
        if detail.startswith('VPS_AUDIT_'):
            raise RotationError(detail) from None
        raise RotationError(phase.upper() + '_FAILED') from None
    finally:
        account.close()


def rotate_with_family(entry, account, action, lock_directory):
    from lib.backup_family_linux import family_stage
    from manage_backup_family import run as manage_family

    if action != 'apply':
        return rotate(entry, account, linux_stage, action)
    candidate = entry.candidate
    generation = candidate[1]
    desired = {k: generation[k] for k in ('vps_registry_sha256', 'manifest_sha256')}
    marker = lock_directory / 'family-migration.json'
    # Preserve the intent across a Mac shutdown after new IPv4 adoption but
    # before discovery. Only this exact new release may consume it.
    resume = marker.exists() and json.loads(registry.read_public(marker)) == desired
    follow = family_enabled(*candidate) or resume
    if follow and not resume:
        registry.replace(lock_directory, marker.name, registry.encode(desired))
    result = rotate(entry, account, linux_stage, action)
    if not follow:
        return result

    try:
        family = manage_family('apply', candidate, entry, family_stage)
        if family['status'] == 'unavailable':
            raise RotationError('FAMILY_UNAVAILABLE')
        observed = family.get('family')
        require(observed in ('ipv4', 'ipv6'), 'FAMILY_RESULT')
        result.update(home_tunnel_family=observed, family_adoption=family['status'])
    except Exception:
        # Treat optional IPv6 as unavailable only after rechecking that the new
        # generation already has a stable IPv4 path and an actual daily login.
        # Never hide a pending confirm or a failed rollback behind an IPv4 claim.
        status = family_stage(*candidate, 'status')
        require(status['status'] in ('legacy', 'rolled_back', 'prepared', 'confirmed')
                and status.get('family') == 'ipv4', 'FAMILY_RECOVERY_REQUIRED')
        checked = rotate(entry, account, linux_stage, 'verify')
        require(checked.get('home_tunnel_family') == 'ipv4', 'FAMILY_FALLBACK_UNVERIFIED')
        result.update(home_tunnel_family='ipv4', family_adoption='unavailable_on_current_vps')
    entry.guard()
    if json.loads(registry.read_public(marker)) == desired:
        marker.unlink()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'apply', 'verify'))
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--vps-spec', required=True, type=Path)
    parser.add_argument('--via-current-backup', action='store_true', help='Read-only verify on the current adopted route.')
    args = parser.parse_args()
    if args.via_current_backup and args.action != 'verify':
        parser.error('--via-current-backup is supported only for verify')
    def interrupted(_number, _frame):
        raise KeyboardInterrupt
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupted)
    phase = 'LOCAL_ROTATION_LOCK'
    try:
        root = registry.default_root()
        lock = root / 'backup-rotation'
        lock.mkdir(mode=0o700, exist_ok=True)
        with registry.locked(lock), tempfile.TemporaryDirectory() as tmp:
            phase = 'CURRENT_REGISTRATION'
            candidate = backup_release.current_candidate()
            entry, sha = registry.load()
            require(sha == args.expected_sha256 == candidate[1]['vps_registry_sha256'], 'REGISTRATION_CHANGED')
            phase = 'VPS_SPEC_READ'
            spec = json.loads(registry.read_public(args.vps_spec))
            require(set(spec) == {'sshd_config','account_home','service','expected_sha256'}, 'VPS_SPEC_FIELDS')
            phase = 'LINUX_PUBLIC_INPUTS'
            remote = linux_public_inputs(*candidate, via_current_backup=args.via_current_backup)
            require(set(remote) >= {'username','public_key','listen_port'}, 'LINUX_PUBLIC_INPUTS')
            payload = dict(spec, schema=1, verification_timeout=600,
                           **{k: remote[k] for k in ('username','public_key','listen_port')})
            phase = 'MANAGEMENT_SNAPSHOT'
            config = json.loads((candidate[0] / 'transport.json').read_bytes())
            require(config['reverse_port'] == remote['listen_port'], 'CANDIDATE_PORT')
            snapshot = Path(tmp)
            registry.replace(snapshot, 'pins', registry.public_host_pins(entry))
            registry.replace(snapshot, 'ssh.conf', registry.render(dict(entry, known_hosts_file=str(snapshot/'pins'))))
            argv = ['/usr/bin/ssh','-T','-F',str(snapshot/'ssh.conf'),'rpn-vps']
            worker = Path(__file__).with_name('adopt_backup_ssh_account.py').read_text()
            route, account = Entry(candidate), Account(argv, payload, worker)
            phase = 'TRANSPORT_ACCEPTANCE'
            if args.via_current_backup:
                result = rotate(route, account, partial(linux_stage, via_current_backup=True),
                                'verify', via_current_backup=True)
            else:
                result = rotate_with_family(route, account, args.action, lock)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (Exception, KeyboardInterrupt) as error:
        code = phase + '_UNCONFIRMED'
        if type(error) is RotationError:
            code = str(error)
        elif isinstance(error, LinuxAdoptionError) and re.fullmatch(r'[a-z_]{1,60}', str(error)):
            code = str(error).upper()
        print(json.dumps({'status': 'stopped', 'category': code, 'stage': phase}))
        return 78


if __name__ == '__main__':
    sys.exit(main())
