#!/usr/bin/env python3
"""First-install SSH/UFW hardening for the owned secure node; no credentials read."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

BASE = Path('/var/lib/resilient-personal-network')
INSTALL_STATE = BASE / 'secure-install.json'
BACKUP = BASE / 'hardening'
DROPIN = Path('/etc/ssh/sshd_config.d/00-rpn-key-only.conf')
RULE_FILES = (Path('/etc/ufw/user.rules'), Path('/etc/ufw/user6.rules'))
ARTIFACTS = (
    (Path('/usr/local/lib/resilient-personal-network/xray'), 'binary_sha256', False),
    (Path('/etc/systemd/system/rpn-xray.service'), 'unit_sha256', False),
    (Path('/etc/credstore.encrypted/rpn-xray-config'), 'server_credential_sha256', True),
    (Path('/etc/credstore.encrypted/rpn-xray-client'), 'client_credential_sha256', True),
)
DROPIN_BYTES = b'''# Managed only by resilient-personal-network first-install hardening.
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
'''
RULE = ['allow', 'proto', 'tcp', 'from', '0.0.0.0/0', 'to', '0.0.0.0/0',
        'port', '443', 'comment', 'rpn-xray-new-node']
SELECTED = ('port', 'passwordauthentication', 'kbdinteractiveauthentication',
            'permitrootlogin', 'pubkeyauthentication')


class SafeError(Exception):
    pass


def run(args):
    try:
        result = subprocess.run(args, capture_output=True, timeout=30, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                                     'LANG': 'C', 'LC_ALL': 'C'})
    except (OSError, subprocess.TimeoutExpired):
        raise SafeError('command failed or timed out; inspect protected recovery state') from None
    if result.returncode:
        raise SafeError('command failed; diagnostics suppressed')
    return result.stdout.decode('utf-8', errors='strict')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parent_safe(path):
    for item in (path, *path.parents):
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SafeError('directory is not root-controlled or is redirected')


def read_owned(path, private=False):
    parent_safe(path.parent)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022):
        raise SafeError('owned file has unsafe type, owner or mode')
    return path.read_bytes()


def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


def ssh_effective(connection):
    text = run(['/usr/sbin/sshd', '-T', '-C', connection])
    selected = {}
    for line in text.splitlines():
        key, _, value = line.partition(' ')
        if key in SELECTED:
            if key in selected:
                raise SafeError('multiple SSH ports or ambiguous effective settings')
            selected[key] = value
    if set(selected) != set(SELECTED) or selected['port'] != '22':
        raise SafeError('unexpected SSH effective settings')
    return selected


def firewall_status():
    text = run(['ufw', 'status', 'verbose'])
    if not text.startswith('Status: active\n'):
        raise SafeError('UFW must already be active')
    if not re.search(r'^Default: deny \(incoming\), allow \(outgoing\),', text, re.M):
        raise SafeError('unexpected UFW default policy')
    if '\n--' not in text:
        raise SafeError('unrecognized UFW status format')
    rule_text = text.split('\n--', 1)[1].split('\n', 1)[1]
    rules = [line.strip() for line in rule_text.splitlines() if line.strip()]
    ssh4 = any(re.fullmatch(r'22/tcp\s+ALLOW IN\s+Anywhere(?:\s+# .*)?', line) for line in rules)
    ssh6 = any(re.fullmatch(r'22/tcp \(v6\)\s+ALLOW IN\s+Anywhere \(v6\)(?:\s+# .*)?', line) for line in rules)
    if not ssh4 or not ssh6:
        raise SafeError('existing IPv4 and IPv6 SSH rules must remain present')
    for line in rules:
        if not re.fullmatch(r'(22|443)/tcp(?: \(v6\))?\s+ALLOW IN\s+Anywhere(?: \(v6\))?(?:\s+# .*)?', line):
            raise SafeError('unexpected existing firewall rules; automatic change refused')
    has443 = any(re.match(r'^443/tcp\s+ALLOW IN\s+Anywhere(?:\s|$)', line) for line in rules)
    return text, has443


def verify_secure_install():
    state = json.loads(read_owned(INSTALL_STATE, private=True))
    if state.get('schema') != 'rpn.secure-install.v1' or state.get('status') != 'active':
        raise SafeError('valid secure-install state is required')
    for path, field, private in ARTIFACTS:
        if sha(read_owned(path, private=private)) != state.get(field):
            raise SafeError('secure installation identity changed')
    if run(['systemctl', 'is-active', 'rpn-xray.service']).strip() != 'active':
        raise SafeError('owned Xray service must be active')
    if run(['systemctl', 'is-enabled', 'rpn-xray.service']).strip() != 'enabled':
        raise SafeError('owned Xray service must be enabled')


def preflight(verified):
    if not verified or sys.platform != 'linux' or os.geteuid() != 0:
        raise SafeError('requires root Linux and explicit prior publickey-login verification')
    fields = os.environ.get('SSH_CONNECTION', '').split()
    if len(fields) != 4 or fields[3] != '22':
        raise SafeError('run from the independently verified SSH management connection')
    try:
        address = str(ipaddress.ip_address(fields[0]))
        ipaddress.ip_address(fields[2])
        if not 1 <= int(fields[1]) <= 65535:
            raise ValueError
    except ValueError:
        raise SafeError('invalid management connection') from None
    connection = ('user=root,host=' + address + ',addr=' + address
                  + ',laddr=' + fields[2] + ',lport=22')
    for path in (DROPIN, BACKUP):
        if path.exists() or path.is_symlink():
            raise SafeError('existing hardening state; automatic overwrite refused')
    parent_safe(DROPIN.parent)
    parent_safe(BASE)
    verify_secure_install()
    pid = run(['systemctl', 'show', 'rpn-xray.service', '--property=MainPID', '--value']).strip()
    if not pid.isdigit() or pid == '0':
        raise SafeError('owned Xray PID is not available')
    listeners = run(['ss', '-H', '-lntp', 'sport = :443'])
    if not listeners.strip() or any('pid=' + pid + ',' not in line for line in listeners.splitlines()):
        raise SafeError('TCP 443 is not exclusively owned by the Xray service')
    run(['/usr/sbin/sshd', '-t'])
    effective = ssh_effective(connection)
    if effective['pubkeyauthentication'] != 'yes':
        raise SafeError('publickey authentication is not enabled')
    units = run(['systemctl', 'show', 'ssh.service', '--property=ActiveState,SubState,MainPID'])
    if 'ActiveState=active' not in units.splitlines():
        raise SafeError('SSH service is not active')
    firewall, has443 = firewall_status()
    files = {path: read_owned(path) for path in RULE_FILES}
    return connection, effective, units, firewall, has443, files


def desired(effective):
    return (effective['passwordauthentication'] == 'no'
            and effective['kbdinteractiveauthentication'] == 'no'
            and effective['permitrootlogin'] in ('prohibit-password', 'without-password')
            and effective['pubkeyauthentication'] == 'yes' and effective['port'] == '22')


def apply(verified):
    connection, effective, units, firewall, has443, preimages = preflight(verified)
    BACKUP.mkdir(mode=0o700)
    for path, data in preimages.items():
        write_new(BACKUP / path.name, data)
    write_new(BACKUP / 'preimage.json', json.dumps({
        'schema': 'rpn.hardening-preimage.v1', 'sshd_effective': effective,
        'ssh_unit': units, 'ufw_status': firewall, 'dropin': 'absent',
        'ufw_sha256': {path.name: sha(data) for path, data in preimages.items()},
    }, sort_keys=True).encode())
    added = False
    dropin_owned = False
    after_rules = None
    try:
        # No preimage is ever restored over a potentially concurrent writer.
        if any(read_owned(path) != data for path, data in preimages.items()):
            raise SafeError('firewall changed since preflight')
        if not has443:
            # Set ownership before the command: a failed/timeout command may have
            # changed UFW. Its uncertain outcome must be inspected, never retried.
            added = True
            try:
                run(['ufw', *RULE])
            finally:
                after_rules = {path: sha(read_owned(path)) for path in RULE_FILES}
        write_new(DROPIN, DROPIN_BYTES)
        dropin_owned = True
        run(['/usr/sbin/sshd', '-t'])
        if not desired(ssh_effective(connection)):
            raise SafeError('SSH effective policy does not match the candidate')
        run(['systemctl', 'reload', 'ssh.service'])
        if run(['systemctl', 'is-active', 'ssh.service']).strip() != 'active':
            raise SafeError('SSH service is not active after reload')
        if not desired(ssh_effective(connection)) or not firewall_status()[1]:
            raise SafeError('post-change policy verification failed')
        write_new(BACKUP / 'applied.json', json.dumps({
            'schema': 'rpn.hardening.v1', 'status': 'applied',
            'dropin_sha256': sha(DROPIN_BYTES), 'added_ipv4_rule': added,
            'independent_new_ssh_connection': 'required',
        }, sort_keys=True).encode())
    except BaseException:
        incomplete = False
        if dropin_owned:
            if DROPIN.exists() and read_owned(DROPIN, private=True) == DROPIN_BYTES:
                DROPIN.unlink()
                try:
                    run(['/usr/sbin/sshd', '-t'])
                    run(['systemctl', 'reload', 'ssh.service'])
                except SafeError:
                    incomplete = True
            else:
                incomplete = True
        if added:
            if after_rules is not None and all(sha(read_owned(path)) == expected
                                               for path, expected in after_rules.items()):
                try:
                    if firewall_status()[1]:
                        run(['ufw', '--force', 'delete', *RULE])
                    firewall_status()
                except SafeError:
                    incomplete = True
            else:
                incomplete = True
        raise SafeError('hardening failed; ' + ('concurrent or uncertain state preserved; inspect recovery data'
                                              if incomplete else 'owned changes rolled back')) from None
    return {'hardening': 'applied', 'ssh': 'publickey_only', 'firewall': 'ssh_and_ipv4_xray',
            'independent_new_ssh_connection': 'required'}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--publickey-login-verified', action='store_true')
    parser.add_argument('--preflight', action='store_true')
    args = parser.parse_args()
    try:
        if args.preflight:
            preflight(args.publickey_login_verified)
            result = {'preflight': 'pass', 'changes': 'none'}
        else:
            result = apply(args.publickey_login_verified)
        print(json.dumps(result))
    except Exception:
        print('[error] hardening failed; inspect protected hardening state; no diagnostic values emitted',
              file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
