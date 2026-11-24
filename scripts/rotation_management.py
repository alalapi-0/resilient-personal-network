#!/usr/bin/env python3
"""Adopt a verified dual-stack candidate for management and the existing home reverse SSH."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_home_candidate import candidate_addresses
from lib import backup_mac_adoption, backup_release, patrol_transport, vps_registry as registry
from lib.backup_linux_adoption import linux_public_inputs
from rotate_backup_ssh import command

HERE = Path(__file__).resolve().parent
SPEC = 'backup-adoption-spec.json'


class ManagementError(Exception):
    """Only fixed categories are exposed to operators."""


def need(condition, code):
    if not condition:
        raise ManagementError(code)


def remember(path, data):
    # Caller holds the generation's lock. Existing generation files are immutable.
    if path.exists() or path.is_symlink():
        need(registry.read_public(path) == data, 'GENERATION_INPUT_CHANGED')
    else:
        registry.replace(path.parent, path.name, data)
        need(registry.read_public(path) == data, 'PREIMAGE_NOT_SAVED')


def remote_args(argv, source, args=()):
    result = subprocess.run([*argv, command(source, args)], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=40)
    need(result.returncode == 0 and len(result.stdout) < 8192, 'PINNED_LOGIN_OR_PREFLIGHT_FAILED')
    return json.loads(result.stdout)


# Find the listener for this very SSH session, then its actual systemd service.
# Refuse unrecognised command-line overrides just like the adoption worker.
DISCOVER = """
import hashlib,json,os,pathlib,re,shlex,subprocess,sys
P=pathlib.Path
assert os.getuid()==0 and os.environ.get('SSH_CONNECTION')
pid=os.getpid()
while pid>1:
  p=P('/proc')/str(pid)
  if (p/'exe').resolve()==P('/usr/sbin/sshd').resolve():
    for line in (p/'cgroup').read_text().splitlines():
      service=line.rsplit('/',1)[-1]
      if not re.fullmatch(r'[a-zA-Z0-9_.@-]+[.]service',service):continue
      main=subprocess.check_output(['/usr/bin/systemctl','show','-p','MainPID','--value',service]).strip()
      if main==str(pid).encode():break
    else:
      pid=int((p/'stat').read_text().rsplit(')',1)[1].split()[1]);continue
    break
  pid=int((p/'stat').read_text().rsplit(')',1)[1].split()[1])
assert pid>1
words=(p/'cmdline').read_bytes().decode().strip('\\0').split('\\0')
if words[0].startswith('sshd: '):words=shlex.split(words[0][6:].split(' [listener]',1)[0])
assert P(words[0]).name=='sshd' and not any(w.startswith('-o') for w in words[1:])
files=[words[i+1] for i,w in enumerate(words) if w=='-f']+[w[2:] for w in words if w.startswith('-f') and len(w)>2]
assert len(files)<=1
conf=P((files or ['/etc/ssh/sshd_config'])[0])
assert conf.is_absolute() and conf.resolve()==conf and conf.stat().st_uid==0 and not conf.stat().st_mode&0o022
subprocess.run(['/usr/sbin/sshd','-t','-f',str(conf)],check=True)
print(json.dumps(dict(sshd_config=str(conf),service=service,account_home=sys.argv[1],expected_sha256=hashlib.sha256(conf.read_bytes()).hexdigest())))
"""


def run_tool(script, args, raw=None):
    # The three-host adoption includes bounded remote transactions and IPv6 proof.
    result = subprocess.run([sys.executable, '-I', '-B', str(HERE/script), *args], input=raw or b'',
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=1250)
    need(len(result.stdout) < 16384, 'INVALID_WORKER_RESPONSE')
    value = json.loads(result.stdout)
    if result.returncode:
        detail = value.get('category') or value.get('backup_ssh', {}).get('activation', {}).get('category')
        if isinstance(detail, str) and re.fullmatch(r'[A-Z_]{1,80}', detail):
            raise ManagementError(detail)
        raise ManagementError('MANAGEMENT_WORKER_UNCONFIRMED')
    return value


def previous_account_home(previous):
    directory = Path(previous['known_hosts_file']).parent
    proposal = registry.decode(registry.read_public(directory/'proposed-vps.json'))
    need(proposal == previous, 'PREDECESSOR_SPEC_REQUIRED')
    value = json.loads(registry.read_public(directory/SPEC))['account_home']
    need(isinstance(value, str) and Path(value).is_absolute() and value != '/', 'ACCOUNT_HOME_UNVERIFIED')
    return value


def preflight_offline():
    previous, previous_sha = registry.load()
    previous_account_home(previous)
    candidate = backup_release.current_candidate()
    need(candidate[1]['vps_registry_sha256'] == previous_sha, 'STALE_MANAGEMENT_RELEASE')
    need(backup_mac_adoption.preflight(candidate)['status'] == 'current', 'STALE_MANAGEMENT_RELEASE')
    # This uses the existing independent mesh and validates unit, pins, release hashes,
    # linger, encrypted credential reference and tunnel public key without an old socket.
    linux_public_inputs(*candidate)
    need(registry.load()[1] == previous_sha, 'MANAGEMENT_REGISTRY_CHANGED')
    return {'status':'verified', 'mode':'independent_mesh', 'previous_socket':'not_required'}


def adopt(candidate, known_hosts):
    directory = registry.root_directory(candidate.parent)
    root = registry.default_root()
    need(candidate.is_absolute() and known_hosts.is_absolute(), 'ABSOLUTE_INPUT_REQUIRED')
    ipv4, ipv6 = candidate_addresses(candidate)
    port = json.loads(registry.read_public(candidate))['ssh_port']
    with registry.locked(directory), tempfile.TemporaryDirectory() as temp:
        current, current_sha = registry.load()
        new = dict(current, endpoint=ipv4, ssh_port=port, known_hosts_file=str(known_hosts))
        new = registry.decode(registry.encode(new))
        new_sha = hashlib.sha256(registry.encode(new)).hexdigest()
        saved = directory/'previous-vps.json'
        stamp = directory/'previous-digest'
        if saved.exists():
            previous_raw = registry.read_public(saved)
            previous = registry.decode(previous_raw)
        else:
            need(current_sha != new_sha, 'PREVIOUS_REGISTRY_REQUIRED')
            if stamp.exists():
                need(registry.read_public(stamp).decode().strip() == current_sha, 'PREVIOUS_DIGEST_CHANGED')
            previous_raw = registry.read_public(root/'current-vps.json')
            previous = registry.decode(previous_raw)
            need(previous == current, 'MANAGEMENT_REGISTRY_CHANGED')
            remember(saved, previous_raw)
        prev_sha = hashlib.sha256(previous_raw).hexdigest()
        need(current_sha in (prev_sha, new_sha) and previous['endpoint'] != new['endpoint'],
             'MANAGEMENT_REGISTRY_CHANGED')
        old_pin = {line.split()[2] for line in registry.public_host_pins(previous).splitlines()
                   if len(line.split()) >= 3 and line.split()[1] == b'ssh-ed25519'}
        host = ipv4 if port == 22 else f'[{ipv4}]:{port}'
        other = ipv6 if port == 22 else f'[{ipv6}]:{port}'
        records = [line.split() for line in registry.public_host_pins(new).splitlines()
                   if line.strip() and not line.lstrip().startswith(b'#')]
        need(all(len(row) >= 3 and row[0] in (host.encode(), other.encode())
                 and row[1] == b'ssh-ed25519' for row in records)
             and any(row[0] == host.encode() for row in records), 'INDEPENDENT_HOST_PIN_REQUIRED')
        pins = {row[2] for row in records}
        need(bool(old_pin) and len(pins) == 1 and old_pin.isdisjoint(pins), 'INDEPENDENT_HOST_PIN_REQUIRED')
        proposal = directory/'proposed-vps.json'
        if proposal.exists():
            need(registry.decode(registry.read_public(proposal)) == new, 'GENERATION_INPUT_CHANGED')
        else:
            remember(proposal, registry.encode(new))
        if stamp.exists():
            need(registry.read_public(stamp).decode().strip() == prev_sha, 'PREVIOUS_DIGEST_CHANGED')
        else:
            remember(stamp, (prev_sha+'\n').encode())
        try:
            mesh = patrol_transport.ssh_argv()
            identity = remote_args(mesh, "import os,pwd,socket,json;print(json.dumps([socket.gethostname().split('.')[0],pwd.getpwuid(os.getuid()).pw_name]))")
            need(identity[0] == 'lab-root' and identity[1] != 'root', 'INDEPENDENT_HOME_SSH_REQUIRED')
        except (OSError, ValueError, ManagementError, subprocess.SubprocessError):
            raise ManagementError('INDEPENDENT_HOME_SSH_REQUIRED') from None
        spec = directory/SPEC
        if not spec.exists():
            need(current_sha == prev_sha, 'SPEC_PREIMAGE_REQUIRED')
            key_info = linux_public_inputs(*backup_release.current_candidate())
            old_file, new_file = Path(temp)/'previous.conf', Path(temp)/'proposed.conf'
            registry.replace(Path(temp), old_file.name, registry.render(previous))
            registry.replace(Path(temp), new_file.name, registry.render(new))
            ssh = ['/usr/bin/ssh','-T','-F']
            prev_spec = Path(previous['known_hosts_file']).parent/SPEC
            prev_proposal = prev_spec.parent/'proposed-vps.json'
            if prev_spec.is_file() and prev_proposal.is_file() and registry.decode(registry.read_public(prev_proposal)) == previous:
                account_home = previous_account_home(previous)
            else:
                account_home = remote_args([*ssh,str(old_file),'rpn-vps'],
                    "import pwd,sys,json;print(json.dumps(pwd.getpwnam(sys.argv[1]).pw_dir))",
                    [key_info['username']])
            need(isinstance(account_home,str) and Path(account_home).is_absolute() and account_home != '/',
                 'ACCOUNT_HOME_UNVERIFIED')
            fresh = remote_args([*ssh,str(new_file),'rpn-vps'], DISCOVER, [account_home])
            remember(spec, registry.encode(fresh))
        if current_sha != new_sha:
            data = run_tool('register_vps.py',['register','--expected-sha256',prev_sha,'--backup-vps-spec',str(spec)],registry.encode(new))
            result = data['backup_ssh']['activation']
        else:
            run_tool('register_vps.py',['backup-prepare','--expected-sha256',new_sha])
            args = ['--expected-sha256',new_sha,'--vps-spec',str(spec)]
            try:
                result = run_tool('rotate_backup_ssh.py',['verify',*args])
            except ManagementError:
                result = run_tool('rotate_backup_ssh.py',['apply',*args])
        need(result.get('status') in ('adopted','verified') and result.get('route')=='physical-direct'
             and all(result.get(k)=='verified' for k in ('mac_daily_login','linux_tunnel','vps_account_listener'))
             and registry.load()[1]==new_sha, 'MANAGEMENT_NOT_VERIFIED')
        return {'status':'verified','route':'physical-direct','home_tunnel_family':result.get('home_tunnel_family','unknown')}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['adopt','preflight-offline'])
    parser.add_argument('--candidate',type=Path)
    parser.add_argument('--known-hosts',type=Path)
    args=parser.parse_args()
    try:
        if args.action == 'preflight-offline':
            result = preflight_offline()
        else:
            if not args.candidate or not args.known_hosts:
                parser.error('adopt requires --candidate and --known-hosts')
            result = adopt(args.candidate,args.known_hosts)
        print(json.dumps(result))
    except ManagementError as exc:
        print(json.dumps({'status':'blocked','category':str(exc)}))
        return 78
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError):
        print(json.dumps({'status':'blocked','category':'MANAGEMENT_INPUT_OR_OPERATION_UNCONFIRMED'}))
        return 78
    return 0


if __name__=='__main__':
    sys.exit(main())
