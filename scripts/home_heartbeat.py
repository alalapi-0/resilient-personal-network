#!/usr/bin/env python3
"""Home-to-VPS contact signal through the adopted, pinned management transport."""
import base64
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile


UNIT = 'rpn-home-heartbeat'
BASE = '.local/share/resilient-personal-network/home-heartbeat'
SERVICE = '''[Unit]
Description=RPN home contact heartbeat
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I -B "%h/.local/share/resilient-personal-network/home-heartbeat/home_heartbeat.py" send
TimeoutStartSec=35
NoNewPrivileges=yes
UMask=0077
'''
TIMER = '''[Unit]
Description=Submit the home contact heartbeat every five minutes
[Timer]
OnCalendar=*:0/5
Persistent=true
AccuracySec=10s
[Install]
WantedBy=timers.target
'''


def require(ok):
    if not ok:
        raise ValueError('heartbeat operation unverified')


def run(argv, data=None, timeout=20):
    return subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


def home_paths():
    require(sys.platform.startswith('linux') and os.getuid() != 0 and socket.gethostname().split('.')[0] == 'lab-root')
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    return home, home/BASE


def write(path, raw):
    require(not path.is_symlink())
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as fh:
        tmp = Path(fh.name)
        try:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        except BaseException:
            tmp.unlink()
            raise
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def public(base):
    key = base/'sender_ed25519'
    st = key.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1)
    r = run(['/usr/bin/ssh-keygen','-y','-P','','-f',key])
    require(r.returncode == 0)
    fields = r.stdout.decode('ascii').split()
    require(len(fields) >= 2 and fields[0] == 'ssh-ed25519' and len(base64.b64decode(fields[1],validate=True)) == 51)
    return ' '.join(fields[:2])


def management_config(home, args, approved):
    worker, config = Path(args[3]), Path(args[6])
    if worker.name == 'worker.py':
        _, cfg, _ = approved.owned_material(home, worker, config, args[8])
        return cfg
    # On an accepted IPv4-only generation the native fd passer is the actual worker.
    release = config.parent
    require(release.parent == approved.source_root(home)/'releases'
            and re.fullmatch(r'vps-[a-f0-9]{20}', release.name)
            and config == release/'transport.json' and worker == release/'runtime.py')
    cfg_raw = approved.read(config)
    cfg = json.loads(cfg_raw)
    pins = release/'known_hosts'
    require(approved.digest(cfg_raw) == args[8] and cfg['known_hosts'] == str(pins))
    expected = {str(p):approved.digest(approved.read(p)) for p in (worker, config, pins)}
    # Accept only assets from the applied migration whose systemd drop-in is in use.
    drop = approved.read(approved.paths(home)[1]).decode()
    journal = home/'.local/state/rpn-backup-linux'
    for path in journal.glob('*/plan.json'):
        if re.fullmatch('[a-f0-9]{64}', path.parent.name):
            plan = json.loads(approved.read(path))
            if plan.get('applied') is True and plan.get('after') == drop and plan.get('assets') == expected:
                return cfg
    raise ValueError('IPv4 management release unverified')


def send():
    home, base = home_paths()
    sys.path.insert(0, str(base))
    import backup_family_linux as approved
    args, _, _ = approved.running(home, allow_inactive=True)
    cfg = management_config(home, args, approved)
    # fdpass uses the registered physical transport with IPv6 preference and IPv4 fallback.
    proxy = shlex.join([*args[:3], args[3], 'fdpass', '--config',args[6],'--sha256',args[8]])
    require(public(base))
    ssh = ['/usr/bin/ssh','-F','none','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes',
           '-o','IdentityAgent=none','-o','ControlMaster=no','-o','ControlPath=none',
           '-o','PreferredAuthentications=publickey','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
           '-o','HostKeyAlgorithms=ssh-ed25519','-o','GlobalKnownHostsFile=/dev/null',
           '-o','UserKnownHostsFile='+cfg['known_hosts'],'-o','ProxyUseFdpass=yes','-o','ProxyCommand='+proxy,
           '-o','ConnectTimeout=12','-i',str(base/'sender_ed25519'),'-p',str(cfg['ssh_port']),
           'rpn-home-heartbeat@'+cfg['endpoint'],'heartbeat']
    r = run(ssh,b'{"schema":1,"kind":"heartbeat"}\n',timeout=23)
    require(r.returncode == 0 and len(r.stdout) <= 256)
    reply = json.loads(r.stdout)
    require(isinstance(reply, dict) and set(reply) == {'accepted'} and reply['accepted'] is True)


def local(action, files=None):
    home, base = home_paths()
    units = home/'.config/systemd/user'
    require(base.resolve() == base and units.resolve(strict=True) == units)
    os.umask(0o077)
    if action == 'public':
        return {'key':public(base)}
    if action == 'pause':
        r = run(['/usr/bin/systemctl','--user','disable','--now',UNIT+'.timer'])
        require(r.returncode == 0)
        return {'status':'paused'}
    if action == 'check':
        r = run(['/usr/bin/systemctl','--user','start',UNIT+'.service'],timeout=42)
        require(r.returncode == 0)
        return {'status':'heartbeat_accepted'}
    require(action == 'install' and set(files) == {'home_heartbeat.py','backup_family_linux.py'})
    linger = run(['/usr/bin/loginctl','show-user',str(os.getuid()),'-p','Linger','--value'])
    require(linger.stdout.strip() == b'yes')
    base.mkdir(parents=True, mode=0o700, exist_ok=True)
    require(base.stat().st_uid == os.getuid() and stat.S_IMODE(base.stat().st_mode)==0o700)
    with open(base/'.install.lock','ab') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        for name, content in files.items():
            raw = base64.b64decode(content,validate=True)
            require(0 < len(raw) < 102400)
            compile(raw,name,'exec')
            write(base/name,raw)
        key=base/'sender_ed25519'
        if not key.exists():
            require(not key.is_symlink() and not Path(str(key)+'.pub').exists())
            require(run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-C','rpn-home-heartbeat','-f',key]).returncode==0)
        public(base)
        for ext,content in [('service',SERVICE),('timer',TIMER)]:
            dest=units/(UNIT+'.'+ext)
            require(not dest.exists() or dest.read_text()==content)
            write(dest,content.encode())
        ctl=['/usr/bin/systemctl','--user']
        require(run(ctl+['daemon-reload']).returncode==0)
        require(run(ctl+['enable','--now',UNIT+'.timer']).returncode==0)
        require(run(ctl+['is-active',UNIT+'.timer']).stdout.strip()==b'active')
        require(run(ctl+['is-enabled',UNIT+'.timer']).stdout.strip()==b'enabled')
    return {'status':'timer_enabled','linger':True}


def remote(action):
    root=Path(__file__).resolve().parent
    data={'action':action}
    if action=='install':
        data['files']={p.name:base64.b64encode(p.read_bytes()).decode() for p in (Path(__file__),root/'lib/backup_family_linux.py')}
    launcher=("import base64,json,sys;b=json.load(sys.stdin);"
              "s=base64.b64decode(b['source']);exec(compile(s,'<heartbeat>','exec'),g:={'__name__':'sender_setup'});"
              "print(json.dumps(g['local'](**b['data'])))")
    payload=json.dumps({'source':base64.b64encode(Path(__file__).read_bytes()).decode(),'data':data}).encode()
    for host in ('lab-linux','lab-linux-backup'):
        try:
            r=run(['/usr/bin/ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=5',host,
                   '/usr/bin/python3 -I -B -c '+shlex.quote(launcher)],payload,timeout=60)
        except subprocess.TimeoutExpired:
            continue
        if r.returncode==0 and len(r.stdout)<2048:
            return json.loads(r.stdout)
        if r.returncode!=255:
            break
    raise ValueError('home operation unconfirmed')


def linux_public_key():
    row=remote('public')
    key=row.get('key','')
    require(re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]+',key) and len(base64.b64decode(key.split()[1],validate=True))==51)
    return key


if __name__=='__main__':
    try:
        action=sys.argv[1:]
        require(len(action)==1 and action[0] in {'install','pause','check','send'})
        if action==['send']:
            send()
        else:
            print(json.dumps(remote(action[0]),sort_keys=True))
    except (OSError, ValueError, IndexError, KeyError, ImportError, RuntimeError, subprocess.SubprocessError):
        print('home_heartbeat_unconfirmed',file=sys.stderr)
        sys.exit(1)
