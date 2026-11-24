#!/usr/bin/env python3
"""Install or retire only the authenticated home heartbeat on a host-key-pinned VPS."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path('/var/lib/rpn-home-heartbeat')
ADMIN = Path('/var/lib/rpn-home-heartbeat-deploy')
UNIT = Path('/etc/systemd/system/rpn-home-contact.service')
TIMER = UNIT.with_suffix('.timer')
APP = Path('/usr/local/lib/resilient-personal-network/rotation_home_heartbeat.py')
ACCOUNT = 'rpn-home-heartbeat'
KEYS = ROOT/'.ssh/authorized_keys'
GEN = ROOT/'generation'
FILES = [APP, UNIT, TIMER, GEN, KEYS]
CHECK = f"""[Unit]
Description=Observe authenticated home Linux contact
[Service]
Type=oneshot
User=rpn-mail
Group=rpn-mail
ExecStart=/usr/bin/python3 -I -B {APP} check
TimeoutStartSec=40
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/rpn-mail
PrivateTmp=true
PrivateDevices=true
ProtectHome=true
RestrictAddressFamilies=AF_UNIX
"""
SCHEDULE = """[Unit]
Description=Check home Linux contact once per minute
[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=5s
[Install]
WantedBy=timers.target
"""


def require(ok):
    if not ok:
        raise ValueError('unverified')


def ctl(*args):
    return subprocess.run(['/usr/bin/systemctl',*args],capture_output=True,timeout=25,check=True)


def rootdir(path, mode):
    require(path.parent.resolve() == path.parent and path.parent.stat().st_uid == 0
            and not path.parent.stat().st_mode & 0o022)
    if not path.exists():
        path.mkdir(mode=mode)
        path.chmod(mode)
    st = path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == mode)


def read(path):
    if not path.exists() and not path.is_symlink():
        return None
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
            and not st.st_mode & 0o022 and st.st_size < 256000)
    return path.read_bytes()


def put(path,data,mode):
    if data is None:
        path.unlink(missing_ok=True)
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            try:
                os.fchmod(f.fileno(), mode)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def digest(data):
    return hashlib.sha256(data).hexdigest() if data is not None else None


def restore(tx):
    for path,row in zip(FILES,tx['files']):
        require(digest(read(path)) in (row['before'],row['after']))
    ctl('disable','--now', TIMER.name) if TIMER.exists() else None
    for path,row in reversed(list(zip(FILES,tx['files']))):
        data = base64.b64decode(row['backup'],validate=True) if row['backup'] is not None else None
        require(digest(data)==row['before'])
        put(path,data,row['mode'])
    ctl('daemon-reload')
    if tx['live']:
        ctl('enable','--now',TIMER.name)


def enabled():
    return subprocess.run(['/usr/bin/systemctl','is-enabled','--quiet',TIMER.name],
                          capture_output=True, timeout=8).returncode == 0


def remote(p):
    require(os.geteuid()==0 and re.fullmatch('[a-f0-9]{64}',p['generation']))
    action = p['action']
    if action == 'retire' and not ADMIN.exists():
        require(all(read(path) is None for path in FILES))
        return 'absent'
    rootdir(ADMIN,0o700)
    with (ADMIN/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        receipt, journal = ADMIN/'receipt.json', ADMIN/'txn.json'
        if read(journal):
            tx=json.loads(read(journal))
            restore(tx)
            previous = tx.get('previous')
            put(receipt,json.dumps(previous).encode() if previous else None,0o600)
            put(journal,None,0o600)
        rec=json.loads(read(receipt)) if read(receipt) else None
        before=[read(f) for f in FILES]
        require([digest(b) for b in before] == (rec['hashes'] if rec else [None]*len(FILES)))
        if rec:
            require(rec['generation']==p['generation'])
        if action=='verify':
            require(rec and rec['active'] and enabled())
            ctl('is-active','--quiet',TIMER.name)
            stamp=json.loads((ROOT/'received/last.json').read_bytes())
            require(stamp.get('generation')==p['generation'] and 0<=time.time()-stamp['when']<=360)
            ctl('start',UNIT.name)
            return 'received'
        if action=='retire' and not rec:
            return 'absent'
        if action=='retire':
            desired=[*before[:-1],b'']
        else:
            require(action=='install' and (APP.parent/'rotation_mail_server.py').is_file())
            pwd.getpwnam('rpn-mail')
            public=p['pub']
            require(re.fullmatch('ssh-ed25519 [A-Za-z0-9+/]{68}',public))
            from struct import pack
            data=base64.b64decode(public.split()[1],validate=True)
            require(len(data)==51 and data.startswith(pack('>I',11)+b'ssh-ed25519'+pack('>I',32)))
            require(not rec or rec['active']) # A retired generation cannot silently re-arm.
            try:
                u=pwd.getpwnam(ACCOUNT)
                require(rec or read(ADMIN/'account-intent') == b'created-for-home-contact')
            except KeyError:
                put(ADMIN/'account-intent',b'created-for-home-contact',0o600)
                subprocess.run(['/usr/sbin/useradd','--system','--user-group','--no-create-home',
                                '--home-dir',str(ROOT),'--shell','/bin/sh',ACCOUNT],check=True,
                                capture_output=True,timeout=15)
                u=pwd.getpwnam(ACCOUNT)
            require(u.pw_uid>0 and u.pw_dir==str(ROOT) and u.pw_shell=='/bin/sh')
            rootdir(ROOT,0o755)
            rootdir(ROOT/'.ssh',0o755)
            sub=ROOT/'received'
            if not sub.exists():
                sub.mkdir(mode=0o755)
                sub.chmod(0o755)
                os.chown(sub,u.pw_uid,u.pw_gid)
            st=sub.lstat()
            require(stat.S_ISDIR(st.st_mode) and st.st_uid==u.pw_uid and stat.S_IMODE(st.st_mode)==0o755)
            raw=base64.b64decode(p['program'],validate=True)
            compile(raw,'<heartbeat>','exec')
            key=f'restrict,command="/usr/bin/python3 -I -B {APP} receive" {public}\n'
            desired=[raw,CHECK.encode(),SCHEDULE.encode(),p['generation'].encode(),key.encode()]
        rows=[dict(before=digest(b),after=digest(a),backup=base64.b64encode(b).decode() if b is not None else None,
                   mode=stat.S_IMODE(f.stat().st_mode) if b is not None else 0o644)
              for f,b,a in zip(FILES,before,desired)]
        tx=dict(live=enabled(),files=rows,previous=rec)
        if not rec:
            require(not tx['live'])
        put(journal,json.dumps(tx).encode(),0o600)
        try:
            for f,b,a in zip(FILES,before,desired):
                if b!=a:
                    put(f,a,0o644)
            if action=='install':
                subprocess.run(['/usr/bin/systemd-analyze','verify',UNIT,TIMER],check=True,
                               capture_output=True,timeout=45)
                ctl('daemon-reload')
                ctl('enable','--now',TIMER.name)
                ctl('start',UNIT.name)
                ctl('is-active','--quiet',TIMER.name)
            else:
                ctl('disable','--now',TIMER.name)
                ctl('stop',UNIT.name)
                require(not enabled() and read(KEYS)==b'')
            require([digest(read(f)) for f in FILES]==[digest(a) for a in desired])
            put(receipt,json.dumps(dict(generation=p['generation'],active=action=='install',
                                        hashes=[digest(a) for a in desired])).encode(),0o600)
        except Exception:
            restore(tx)
            raise
        put(journal,None,0o600)
        return 'installed' if action=='install' else 'retired'


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import rotation_deploy_setup as setup
    from lib import vps_registry as reg
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['install','retire','verify'])
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--candidate', type=Path)
    group.add_argument('--registry', type=Path)
    opts=parser.parse_args()
    if opts.candidate:
        ip,_=setup.candidate_addresses(opts.candidate)
        ssh=setup.strict_ssh(opts.candidate)
    else:
        entry=reg.decode(reg.read_public(opts.registry))
        require(entry['username']=='root')
        reg.public_host_pins(entry)
        ip=entry['endpoint']
        opts_data=reg.render(entry).decode().splitlines()
        ssh=['/usr/bin/ssh','-F','/dev/null','-T']
        for row in opts_data:
            if row.startswith('    '):
                ssh+=['-o',row.strip()]
        ssh+=['rpn-vps']
    p=dict(action=opts.action,generation=hashlib.sha256(ip.encode()).hexdigest())
    if opts.action=='install':
        from home_heartbeat import linux_public_key
        p.update(pub=linux_public_key(),program=base64.b64encode(Path(__file__).with_name('rotation_home_heartbeat.py').read_bytes()).decode())
    code=Path(__file__).read_bytes().partition(b'\ndef main():')[0]+b'\nprint(json.dumps(dict(status=remote(json.load(sys.stdin)))))'
    result=json.loads(setup.capture(ssh+[setup.command(code)],reg.encode(p),110))
    require(result.get('status') in ('installed','retired','absent','received'))
    print(json.dumps(result))


if __name__=='__main__':
    try:
        main()
    except Exception:
        print('{"status":"unverified"}')
        sys.exit(1)
