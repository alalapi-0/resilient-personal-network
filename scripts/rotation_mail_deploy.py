#!/usr/bin/env python3
"""Install, verify or roll back this project's notification service over pinned SSH."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import grp
import re
import stat
import subprocess
import sys
import tempfile
import time

SERVICE='rpn-mail.service'
ACCOUNT='rpn-mail'
LIB=Path('/usr/local/lib/resilient-personal-network')
ETC=Path('/etc/systemd/system')
VAULT=Path('/etc/credstore.encrypted/rpn-mail-smtp.cred')
STATE=Path('/var/lib/rpn-mail-deploy')
PROGRAM=LIB/'rotation_mail_server.py'
DROP=ETC/(SERVICE+'.d')/'10-smtp.conf'
TARGETS=(PROGRAM,ETC/SERVICE,VAULT,DROP)


def require(ok):
    if not ok:raise ValueError('notification_center_unconfirmed')


def run(args,data=None,timeout=20):
    r=subprocess.run(list(map(str,args)),input=data or b'',capture_output=True,timeout=timeout)
    require(r.returncode==0)
    return r.stdout


def folder(path,mode):
    if not path.exists():path.mkdir(mode=mode)
    require(path.is_dir() and path.resolve()==path and
            all(p.stat().st_uid==0 and not p.stat().st_mode&0o022 for p in (path,*path.parents)))


def contents(path):
    if not path.exists() and not path.is_symlink():return None
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and s.st_nlink==1 and s.st_size<1024*1024)
    return path.read_bytes()


def replace(path,data,mode):
    folder(path.parent,0o755)
    contents(path)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as stream:
        temp=Path(stream.name)
        try:
            os.fchmod(stream.fileno(),mode)
            stream.write(data);stream.flush();os.fsync(stream.fileno())
            os.replace(temp,path)
        finally:
            temp.unlink(missing_ok=True)


def metadata(path):
    data=contents(path)
    if data is None:return None
    return [hashlib.sha256(data).hexdigest(),stat.S_IMODE(path.stat().st_mode)]


def meta(data,mode):
    return [hashlib.sha256(data).hexdigest(),mode]


def state_json(path):
    raw=contents(path)
    return json.loads(raw) if raw is not None else None


def save(path,obj):
    replace(path,(json.dumps(obj,sort_keys=True)+'\n').encode(),0o600)


def restore(record):
    # Each file must still be either the preimage or our proposed installation.
    for index,path in enumerate(TARGETS):
        before=record['files'][index]['before']
        expected=record['files'][index]['after']
        require(metadata(path) in (before,expected))
    if not record['was_active'] and unit_flag('is-active'):
        run(['/usr/bin/systemctl','stop',SERVICE])
    if not record['was_enabled'] and unit_flag('is-enabled'):
        run(['/usr/bin/systemctl','disable',SERVICE])
    for index,path in reversed(tuple(enumerate(TARGETS))):
        row=record['files'][index]
        if metadata(path)==row['before']:continue
        if row['before'] is None:path.unlink()
        else:
            data=base64.b64decode(row['backup'],validate=True)
            require(meta(data,row['before'][1])==row['before'])
            replace(path,data,row['before'][1])
    run(['/usr/bin/systemctl','daemon-reload'])
    if record['was_enabled']:run(['/usr/bin/systemctl','enable',SERVICE])

    if record['was_active']:run(['/usr/bin/systemctl','restart',SERVICE])


def account():
    try:user=pwd.getpwnam(ACCOUNT)
    except KeyError:
        try:grp.getgrnam(ACCOUNT)
        except KeyError:pass
        else:raise ValueError('group_ownership_unconfirmed')
        run(['/usr/sbin/useradd','--system','--user-group','--no-create-home','--home-dir','/var/lib/rpn-mail',
             '--shell','/usr/sbin/nologin',ACCOUNT])
        user=pwd.getpwnam(ACCOUNT)
    require(0<user.pw_uid and user.pw_gid==grp.getgrnam(ACCOUNT).gr_gid and
            user.pw_shell=='/usr/sbin/nologin' and user.pw_dir=='/var/lib/rpn-mail')


def unit_flag(action):
    return subprocess.run(['/usr/bin/systemctl',action,'--quiet',SERVICE],capture_output=True,timeout=8).returncode==0


def smtp_bytes(conf):
    if conf is None:return None
    require(isinstance(conf,dict) and set(conf)=={'schema','host','port','security','username','password','sender','recipient'})
    raw=(json.dumps(conf,sort_keys=True,separators=(',',':'),ensure_ascii=False)+'\n').encode()
    require(len(raw)<=16384)
    existing=contents(VAULT)
    if existing is not None:
        decrypted=run(['/usr/bin/systemd-creds','decrypt','--name=rpn-mail-smtp',VAULT,'-'])
        if decrypted==raw:return existing
    encrypted=run(['/usr/bin/systemd-creds','encrypt','--with-key=host','--name=rpn-mail-smtp','-','-'],raw)
    require(run(['/usr/bin/systemd-creds','decrypt','--name=rpn-mail-smtp','-','-'],encrypted)==raw)
    return encrypted


def prepare(packet,receipt):
    program=base64.b64decode(packet['program'],validate=True); compile(program,'<mail-service>','exec')
    unit=base64.b64decode(packet['unit'],validate=True)
    require(len(program)<160000 and len(unit)<8192 and b'User=rpn-mail' in unit and b'Group=rpn-mail' in unit)
    require(contents(ETC/SERVICE) is None or receipt is not None)
    expected=receipt['files'] if receipt else [None]*len(TARGETS)
    require([metadata(p) for p in TARGETS]==expected)
    encrypted=smtp_bytes(packet.get('smtp'))
    files=[(program,0o644),(unit,0o644)]
    if encrypted is None:files += [(contents(VAULT),0o600),(contents(DROP),0o644)]
    else:
        files += [(encrypted,0o600),(('[Service]\nLoadCredentialEncrypted=rpn-mail-smtp:'+str(VAULT)+'\n').encode(),0o644)]
    return files


def verify():
    require(unit_flag('is-enabled') and unit_flag('is-active'))
    for field,wanted in [('User',ACCOUNT),('Group',ACCOUNT),('NoNewPrivileges','yes'),('FragmentPath',str(ETC/SERVICE))]:
        require(run(['/usr/bin/systemctl','show',SERVICE,'-p',field,'--value']).decode().strip()==wanted)
    pid=int(run(['/usr/bin/systemctl','show',SERVICE,'-p','MainPID','--value']))
    require(pid>1)
    proc=Path('/proc')/str(pid)
    uid=next(row for row in (proc/'status').read_text().splitlines() if row.startswith('Uid:')).split()[2]
    require(int(uid)==pwd.getpwnam(ACCOUNT).pw_uid)
    sockets=set()
    for fd in (proc/'fd').iterdir():
        try:target=os.readlink(fd)
        except FileNotFoundError:continue
        match=re.fullmatch(r'socket:\[(\d+)\]',target)
        if match:sockets.add(match.group(1))
    for table in ('tcp','tcp6','udp','udp6'):
        for row in (proc/'net'/table).read_text().splitlines()[1:]:
            values=row.split()
            if values[9] in sockets:
                require(table.startswith('tcp') and values[3]!='0A')
    result=json.loads(run(['/usr/sbin/runuser','-u',ACCOUNT,'--','/usr/bin/python3','-I','-B',PROGRAM,'status']))
    require(result.get('status')=='ready')
    configured=contents(VAULT) is not None
    require((Path('/run/credentials')/SERVICE/'rpn-mail-smtp').is_file()==configured)
    require(result.get('smtp_ready') is configured)
    return {'status':'notification_center_verified','delivery':'smtp_configured' if configured else 'waiting_for_configuration',
            'non_root':True,'network_listener':False,'smtp_ready':configured}


def remote(packet):
    require(os.geteuid()==0)
    os.umask(0o077)
    folder(STATE,0o700)
    lock=STATE/'lock'
    with os.fdopen(os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600),'r+b') as f:
        fcntl.flock(f.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        current=STATE/'current.json'; txn=STATE/'transaction.json'; backup=STATE/'last-before.json'
        pending=state_json(txn)
        if pending:
            restore(pending)
            if pending['previous'] is None: current.unlink(missing_ok=True)
            else:save(current,pending['previous'])
            txn.unlink()
        receipt=state_json(current)
        if packet['action']=='rollback':
            prior=state_json(backup)
            require(prior is not None)
            save(txn,prior);restore(prior)
            if prior['previous'] is None:current.unlink(missing_ok=True)
            else:save(current,prior['previous'])
            txn.unlink();backup.unlink()
            return {'status':'previous_installation_restored'}
        require(packet['action']=='install')
        files=prepare(packet,receipt)
        account()
        proposed=[meta(b,m) if b is not None else None for b,m in files]
        if receipt and receipt['files']==proposed and unit_flag('is-enabled') and unit_flag('is-active'):return verify()
        row={'was_active':unit_flag('is-active'),'was_enabled':unit_flag('is-enabled'),'previous':receipt,'files':[]}
        for path,after in zip(TARGETS,proposed):
            data=contents(path)
            row['files'].append(dict(before=metadata(path),after=after,backup=base64.b64encode(data).decode() if data is not None else None))
        save(txn,row)
        try:
            for (path,(raw,mode),after) in zip(TARGETS,files,proposed):
                if raw is not None and metadata(path)!=after:replace(path,raw,mode)
            run(['/usr/bin/systemd-analyze','verify',ETC/SERVICE],timeout=40)
            run(['/usr/bin/systemctl','daemon-reload'])
            run(['/usr/bin/systemctl','enable',SERVICE])
            run(['/usr/bin/systemctl','restart',SERVICE])
            for attempt in range(6):
                try:
                    result=verify()
                    break
                except (OSError,ValueError,StopIteration):
                    if attempt==5:raise
                    time.sleep(1)
        except Exception:
            restore(row);txn.unlink()
            raise
        save(backup,row);save(current,{'files':proposed});txn.unlink()
        return result


def main():
    import rotation_deploy_setup as setup
    from lib import vps_registry as reg
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument('action',choices=['install-current','rollback-current','install'])
    args.add_argument('--candidate',type=Path)
    opts=args.parse_args()
    entry,_=reg.load()
    if opts.action.endswith('-current'):
        require(opts.candidate is None)
        pin=reg.safe_path(entry['known_hosts_file'])
        candidate=pin.parent/'candidate.json'
        require(setup.candidate_addresses(candidate)[0]==entry['endpoint'])
    else:
        require(opts.candidate and opts.candidate.is_absolute())
        candidate=opts.candidate
        pin=candidate.parent/'known_hosts'
        require(pin==reg.safe_path(entry['known_hosts_file']) and setup.candidate_addresses(candidate)[0]==entry['endpoint'])
    packet={'action':'rollback' if opts.action=='rollback-current' else 'install'}
    if packet['action']=='install':
        from notification_mail_setup import load_config,MailConfigError
        try:conf=load_config()
        except MailConfigError:
            conf=None
        packet.update(program=base64.b64encode((HERE/'rotation_mail_server.py').read_bytes()).decode(),
                      unit=base64.b64encode((HERE.parent/'templates/mail/rpn-mail.service').read_bytes()).decode(),smtp=conf)
    checked=setup.strict_ssh(candidate,pin)
    program=Path(__file__).read_bytes().partition(b'\ndef main():')[0]+b'print(json.dumps(remote(json.load(sys.stdin))))'
    report=json.loads(setup.capture(checked+[setup.command(program)],reg.encode(packet),110))
    require(report.get('status') in ('notification_center_verified','previous_installation_restored'))
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':
    HERE=Path(__file__).resolve().parent
    sys.path.insert(0,str(HERE))
    try:main()
    except Exception:
        print('{"status":"notification_center_unverified"}')
        sys.exit(1)
