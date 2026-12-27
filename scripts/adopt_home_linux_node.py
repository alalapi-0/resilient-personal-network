#!/usr/bin/env python3
"""Adopt a staged home-node generation and retain the current management tunnel."""
import copy
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import resource
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time

RUNTIME = Path('/usr/local/lib/resilient-personal-network-linux/linux_node_runtime.py')
MANIFEST = Path('/etc/resilient-personal-network/linux-node.json')
BASE = Path('/var/lib/resilient-personal-network-linux/home-node')
UNIT = 'linux-agent-network.service'


class Refused(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)+'\n').encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, data=None, timeout=18):
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout)
    need(p.returncode == 0, 'COMMAND_FAILED')
    return p.stdout


def runtime():
    need(RUNTIME.resolve(strict=True) == RUNTIME and all(
        p.stat().st_uid == 0 and not p.stat().st_mode & 0o022 for p in (RUNTIME,*RUNTIME.parents)), 'RUNTIME_UNTRUSTED')
    spec = importlib.util.spec_from_file_location('adopted_runtime', RUNTIME)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def user_dir(home):
    return home/'.local/state/rpn-home-node'


def write(path, raw):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(tmp).unlink(missing_ok=True)


def old_link(registry_sha):
    need(socket.gethostname().split('.')[0]=='lab-root' and os.getuid()!=0,'WRONG_HOST_OR_USER')
    props = dict(x.split('=',1) for x in run(['/usr/bin/systemctl','--user','show','lab-ssh-backup.service',
        '-p','MainPID,ExecStart,ActiveState,NeedDaemonReload']).decode().splitlines())
    need(props['ActiveState']=='active' and props['NeedDaemonReload']=='no','MANAGEMENT_UNIT_UNAVAILABLE')
    match = re.search(r'argv\[\]=([^;]+) ;',props['ExecStart'])
    args = shlex.split(match[1]) if match else []
    pid = int(props['MainPID'])
    need(len(args)==9 and args[:3]==['/usr/bin/python3','-I','-B'] and args[4:6]==['tunnel','--config']
         and args[7]=='--sha256' and pid>1 and Path('/proc/%d/cmdline'%pid).read_bytes()==
         b'\0'.join(map(os.fsencode,args))+b'\0','MANAGEMENT_RUNTIME_CHANGED')
    folder = Path(args[3]).parent
    raw = (folder/'family.json').read_bytes()
    family = json.loads(raw)
    conf_raw = Path(args[6]).read_bytes()
    conf = json.loads(conf_raw)
    need(sha(raw)==folder.name and family['vps_registry_sha256']==registry_sha and
         sha(Path(args[3]).read_bytes())==family['worker_sha'] and sha(conf_raw)==args[8]==family['transport_sha']
         and conf['endpoint']==family['ipv4'] and conf['ssh_port']==family['ssh_port'],'MANAGEMENT_GENERATION_CHANGED')
    device = conf['interface']
    need(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',device) and
         (Path('/sys/class/net')/device/'wireless').is_dir(),'MANAGEMENT_INTERFACE_CHANGED')
    local = {a['local'] for row in json.loads(run(['/usr/bin/ip','-j','addr','show','dev',device]))
             for a in row['addr_info']}
    kids = set(Path('/proc/%d/task/%d/children'%(pid,pid)).read_text().split())
    for row in run(['/usr/bin/ss','-Hntp','state','established']).decode().splitlines():
        fields = row.split()
        if len(fields)<5 or not kids.intersection(re.findall(r'"ssh",pid=(\d+),fd=',row)):
            continue
        dst,port = fields[3].rsplit(':',1)
        dst = dst.replace('[','').replace(']','').split('%')[0]
        src,sport = fields[2].rsplit(':',1)
        src,_,bound = src.replace('[','').replace(']','').partition('%')
        if dst not in (family['ipv6'], family['ipv4']) or port!=str(conf['ssh_port']) or src not in local:
            continue
        if not bound:
            routes = json.loads(run(['/usr/bin/ip','-j','route','get',dst,'from',src,'ipproto','tcp',
                                      'sport',sport,'dport',port,'uid',str(os.getuid())]))
            if len(routes)!=1 or routes[0].get('dev')!=device:
                continue
        elif bound!=device:
            continue
        return {'device':device,'addresses':[family['ipv4'],family['ipv6']],'release':family['manifest_sha256']}
    raise Refused('OLD_MANAGEMENT_PHYSICAL_SOCKET_UNVERIFIED')


def routed_profile(source, address, direct_addresses, device):
    cfg=copy.deepcopy(source)
    outs=[x for x in cfg['outbounds'] if x['type']=='vless']
    tun=[x for x in cfg['inbounds'] if x['type']=='tun']
    select=[x for x in cfg['outbounds'] if x['type']=='selector' and x['tag']=='proxy']
    need(len(outs)==len(tun)==len(select)==1 and select[0]['default']==outs[0]['tag'], 'PROFILE_SHAPE')
    select[0]['outbounds']=[outs[0]['tag']]
    need(not outs[0].get('detour') and not outs[0].get('bind_interface'),'INCOMPATIBLE_NODE_PIN')
    outs[0]['server']=address
    excluded=tun[0]['route_exclude_address']
    for item in direct_addresses:
        ip=ipaddress.ip_address(item)
        prefix=str(ip)+'/'+str(ip.max_prefixlen)
        if prefix not in excluded:
            excluded.append(prefix)
    return cfg


def check_profile(adapter, reg, address, old, new):
    payload=adapter.check(reg)
    result=json.loads(payload)
    out=[x for x in result['outbounds'] if x['type']=='vless']
    tun=[x for x in result['inbounds'] if x['type']=='tun']
    need(len(out)==len(tun)==1 and out[0]['server']==address and not out[0].get('bind_interface') and not out[0].get('detour')
         and all(str(ipaddress.ip_network(a)) in tun[0]['route_exclude_address'] for a in old['addresses']+new),
         'ADAPTED_BYPASS_OR_NODE_CHANGED')
    return sha(payload)


def check_boot_set(adapter, old, profiles, checked):
    """Before arming a switch, check the rollback profile and both replacement families."""
    if not any(key in vars(adapter) for key in ('BOOT_SOURCE','boot_check','boot_seal','boot_name')):
        return False  # The original approved, session-only runtime has no boot provider.
    need(vars(adapter).get('BOOT_SOURCE')=='systemd-host-tpm2-v1'
         and callable(vars(adapter).get('boot_check')), 'HOME_BOOT_ADAPTER_CHANGED')
    deadline=time.monotonic()+25
    for role in ('previous','ipv6','ipv4'):
        reg=old if role=='previous' else profiles[role]
        try:
            digest=sha(adapter.boot_check(reg,deadline=deadline))
        except Exception:
            raise Refused('HOME_BOOT_PROFILE_UNAVAILABLE') from None
        need(time.monotonic()<deadline,'HOME_BOOT_CHECK_TIMEOUT')
        if role!='previous':
            need(digest==checked[role],'HOME_BOOT_ROUTE_DRIFT')
    return True


def production_route(address, device):
    ip=ipaddress.ip_address(address)
    route=json.loads(run(['/usr/bin/ip','-'+str(ip.version),'-j','route','get',str(ip)]))
    need(len(route)==1 and route[0].get('dev')==device,'PROXY_PHYSICAL_ROUTE_CHANGED')
    src=route[0].get('prefsrc') or route[0].get('src')
    local=json.loads(run(['/usr/bin/ip','-j','addr','show','dev',device]))
    need(any(a.get('local')==src for row in local for a in row['addr_info']), 'PROXY_PHYSICAL_SOURCE_CHANGED')


def verify_network(egress):
    args=['/usr/bin/curl','-q','-4','--noproxy','*','--proto','=https','-s','--max-time','8',
          '--max-filesize','200']
    addr=run(args+['-w','\n%{http_code}','https://api.ipify.org'],timeout=10)
    need(addr.strip().splitlines()==[egress.encode(),b'200'],'EGRESS_MISMATCH')
    result=run(args[:-2]+['-o','/dev/null','-w','%{http_code}','https://api.openai.com/v1/models'],timeout=10)
    need(result==b'401','OPENAI_HTTPS_UNVERIFIED')


def same_registration(path, options):
    return path.read_bytes() in options


def restore(state):
    old=(state/'previous.json').read_bytes()
    if MANIFEST.read_bytes()==old and (state/'status').read_text()=='restored':
        return
    allowed=[(state/(k+'.json')).read_bytes() for k in ('previous','ipv4','ipv6')]
    need(same_registration(MANIFEST,allowed),'ROLLBACK_CONCURRENT_CHANGE')
    write(MANIFEST,old)
    run(['/usr/bin/systemctl','restart',UNIT],timeout=40)
    run(['/usr/bin/systemctl','is-active',UNIT])
    write(state/'status',b'restored')
    reg=json.loads(old)
    me=pwd.getpwnam(reg['username'])
    publish(reg,user_dir(Path(me.pw_dir))/state.name/'reply','status',b'restored')


def own_file(path, uid):
    need(path.resolve(strict=True)==path, 'UNTRUSTED_STAGE')
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as src:
        info=os.fstat(src.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid==uid and info.st_nlink==1
             and not info.st_mode & 0o077 and info.st_size<=65536,'UNTRUSTED_STAGE')
        data=src.read(65537)
        need(len(data)<=65536,'UNTRUSTED_STAGE')
        return data


def service_owner(reg, source, *args):
    prefix=runtime().session(reg)
    return run(prefix+['/usr/bin/python3','-I','-B','-',*args],data=source,timeout=26)


def validate_plan(plan, old, adapter):
    need(set(plan)=={'schema','source','management','addresses','profiles','runtime_sha'} and plan['schema']==1,
         'PLAN_SCHEMA')
    need(sha(RUNTIME.read_bytes())==plan['runtime_sha'] and set(plan['profiles'])=={'ipv4','ipv6'},'RUNTIME_DRIFT')
    for k in ('ipv4','ipv6'):
        reg=adapter.validate_registration(plan['profiles'][k])
        need(all(old[field]==reg[field] for field in ('username','binary_sha256','bootstrap_sha256'))
             and reg['profile']=='home-'+reg['config_sha256'][:24], 'REGISTRATION_DRIFT')


def publish(reg, folder, name, value):
    program="from pathlib import Path;import sys,os;os.umask(0o077);Path(sys.argv[1]).write_bytes(sys.stdin.buffer.read())"
    run(runtime().session(reg)+['/usr/bin/python3','-I','-B','-c',program,str(folder/name)],value)


def apply(state, plan, user_stage, source):
    adapter=runtime()
    old_raw=adapter.protected(MANIFEST)
    old=adapter.validate_registration(json.loads(old_raw))
    validate_plan(plan,old,adapter)
    def management():
        live=json.loads(service_owner(old,source,'inspect-link',plan['source']))
        need(live==plan['management'],'MANAGEMENT_CHANGED')
    management()
    run(['/usr/bin/systemctl','is-active',UNIT])
    checked={}
    for k,addr in zip(('ipv4','ipv6'),plan['addresses']):
        checked[k]=check_profile(adapter,plan['profiles'][k],addr,plan['management'],plan['addresses'])
    if check_boot_set(adapter,old,plan['profiles'],checked):
        management()
        run(['/usr/bin/systemctl','is-active',UNIT])
        need(adapter.protected(MANIFEST)==old_raw,'REGISTRATION_DRIFT')
        need(sha(RUNTIME.read_bytes())==plan['runtime_sha'],'RUNTIME_DRIFT')
    for k in ('ipv4','ipv6'):
        write(state/(k+'.json'),encode(plan['profiles'][k]))
    write(state/'previous.json',old_raw)
    write(state/'status',b'armed')
    # This independent root timer survives SSH disconnection and a failed adoption worker.
    run(['/usr/bin/systemd-run','--quiet','--unit=rpn-home-restore-'+state.name[:16],
         '--on-active=5min','--timer-property=AccuracySec=1s','/usr/bin/python3','-I','-B',
         str(state/'adopt.py'),'guard',state.name])
    try:
        for k in ('ipv6','ipv4'):
            need(same_registration(MANIFEST,[old_raw,(state/'ipv6.json').read_bytes()]),'REGISTRATION_DRIFT')
            write(MANIFEST,(state/(k+'.json')).read_bytes())
            try:
                run(['/usr/bin/systemctl','restart',UNIT],timeout=35)
                for i in range(3):
                    try:
                        service_owner(old,source,'verify-egress',plan['addresses'][0])
                        break
                    except (Refused,subprocess.TimeoutExpired):
                        if i==2: raise
                        time.sleep(1)
                production_route(plan['addresses'][1 if k=='ipv6' else 0],plan['management']['device'])
                management()
            except (Refused,subprocess.TimeoutExpired):
                if k=='ipv6': continue
                raise
            # Require another Mac login via the old VPS; stale confirmations cannot be reused.
            import secrets
            challenge=secrets.token_hex(20)
            ackdir=user_stage/'reply'
            uid=pwd.getpwnam(old['username']).pw_uid
            challenge_file=state/'challenge'
            write(challenge_file,challenge.encode())
            # Use the designated user to publish in their own directory, never root-follow a user symlink.
            publish(old,ackdir,'challenge',challenge.encode())
            write(state/'status',('awaiting-'+k).encode())
            publish(old,ackdir,'status',('awaiting-'+k).encode())
            deadline=time.monotonic()+55
            while time.monotonic()<deadline:
                if (ackdir/'accepted').exists() and own_file(ackdir/'accepted',uid)==challenge.encode():
                    service_owner(old,source,'verify-egress',plan['addresses'][0])
                    production_route(plan['addresses'][1 if k=='ipv6' else 0],plan['management']['device'])
                    management()
                    write(state/'status',('confirmed-'+k).encode())
                    publish(old,ackdir,'status',('confirmed-'+k).encode())
                    return
                time.sleep(1)
            raise Refused('MAC_CONFIRMATION_TIMEOUT')
    except BaseException:
        restore(state)
        raise


def root_action(action, txn, source=None):
    need(os.getuid()==0 and re.fullmatch('[a-f0-9]{64}',txn) and socket.gethostname().split('.')[0]=='lab-root',
         'WRONG_TRANSACTION_HOST')
    BASE.mkdir(mode=0o700,exist_ok=True)
    need(BASE.resolve()==BASE and all(p.stat().st_uid==0 and not p.stat().st_mode & 0o022 for p in (BASE,*BASE.parents)), 'STATE_UNTRUSTED')
    state=BASE/txn
    if action=='launch':
        user=pwd.getpwnam(os.environ['SUDO_USER'])
        stage=user_dir(Path(user.pw_dir))/txn
        plan_bytes=own_file(stage/'plan.json',user.pw_uid)
        need(sha(plan_bytes)==txn,'STAGE_DRIFT')
        state.mkdir(mode=0o700)
        write(state/'plan.json',plan_bytes)
        write(state/'adopt.py',source)
        write(state/'status',b'prepared')
        run(['/usr/bin/systemd-run','--quiet','--unit=rpn-home-apply-'+txn[:16], '--property=RuntimeMaxSec=230s',
             '/usr/bin/python3','-I','-B',str(state/'adopt.py'),'worker',txn])
        return
    with (BASE/'lock').open('a+') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if action=='guard' and (state/'status').read_text().startswith(('confirmed-','restored','prepared')):
            return
        if action in ('guard','rollback'):
            restore(state)
            return
        need(action=='worker' and (state/'status').read_text()=='prepared','STATE_CHANGED')
        plan=json.loads((state/'plan.json').read_bytes())
        me=pwd.getpwnam(plan['profiles']['ipv6']['username'])
        apply(state,plan,user_dir(Path(me.pw_dir))/txn,(state/'adopt.py').read_bytes())


def main():
    action,token=sys.argv[1:]
    if action=='inspect-link':
        print(json.dumps(old_link(token)))
    elif action=='verify-egress':
        need(os.getuid()!=0 and ipaddress.ip_address(token).version==4,'WRONG_EGRESS_CHECK_OWNER')
        verify_network(token)
    elif action=='launch':
        # The parent loader supplies its digest-checked bytes before invoking main.
        root_action(action,token,globals()['REVIEWED_SOURCE'])
    else:
        root_action(action,token)


if __name__=='__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try: main()
    except Exception as exc:
        print(str(exc) if isinstance(exc,Refused) else 'HOME_ADOPTION_FAILED',file=sys.stderr)
        sys.exit(1)
