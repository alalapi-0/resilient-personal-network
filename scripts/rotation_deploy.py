#!/usr/bin/env python3
"""Advance one accepted Vultr order; no create/delete operations or configurable command strings."""
import argparse
import base64
from datetime import datetime
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

SCRIPTS=Path(__file__).resolve().parent
sys.path.insert(0,str(SCRIPTS))
import rotation_deploy_manage as management
import rotation_deploy_home as home
import rotation_deploy_server as server
import rotation_deploy_setup as setup
import rotation_deploy_trust as trust
import vultr_candidate as cloud
from lib import patrol_transport, secure_client, vps_registry as reg

STAGES=('boot_trust','server','home_test','early_management','home_stage','home_apply','home_patrol','mac',
        'management','mac_patrol','home_evidence','desktop_restore','device_exports','notification_center','home_heartbeat','heartbeat_retire','ready')
HOME_OWNER_CHECK='exec /usr/bin/python3 -I -B "$HOME/.local/lib/rpn-rotation/rotation_home_probe.py" owner-status'


class Blocked(Exception):
    pass


class BootPreparationRequired(Blocked):
    """This activation helper cannot prepare a replacement's sealed profiles."""


class BootReceiptUnconfirmed(Blocked):
    """The owner preparation may have been sent. Only check its exact receipt."""


class BootActivationRequired(Blocked):
    """The prepared boot profiles do not grant activation authority."""


class HomeHelperChanged(Blocked):
    """The privileged entry point differs from this reviewed release."""


class ActivationUnconfirmed(Blocked):
    """No positive acknowledgement or restoration for a possible dispatch."""


FAILURE_REASONS={
    BootPreparationRequired:'home_boot_preparation_required',
    BootReceiptUnconfirmed:'home_boot_receipt_unconfirmed',
    BootActivationRequired:'home_boot_activation_required',
    HomeHelperChanged:'home_helper_changed',
    ActivationUnconfirmed:'home_activation_unconfirmed',
}


class Pending(Exception):
    pass


def need(ok):
    if not ok:
        raise Blocked()


def cli(name,args,timeout,data=None):
    return setup.capture(['/usr/bin/python3','-I','-B',str(SCRIPTS/name),*map(str,args)],data,timeout)


def current(root):
    with reg.locked(root):
        receipt=cloud.read_receipt(root)
    need(receipt and receipt['state']=='accepted' and receipt.get('instance_id'))
    return receipt


def store(root, name, value):
    reg.replace(root,name,reg.encode(value))


def private_sub(root,name):
    p=root/name
    p.mkdir(mode=0o700,exist_ok=True)
    return reg.root_directory(p)


def read(root,name):
    return reg.decode(reg.read_public(root/name)) if name==reg.REGISTRY else json.loads(reg.read_public(root/name))


def frozen(root,name,raw):
    target=root/name
    if target.exists() or target.is_symlink():
        need(reg.read_public(target)==raw)
    else:
        reg.replace(root,name,raw)


def login(ssh):
    cmd='test "$(id -u)" -eq 0 && printf verified'
    need(setup.capture(ssh+[cmd])==b'verified')


def helper_digest():
    return hashlib.sha256((SCRIPTS/'rotation_deploy_home.py').read_bytes()).hexdigest()


def checked_home(reply, *, expected_runtime=None):
    from rotation_home_probe import BOOT_BUILDS
    row=json.loads(reply)
    need(isinstance(row,dict) and set(row)=={'machine','runtime','helper'}
         and type(row['machine']) is str and re.fullmatch('[a-f0-9]{32}',row['machine'])
         and type(row['runtime']) is str and re.fullmatch('[a-f0-9]{64}',row['runtime']))
    # The current activation helper only stages the session keyring. A successful
    # signer check cannot establish readiness for a sealed-profile replacement.
    if row['runtime'] in BOOT_BUILDS.values():
        raise BootPreparationRequired()
    need(row['runtime'] in BOOT_BUILDS and (expected_runtime is None or row['runtime']==expected_runtime))
    if row['helper']!=helper_digest():raise HomeHelperChanged()
    return row['machine']


def enrolled_home(mesh, *, expected_runtime=None):
    probe=setup.command(b"""from pathlib import Path
import hashlib,json,socket,os,stat,sys
assert os.getuid()>0 and socket.gethostname().split('.')[0]=='lab-root'
def measure(path,mode=None):
 assert path.resolve(strict=True)==path
 assert all(d.stat().st_uid==0 and not d.stat().st_mode&0o022 for d in path.parents)
 with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
  before=os.fstat(stream.fileno())
  assert stat.S_ISREG(before.st_mode) and before.st_uid==0 and before.st_nlink==1
  assert not before.st_mode&0o022 and 0<before.st_size<=262144
  assert mode is None or stat.S_IMODE(before.st_mode)==mode
  body=stream.read(before.st_size+1)
  assert len(body)==before.st_size and os.fstat(stream.fileno()).st_ctime_ns==before.st_ctime_ns
 return before,hashlib.sha256(body).hexdigest()
p=Path('/usr/local/sbin/rpn-rotation-activate')
program=Path('/usr/local/lib/resilient-personal-network-linux/linux_node_runtime.py')
authority,helper=measure(p,0o755)
runtime,digest=measure(program)
import subprocess
assert subprocess.run(['/usr/bin/sudo','-n','-l',str(p)],capture_output=True,timeout=5).returncode==0
for path,before in ((p,authority),(program,runtime)):
 after=path.lstat()
 assert os.path.samestat(before,after) and before.st_ctime_ns==after.st_ctime_ns
print(json.dumps(dict(machine=Path('/etc/machine-id').read_text().strip(),runtime=digest,helper=helper)))
""")
    return checked_home(setup.capture(mesh+[probe]),expected_runtime=expected_runtime)


def sign(txn, machine):
    entry,_=reg.load()
    issued=int(time.time())
    # ssh-keygen does not implement macOS UseKeychain itself. Launch a short-lived
    # isolated agent around just the designated identity; the login agent is untouched.
    worker = """import os,subprocess,sys
key,namespace=sys.argv[1:]
r=subprocess.run(['/usr/bin/ssh-add','--apple-use-keychain',key],stdin=subprocess.DEVNULL,
                 stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
if r.returncode:sys.exit(1)
os.execv('/usr/bin/ssh-keygen',['ssh-keygen','-Y','sign','-f',key+'.pub','-n',namespace])
"""
    signed=setup.capture(['/usr/bin/ssh-agent','-t','25','/usr/bin/python3','-I','-B','-c',worker,
                          entry['identity_file'],home.NAMESPACE],home.message(txn,issued,machine),20)
    need(signed.startswith(b'-----BEGIN SSH SIGNATURE-----'))
    return dict(generation=txn,issued=issued,signature=base64.b64encode(signed).decode())


def owner_clear(mesh):
    result=json.loads(setup.capture(mesh+[HOME_OWNER_CHECK],timeout=30))
    need(result.get('owner')=='clear')


def management_mode():
    _, registry_sha=reg.load()
    source=(SCRIPTS/'adopt_home_linux_node.py').read_bytes()
    mesh=patrol_transport.ssh_argv()
    try:
        old=json.loads(setup.capture(mesh+[setup.command(source,['inspect-link',registry_sha])],timeout=18))
        need(isinstance(old,dict) and len(old.get('addresses',[]))==2)
        need(setup.capture(patrol_transport.verified_backup_argv()+[
            'test "$(hostname -s)" = lab-root && printf verified'],timeout=12)==b'verified')
        return 'existing'
    except (Blocked,ValueError,RuntimeError,OSError,subprocess.SubprocessError):
        fallback=json.loads(cli('rotation_management.py',['preflight-offline'],35))
        need(fallback=={'status':'verified','mode':'independent_mesh','previous_socket':'not_required'})
        return 'independent_mesh'


def preflight(root):
    server.validate_release(read(root,'rotation-release.json'))
    management_mode()
    mesh=patrol_transport.ssh_argv()
    machine=enrolled_home(mesh)
    packet=sign('0'*64,machine)
    entry,_=reg.load()
    pub=Path(entry['identity_file']+'.pub').read_text().split()[:2]
    # Exercise the actual signer and independent remote verifier without
    # launching a root transaction or granting this sentinel any authority.
    program=b"""import base64,hashlib,json,os,pathlib,pwd,subprocess,sys,tempfile
p=json.load(sys.stdin)
assert hashlib.sha256(pathlib.Path('/usr/local/sbin/rpn-rotation-activate').read_bytes()).hexdigest()==p['helper_sha']
with tempfile.TemporaryDirectory() as d:
 signer=pathlib.Path(d)/'signers'; sig=pathlib.Path(d)/'signature'; user=pwd.getpwuid(os.getuid()).pw_name
 signer.write_text(user+' namespaces="'+p['ns']+'" '+p['key']+chr(10))
 sig.write_bytes(base64.b64decode(p['signature'],validate=True))
 msg=base64.b64decode(p['message'],validate=True)
 subprocess.run(['/usr/bin/ssh-keygen','-Y','verify','-f',str(signer),'-I',user,'-n',p['ns'],'-s',str(sig)],
                input=msg,check=True,capture_output=True,timeout=5)
 print('signature_verified')
"""
    proof=dict(key=' '.join(pub),ns=home.NAMESPACE,signature=packet['signature'],
               message=base64.b64encode(home.message(packet['generation'],packet['issued'],machine)).decode(),
               helper_sha=helper_digest())
    need(setup.capture(mesh+[setup.command(program)],reg.encode(proof),15).strip()==b'signature_verified')


BOOT_GRACE_SECONDS=300


def candidate_age_seconds(item, now=None):
    stamp=item.get('date_created')
    if not isinstance(stamp,str) or not stamp:
        return None
    try:
        created=datetime.fromisoformat(stamp.replace('Z','+00:00'))
    except ValueError:
        return None
    if created.tzinfo is None:
        return None
    return int((now or time.time())-created.timestamp())


def exact_candidate(receipt):
    api=cloud.API(cloud.token())
    item=cloud.unique_candidate(api.rows('/instances','instances'),receipt)
    if not item or item.get('power_status')!='running' or item.get('server_status')!='ok':
        raise Pending()
    need(item['id']==receipt['instance_id'])
    age=candidate_age_seconds(item)
    # A newly created instance commonly needs several minutes before SSH answers.
    if age is not None and age < BOOT_GRACE_SECONDS:
        raise Pending()
    v4,v6=(cloud.address(item.get(k),f) for k,f in [('main_ip',4),('v6_main_ip',6)])
    if not all(a and a.is_global for a in (v4,v6)):raise Pending()
    return dict(schema=1,ipv4=str(v4),ipv6=str(v6),ssh_port=socket.getservbyname('ssh','tcp'))


def boot(folder,receipt):
    c=exact_candidate(receipt)
    frozen(folder,'candidate.json',reg.encode(c))
    entry,_=reg.load()
    path=folder/'known_hosts'
    if not path.exists():
        secret=trust.enrollment_secret(receipt['order_tag'],secure_client.MacKeychain(),False)
        pub=trust.handshake(c['ipv4'],c['ssh_port'],receipt['order_tag'],secret)
        frozen(folder,'known_hosts',(''.join(addr+' '+pub+'\n' for addr in (c['ipv4'],c['ipv6']))).encode())
    new=dict(entry,endpoint=c['ipv4'],username='root',ssh_port=c['ssh_port'],known_hosts_file=str(path))
    frozen(folder,'ssh-config',reg.render(new))
    login(setup.strict_ssh(folder/'candidate.json'))
    # No future login needs the single-use public enrollment proof.
    cleanup=b"""from pathlib import Path
import os,sys,subprocess
g=sys.argv[1];b=Path('/etc/ssh/rpn-boot-proof');d=Path('/etc/ssh/sshd_config.d/00-rpn-boot-proof.conf')
assert os.geteuid()==0
if d.exists():
 assert not d.is_symlink() and d.read_text()=='Banner /etc/ssh/rpn-boot-proof\\n'
 assert b.read_text().startswith('RPN-BOOT-V1 '+g+' ')
 d.unlink()
subprocess.run(['/usr/sbin/sshd','-t'],check=True)
subprocess.run(['/usr/bin/systemctl','reload','ssh.service'],check=True)
if b.exists():
 assert not b.is_symlink() and b.read_text().startswith('RPN-BOOT-V1 '+g+' ')
 b.unlink()
"""
    setup.capture(setup.strict_ssh(folder/'candidate.json')+[setup.command(cleanup,[trust.generation(receipt['order_tag'])])])
    login(setup.strict_ssh(folder/'candidate.json'))


def install_server(root,folder,gen):
    c=read(folder,'candidate.json')
    release=server.validate_release(read(root,'rotation-release.json'))
    files={}
    for f in server.FILES:
        path=(SCRIPTS.parent/'templates'/f if f.endswith('.template') else SCRIPTS/f)
        files[f]=base64.b64encode(path.read_bytes()).decode()
    packet=dict(generation=gen,ipv4=c['ipv4'],release=release,files=files)
    out=setup.capture(setup.strict_ssh(folder/'candidate.json')+
                      [setup.command((SCRIPTS/'rotation_deploy_server.py').read_bytes())],
                      json.dumps(packet).encode(),310)
    need(out.strip()==b'dual_stack_verified')


def home_worker(mesh, cmd, contents, timeout=140):
    import stage_home_linux_node as stage
    return stage.exchange(mesh,cmd,contents,timeout)


def home_stage(path, management_first=False, attempt=0, *, retain=None):
    node=setup.export_node(path)
    cfg=secure_client.derive_profiles(node)['profiles']['singbox-linux-tun']
    need(type(attempt)==int and 0<=attempt<=3)
    if attempt:
        out, = [x for x in cfg['outbounds'] if x['type']=='vless']
        selector, = [x for x in cfg['outbounds'] if x['type']=='selector' and x['tag']=='proxy']
        old=out['tag']; new=old+'-attempt-'+str(attempt)
        need(selector['default']==old and old in selector['outbounds'])
        selector['outbounds']=[new if item==old else item for item in selector['outbounds']]
        selector['default']=out['tag']=new
    c=read(path.parent,path.name)
    entry, pin=reg.load()
    need((entry['endpoint']==node['host'])==management_first)
    out=home_worker(patrol_transport.ssh_argv(),['stage'],dict(config=cfg,addresses=[c['ipv4'],c['ipv6']],
                    registry=pin,management_first=management_first,measure_routes=retain is not None))
    txn=out.get('generation','')
    need(out.get('profiles')=='checked' and re.fullmatch('[a-f0-9]{64}',txn))
    if retain is not None:
        from rotation_boot_transition import checked_routes
        need(out.get('production')=='unchanged')
        retain(checked_routes(out.get('routes'),txn,pin))
    return txn


class RolledBack(Exception):
    pass


def service_state(mesh,txn):
    # Scope all observations to this transaction and production service.
    need(re.fullmatch('[a-f0-9]{64}',txn))
    prog=b"""import json,subprocess,sys
def get(unit,prop):
 r=subprocess.run(['/usr/bin/systemctl','show','--property='+prop,'--value',unit],capture_output=True,timeout=4)
 if r.returncode:raise ValueError()
 return r.stdout.decode().strip()
g=sys.argv[1][:16]
units=['rpn-home-apply-'+g+'.service','rpn-home-restore-'+g+'.timer','rpn-home-restore-'+g+'.service']
print(json.dumps(dict(inactive=all(get(u,'ActiveState') in ('inactive','failed') for u in units),
                      invocation=get(sys.argv[2],'InvocationID'))))
"""
    from adopt_home_linux_node import UNIT
    result=json.loads(setup.capture(mesh+[setup.command(prog,[txn,UNIT])],timeout=15))
    need(type(result.get('inactive')) is bool and re.fullmatch('[a-f0-9]{32}',result.get('invocation','')))
    return result


def launch_record(generation,txn,invocation,issued=None):
    return dict(generation=generation,transaction=txn,invocation=invocation,issued=issued)


def launch_time(progress):
    # Older home_apply journals cannot distinguish a never-sent request from a
    # lost reply. Only a newly staged, exact, unclaimed record permits signing.
    record=progress.get('home_launch')
    if not isinstance(record,dict):raise ActivationUnconfirmed()
    issued=record.get('issued')
    if (record!=launch_record(progress['generation'],progress['home_txn'],progress['home_invocation'],issued)
            or issued is not None and (type(issued)!=int or issued<=0)):
        raise ActivationUnconfirmed()
    return issued


def session_only(progress):
    txn=progress['home_txn']
    preparation=progress.get('home_preparation')
    if preparation is not None:
        # Never fall back to the session-only activation path. A lost owner
        # receipt must not be converted to a new launch after runtime drift.
        if (not isinstance(preparation,dict) or preparation.get('transaction')!=txn):
            raise BootReceiptUnconfirmed()
        if preparation.get('state')=='unclaimed':
            raise BootPreparationRequired()
        if preparation.get('state')=='verified':
            raise BootActivationRequired()
        raise BootReceiptUnconfirmed()


def dispatch(root,folder,receipt,progress,mesh):
    txn=progress['home_txn']
    invocation=progress['home_invocation']
    need(launch_time(progress) is None)
    session_only(progress)
    owner_clear(mesh)
    runtime=None
    if 'home_routes' in progress:
        from rotation_boot_transition import checked_routes
        _,revision=reg.load()
        runtime=checked_routes(progress['home_routes'],txn,revision)['runtime']
    machine=enrolled_home(mesh,expected_runtime=runtime)
    need(service_state(mesh,txn)==dict(inactive=True,invocation=invocation))
    packet=sign(txn,machine)
    wire=reg.encode(packet)
    issued=packet['issued']
    need(packet['generation']==txn and type(issued)==int and issued>0)
    # advance owns advance.lock across this write, send and status checks.
    # A crash between fsync and send deliberately leaves an uncertain request.
    need(current(root)==receipt and read(folder,'progress.json')==progress)
    claimed=dict(progress,home_launch=launch_record(progress['generation'],txn,invocation,issued))
    store(folder,'progress.json',claimed)
    need(read(folder,'progress.json')==claimed and current(root)==receipt)
    try:
        # Even a positive launch message is not a cutover receipt. The exact
        # transaction status below is authoritative for every transport result.
        setup.capture(mesh+['/usr/bin/sudo -n /usr/local/sbin/rpn-rotation-activate'],wire,35)
    except (ValueError,OSError,subprocess.SubprocessError):
        # The worker may already be awaiting the Mac. Recover by reading its
        # original status even after a transport timeout, never by re-sending.
        pass
    return issued


def home_apply(root,folder,receipt,progress):
    from finish_home_linux_node import read_status
    from stage_home_linux_node import LinkInterrupted
    txn=progress['home_txn']
    need(re.fullmatch('[a-f0-9]{64}',txn))
    deadline=time.monotonic()+300
    mesh=patrol_transport.ssh_argv()
    interruptions=0

    def observe(previous='',seconds=0):
        # Share the original lock, deadline and retry budget across every read.
        nonlocal interruptions
        while deadline-time.monotonic()>=seconds+25:
            try:
                return read_status(mesh,txn,previous,seconds)
            except (LinkInterrupted,subprocess.TimeoutExpired):
                interruptions+=1
                if interruptions>2:break
                time.sleep(interruptions)
        raise Pending()

    state=observe()
    # A reply in the user's stage cannot replace the separate authorization
    # needed for a prepared boot profile, even when already marked confirmed.
    session_only(progress)
    claim=progress.get('home_confirmation')
    if state=='pending':
        if claim is not None:raise ActivationUnconfirmed()
        issued=launch_time(progress)
        if issued is None:
            issued=dispatch(root,folder,receipt,progress,mesh)
            progress=dict(progress,home_launch=launch_record(progress['generation'],txn,
                                                            progress['home_invocation'],issued))
            state=observe()

    # Linux can fall back before it publishes a challenge. After publishing
    # one, it either accepts that family or restores. No second send is safe.
    while True:
        if claim is not None:
            if (not isinstance(claim,dict) or claim.get('family') not in ('ipv4','ipv6')
                    or claim!=dict(launch=progress.get('home_launch'),family=claim['family'])
                    or launch_time(progress) is None
                    or state not in ('restored','awaiting-'+claim['family'],'confirmed-'+claim['family'])):
                raise ActivationUnconfirmed()
        if state.startswith('confirmed-') or state=='restored':
            if 'home_launch' in progress and launch_time(progress) is None:raise ActivationUnconfirmed()
            if state=='restored':raise RolledBack()
            return
        issued=launch_time(progress)
        if issued is None or not 0<=time.time()-issued<330:raise ActivationUnconfirmed()
        if state.startswith('awaiting-') and claim is None:
            if deadline-time.monotonic()<65:raise Pending()
            owner_clear(mesh)
            backup=patrol_transport.verified_backup_argv()
            need(current(root)==receipt and read(folder,'progress.json')==progress)
            if deadline-time.monotonic()<32:raise Pending()
            claim=dict(launch=progress['home_launch'],family=state.split('-')[1])
            progress=dict(progress,home_confirmation=claim)
            # Persist before a possibly irreversible send. On a lost reply or
            # restart only observe this transaction, never resend or re-sign.
            store(folder,'progress.json',progress)
            need(read(folder,'progress.json')==progress and current(root)==receipt)
            remaining=int(deadline-time.monotonic())-25
            if remaining<1:raise Pending()
            try:
                result=home_worker(backup,['confirm',txn],{},min(50,remaining))
            except (LinkInterrupted,subprocess.TimeoutExpired):
                state=observe()
                continue
            need(result.get('generation')==txn and result.get('external_check')=='passed'
                 and result.get('confirmation')=='delivered')
        state=observe(state,5)


def home_patrol(txn,previous=None):
    mesh=patrol_transport.ssh_argv()
    args=['apply',txn,'--on-home']
    if previous:args+=['--previous-egress-sha256',previous]
    proc=setup.command((SCRIPTS/'refresh_home_patrol.py').read_bytes(),args)
    report=json.loads(setup.capture(mesh+[proc],timeout=145))
    need(report['formal_sample']['category']=='egress_match')


def new_heartbeat(path):
    # The user's installed sender follows the adopted household transport. It
    # creates a dedicated signing identity once and keeps it on the home host.
    sender=json.loads(cli('home_heartbeat.py',['install'],80))
    need(sender.get('status')=='timer_enabled' and sender.get('linger') is True)
    installed=json.loads(cli('rotation_home_heartbeat_deploy.py',['install','--candidate',path],95))
    need(installed.get('status')=='installed')
    sent=json.loads(cli('home_heartbeat.py',['check'],75))
    need(sent.get('status')=='heartbeat_accepted')
    received=json.loads(cli('rotation_home_heartbeat_deploy.py',['verify','--candidate',path],65))
    need(received.get('status')=='received')


def retire_heartbeat(root,folder,receipt):
    previous=folder/'previous-vps.json'
    entry=reg.decode(reg.read_public(previous))
    active,_=reg.load()
    need(entry['endpoint']!=active['endpoint'] and entry['known_hosts_file']!=active['known_hosts_file'])
    try:
        result=json.loads(cli('rotation_home_heartbeat_deploy.py',['retire','--registry',previous],75))
        need(result.get('status') in ('absent','retired'))
    except (ValueError,Blocked,subprocess.SubprocessError):
        # The provider's explicit account/previous-ID deletion evidence may
        # stand in for SSH retirement of a machine that no longer exists.
        api=cloud.API(cloud.token())
        result=cloud.maintenance_tick(api,root,inspect_only=True)
        if result!={'state':'armed','generation':trust.generation(receipt['order_tag'])}:raise Pending()


def step(root,folder,receipt,state):
    stage=state['stage']; gen=trust.generation(receipt['order_tag'])
    path=folder/'candidate.json'
    extra={}
    if stage=='boot_trust':
        boot(folder,receipt)
    elif stage=='server':
        install_server(root,folder,gen)
    elif stage=='home_test':
        node=setup.export_node(path)
        report=json.loads(cli('check_home_candidate.py',['--candidate',path,'--tailscale'],112,reg.encode(node)))
        fam=report.get('address_families',[])
        need(len(fam)==2 and all(f.get('passed') is True and f['cleanup']=='complete' for f in fam))
        previous,_=reg.load()
        need(previous['endpoint']!=read(folder,'candidate.json')['ipv4'])
        early=management_mode()=='independent_mesh'
        return dict(state,stage='early_management' if early else 'home_stage',management_first=early,
                    previous_egress_sha256=hashlib.sha256(previous['endpoint'].encode()).hexdigest())
    elif stage=='early_management':
        need(state['management_first'])
        owner_clear(patrol_transport.ssh_argv())
        if management.result(folder,gen)!='verified':raise Pending()
        previous=reg.decode(reg.read_public(folder/'previous-vps.json'))
        need(hashlib.sha256(previous['endpoint'].encode()).hexdigest()==state['previous_egress_sha256'])
    elif stage=='home_stage':
        if not state['management_first'] and management_mode()=='independent_mesh':
            return dict(state,stage='early_management',management_first=True)
        txn=home_stage(path,state['management_first'],state.get('attempt',0),
                       retain=lambda record:extra.update(home_routes=record))
        details=service_state(patrol_transport.ssh_argv(),txn)
        need(details['inactive'] and txn!=state.get('home_txn'))
        if 'home_routes' in extra:
            from rotation_home_probe import BOOT_BUILDS
            if extra['home_routes']['runtime'] in BOOT_BUILDS.values():
                extra['home_preparation']=dict(state='unclaimed',order=gen,transaction=txn)
        extra.update(home_txn=txn,home_staged_at=int(time.time()),home_invocation=details['invocation'],
                     home_launch=launch_record(gen,txn,details['invocation']))
    elif stage=='home_apply':
        try:home_apply(root,folder,receipt,state)
        except RolledBack:
            attempt=state.get('attempt',0)+1
            need(attempt<=3)
            return dict(state,stage='home_stage',attempt=attempt,home_launch=None,home_confirmation=None,
                        home_routes=None,home_preparation=None)
        extra.update(home_launch=None,home_confirmation=None)
    elif stage=='home_patrol':
        home_patrol(state['home_txn'],state['previous_egress_sha256'] if state['management_first'] else None)
    elif stage=='mac':
        node=setup.export_node(path)
        result=json.loads(cli('rotation_mac.py',['adopt','--candidate',path],160,reg.encode(node)))
        need(result.get('status')=='verified')
        export_dir=reg.root_directory(Path(result['export_dir']))
        need(export_dir.parent==root)
        extra['export_dir']=str(export_dir)
    elif stage=='management':
        if management.result(folder,gen)!='verified':raise Pending()
        entry,_=reg.load(); need(entry['endpoint']==read(folder,'candidate.json')['ipv4'])
    elif stage=='mac_patrol':
        cli('install_patrol.py',['install','mac','--mac-proxy-candidate',path],115)
    elif stage=='home_evidence':
        cli('rotation_home_install.py',['--candidate',path,'--export-dir',state['export_dir']],140)
    elif stage=='desktop_restore':
        result=json.loads(cli('rotation_desktop.py',['restore','--incident',receipt['maintenance']['incident_id'],
                                                    '--candidate',path],150))
        need(result.get('status') in ('no_guard_exit','desktop_verified'))
    elif stage=='device_exports':
        from refresh_device_profiles import refresh
        refresh(path)
    elif stage=='notification_center':
        result=json.loads(cli('rotation_mail_deploy.py',['install','--candidate',path],130))
        need(result.get('status')=='notification_center_verified' and result.get('delivery') in
             ('smtp_configured','waiting_for_configuration'))
    elif stage=='home_heartbeat':
        new_heartbeat(path)
    elif stage=='heartbeat_retire':
        retire_heartbeat(root,folder,receipt)
    elif stage=='ready':
        return state
    else:
        raise Blocked()
    return dict(state,stage=STAGES[STAGES.index(stage)+1],**extra)


def prepare_home(root,expected_generation,peer):
    """The enrolled owner program may prepare one existing order, never advance or purchase."""
    need(peer is not None and isinstance(expected_generation,str) and re.fullmatch('[a-f0-9]{64}',expected_generation))
    return _locked_order(root,expected_generation,peer)


def advance(root, expected_generation=None):
    return _locked_order(root,expected_generation,None)


def _locked_order(root,expected_generation,peer):
    receipt=current(root)
    gen=trust.generation(receipt['order_tag'])
    need(expected_generation is None or expected_generation==gen)
    # Manual historical orders have their own independently verified VNC trust
    # and acceptance receipts. Never generate new startup credentials for them.
    if not isinstance(receipt.get('maintenance'),dict) or not receipt['maintenance'].get('incident_id'):
        return dict(status='blocked',stage='manual_generation',generation=gen)
    path=private_sub(private_sub(root,'rotation-deploy'),gen)
    fd=os.open(path/'advance.lock',os.O_NOFOLLOW|os.O_CREAT|os.O_RDWR,0o600)
    with os.fdopen(fd,'r+b') as lock:
        meta=os.fstat(fd)
        need(meta.st_uid==os.getuid() and stat.S_ISREG(meta.st_mode) and stat.S_IMODE(meta.st_mode)==0o600 and meta.st_nlink==1)
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return dict(status='pending',stage='running',generation=gen)
        state=read(path,'progress.json') if (path/'progress.json').exists() else {'generation':gen,'stage':'boot_trust'}
        stage=state.get('stage')
        need(state.get('generation')==gen and stage in STAGES)
        try:
            need(current(root)==receipt)
            if peer is not None:
                from rotation_boot_session import reconcile
                need(stage=='home_apply')
                return reconcile(sys.modules[__name__],root,path,receipt,state,peer)
            new=step(root,path,receipt,state)
            need(current(root)==receipt)
            if new!=state:store(path,'progress.json',new)
            return dict(status='ready' if new['stage']=='ready' else 'pending',stage=new['stage'],generation=gen)
        except tuple(FAILURE_REASONS) as exc:
            return dict(status='blocked',stage=stage,generation=gen,reason=FAILURE_REASONS[type(exc)])
        except Exception as exc:
            return dict(status='pending' if isinstance(exc,(Pending,subprocess.TimeoutExpired)) else 'blocked',
                        stage=stage,generation=gen)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['advance','preflight'])
    p.add_argument('--generation',help='expected maintenance generation')
    args=p.parse_args()
    gen=None
    try:
        root=reg.default_root();receipt=current(root);gen=trust.generation(receipt['order_tag'])
        need(args.generation is None or args.generation==gen)
        if args.action=='advance': report=advance(root,gen)
        else:
            preflight(root);report=dict(status='ready',stage='preflight',generation=gen)
    except tuple(FAILURE_REASONS) as exc:
        report=dict(status='blocked',stage='preflight',reason=FAILURE_REASONS[type(exc)],generation=gen)
    except Exception:
        report=dict(status='blocked',stage='preflight' if args.action=='preflight' else 'order')
        if gen:report['generation']=gen
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':main()
