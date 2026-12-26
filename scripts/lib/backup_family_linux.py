"""IPv6-preferred fd passing and guarded adoption for one registered Linux SSH tunnel."""
import argparse
import base64
import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import inspect
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import select
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

# Only the Mac release builder sets this in a content-addressed Linux worker.
# Original Mac assets and the Linux IPv4 fallback remain byte-for-byte pinned.
BUNDLED_TUNNEL = None
LEGACY_WORKER = '48dd336a8afe20ef8d1143d6f1259db4e3449d04d0b25291e8b9f1e3576b6c2b'
LEGACY_TUNNEL = '57e1a5a2eac6d7a14124abd5891cbf440f50ef51bc402169e1bf6ae799354685'
NEXT_TUNNEL = '9bb85333c0c22d1a6e1140e10590d36b7745b3d87cf868b778846f1f9e32313e'

UNIT = 'lab-ssh-backup.service'
DROP = '99-rpn-vps-adoption.conf'
MARKER = '# Managed by RPN backup Linux adoption\n'
GUARD = 'rpn-backup-family-guard'
HEX = re.compile(r'[a-f0-9]{64}\Z')
ACTIONS = ('inspect-runtime', 'prepare', 'apply', 'status', 'verify', 'confirm', 'rollback')


class FamilyError(RuntimeError):
    """Fixed public categories; never use a subprocess or parser diagnostic here."""


def check(ok, code):
    if not ok:
        raise FamilyError(code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def dump(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':')) + '\n').encode()


def home_for_uid():
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def source_root(home):
    return home / '.local/share/lab-ssh-backup'


def safe(path):
    path = Path(path)
    check(path.is_absolute() and path.resolve() == path, 'family_unsafe_path')
    private = False
    for ancestor in reversed(path.parents):
        st = ancestor.stat()
        check(st.st_uid in (0, os.getuid()) and (not st.st_mode & 0o022 or
              private and st.st_uid == os.getuid()), 'family_unsafe_directory')
        private |= st.st_uid == os.getuid() and not st.st_mode & 0o077
    return path


def read(path, limit=256*1024):
    with os.fdopen(os.open(safe(path), os.O_NOFOLLOW | os.O_RDONLY), 'rb') as stream:
        st = os.fstat(stream.fileno())
        check(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
              and not st.st_mode & 0o022 and st.st_size <= limit, 'family_unsafe_file')
        raw = stream.read(limit+1)
        check(len(raw) <= limit, 'family_file_size')
        return raw


def mkdir(path):
    if not path.exists():
        mkdir(path.parent)
        safe(path).mkdir(mode=0o700, exist_ok=True)
    check(safe(path).is_dir(), 'family_unsafe_directory')


def atomic(path, raw, *, before_replace=None):
    mkdir(path.parent)
    safe(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temp = Path(output.name)
        try:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        except BaseException:
            temp.unlink()
            raise
    try:
        if before_replace is not None:
            before_replace()
        os.replace(temp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        temp.unlink(missing_ok=True)


def system(args, timeout=8, success=True):
    proc = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                          env=dict(os.environ, LC_ALL='C'))
    check(not success or proc.returncode == 0, 'family_system_command_failed')
    return proc


def ctl(*args, **kwargs):
    return system(['/usr/bin/systemctl', '--user', *args], **kwargs)


def owned_material(home, worker, transport, config_sha):
    """Bind the stored family record to its directory and the unchanged native runtime/config."""
    worker = safe(worker)
    parent = worker.parent
    raw = read(parent / 'family.json', 4096)
    check(HEX.fullmatch(parent.name) and digest(raw) == parent.name, 'family_manifest_drift')
    family = json.loads(raw)
    check(set(family) == {'schema','vps_registry_sha256','manifest_sha256','runtime_sha','worker_sha',
                          'transport_sha','vps_pin_sha','ipv6','ipv4','ssh_port'} and family['schema'] == 1
          and all(HEX.fullmatch(family[name]) for name in ('vps_registry_sha256','manifest_sha256',
                      'runtime_sha','worker_sha','transport_sha','vps_pin_sha')), 'family_manifest_invalid')
    check(parent.parent == source_root(home) / 'family' / family['vps_registry_sha256']
          and worker.name == 'worker.py' and digest(read(worker)) == family['worker_sha'], 'family_worker_drift')
    release = source_root(home) / 'releases' / ('vps-' + family['vps_registry_sha256'][:20])
    check(Path(transport) == release / 'transport.json' and family['transport_sha'] == config_sha
          and digest(read(transport)) == config_sha, 'family_transport_drift')
    conf = json.loads(read(transport))
    check(conf['endpoint'] == family['ipv4'] and conf['ssh_port'] == family['ssh_port']
          and Path(conf['known_hosts']) == release / 'known_hosts'
          and digest(read(release/'known_hosts')) == family['vps_pin_sha']
          and digest(read(release/'runtime.py')) == family['runtime_sha'], 'family_native_source_drift')
    ipv6 = ipaddress.IPv6Address(family['ipv6'])
    check(str(ipv6) == family['ipv6'] and ipv6.is_global and not ipv6.is_multicast and not ipv6.scope_id,
          'family_address_unverified')
    return family, conf, release/'runtime.py'


def family_runtime(home, packet, argv):
    family, _, runtime = owned_material(home, Path(argv[3]), Path(argv[6]), argv[8])
    check(family['runtime_sha']==packet['runtime_sha'],'family_code_unverified')
    if family['worker_sha']!=packet['family_worker_sha']:
        # Independently authenticate the one existing confirmed predecessor.
        # This cannot authorize an unknown worker or turn a proposal into adoption.
        check(family['worker_sha']==LEGACY_WORKER and family['runtime_sha']==LEGACY_TUNNEL,
              'family_code_unverified')
        previous=json.loads(read(paths(home)[2]/'receipt.json'))
        check(previous['state']=='confirmed' and previous['after_args']==argv
              and previous['after'].encode()==before_bytes(paths(home)[1])
              and previous['packet']['worker_sha']==LEGACY_WORKER
              and previous['packet']['runtime_sha']==LEGACY_TUNNEL
              and previous['packet']['registry_sha']==family['vps_registry_sha256']
              and previous['packet']['generation']==family['manifest_sha256'],'family_predecessor_unverified')
    return runtime


def physical_address(device, address):
    version = ipaddress.ip_address(address).version
    check((Path('/sys/class/net') / device / 'device').exists(), 'family_physical_interface_missing')
    rows = json.loads(system(['/usr/bin/ip', '-j', '-' + str(version), 'addr', 'show', 'dev', device]).stdout)
    return any(item.get('local') == address for row in rows for item in row.get('addr_info', []))


def socket_family(pid, cfg, ipv6):
    if pid <= 1:
        return 'unknown'
    children = set(Path('/proc/%d/task/%d/children' % (pid,pid)).read_text().split())
    for line in system(['/usr/bin/ss','-Hntp','state','established']).stdout.decode().splitlines():
        fields = line.split()
        if len(fields) < 5 or not children.intersection(re.findall(r'"ssh",pid=(\d+),fd=', line)):
            continue
        dst, port = fields[3].rsplit(':',1)
        dst = dst.strip('[]').split('%')[0]
        if port != str(cfg['ssh_port']) or dst not in (cfg['endpoint'], ipv6):
            continue
        src, sport = fields[2].rsplit(':',1)
        # iproute2 uses [v6]%dev:port on Linux; some releases use [v6%dev]:port.
        addr, _, bound = src.replace('[','').replace(']','').partition('%')
        if not physical_address(cfg['interface'], addr):
            continue
        if bound:
            if bound != cfg['interface']:
                continue
        else:
            version = ipaddress.ip_address(addr).version
            route = json.loads(system(['/usr/bin/ip','-'+str(version),'-j','route','get',dst,'from',addr,
               'ipproto','tcp','sport',sport,'dport',port,'uid',str(os.getuid())]).stdout)
            if len(route) != 1 or route[0].get('dev') != cfg['interface']:
                continue
        return 'ipv6' if dst == ipv6 else 'ipv4'
    return 'unknown'


def family_socket(home, packet, argv, pid, config):
    family_runtime(home, packet, argv)
    family, cfg, _ = owned_material(home, Path(argv[3]), Path(argv[6]), argv[8])
    check(cfg == config and family['vps_registry_sha256'] == packet['registry_sha']
          and family['manifest_sha256'] == packet['generation'], 'family_generation_mismatch')
    return socket_family(pid, cfg, family['ipv6'])


def connect6(cfg, address):
    device = cfg['interface'].encode() + b'\0'
    stream = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        stream.settimeout(min(3, cfg['tcp_timeout']))
        stream.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device)
        check(stream.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16).rstrip(b'\0') == device[:-1],
              'family_interface_bind_failed')
        stream.connect((address, cfg['ssh_port']))
        check(stream.getpeername()[:2] == (address, cfg['ssh_port'])
              and physical_address(cfg['interface'], stream.getsockname()[0]), 'family_ipv6_path_unverified')
        # Peek without consuming: ssh must receive the original banner itself.
        # An unreachable or silent upstream is a transport failure. A protocol
        # mismatch is a hard rejection, as is any later SSH host-key failure.
        deadline = time.monotonic() + 3
        head = b''
        while time.monotonic() < deadline:
            if not select.select([stream], [], [], max(0, deadline - time.monotonic()))[0]:
                break
            head = stream.recv(256, socket.MSG_PEEK)
            if not head:
                raise ConnectionResetError()
            if b'\n' in head:
                check(head.startswith(b'SSH-2.0-'), 'family_unexpected_protocol')
                break
            check(len(head) < 256, 'family_unexpected_protocol')
            time.sleep(.02)
        if time.monotonic() >= deadline or not head.startswith(b'SSH-2.0-') or b'\n' not in head:
            raise TimeoutError()
        stream.settimeout(None)
        return stream, 'physical-direct'
    except BaseException:
        stream.close()
        raise


def choose_connect(cfg, address, mode, original, ipv6_connect=connect6):
    if mode != 'only4':
        try:
            return ipv6_connect(cfg, address)
        except OSError:
            if mode == 'only6':
                raise
    return original(cfg)


def relay_release_delay(code, reason, diag, cfg, elapsed):
    """Reserve one server liveness window before systemd's existing retry.

    Outbound traffic can keep reaching the relay after inbound traffic stops.
    Count from client exit, not from the first missed reply. The relay may
    take a fourth interval to close (30 s, max 3). RestartSec adds margin.
    An intervening reset or broken pipe is not a confirmed remote close.
    This never grants a retry or infers authentication from a route marker.
    """
    if (code == 75 and reason == 'transport-disconnected'
            and diag.get('schema') == 1 and diag.get('ssh_returncode') == 255
            and diag.get('ssh_exit_kind') == 'exit-nonzero'
            and diag.get('failure_class') in ('timeout', 'disconnect')
            and diag.get('fdpass_marker_observed') is True
            and diag.get('route_marker') in ('physical-direct', 'default-route')
            and elapsed >= max(cfg['ssh_timeout'], cfg['alive_interval'] * (cfg['alive_count'] - 1))):
        return 30 * (3 + 1)
    return 0


def run_tunnel(mode, config, config_sha):
    # Reuse the pinned runtime's SSH argv, named credential handoff, fd passing,
    # error classification and lifetime. Only its socket chooser is extended.
    worker = Path(__file__).resolve()
    fam, _, runtime = owned_material(home_for_uid(), worker, config, config_sha)
    raw = read(runtime)
    check(digest(raw) == fam['runtime_sha'], 'family_native_source_drift')
    if BUNDLED_TUNNEL is not None:
        predecessor, successor, program = BUNDLED_TUNNEL
        check(predecessor==fam['runtime_sha'] and predecessor in (LEGACY_TUNNEL,NEXT_TUNNEL)
              and successor==NEXT_TUNNEL and digest(program)==successor,'family_program_drift')
        raw = program
    native = {'__name__':'approved_tunnel','__file__':str(runtime)}
    exec(compile(raw,str(runtime),'exec'),native)
    cfg = native['read_config'](config,config_sha)
    if mode == 'tunnel':
        original = native['command']
        native['command'] = lambda c,p,h,credentials: original(c,p,h,credentials,runtime=str(worker))
        if 'diagnostic' in inspect.signature(native['tunnel']).parameters:
            diag = {}
            started = time.monotonic()
            code, reason = native['tunnel'](cfg,config,config_sha,diagnostic=diag)
            delay = relay_release_delay(code, reason, diag, cfg, time.monotonic() - started)
            if delay:
                print('LAB_SSH_BACKUP_RELEASE_WAIT_V1 ' + json.dumps({'seconds': delay}), flush=True)
                time.sleep(delay)
            # The journal reader pairs diagnostic and terminal event within
            # two seconds. Publish them together, after the cooldown.
            print('LAB_SSH_BACKUP_DIAGNOSTIC_V1 ' + json.dumps(diag),flush=True)
        else:
            code, reason = native['tunnel'](cfg,config,config_sha)
        print('LAB_SSH_BACKUP_FAILURE_V2 ' + json.dumps({'terminal_event':reason}),flush=True)
        return code
    original = native['connect']
    native['connect'] = lambda c: choose_connect(c, fam['ipv6'], mode, original)
    try:
        native['fdpass'](cfg)
    except native['TCPUnavailable']:
        print('lab-vps-connect: tcp-unavailable', file=sys.stderr)
        return 69
    except native['HandoffFailed']:
        print('lab-vps-connect: handoff-failed', file=sys.stderr)
        return 74
    return 0


def paths(home):
    units = home / '.config/systemd/user'
    return units, units/(UNIT+'.d')/DROP, home/'.local/state/rpn-backup-family'


def properties():
    names = ['MainPID','InvocationID','ActiveState','SubState','Result','ExecMainCode','ExecMainStatus',
             'ExecMainPID','Job','ExecStart','DropInPaths','FragmentPath','NeedDaemonReload']
    p = ctl('show', UNIT, '-p', ','.join(names))
    return dict(line.split('=',1) for line in p.stdout.decode().splitlines() if '=' in line)


def running(home, allow_inactive=False):
    props = properties()
    check(props['NeedDaemonReload']=='no' and Path(props['FragmentPath']) == paths(home)[0]/UNIT,
          'family_unit_drift')
    match = re.search(r'argv\[\]=([^;]+) ;',props['ExecStart'])
    check(match is not None,'family_exec_unrecognized')
    args = shlex.split(match[1])
    check(len(args)==9 and args[:3]==['/usr/bin/python3','-I','-B'] and args[4:6]==['tunnel','--config']
          and args[7]=='--sha256' and HEX.fullmatch(args[8]),'family_exec_unrecognized')
    pid = int(props['MainPID'])
    if not allow_inactive or pid:
        check(pid > 1 and Path('/proc/%d' % pid).stat().st_uid == os.getuid() and
              Path('/proc/%d/cmdline' % pid).read_bytes() == b'\0'.join(os.fsencode(a) for a in args)+b'\0',
              'family_main_process_unverified')
    return args,pid,props


def material(home, packet, args):
    release = source_root(home)/'releases'/('vps-'+packet['registry_sha'][:20])
    conf = Path(args[6])
    check(conf==release/'transport.json' and digest(read(conf))==args[8]
          and digest(read(release/'runtime.py'))==packet['runtime_sha'],'family_release_not_current')
    cfg=json.loads(read(conf))
    check(cfg['endpoint']==packet['ipv4'] and cfg['ssh_port']==packet['ssh_port']
          and Path(cfg['known_hosts'])==release/'known_hosts'
          and digest(read(release/'known_hosts'))==packet['vps_pin_sha'],'family_target_mismatch')
    return cfg


def hostkey_test(worker, cfg, args, mode):
    proxy = shlex.join([*args[:3],str(worker), mode, '--config',args[6],'--sha256',args[8]])
    opts={'BatchMode':'yes','StrictHostKeyChecking':'yes','UpdateHostKeys':'no','GlobalKnownHostsFile':'/dev/null',
          'UserKnownHostsFile':cfg['known_hosts'],'HostKeyAlgorithms':'ssh-ed25519',
          'PreferredAuthentications':'none','PubkeyAuthentication':'no','PasswordAuthentication':'no',
          'KbdInteractiveAuthentication':'no','GSSAPIAuthentication':'no','IdentityAgent':'none',
          'ControlMaster':'no','ControlPath':'none','ProxyUseFdpass':'yes','ProxyCommand':proxy,'ConnectTimeout':'8'}
    argv=['/usr/bin/ssh','-vv','-F','none','-T']
    for k,v in opts.items():
        argv += ['-o',k+'='+v]
    argv += ['-p',str(cfg['ssh_port']),cfg['username']+'@'+cfg['endpoint'],'exit']
    r=system(argv,timeout=13,success=False)
    check(r.returncode==255 and b'is known and matches the ED25519 host key' in r.stderr and
          b'Permission denied' in r.stderr, 'family_ipv6_preflight_failed' if mode=='only6' else 'family_ipv4_preflight_failed')


def before_bytes(drop):
    if not drop.exists() and not drop.is_symlink():
        return None
    raw=read(drop)
    check(raw.startswith(MARKER.encode()),'family_foreign_dropin')
    return raw


def background_material(home, props, drop):
    raw_paths = [props['FragmentPath'], *shlex.split(props['DropInPaths'])]
    dirs = paths(home)[0]
    files={str(p):digest(read(p)) for p in map(Path,raw_paths) if p!=drop}
    check(all(Path(p)==dirs/UNIT or Path(p).parent==drop.parent for p in files),'family_foreign_fragments')
    return files


def guard_data(worker, token, deadline):
    at=datetime.fromtimestamp(deadline,timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    command=('/usr/bin/python3 -I -B '+str(worker)+' guarded-rollback --expected '+token+
             ' --guard-deadline '+str(deadline))
    check(re.fullmatch(r'[-\w./ ]+',command,re.ASCII),'family_unsupported_path')
    return {GUARD+'.service':('[Unit]\nDescription=Restore RPN SSH tunnel before family acceptance\n[Service]\n'
                              'Type=oneshot\nExecStart='+command+'\n').encode(),
            GUARD+'.timer':('[Unit]\nDescription=RPN SSH family acceptance deadline\n[Timer]\nOnCalendar='+at+
                            '\nAccuracySec=1s\nPersistent=yes\n[Install]\nWantedBy=timers.target\n').encode()}


def cleanup_guard(home, plan):
    units=paths(home)[0]
    expected=guard_data(Path(plan['worker']),plan['expected'],plan['deadline'])
    for name,raw in expected.items():
        p=units/name
        if p.exists() or p.is_symlink():
            check(read(p)==raw,'family_guard_drift')
    link=units/'timers.target.wants'/(GUARD+'.timer')
    if link.exists() or link.is_symlink():
        check(link.is_symlink() and link.resolve()==units/(GUARD+'.timer'),'family_guard_drift')
    if (units/(GUARD+'.timer')).exists():
        ctl('disable','--now',GUARD+'.timer')
    for name in expected:
        (units/name).unlink(missing_ok=True)
    ctl('daemon-reload')


def arm_guard(home, plan, receipt):
    units=paths(home)[0]
    plan['deadline']=int(time.time())+300
    files=guard_data(Path(plan['worker']),plan['expected'],plan['deadline'])
    link=units/'timers.target.wants'/(GUARD+'.timer')
    check(not link.is_symlink() and not link.exists() and all(not (units/k).exists() and
          not (units/k).is_symlink() for k in files),'family_guard_name_in_use')
    plan['state']='arming'
    atomic(receipt,dump(plan))
    for name,raw in files.items():
        atomic(units/name,raw)
    ctl('daemon-reload')
    ctl('enable','--now',GUARD+'.timer')
    ctl('is-active','--quiet',GUARD+'.timer')
    got=ctl('show',GUARD+'.timer','-p','NextElapseUSecRealtime','--value').stdout.strip()
    loaded=ctl('show',GUARD+'.service','-p','LoadState,FragmentPath,ExecStart').stdout.decode()
    check(all(read(units/name)==raw for name,raw in files.items())
          and 'LoadState=loaded' in loaded.splitlines()
          and 'FragmentPath='+str(units/(GUARD+'.service')) in loaded.splitlines()
          and (str(plan['worker'])+' guarded-rollback --expected '+plan['expected']+
               ' --guard-deadline '+str(plan['deadline'])) in loaded,
          'family_guard_service_unverified')
    check(link.is_symlink() and link.resolve()==units/(GUARD+'.timer') and got not in (b'',b'n/a'),
          'family_guard_not_armed')
    plan['state']='pending'
    atomic(receipt,dump(plan))


def verify_current(home, plan, family, wait=0):
    deadline=time.monotonic()+wait
    while True:
        try:
            args,pid,props=running(home)
            check(args==plan['after_args'] and before_bytes(paths(home)[1])==plan['after'].encode(),
                  'family_effective_exec_mismatch')
            fam,cfg,_=owned_material(home,Path(args[3]),args[6],args[8])
            actual=socket_family(pid,cfg,fam['ipv6'])
            if actual in family:
                return actual
        except (FileNotFoundError,FamilyError):
            if not wait:
                raise
        if time.monotonic()>=deadline:
            raise FamilyError('family_socket_not_verified')
        time.sleep(.6)


def tunnel_idle(pid):
    """Only the upstream socket may belong to the exact SSH child during an upgrade."""
    children=Path('/proc/%d/task/%d/children'%(pid,pid))
    before=children.read_text().split()
    if len(before)!=1 or not before[0].isdigit():
        return False
    # Unlike the route check, include connecting sockets. Ambiguity stops adoption.
    lines=system(['/usr/bin/ss','-Hntp']).stdout.decode().splitlines()
    owned=[line.split() for line in lines if before[0] in re.findall(r'"ssh",pid=(\d+),fd=',line)]
    return (len(owned)==1 and owned[0][0]=='ESTAB' and children.read_text().split()==before)


def tunnel_instance(home):
    """Keep this identity on Linux. An unchanged command line can belong to a new service."""
    args,pid,props=running(home)
    invocation=props.get('InvocationID','')
    children=Path('/proc/%d/task/%d/children'%(pid,pid)).read_text().split()
    check(props.get('ActiveState')=='active' and re.fullmatch('[0-9a-f]{32}',invocation)
          and invocation!='0'*32 and len(children)==1 and re.fullmatch('[1-9][0-9]*',children[0])
          and int(children[0])>1
          and os.readlink('/proc/'+children[0]+'/exe')=='/usr/bin/ssh','family_instance_unconfirmed')
    return args,pid,invocation,children[0]


def upgrade_idle(home,plan,expected):
    instance=tunnel_instance(home)
    check(instance[0]==plan['source_args'] and digest(dump(instance))==expected,
          'family_instance_changed')
    check(tunnel_idle(instance[1]),'family_live_sessions')
    check(tunnel_instance(home)==instance,'family_instance_changed')


def check_replacement(home,plan,drop):
    # Run after the temporary file is synced, immediately before the rename.
    if 'source_args' in plan:
        upgrade_idle(home,plan,plan.get('source_instance'))
        check(before_bytes(drop)==plan['source'].encode(),'family_preimage_drift')


def failed_before_switch(home,plan,receipt,prior):
    """Return the deployment receipt to the normal reporter, never start a failed unit here."""
    original=proposal(home,receipt,json.loads(prior),plan['packet'])
    check(original and all(plan.get(k)==v for k,v in original.items() if k!='state')
          and plan['state'] in ('arming','pending','switching','rollback_pending'),
          'family_proposal_drift')
    def verify():
        args,pid,p=running(home,allow_inactive=True)
        inv=p.get('InvocationID','')
        leader=int(p.get('ExecMainPID') or 0)
        check(not pid and leader>1 and re.fullmatch('[0-9a-f]{32}',inv) and inv!='0'*32
              and args==plan['source_args'] and digest(dump((args,leader,inv)))==plan.get('source_service')
              and p.get('Job','') in ('','0') and p.get('ActiveState')==p.get('SubState')=='failed'
              and (p.get('Result'),p.get('ExecMainCode'),p.get('ExecMainStatus'))==('exit-code','1','78')
              and before_bytes(paths(home)[1])==plan['source'].encode()
              and background_material(home,p,paths(home)[1])==plan['background']
              and read(receipt)==dump(plan),'family_failed_source_unconfirmed')
    verify()
    atomic(receipt,prior,before_replace=verify)
    cleanup_guard(home,plan)
    # Restoration of the original files does not establish a live tunnel.
    return dict(status='unchanged',expected=plan['expected'],family='unknown')


def rollback(home,plan,receipt):
    _,drop,_=paths(home)
    before=plan['before'].encode() if plan['before'] is not None else None
    present=before_bytes(drop)
    source = plan.get('source', plan['before'])
    check(present in (before, plan['after'].encode(), source.encode() if source is not None else None),
          'family_override_drift')
    props=properties()
    check(background_material(home,props,drop)==plan['background'],'family_unit_drift')
    cfg = material(home,plan['packet'],plan['before_args'])
    if 'source_args' in plan and present==plan['source'].encode():
        # A late connection can arrive after arming. No switch happened.
        # Return the exact confirmed receipt without bouncing an in-use tunnel.
        prior=read(paths(home)[2]/('confirmed-'+plan['prior']+'.json'))
        if props.get('ActiveState')=='failed':
            return failed_before_switch(home,plan,receipt,prior)
        family=verify_source(home,plan)
        check(proposal(home,receipt,json.loads(prior),plan['packet'])['expected']==plan['expected'],
              'family_proposal_drift')
        atomic(receipt,prior)
        if 'deadline' in plan:
            cleanup_guard(home,plan)
        return dict(status='unchanged',expected=plan['expected'],family=family)
    if present!=before:
        if before is None:
            drop.unlink()
        else:
            atomic(drop,before)
    ctl('daemon-reload')
    try:
        args,pid,_=running(home)
        restored=args==plan['before_args'] and socket_family(pid,cfg,None)=='ipv4'
    except (FamilyError,FileNotFoundError):
        restored=False
    if not restored:
        ctl('restart',UNIT,timeout=25)
        for _ in range(25):
            try:
                args,pid,_=running(home)
                if args==plan['before_args'] and socket_family(pid,cfg,None)=='ipv4':
                    restored=True
                    break
            except (FileNotFoundError,FamilyError):
                pass
            time.sleep(.6)
    check(restored,'family_ipv4_rollback_unconfirmed')
    plan['state']='rolled_back'
    atomic(receipt,dump(plan))
    if 'deadline' in plan:
        cleanup_guard(home,plan)
    return {'status':'rolled_back','family':'ipv4','expected':plan['expected']}


@contextlib.contextmanager
def locked(state):
    mkdir(state)
    fd=os.open(safe(state/'.lock'),os.O_NOFOLLOW|os.O_CREAT|os.O_RDWR,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def receipt_info(plan):
    return {'status': plan['state'], 'expected':plan['expected']}


def verify_source(home, plan):
    args,pid,props=running(home)
    drop=paths(home)[1]
    source=plan.get('source',plan['before'])
    check(args==plan.get('source_args',plan['before_args']) and
          before_bytes(drop)==(None if source is None else source.encode()) and
          background_material(home,props,drop)==plan['background'],'family_preimage_drift')
    cfg=material(home,plan['packet'],args)
    if 'source_args' in plan:
        prior=json.loads(read(paths(home)[2]/('confirmed-'+plan['prior']+'.json')))
        check(prior['state']=='confirmed' and prior['expected']==plan['prior'] and
              prior['after_args']==args and prior['after']==source and
              prior['before_args']==plan['before_args'] and prior['before']==plan['before'],
              'family_preimage_drift')
        fam,_,_=owned_material(home,Path(args[3]),args[6],args[8])
        check(fam['worker_sha']==prior['packet']['worker_sha'],'family_worker_drift')
        proof=socket_family(pid,cfg,fam['ipv6'])
        check(proof in ('ipv4','ipv6'),'family_preimage_drift')
        return proof
    check(socket_family(pid,cfg,None)=='ipv4','family_original_ipv4_unverified')
    return 'ipv4'


def proposal_path(receipt,prior,packet):
    return receipt.with_name('proposal-'+digest(dump([prior,packet]))+'.json')


def proposal(home,receipt,prior,packet):
    """A staged upgrade must not disable recovery of the running generation."""
    check(prior['state']=='confirmed' and prior['packet']['worker_sha']==LEGACY_WORKER
          and prior['packet']['runtime_sha']==LEGACY_TUNNEL
          and {**prior['packet'],'worker_sha':packet['worker_sha']}==packet,'family_source_not_current')
    path=proposal_path(receipt,prior,packet)
    if not path.exists() and not path.is_symlink():
        return None
    plan=json.loads(read(path))
    check(plan['state']=='prepared' and plan['packet']==packet and plan['prior']==prior['expected']
          and plan['source_args']==prior['after_args'] and plan['source']==prior['after']
          and plan['before_args']==prior['before_args'] and plan['before']==prior['before']
          and plan['background']==prior['background'] and re.fullmatch('[0-9a-f]{32}',plan['expected']),
          'family_proposal_drift')
    args=plan['before_args'].copy()
    args[3]=plan['worker']
    check(args==plan['after_args'] and plan['after']==MARKER+'[Service]\nExecStart=\nExecStart='+' '.join(args)+'\n',
          'family_proposal_drift')
    fam,_,_=owned_material(home,Path(args[3]),args[6],args[8])
    old,_,_=owned_material(home,Path(prior['worker']),args[6],args[8])
    check(fam=={**old,'worker_sha':packet['worker_sha']} and old['worker_sha']==LEGACY_WORKER
          and old['runtime_sha']==LEGACY_TUNNEL and old['manifest_sha256']==packet['generation']
          and old['vps_registry_sha256']==packet['registry_sha'],'family_proposal_drift')
    return plan


def stage_files(home,packet,worker_source,discovery,receipt,prior=None):
    _,drop,state=paths(home)
    actual,pid,props=running(home)
    args=prior['before_args'] if prior else actual
    cfg=material(home,packet,args)
    check(Path(args[3])==Path(args[6]).parent/'runtime.py','family_original_ipv4_unverified')
    if prior:
        check(prior['state']=='confirmed' and prior['after_args']==actual and
              {**prior['packet'],'worker_sha':packet['worker_sha']}==packet and
              background_material(home,props,drop)==prior['background'],'family_preimage_drift')
        old,_,_=owned_material(home,Path(actual[3]),actual[6],actual[8])
        check(old['worker_sha']==prior['packet']['worker_sha'] and discovery.get('ipv6')==old['ipv6'],
              'family_source_not_current')
        source_family=verify_current(home,prior,('ipv4','ipv6'))
    else:
        source_family=socket_family(pid,cfg,None)
        check(source_family=='ipv4','family_original_ipv4_unverified')
    if discovery.get('status')!='verified':
        return {'status':'unavailable','family':source_family}
    check(discovery['vps_registry_sha256']==packet['registry_sha'] and discovery['manifest_sha256']==packet['generation']
          and discovery['ssh_port']==cfg['ssh_port'], 'family_discovery_drift')
    family={'schema':1,'vps_registry_sha256':packet['registry_sha'],'manifest_sha256':packet['generation'],
            'ipv6':discovery['ipv6'],'ipv4':cfg['endpoint'],'ssh_port':cfg['ssh_port'],
            'transport_sha':args[8],'worker_sha':digest(worker_source),'runtime_sha':packet['runtime_sha'],
            'vps_pin_sha':packet['vps_pin_sha']}
    raw=dump(family)
    folder=source_root(home)/'family'/packet['registry_sha']/digest(raw)
    worker=folder/'worker.py'
    for path,content in ((worker,worker_source),(folder/'family.json',raw)):
        if path.exists() or path.is_symlink():
            check(read(path)==content,'family_immutable_file_drift')
        else:
            atomic(path,content)
    after_args=list(args)
    after_args[3]=str(worker)
    check(all(re.fullmatch(r'[-\w./]+',x,re.ASCII) for x in after_args),'family_unsupported_path')
    owned_material(home,worker,args[6],args[8])
    # Both tests authenticate the server against the *same* approved public pin
    # and intentionally present no user identity. They do not occupy the reverse port.
    hostkey_test(worker,cfg,args,'only6')
    hostkey_test(worker,cfg,args,'only4')
    before=before_bytes(drop)
    after=MARKER+'[Service]\nExecStart=\nExecStart='+' '.join(after_args)+'\n'
    plan={'state':'prepared','expected':uuid.uuid4().hex,'before':None if before is None else before.decode(),
          'after':after,'before_args':args,'after_args':after_args,'worker':str(worker),'packet':packet,
          'background':background_material(home,props,drop)}
    if prior:
        saved=state/('confirmed-'+prior['expected']+'.json')
        previous=read(receipt)
        check(json.loads(previous)==prior,'family_receipt_mismatch')
        if saved.exists():
            check(read(saved)==previous,'family_preimage_drift')
        else:
            atomic(saved,previous)
        plan.update(before=prior['before'],source=prior['after'],source_args=actual,prior=prior['expected'])
    verify_source(home,plan)
    target=proposal_path(receipt,prior,packet) if prior else receipt
    if prior:
        check(not os.path.lexists(target) and read(receipt)==previous,'family_preimage_drift')
    atomic(target,dump(plan))
    check(read(target)==dump(plan),'family_receipt_write_failed')
    if prior:
        check(proposal(home,receipt,prior,packet)==plan and read(receipt)==previous,'family_proposal_drift')
    return dict(receipt_info(plan),family=source_family)


def visible(home,packet,plan):
    args,pid,_=running(home,allow_inactive=True)
    if plan and plan.get('source_args')==args and plan['state'] in ('prepared','pending','arming'):
        return dict(receipt_info(plan),family=verify_source(home,plan))
    if Path(args[3]).name=='worker.py':
        fam,cfg,_=owned_material(home,Path(args[3]),args[6],args[8])
        check(fam['worker_sha']==packet['worker_sha'],'family_worker_drift')
        mode=socket_family(pid,cfg,fam['ipv6'])
        if fam['vps_registry_sha256']!=packet['registry_sha'] or fam['manifest_sha256']!=packet['generation']:
            return {'status':'previously_adopted','family':mode}
        check(plan and plan['worker']==args[3], 'family_receipt_missing')
    else:
        if plan is None:
            return {'status':'legacy','family':socket_family(pid,json.loads(read(args[6])),None)}
        mode=socket_family(pid,material(home,packet,args),None)
    return dict(receipt_info(plan), family=mode)


def repair_owned_guard(home,plan,receipt):
    if plan['state'] in ('pending','switching','switched','arming','rollback_pending'):
        return rollback(home,plan,receipt)
    if plan['state'] in ('confirmed','rolled_back') and 'deadline' in plan:
        cleanup_guard(home,plan)
    return receipt_info(plan)


def finish_restored_guard(home,receipt,prior,expected,deadline):
    """A crash after restoring the exact receipt must leave only cleanup for the timer."""
    worker=Path(__file__).resolve()
    packet=dict(prior['packet'],worker_sha=digest(read(worker)))
    plan=proposal(home,receipt,prior,packet)
    check(plan and plan['expected']==expected and Path(plan['worker'])==worker
          and before_bytes(paths(home)[1])==prior['after'].encode()
          and read(receipt)==read(receipt.with_name('confirmed-'+plan['prior']+'.json')),
          'family_guard_receipt_drift')
    cleanup_guard(home,dict(plan,deadline=deadline))
    return receipt_info(prior)


def local_job(mode,expected,guard_deadline=None):
    home=home_for_uid()
    state=paths(home)[2]
    if mode in ('guarded-switch','guarded-rollback'):
        # Let the dispatch SSH command return before the existing VPS routing
        # session is deliberately interrupted.
        time.sleep(2)
    with locked(state):
        receipt=state/'receipt.json'
        plan=json.loads(read(receipt))
        if guard_deadline is not None:
            check(mode=='guarded-rollback' and type(guard_deadline) is int and guard_deadline>0,
                  'family_guard_receipt_drift')
            if plan['state']=='confirmed' and plan['expected']!=expected:
                return finish_restored_guard(home,receipt,plan,expected,guard_deadline)
            check(plan['deadline']==guard_deadline,'family_guard_receipt_drift')
        check(plan['expected']==expected and Path(plan['worker'])==Path(__file__).resolve(),'family_guard_receipt_drift')
        if mode=='guarded-rollback':
            return repair_owned_guard(home,plan,receipt)
        check(plan['state']=='pending' and time.time()+45<plan['deadline'],'family_guard_expired')
        _,drop,_=paths(home)
        try:
            verify_source(home,plan)
            ctl('is-active','--quiet',GUARD+'.timer')
            plan['state']='switching'
            atomic(receipt,dump(plan))
            atomic(drop,plan['after'].encode(),before_replace=lambda: check_replacement(home,plan,drop))
            ctl('daemon-reload')
            ctl('restart',UNIT,timeout=25)
            verify_current(home,plan,('ipv6',),wait=16)
            plan['state']='switched'
            atomic(receipt,dump(plan))
            return dict(receipt_info(plan),family='ipv6')
        except Exception as error:
            plan['failure'] = str(error) if isinstance(error,FamilyError) else 'family_local_verification_error'
            atomic(receipt,dump(plan))
            rollback(home,plan,receipt)
            raise


def inspect_runtime(home,packet,receipt):
    """Check an active family release and the upgrade edge without staging or restarting."""
    before=read(receipt)
    prior=json.loads(before)
    check(prior['state']=='confirmed' and {**prior['packet'],'worker_sha':packet['worker_sha']}==packet,
          'family_preimage_drift')
    args,pid,props=running(home)
    check(args==prior['after_args'] and prior['worker']==args[3]
          and background_material(home,props,paths(home)[1])==prior['background'],'family_preimage_drift')
    family_runtime(home,dict(runtime_sha=packet['runtime_sha'],family_worker_sha=packet['worker_sha']),args)
    current,_,_=owned_material(home,Path(args[3]),args[6],args[8])
    check(current['worker_sha']==prior['packet']['worker_sha']
          and current['manifest_sha256']==packet['generation']
          and current['vps_registry_sha256']==packet['registry_sha'],'family_source_not_current')
    material(home,packet,args)
    selected=verify_current(home,prior,('ipv4','ipv6'))
    check(running(home)[:2]==(args,pid) and read(receipt)==before,'family_preimage_drift')
    return dict(status='current' if current['worker_sha']==packet['worker_sha'] else 'predecessor_verified',
                family=selected, idle=tunnel_idle(pid))


def control(home,action,packet,worker_source,discovery,expected,*,window_instance=None):
    check(os.getuid()!=0 and packet['linux_user']==pwd.getpwuid(os.getuid()).pw_name
          and socket.gethostname().split('.')[0]==packet['linux_host'] and HEX.fullmatch(packet['registry_sha'])
          and HEX.fullmatch(packet['generation']) and digest(worker_source)==packet['worker_sha'],
          'family_identity_mismatch')
    os.umask(0o077)
    state=paths(home)[2]
    receipt=state/'receipt.json'
    if action=='inspect-runtime':
        return inspect_runtime(home,packet,receipt)
    if action=='status' and not receipt.exists():
        return visible(home,packet,None)
    with locked(state):
        plan=json.loads(read(receipt)) if receipt.exists() else None
        if plan and plan['packet']['generation']!=packet['generation']:
            if action=='status':
                return visible(home,packet,None)
            check(plan['state'] in ('confirmed','rolled_back','prepared') and action=='prepare',
                  'family_previous_transaction_pending')
            atomic(state/('receipt-'+plan['packet']['generation']+'.json'),dump(plan))
            plan=None
        if plan and plan['state']=='confirmed' and plan['packet']['worker_sha']!=packet['worker_sha']:
            prior=plan
            plan=proposal(home,receipt,prior,packet)
            if plan is None:
                if action=='status':
                    return dict(status='previously_adopted', family=verify_current(home,prior,('ipv4','ipv6')))
                check(action=='prepare','family_prepare_required')
                return stage_files(home,packet,worker_source,discovery,receipt,prior=prior)
            check(action in ('prepare','apply','status','rollback'),'family_successor_unconfirmed')
            if action=='prepare':
                check(discovery.get('status')=='verified' and discovery['vps_registry_sha256']==packet['registry_sha']
                      and discovery['manifest_sha256']==packet['generation'] and discovery['ssh_port']==packet['ssh_port']
                      and discovery['ipv6']==json.loads(read(Path(plan['worker']).with_name('family.json')))['ipv6'],
                      'family_discovery_drift')
                return dict(receipt_info(plan),family=verify_source(home,plan))
        if action=='status':
            return visible(home,packet,plan)
        if action=='prepare':
            if plan and plan['state']=='confirmed':
                return {'status':'current','family':verify_current(home,plan,('ipv4','ipv6'))}
            if plan and plan['state'] not in ('rolled_back','prepared'):
                return visible(home,packet,plan)
            if plan and plan['state']=='prepared' and discovery.get('status')=='verified':
                existing=json.loads(read(Path(plan['worker']).parent/'family.json'))
                if discovery['ipv6']==existing['ipv6'] and existing['worker_sha']==packet['worker_sha']:
                    return dict(receipt_info(plan),family=verify_source(home,plan))
            return stage_files(home,packet,worker_source,discovery,receipt)
        check(plan is not None,'family_prepare_required')
        if action=='verify':
            return {'status':'verified','family':verify_current(home,plan,('ipv6',))}
        check(isinstance(expected,str) and re.fullmatch(r'[0-9a-f]{32}',expected) and
              expected==plan['expected'], 'family_receipt_mismatch')
        if action=='apply':
            if plan['state'] in ('pending','switching','switched','confirmed'):
                return visible(home,packet,plan)
            check(plan['state']=='prepared','family_prepare_required')
            if 'source_args' in plan:
                # Bind at dispatch, not at preparation. A proposal may be prepared
                # days earlier and an idle-window check may already have a binding.
                source=tunnel_instance(home)
                instance=digest(dump(source))
                check(window_instance is None or window_instance==instance,'family_instance_changed')
                plan['source_instance']=instance
                plan['source_service']=digest(dump(source[:3]))
            else:
                check(window_instance is None,'family_instance_changed')
            verify_source(home,plan)
            args=plan['after_args']
            worker=Path(plan['worker'])
            owned_material(home,worker,args[6],args[8])
            if 'source_args' in plan:
                upgrade_idle(home,plan,plan['source_instance'])
            arm_guard(home,plan,receipt)
            system(['/usr/bin/systemd-run','--user','--collect','--unit=rpn-backup-family-switch-'+expected,
                    '--property=Type=exec','--property=RuntimeMaxSec=100s','/usr/bin/python3','-I','-B',
                    str(worker),'guarded-switch','--expected',expected],timeout=10)
            return {'status':'pending','expected':expected,'guard_armed':True,'deadline':plan['deadline']}
        if action=='confirm':
            check(plan['state'] in ('switched','confirmed') and
                  (plan['state']=='confirmed' or time.time()+5<plan['deadline']), 'family_not_confirmable')
            addr=verify_current(home,plan,('ipv6',))
            plan['state']='confirmed'
            atomic(receipt,dump(plan))
            cleanup_guard(home,plan)
            return dict(receipt_info(plan),family=addr)
        check(action=='rollback','family_action_invalid')
        if plan['state']=='prepared':
            return {'status':'unchanged','family':verify_source(home,plan)}
        if plan['state']=='rolled_back':
            data=visible(home,packet,plan)
            check(data['family']=='ipv4','family_ipv4_rollback_unconfirmed')
            return data
        # The rollback also restarts the tunnel; decouple it from the controlling
        # SSH session when called through that tunnel.
        plan['state']='rollback_pending'
        atomic(receipt,dump(plan))
        system(['/usr/bin/systemd-run','--user','--collect','--unit=rpn-backup-family-revert-'+expected,
                '--property=Type=exec','--property=RuntimeMaxSec=100s','/usr/bin/python3','-I','-B',
                plan['worker'],'guarded-rollback','--expected',expected],timeout=10)
        return {'status':'rollback_pending','expected':expected}


def remote_result(action,packet,source,discovery,expected,*,window_instance=None):
    try:
        return {'result':control(home_for_uid(),action,packet,source,discovery,expected,
                                 window_instance=window_instance)}
    except FamilyError as exc:
        return {'error':str(exc)}
    except Exception:
        return {'error':'family_operation_unconfirmed'}


def maintenance_matches():
    """Do not strand the next rotation on a Mac release that cannot verify this worker."""
    import install_rotation_maintenance as install
    try:
        root=install.installed_entry().parents[1]
        source=Path(__file__).resolve().parents[2]
        names=('scripts/lib/backup_family_linux.py','scripts/lib/backup_linux_adoption.py',
               '../remote-project-review/native/vps_transport_release.py',
               '../remote-project-review/native/ssh_backup_runtime.py')
        return all((root/name).read_bytes()==(source/name).read_bytes() for name in names)
    except (OSError,ValueError,KeyError,RuntimeError):
        return False


def family_stage(directory,generation,action,*,expected=None,management=None):
    """Mac controller. A validated control socket is optional; backup transport
    is allowed here because the pending switch and rollback run on Linux itself.
    """
    from . import backup_release, patrol_transport
    check(action in ACTIONS and (Path(directory),generation)==backup_release.current_candidate(),
          'family_candidate_changed')
    manifest,cfg,assets=backup_release.generator().doctor.load(Path(directory)/backup_release.MANIFEST,generation['manifest_sha256'])
    worker=backup_release.generator().linux_family_worker(Path(__file__).read_bytes(),assets['runtime'])
    packet={'registry_sha':generation['vps_registry_sha256'],'generation':generation['manifest_sha256'],
            'ipv4':cfg['endpoint'],'ssh_port':cfg['ssh_port'],'runtime_sha':digest(assets['runtime']),
            'vps_pin_sha':digest(assets['vps_known_hosts']),'worker_sha':digest(worker),
            'linux_host':manifest['identity']['linux_host'],'linux_user':manifest['identity']['linux_user']}
    if action=='apply':
        check(maintenance_matches(),'family_mac_maintenance_update_required')
    discovery={}
    if action=='prepare':
        from . import backup_family_source
        discovery=backup_family_source.discover(directory,generation)
    options = (patrol_transport.verified_backup_argv() if management == 'current-backup'
               else patrol_transport.ssh_argv() if management is None else [])
    if management is not None and management != 'current-backup':
        path=Path(management)
        st=path.lstat()
        check(stat.S_ISSOCK(st.st_mode) and st.st_uid==os.getuid() and path.parent.stat().st_uid==os.getuid()
              and not path.parent.stat().st_mode & 0o077,'family_control_socket_unverified')
        options=['/usr/bin/ssh','-F','/dev/null','-S',str(path),'-o','ControlMaster=no',
                 '-o','ProxyCommand=/usr/bin/false','-o','ForwardAgent=no','-T','lab-linux']
    launch=("import sys,json;b=sys.stdin.buffer;n=int(b.readline());s=b.read(n);"
            "exec(compile(s,'<rpn-family>','exec'),ns:={'__name__':'family_deploy'});"
            "a,p,d,t=json.load(b);print(json.dumps(ns['remote_result'](a,p,s,d,t)))")
    try:
        proc=subprocess.run(options+['/usr/bin/python3 -I -B -c '+shlex.quote(launch)],
                            input=str(len(worker)).encode()+b'\n'+worker+dump((action,packet,discovery,expected)),
                            capture_output=True,timeout=65)
        check(proc.returncode==0 and len(proc.stdout)<2048,'family_delivery_unconfirmed')
        data=json.loads(proc.stdout)
        if 'error' in data:
            code=data['error']
            raise FamilyError(code if re.fullmatch(r'family_[a-z0-9_]{1,60}',code) else 'family_operation_unconfirmed')
        result=data['result']
        check(isinstance(result,dict) and set(result) <= {'status','family','expected','deadline','guard_armed','idle'}
              and result.get('family') in (None,'ipv4','ipv6','unknown') and result['status'] in (
                  'prepared','unavailable','pending','switching','switched','confirmed','rolled_back','current',
                  'rollback_pending','arming','legacy','previously_adopted','unchanged','verified','predecessor_verified') and
              ('expected' not in result or re.fullmatch('[0-9a-f]{32}',result['expected'])) and
              ('guard_armed' not in result or result['guard_armed'] is True) and
              ('deadline' not in result or type(result['deadline']) is int),'family_result_invalid')
        return result
    except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError):
        raise FamilyError('family_delivery_unconfirmed') from None


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('mode',choices=('tunnel','fdpass','only4','only6','guarded-rollback','guarded-switch'))
    parser.add_argument('--config')
    parser.add_argument('--sha256')
    parser.add_argument('--expected')
    parser.add_argument('--guard-deadline',type=int)
    args=parser.parse_args()
    try:
        if args.mode.startswith('guarded-'):
            local_job(args.mode,args.expected,args.guard_deadline)
            sys.exit(0)
        sys.exit(run_tunnel(args.mode,args.config,args.sha256))
    except (FamilyError,ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError):
        print('lab-vps-connect: configuration-rejected',file=sys.stderr)
        sys.exit(78)
