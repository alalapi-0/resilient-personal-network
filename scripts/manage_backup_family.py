#!/usr/bin/env python3
"""Adopt or inspect a home Linux tunnel address family for the current VPS."""
import argparse
import contextlib
from functools import partial
import inspect
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import zlib
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import backup_release, vps_registry as registry


class FamilyManagementError(RuntimeError):
    pass


def latest(candidate):
    if backup_release.current_candidate() != candidate:
        raise FamilyManagementError('FAMILY_REGISTRATION_CHANGED')


def wait_for_close(ports, destination, seconds, channel):
    """Listen only for the original loopback pairs. EOF, lost events and timeout are holds."""
    import os
    import select
    import subprocess
    import time

    if (type(seconds) is not int or not 1 <= seconds <= 300 or not 1 <= len(ports) <= 8
            or len(set(ports)) != len(ports)
            or not all(type(p) is int and 0 < p < 65536 for p in [*ports, destination])):
        raise ValueError()
    pending = {'127.0.0.1:'+str(p) for p in ports}
    args = ['/usr/bin/stdbuf','-oL','/usr/bin/ss','-E','-Hnt4','src','127.0.0.1',
            'dst','127.0.0.1','dport','=',':'+str(destination),'(']
    for i, port in enumerate(ports):
        if i:
            args.append('or')
        args.extend(['sport','=',':'+str(port)])
    deadline = time.monotonic()+seconds
    with subprocess.Popen([*args,')'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            buf = b''
            while pending:
                left = deadline-time.monotonic()
                if left <= 0:
                    return False
                ready = select.select([channel,proc.stdout], [], [], left)[0]
                if not ready:
                    return False
                if channel in ready:
                    raise ValueError()
                part = os.read(proc.stdout.fileno(), 2048)
                if not part or len(buf)+len(part) > 4096:
                    raise ValueError()
                buf += part
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    fields = line.decode('ascii').split()
                    if (len(fields) != 5 or fields[3] not in pending
                            or fields[4] != '127.0.0.1:'+str(destination)):
                        raise ValueError()
                    pending.remove(fields[3])
            return not buf and time.monotonic() < deadline
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=3)


def idle_gate(ns, packet, worker, seconds, channel):
    """Keep the original proposal and process identity private to this management login."""
    import re

    home = ns['home_for_uid']()

    def snapshot():
        def read(verb):
            reply = ns['remote_result'](verb,packet,worker,{},None)
            if set(reply) != {'result'}:
                raise ValueError()
            return reply['result']

        original = ns['tunnel_instance'](home)
        live = read('inspect-runtime')
        proposal = read('status')
        if (live.get('status') != 'predecessor_verified' or type(live.get('idle')) is not bool
                or live.get('family') not in ('ipv4','ipv6') or proposal.get('status') != 'prepared'
                or proposal.get('family') != live['family']
                or not re.fullmatch('[a-f0-9]{32}', proposal.get('expected',''))
                or ns['tunnel_instance'](home) != original):
            raise ValueError()
        return (original,proposal['expected'],live['family']),live['idle']

    initial, idle = snapshot()

    def verify(verb, expected):
        observed, available = snapshot()
        if observed != initial or not available or (verb in ('prepared','apply') and expected != initial[1]):
            raise ValueError()
        return ns['digest'](ns['dump'](initial[0]))

    if not idle:
        (args,_,_,child),_,_ = initial
        destination = ns['material'](home,packet,args)['local_port']
        lines = ns['system'](['/usr/bin/ss','-Hntp']).stdout.decode().splitlines()
        owned = [line.split() for line in lines if child in re.findall(r'"ssh",pid=(\d+),fd=',line)]
        # The independently verified upstream SSH socket is not a forwarded session.
        local = [r for r in owned if len(r) >= 5 and r[4] == '127.0.0.1:'+str(destination)
                 and r[0] == 'ESTAB' and re.fullmatch(r'127\.0\.0\.1:[0-9]+', r[3])]
        if not local or len(owned) != len(local)+1:
            raise ValueError()
        ports = [int(row[3].rsplit(':',1)[1]) for row in local]
        if not wait_for_close(ports, destination, seconds, channel):
            return 'timeout', None
    verify('check',None)
    return ('idle' if idle else 'released'), verify


# Run the same pinned worker as family_stage, once in memory per maintenance
# window. No listener, control socket, installation or command interpreter
# survives this SSH session. The packet and allowed verbs cannot be replaced.
FRAME = """
import hashlib,json,signal,sys,zlib
signal.alarm(900)
sys.stdout.flush()
stream=sys.stdin.buffer
length,packet=json.loads(stream.readline(8192))
if not 0<length<=262144:
    raise ValueError()
compressed=stream.read(length)
unpack=zlib.decompressobj()
worker=unpack.decompress(compressed,262145)
if (not unpack.eof or unpack.unused_data or len(worker)>262144
    or hashlib.sha256(worker).hexdigest()!=packet['worker_sha']):
    raise ValueError()
namespace={'__name__':'family_deploy'}
exec(compile(worker,'<rpn-family>','exec'),namespace)
print('ready',flush=True)
verify_window=None
window_instance=None
if 'wait_seconds' in globals():
    if stream.readline(16)!=b'wait\\n':
        raise ValueError()
    try:
        reason,verify_window=idle_gate(namespace,packet,worker,wait_seconds,stream)
    except Exception:
        reason='unconfirmed'
    print(reason,flush=True)
    if verify_window is None:
        sys.exit(0)
for sequence in range(1,65):
    row=stream.readline(8192)
    if not row:
        break
    index,verb,discovery,expected=json.loads(row)
    if index!=sequence or verb not in permitted or not row.endswith(b'\\n'):
        raise ValueError()
    if verify_window and (sequence==1 or verb in ('prepare','apply')):
        window_instance=verify_window(verb,expected)
    elif sequence==1 and verb=='inspect-runtime' and 'apply' in permitted:
        identity=namespace['tunnel_instance'](namespace['home_for_uid']())
        window_instance=namespace['digest'](namespace['dump'](identity))
    if verb=='apply':
        if not isinstance(window_instance,str) or len(window_instance)!=64:
            raise ValueError()
        reply=namespace['remote_result'](verb,packet,worker,discovery,expected,window_instance=window_instance)
    else:
        reply=namespace['remote_result'](verb,packet,worker,discovery,expected)
    if verify_window and verb=='prepare' and 'result' in reply:
        if reply['result'].get('status')!='prepared':
            raise ValueError()
        verify_window('prepared',reply['result'].get('expected'))
    print(json.dumps([sequence,reply]),flush=True)
"""


def program(candidate):
    from lib import backup_family_linux as family
    directory,generation=candidate
    builder=backup_release.generator()
    manifest,cfg,assets=builder.doctor.load(directory/backup_release.MANIFEST,generation['manifest_sha256'])
    worker=builder.linux_family_worker(Path(family.__file__).read_bytes(),assets['runtime'])
    packet=dict(registry_sha=generation['vps_registry_sha256'],generation=generation['manifest_sha256'],
                ipv4=cfg['endpoint'],ssh_port=cfg['ssh_port'],runtime_sha=family.digest(assets['runtime']),
                vps_pin_sha=family.digest(assets['vps_known_hosts']),worker_sha=family.digest(worker),
                linux_host=manifest['identity']['linux_host'],linux_user=manifest['identity']['linux_user'])
    return worker,packet


def exchange(proc, data, limit, timeout):
    """One request and one line. Include stalled writes in the same timeout."""
    deadline=time.monotonic()+timeout
    answer=bytearray()
    payload=memoryview(data)
    while True:
        left=deadline-time.monotonic()
        if left<=0:
            raise TimeoutError()
        read,write,_=select.select([proc.stdout],[proc.stdin] if payload else [],[],left)
        if read:
            block=os.read(proc.stdout.fileno(),limit+1)
            if not block or payload or len(answer)+len(block)>limit:
                raise ValueError()
            answer.extend(block)
            if b'\n' in answer:
                if answer.count(b'\n')!=1 or not answer.endswith(b'\n'):
                    raise ValueError()
                return bytes(answer[:-1])
        if write:
            try:
                sent=os.write(proc.stdin.fileno(),payload[:4096])
            except BlockingIOError:
                continue
            if not sent:
                raise BrokenPipeError()
            payload=payload[sent:]


def close_channel(proc):
    proc.stdin.close()
    try:
        try:
            code=proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=8)
            raise FamilyManagementError('FAMILY_MANAGEMENT_CLEANUP') from None
        if code:
            raise FamilyManagementError('FAMILY_MANAGEMENT_CLOSED')
    finally:
        proc.stdout.close()


@contextlib.contextmanager
def management_channel(candidate,entry,*,inspect_only,wait_seconds=None):
    """A single non-persistent, independently authenticated management login."""
    from lib import backup_family_linux as family, backup_family_source, patrol_transport
    from rotate_backup_ssh import IDENTITY, command
    latest(candidate)
    worker,packet=program(candidate)
    compressed=zlib.compress(worker)
    allowed=('inspect-runtime','status') if inspect_only else family.ACTIONS
    route=patrol_transport.ssh_argv()
    gate=''
    if wait_seconds is not None:
        if type(wait_seconds) is not int or not 1 <= wait_seconds <= 300:
            raise FamilyManagementError('FAMILY_WAIT_INVALID')
        gate=(inspect.getsource(wait_for_close)+'\n'+inspect.getsource(idle_gate)
              +'\nwait_seconds='+str(wait_seconds)+'\n')
    args=[*route,command(IDENTITY+'\npermitted='+repr(allowed)+'\n'+gate+FRAME)]
    proc=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,start_new_session=True)
    try:
        os.set_blocking(proc.stdin.fileno(),False)
        host,user,volume,loop=json.loads(exchange(proc,b'',512,45))
        peer=host,user,volume
        if (loop is not False or (host,user)!=(packet['linux_host'],packet['linux_user'])
                or not re.fullmatch('[a-f0-9]{64}',volume) or entry.login('daily')!=peer):
            raise FamilyManagementError('FAMILY_MANAGEMENT_IDENTITY')
        latest(candidate)
        if exchange(proc,family.dump([len(compressed),packet])+compressed,32,90)!=b'ready':
            raise FamilyManagementError('FAMILY_MANAGEMENT_LOAD')
        if gate:
            result=exchange(proc,b'wait\n',32,wait_seconds+90)
            if result==b'timeout':
                raise FamilyManagementError('FAMILY_IDLE_EVENT_TIMEOUT')
            if result not in (b'idle', b'released'):
                raise FamilyManagementError('FAMILY_IDLE_UNCONFIRMED')
            latest(candidate)
        sequence=0
        usable=True
        reconciled=False

        def send(folder,generation,action,*,expected=None):
            nonlocal sequence,usable,reconciled
            latest(candidate)
            if ((folder,generation)!=candidate or action not in allowed or sequence>=64
                    or patrol_transport.ssh_argv()!=route
                    or program(candidate)!=(worker,packet)):
                raise FamilyManagementError('FAMILY_MANAGEMENT_CHANGED')
            if not usable or proc.poll() is not None:
                # An earlier write might have landed. Never send on this
                # stream again. Only reconcile the exact transaction once.
                usable=False
                if inspect_only or action!='status' or expected is not None or reconciled:
                    raise FamilyManagementError('FAMILY_MANAGEMENT_CHANGED')
                reconciled=True
                result=family.family_stage(*candidate,'status')
                latest(candidate)
                return result
            if action=='apply' and not family.maintenance_matches():
                raise FamilyManagementError('FAMILY_MAC_MAINTENANCE_UNVERIFIED')
            discovery=backup_family_source.discover(*candidate) if action=='prepare' else {}
            latest(candidate)
            sequence+=1
            usable=False
            try:
                payload=family.dump([sequence,action,discovery,expected])
                index,data=json.loads(exchange(proc,payload,2048,65))
                if type(index) is not int or index!=sequence or not isinstance(data,dict):
                    raise ValueError()
                if set(data)=={'error'}:
                    code=data['error']
                    if not isinstance(code,str) or not re.fullmatch('family_[a-z0-9_]{1,60}',code):
                        raise ValueError()
                    usable=True
                    raise family.FamilyError(code)
                result=data['result']
                if (set(data)!={'result'} or not isinstance(result,dict) or
                        set(result)-{'status','family','expected','idle','guard_armed','deadline'} or
                        ('guard_armed' in result and result['guard_armed'] is not True) or
                        ('deadline' in result and type(result['deadline']) is not int) or
                        ('idle' in result and type(result['idle']) is not bool)):
                    raise ValueError()
                public_result(result)
            except (ValueError,KeyError,TypeError,OSError):
                raise family.FamilyError('family_delivery_unconfirmed') from None
            latest(candidate)
            usable=True
            return result

        if gate:
            send.idle_event=result.decode('ascii')
        yield send
    finally:
        if sys.exc_info()[0] is None:
            close_channel(proc)
        else:
            with contextlib.suppress(OSError,subprocess.SubprocessError,FamilyManagementError):
                close_channel(proc)


def inspect_window(candidate, stage):
    """Exercise only the existing proposal and active process. Never call prepare."""
    started=time.monotonic()
    live=public_result(stage(*candidate,'inspect-runtime'))
    elapsed=time.monotonic()-started
    if live.get('status')=='current':
        return live
    if live.get('status')!='predecessor_verified':
        raise FamilyManagementError('FAMILY_UNVERIFIED_RUNTIME')
    before=time.monotonic()
    proposal=public_result(stage(*candidate,'status'))
    second=time.monotonic()-before
    if (proposal.get('status')!='prepared' or not proposal.get('expected')
            or proposal.get('family')!=live.get('family') or live.get('family') not in ('ipv4','ipv6')):
        raise FamilyManagementError('FAMILY_PROPOSAL_UNCONFIRMED')
    return dict(live,proposal='prepared',inspect_ms=round(elapsed*1000),status_ms=round(second*1000))


class GuardWindow:
    """Dispatch to Linux starts the clock. Never extend it for late replies or sleep."""
    def __init__(self):
        self.start=time.monotonic()
        self.wall=time.time()

    def reserve(self, seconds):
        # The guard is set on Linux for 300 s. Allow for integer rounding,
        # Linux's 5 s confirmation cutoff and transport overhead.
        elapsed=max(time.monotonic()-self.start,time.time()-self.wall)
        if elapsed+seconds>=285:
            raise FamilyManagementError('FAMILY_GUARD_MARGIN')


def wait_status(stage, candidate, receipt, waiting, ready, seconds=100, *, window=None):
    from lib.backup_family_linux import FamilyError
    limit = time.monotonic() + seconds
    while time.monotonic() < limit:
        if window:
            window.reserve(65)
        try:
            result = stage(*candidate, 'status')
        except FamilyError as exc:
            if str(exc) != 'family_delivery_unconfirmed':
                raise
        else:
            if result.get('expected') != receipt:
                raise FamilyManagementError('FAMILY_RECEIPT_CHANGED')
            if time.monotonic()>=limit:
                raise FamilyManagementError('FAMILY_STATUS_TIMEOUT')
            if result['status'] in ready:
                return result
            if result['status'] not in waiting:
                raise FamilyManagementError('FAMILY_TRANSACTION_STOPPED')
        time.sleep(max(0,min(2,limit-time.monotonic())))
    raise FamilyManagementError('FAMILY_STATUS_TIMEOUT')


def restore(stage, candidate, receipt):
    from lib.backup_family_linux import FamilyError
    try:
        result = stage(*candidate, 'rollback', expected=receipt)
    except FamilyError as exc:
        if str(exc) != 'family_delivery_unconfirmed':
            raise
        result = {'status': 'rollback_pending','expected':receipt}
    if (result.get('expected',receipt)!=receipt or
            result['status']=='rollback_pending' and result.get('expected')!=receipt):
        raise FamilyManagementError('FAMILY_RECEIPT_CHANGED')
    if result['status'] == 'rollback_pending':
        result = wait_status(stage, candidate, receipt, {'rollback_pending', 'switching','switched','pending'},
                             {'rolled_back','prepared'})
        if result['status']=='prepared':
            # A late connection prevented the switch. Prove the predecessor
            # is still serving before classifying an ambiguous rollback.
            live=stage(*candidate,'inspect-runtime')
            if (live.get('status')!='predecessor_verified' or live.get('family') not in ('ipv4','ipv6')
                    or result.get('family')!=live['family']):
                raise FamilyManagementError('FAMILY_ROLLBACK_UNCONFIRMED')
            return dict(status='unchanged',expected=receipt,family=live['family'])
    if result['status'] == 'unchanged':
        # A prepared upgrade leaves the previous release running. Its live
        # socket may still use IPv6, even if an earlier worker reported IPv4.
        observed = stage(*candidate, 'status')
        if observed.get('expected') != receipt:
            raise FamilyManagementError('FAMILY_RECEIPT_CHANGED')
        if observed['status'] != 'prepared' or observed.get('family') not in ('ipv4', 'ipv6'):
            raise FamilyManagementError('FAMILY_ROLLBACK_UNCONFIRMED')
        return {'status': 'unchanged', 'expected': receipt, 'family': observed['family']}
    if result['status'] != 'rolled_back' or result.get('expected') != receipt or result.get('family') != 'ipv4':
        raise FamilyManagementError('FAMILY_ROLLBACK_UNCONFIRMED')
    return result


def run(action, candidate, entry, stage, expected=None, *, via_current_backup=False):
    """Keep the independent management channel available throughout the cutover."""
    latest(candidate)
    if via_current_backup:
        from lib import backup_mac_adoption
        if backup_mac_adoption.preflight(candidate)['status'] != 'current':
            raise FamilyManagementError('FAMILY_MAC_NOT_CURRENT')
        stage = partial(stage, management='current-backup')
    if action in ('status','inspect-runtime'):
        return stage(*candidate, action)
    baseline = entry.login('daily' if via_current_backup else 'management')

    def login(window=None):
        if window:
            window.reserve(45)
        if entry.login('daily') != baseline:
            raise FamilyManagementError('FAMILY_DAILY_IDENTITY')
        if window:
            window.reserve(90)
        entry.doctor()
        latest(candidate)

    if action == 'rollback':
        if expected is None:
            raise FamilyManagementError('FAMILY_RECEIPT_REQUIRED')
        result = restore(stage, candidate, expected)
        login()
        return result
    if action == 'verify':
        result = stage(*candidate, 'verify')
        if result['status'] != 'verified' or result.get('family') != 'ipv6':
            raise FamilyManagementError('FAMILY_IPV6_UNCONFIRMED')
        login()
        return result
    if action not in ('prepare', 'apply'):
        raise FamilyManagementError('FAMILY_ACTION')
    plan = stage(*candidate, 'prepare')
    if action == 'prepare' or plan['status'] == 'unavailable':
        return plan
    if plan['status'] == 'current':
        observed = stage(*candidate, 'status')
        if observed.get('family') == 'ipv6':
            verified = stage(*candidate, 'verify')
            if verified['status'] != 'verified':
                raise FamilyManagementError('FAMILY_IPV6_UNCONFIRMED')
        elif observed.get('family') != 'ipv4':
            raise FamilyManagementError('FAMILY_CURRENT_SOCKET_UNKNOWN')
        login()
        return dict(observed, status='current')
    if plan['status'] not in ('prepared', 'pending', 'switching', 'switched') or not re.fullmatch(
            '[0-9a-f]{32}', plan.get('expected', '')):
        raise FamilyManagementError('FAMILY_PLAN_UNCONFIRMED')
    token = plan['expected']
    if expected is not None and token != expected:
        raise FamilyManagementError('FAMILY_PLAN_CHANGED')
    latest(candidate)
    # Only a fresh dispatch has a known local lower bound for the Linux
    # guard start. A resumed transaction never obtains another 300 s.
    window = GuardWindow() if plan['status']=='prepared' else None
    # On a lost reply the Linux deadline protects the previous working entry;
    # only this generation and exact receipt may be confirmed or reversed.
    try:
        if plan['status'] == 'prepared':
            from lib.backup_family_linux import FamilyError
            try:
                switched = stage(*candidate, 'apply', expected=token)
            except FamilyError as exc:
                if str(exc) != 'family_delivery_unconfirmed':
                    raise
                switched = {'status': 'pending','expected':token}
        else:
            switched = plan
        if switched.get('expected')!=token:
            raise FamilyManagementError('FAMILY_RECEIPT_CHANGED')
        if switched['status'] in ('pending', 'switching'):
            switched = wait_status(stage, candidate, token, {'pending', 'switching', 'arming'},
                                   {'switched', 'confirmed'},window=window)
        if switched['status'] not in ('switched', 'confirmed', 'current'):
            raise FamilyManagementError('FAMILY_SWITCH_UNCONFIRMED')
        if switched['status'] in ('confirmed','current'):
            window=None
        if window:
            window.reserve(65)
        verified = stage(*candidate, 'verify')
        if verified.get('family') != 'ipv6' or verified['status'] != 'verified':
            raise FamilyManagementError('FAMILY_IPV6_UNCONFIRMED')
        login(window)
        if window:
            window.reserve(65)
    except (Exception, KeyboardInterrupt):
        try:
            # A confirmed receipt could belong to a preceding, completed run.
            state = stage(*candidate, 'status')
            if state.get('expected') == token and state['status'] in ('pending','switching','switched'):
                restore(stage, candidate, token)
                login()
        except (Exception, KeyboardInterrupt):
            raise FamilyManagementError('FAMILY_RECOVERY_REQUIRED') from None
        raise
    if switched['status'] in ('current', 'confirmed'):
        return dict(verified, status='current', expected=token)
    # Once confirmation is sent, missing acknowledgement calls for a status
    # check on the next run. An uncertain commit cannot authorize rollback.
    try:
        confirmed = stage(*candidate, 'confirm', expected=token)
        if (confirmed['status']!='confirmed' or confirmed.get('expected')!=token
                or confirmed.get('family')!='ipv6'):
            raise FamilyManagementError('FAMILY_CONFIRM_ACK_UNKNOWN')
    except (Exception, KeyboardInterrupt):
        try:
            observed = stage(*candidate, 'status')
            if not (observed['status'] == 'confirmed' and observed.get('expected') == token
                    and observed.get('family') == 'ipv6'):
                raise FamilyManagementError('FAMILY_CONFIRM_ACK_UNKNOWN')
            latest(candidate)
        except (Exception, KeyboardInterrupt):
            raise FamilyManagementError('FAMILY_CONFIRM_ACK_UNKNOWN') from None
    return dict(verified, status='confirmed', expected=token)


def stage_tunnel(candidate, entry, stage):
    """Prepare only the confirmed same-generation predecessor. Never arm a switch.

    Use the existing registered two-hop login for the large worker payload.
    A lost prepare response is followed only by a read of this exact proposal.
    """
    from lib.backup_family_linux import FamilyError

    def step(action):
        if action not in ('inspect-runtime','status','prepare'):
            raise FamilyManagementError('FAMILY_ACTION')
        result = public_result(run(action,candidate,entry,stage,via_current_backup=True))
        latest(candidate)
        return result

    before = step('inspect-runtime')
    if before['status']=='current':
        return before
    family = before.get('family')
    if before['status']!='predecessor_verified' or family not in ('ipv4','ipv6'):
        raise FamilyManagementError('FAMILY_UNVERIFIED_RUNTIME')
    observed = step('status')
    if observed.get('family')!=family or observed['status'] not in ('previously_adopted','prepared'):
        raise FamilyManagementError('FAMILY_SOURCE_CHANGED')
    # Do the packaging before an idle window opens. Loading this release here
    # would run a real rotation tick, even when the Linux side stays untouched.
    from install_rotation_maintenance import stage_tunnel_release
    try:
        mac = stage_tunnel_release()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        raise FamilyManagementError('FAMILY_MAC_STAGE_UNCONFIRMED') from None
    if mac not in ('current','staged'):
        raise FamilyManagementError('FAMILY_MAC_STAGE_UNCONFIRMED')
    latest(candidate)
    if observed['status']=='previously_adopted':
        try:
            pending = step('prepare')
        except FamilyError as error:
            if str(error)!='family_delivery_unconfirmed':
                raise
            pending = None
        observed = step('status')
        if pending is not None and observed!=pending:
            raise FamilyManagementError('FAMILY_RECEIPT_CHANGED')
    if observed['status']!='prepared' or not observed.get('expected') or observed.get('family')!=family:
        raise FamilyManagementError('FAMILY_PROPOSAL_UNCONFIRMED')
    live = step('inspect-runtime')
    if live['status']!='predecessor_verified' or live.get('family')!=family:
        raise FamilyManagementError('FAMILY_SOURCE_CHANGED')
    return dict(status='prepared',family=family,mac_maintenance=mac)


def upgrade_tunnel(candidate,entry,stage):
    """One explicit maintenance action. Never invoked by an inspection or scheduled tick."""
    from lib import backup_mac_adoption as mac, backup_linux_adoption as linux
    from lib.backup_family_linux import maintenance_matches
    import install_rotation_maintenance as install
    import io

    latest(candidate)
    if mac.preflight(candidate)['status']!='current':
        raise FamilyManagementError('FAMILY_MAC_NOT_CURRENT')
    baseline=entry.login('management')
    if entry.login('daily')!=baseline:
        raise FamilyManagementError('FAMILY_DAILY_IDENTITY')
    state=stage(*candidate,'inspect-runtime')
    if state['status'] not in ('predecessor_verified','current'):
        raise FamilyManagementError('FAMILY_UNVERIFIED_RUNTIME')
    if state['status']=='predecessor_verified' and state.get('idle') is not True:
        raise FamilyManagementError('FAMILY_LIVE_SESSIONS')
    latest(candidate)
    if not maintenance_matches():
        with contextlib.redirect_stdout(io.StringIO()):
            install.manage('upgrade-tunnel')
        if not maintenance_matches():
            raise FamilyManagementError('FAMILY_MAC_MAINTENANCE_UNVERIFIED')
    latest(candidate)
    if state['status']=='predecessor_verified':
        result=run('apply',candidate,entry,stage)
        if result['status'] not in ('current','confirmed'):
            raise FamilyManagementError('FAMILY_RUNTIME_NOT_ADOPTED')
    else:
        result=state
        entry.doctor()
    verify=linux.linux_stage(*candidate,'verify')
    after=stage(*candidate,'inspect-runtime')
    if (verify.get('status')!='current' or after['status']!='current'
            or not all(verify.get(k) is True for k in ('live_exec','physical_socket','linger'))
            or after.get('family') not in ('ipv4','ipv6') or verify.get('address_family')!=after['family']
            or entry.login('management')!=baseline or entry.login('daily')!=baseline or not maintenance_matches()):
        raise FamilyManagementError('FAMILY_RUNTIME_UNCONFIRMED')
    latest(candidate)
    return dict(status=result['status'],family=after['family'])


def public_result(result):
    # Runtime inputs and probes can carry actual addresses. Only these enumerated
    # observations and the opaque CAS receipt can leave this command.
    if result.get('status') not in ('predecessor_verified', 'legacy', 'previously_adopted', 'prepared', 'pending',
            'confirmed', 'rolled_back', 'current', 'unavailable', 'verified', 'switching', 'switched',
            'arming', 'rollback_pending', 'unchanged'):
        raise FamilyManagementError('FAMILY_STATUS_INVALID')
    out = {'status': result['status']}
    if type(result.get('idle')) is bool:
        out['idle'] = result['idle']
    if 'family' in result:
        if result['family'] not in ('ipv4', 'ipv6', 'unknown'):
            raise FamilyManagementError('FAMILY_STATUS_INVALID')
        out['family'] = result['family']
    if 'expected' in result and result['expected'] is not None:
        if not re.fullmatch('[0-9a-f]{32}', result['expected']):
            raise FamilyManagementError('FAMILY_RECEIPT_INVALID')
        out['expected'] = result['expected']
    if 'deadline' in result and type(result['deadline']) is int:
        out['deadline'] = result['deadline']
    return out


@contextlib.contextmanager
def immediate_rotation_lock(root):
    """Same lock as registry.locked. Existing maintenance packages only support blocking acquisition."""
    import fcntl
    import stat
    path=registry.root_directory(root)/'.vps-registry.lock'
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(fd)
        if not (stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid()
                and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1):
            raise FamilyManagementError('FAMILY_LOCK_UNSAFE')
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise FamilyManagementError('FAMILY_ROTATION_BUSY') from None
        if not os.path.samestat(info,path.lstat()):
            raise FamilyManagementError('FAMILY_LOCK_CHANGED')
        yield
    finally:
        os.close(fd)


def when_idle(root, action, seconds, expected_sha):
    """Wait without the rotation lock. Only the original guarded command can make changes."""
    from rotate_backup_ssh import Entry
    if action not in ('inspect-window','upgrade-tunnel'):
        raise FamilyManagementError('FAMILY_ACTION')
    candidate=backup_release.current_candidate()
    if expected_sha is not None and candidate[1]['vps_registry_sha256'] != expected_sha:
        raise FamilyManagementError('FAMILY_REGISTRATION_CHANGED')
    entry=Entry(candidate)
    inspect_only=action=='inspect-window'
    with management_channel(candidate,entry,inspect_only=inspect_only,wait_seconds=seconds) as send:
        with immediate_rotation_lock(root):
            latest(candidate)
            if inspect_only:
                result=inspect_window(candidate,send)
            else:
                result=public_result(upgrade_tunnel(candidate,entry,send))
            return dict(result,idle_event=send.idle_event)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('status', 'inspect-runtime', 'inspect-window', 'stage-tunnel', 'upgrade-tunnel', 'prepare', 'apply', 'verify', 'rollback'))
    parser.add_argument('--expected-sha256')
    parser.add_argument('--receipt')
    parser.add_argument('--wait-idle',type=int,metavar='SECONDS',
                        help='Wait once for existing forwarded connections to close (1 to 300 seconds).')
    parser.add_argument('--via-current-backup', action='store_true',
                        help='Use the already adopted strict backup SSH on this same VPS generation.')
    args = parser.parse_args()
    try:
        from lib.backup_family_linux import family_stage
        from rotate_backup_ssh import Entry
        root = registry.default_root() / 'backup-rotation'
        root.mkdir(mode=0o700, exist_ok=True)
        if args.wait_idle is not None:
            if args.via_current_backup or args.receipt is not None or not 1 <= args.wait_idle <= 300:
                raise FamilyManagementError('FAMILY_WAIT_INVALID')
            result=when_idle(root,args.action,args.wait_idle,args.expected_sha256)
            print(json.dumps(result, sort_keys=True))
            return 0
        with registry.locked(root):
            candidate = backup_release.current_candidate()
            if args.expected_sha256 is not None or args.action not in ('inspect-runtime','inspect-window','stage-tunnel','upgrade-tunnel'):
                if candidate[1]['vps_registry_sha256'] != args.expected_sha256:
                    raise FamilyManagementError('FAMILY_REGISTRATION_CHANGED')
            if args.receipt and not re.fullmatch('[0-9a-f]{32}', args.receipt):
                raise FamilyManagementError('FAMILY_RECEIPT_INVALID')
            if args.action=='stage-tunnel':
                if args.via_current_backup or args.receipt:
                    raise FamilyManagementError('FAMILY_ACTION')
                # Only the local builder can report the Mac candidate.
                result=stage_tunnel(candidate,Entry(candidate),family_stage)
            elif args.action in ('upgrade-tunnel','inspect-window'):
                if args.via_current_backup or args.receipt:
                    raise FamilyManagementError('FAMILY_INDEPENDENT_LINK_REQUIRED')
                entry=Entry(candidate)
                with management_channel(candidate,entry,inspect_only=args.action=='inspect-window') as send:
                    if args.action=='inspect-window':
                        result=inspect_window(candidate,send)
                    else:
                        result=public_result(upgrade_tunnel(candidate,entry,send))
            else:
                result = public_result(run(args.action, candidate, Entry(candidate), family_stage,
                                           args.receipt, via_current_backup=args.via_current_backup))
            if args.action=='inspect-runtime':
                from lib.backup_family_linux import maintenance_matches
                result['mac_maintenance_matches']=maintenance_matches()
            if args.via_current_backup:
                result['management_path'] = 'current_backup'
        print(json.dumps(result, sort_keys=True))
        return 0 if result['status'] != 'unavailable' else 78
    except (Exception, KeyboardInterrupt) as exc:
        reason = 'FAMILY_OPERATION_UNCONFIRMED'
        if type(exc) is FamilyManagementError or (
                type(exc).__name__ == 'FamilyError' and re.fullmatch('family_[a-z0-9_]{1,60}', str(exc))):
            reason = str(exc)
        print(json.dumps({'status': 'stopped', 'category': reason}))
        return 78


if __name__ == '__main__':
    sys.exit(main())
