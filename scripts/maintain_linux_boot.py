#!/usr/bin/env python3
"""Inspect an enrolled boot change. No privilege or production credential is needed to inspect."""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import resource
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from types import ModuleType
import zlib


INSPECT = ('rotation_home_probe.py', 'rotation_home_install.py', 'adopt_home_linux_node.py',
           'lib/linux_node_runtime.py')
SYSTEM = (*INSPECT, 'activate_linux_node.py', 'prepare_linux_boot.py',
          'lib/linux_boot_publish.py', 'lib/linux_boot_owner.py', 'lib/linux_boot_credential.py')
ACTIONS = {('original', 1): 'review_install', ('upgraded', 1): 'check_before_rebind',
           ('upgraded', 2): 'verify_only', ('original', 2): 'check_before_inverse'}


class Unconfirmed(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise Unconfirmed(reason)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(',', ':')).encode())


def contents(files):
    base = Path(__file__).resolve().parent
    return {name: (base/name).read_text() for name in files}


def program_text():
    return contents(('maintain_linux_boot.py',))['maintain_linux_boot.py']


def module(name, source):
    item = ModuleType(name)
    item.__file__ = '<reviewed-' + name + '>'
    exec(compile(source, item.__file__, 'exec'), vars(item))
    return item


def enrollment(probe, publication, adoption, runtime, account, revision, generation):
    """One coherent observation. Never treat the user copy of the plan as system approval."""
    home = Path(account.pw_dir)
    dest = home/'.local/lib/rpn-rotation'
    journal = dest/'home-publication.json'
    need(not journal.exists() and not journal.is_symlink(), 'publication_pending')
    need(probe.file_bytes(dest/'home-install.lock', 32) == b'', 'publication_lock')
    invocation = probe.active_service()
    hashes, files = publication.verified_publication(dest, probe.file_bytes)
    need(set(hashes) == publication.NAMES - {'home-install.json'}, 'publication_incomplete')
    enrolled = probe.check_binding(json.loads(files[dest/'home-binding.json']), generation)
    txn = enrolled['transaction']
    addresses, device = probe.home_stage(home, txn, generation)
    plan = probe.stage_plan(home, txn)
    status_path = adoption.user_dir(home)/txn/'reply/status'
    status = probe.file_bytes(status_path, 32)
    need(status in (b'confirmed-ipv4', b'confirmed-ipv6'), 'node_unconfirmed')
    family = status.decode().split('-')[1]
    reg = runtime.validate_registration(plan['profiles'][family])
    need(reg['username'] == account.pw_name and reg['profile'] == 'home-'+reg['config_sha256'][:24],
         'owner_changed')
    original = plan['runtime_sha']
    need(original in probe.BOOT_BUILDS, 'unknown_program')
    components = probe.service_components()
    current, normal, successor = probe.binding_options(
        generation, enrolled['proxy_port'], txn, original, components)
    need(enrolled in (normal, successor), 'binding_changed')
    try:
        link = adoption.old_link(revision)
    except Exception:
        raise Unconfirmed('management_unconfirmed') from None
    need(link['device'] == device and link['addresses'] == [str(a) for a in addresses]
         and re.fullmatch('[0-9a-f]{64}', link['release']), 'management_changed')
    need(invocation == probe.active_service() and components == probe.service_components()
         and probe.file_bytes(status_path, 32) == status
         and (hashes, files) == publication.verified_publication(dest, probe.file_bytes)
         and not journal.exists() and not journal.is_symlink(), 'changed_during_inspection')
    image = 'upgraded' if current == successor else 'original'
    return dict(transaction=txn, revision=revision, generation=generation, invocation=invocation,
                original_sha=original, target_sha=probe.BOOT_BUILDS[original],
                manifest_sha=sha(adoption.encode(reg)), family=family, management=digest(link),
                normal_service=normal['service_sha256'], program=image, binding=enrolled['schema'],
                publication=digest(hashes), helpers=digest({n:v for n,v in hashes.items() if n.endswith('.py')}),
                next_step=ACTIONS[image, enrolled['schema']])


def worker(files, revision, generation):
    pub = module('publication', files['rotation_home_install.py'])
    pub.verify_host()
    return enrollment(module('probe', files['rotation_home_probe.py']), pub,
                      module('adoption', files['adopt_home_linux_node.py']),
                      module('runtime', files['lib/linux_node_runtime.py']),
                      pwd.getpwuid(os.getuid()), revision, generation)


def remote_inspection(files, revision, generation):
    try:
        report = worker(files, revision, generation)
    except Unconfirmed as exc:
        report = dict(issue=str(exc))
    except Exception:
        report = dict(issue='enrollment_unconfirmed')
    print(json.dumps(report, sort_keys=True))


def pack(files, entry):
    source = "__name__='boot_handoff'\n" + program_text() + '\nfiles=' + repr(files) + '\n' + entry
    body = base64.b64encode(zlib.compress(source.encode(), 9))
    need(len(body) <= 96000, 'package_too_large')
    return "import zlib,base64;exec(compile(zlib.decompress(base64.b64decode(" + repr(body) + ")), '<handoff>', 'exec'))"


def destination(registry, transport):
    entry, revision = registry.load()
    address = str(ipaddress.IPv4Address(entry['endpoint']))
    generation = sha(address.encode('ascii'))
    ssh = transport.verified_backup_argv()
    need(ssh[0] == '/usr/bin/ssh' and ssh[-1] == 'lab-linux-backup' and '-T' in ssh
         and 'StrictHostKeyChecking=yes' in ssh and 'BatchMode=yes' in ssh
         and re.fullmatch('[0-9a-f]{64}', revision) and registry.load() == (entry, revision),
         'management_changed')
    route = ssh[:-1]+['-o','ForwardAgent=no','-o','ClearAllForwardings=yes',
                      '-o','ConnectionAttempts=1',ssh[-1]]
    return revision, generation, route


def inspect(registry, transport):
    revision, generation, ssh = destination(registry, transport)
    code = pack(contents(INSPECT), 'remote_inspection(files,'+repr(revision)+','+repr(generation)+')')
    result = subprocess.run(ssh+['/usr/bin/python3 -ISB -'], input=code.encode(), capture_output=True, timeout=50)
    need(result.returncode == 0 and 0 < len(result.stdout) < 2048, 'inspection_unconfirmed')
    need(destination(registry, transport) == (revision, generation, ssh), 'management_changed')
    data = json.loads(result.stdout)
    if isinstance(data, dict) and set(data) == {'issue'}:
        need(data['issue'] in ('publication_pending','publication_lock','publication_incomplete',
                               'node_unconfirmed','owner_changed','unknown_program','binding_changed',
                               'management_unconfirmed','management_changed','changed_during_inspection',
                               'enrollment_unconfirmed'), 'inspection_unconfirmed')
        raise Unconfirmed(data['issue'])
    pins = {'transaction','revision','generation','original_sha','target_sha','manifest_sha',
            'management','normal_service','publication','helpers'}
    need(isinstance(data, dict) and set(data) == pins | {'invocation','family','program','binding','next_step'}
         and all(type(data[k]) is str and re.fullmatch('[0-9a-f]{64}', data[k]) for k in pins)
         and re.fullmatch('[0-9a-f]{32}', data['invocation']) and int(data['invocation'],16)
         and data['revision'] == revision and data['generation'] == generation
         and data['family'] in ('ipv4','ipv6') and type(data['binding']) is int
         and (data['program'],data['binding']) in ACTIONS
         and data['next_step'] == ACTIONS[data['program'], data['binding']], 'inspection_unconfirmed')
    probe = module('probe', contents(INSPECT)['rotation_home_probe.py'])
    need(probe.BOOT_BUILDS.get(data['original_sha']) == data['target_sha'], 'unknown_program')
    return data


def same_window(first, next_read):
    mutable = {'program','binding','publication','helpers','next_step'}
    return {k:v for k,v in first.items() if k not in mutable} == {
        k:v for k,v in next_read.items() if k not in mutable}


def publish(registry, transport, before, direction, files):
    """Authenticated ordinary user, exact prior enrollment, no exports or supplied addresses."""
    revision, generation, ssh = destination(registry, transport)
    need((revision,generation)==(before['revision'],before['generation']), 'management_changed')
    code = pack(files, 'publish_here(files,'+repr(before)+','+repr(direction)+')')
    # The non-privileged publisher validates the live NetworkManager association.
    # Match the enrolled probe: -S would hide Ubuntu's system python3-dbus.
    # Keep -I for user-site / environment isolation. The owner step still uses -ISB.
    result = subprocess.run(ssh+['/usr/bin/python3 -IB -'], input=code.encode(), capture_output=True, timeout=97)
    need(result.returncode==0 and result.stdout==b'home_probe_installed_healthy\n',
         'check_publication_before_retry')
    need(destination(registry, transport)==(revision,generation,ssh), 'management_changed')


def publish_here(files, before, direction):
    current = worker(files, before['revision'], before['generation'])
    need(current==before and direction in ('upgraded','restored'), 'window_changed')
    packet = dict(boot_binding=direction, generation=current['generation'], nonce=secrets.token_hex(16),
                  expected_invocation=current['invocation'],expected_publication=current['publication'])
    for key in ('probe','protocol'):
        body = files['rotation_home_'+key+'.py'].encode()
        packet[key] = base64.b64encode(body).decode()
        packet[key+'_sha'] = sha(body)
    module('publication',files['rotation_home_install.py']).remote_install(packet)


def system_result(action, before):
    if action=='restore':
        return dict(state='boot_original_verified',restored=before['program']=='upgraded',
                    activation='not_performed',headless_verified=False)
    return dict(state='boot_program_verified',resumed=action=='verify',check='boot_profile_verified',
                activation='not_performed',headless_verified=False)


def foreground():
    return all(os.isatty(fd) for fd in (0,1,2)) and os.tcgetpgrp(0)==os.getpgrp()


def owner_system(files, before, action, idle, stamp):
    """Run only from the verified foreground owner package. No data enters on stdin."""
    need(sys.platform=='linux' and os.getuid()==os.geteuid()==0 and foreground(), 'owner_required')
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    os.umask(0o077)
    owner = module('owner',files['lib/linux_boot_owner.py'])
    adoption = module('adoption',files['adopt_home_linux_node.py'])
    installer = module('installer',files['activate_linux_node.py'])
    publisher = module('publisher',files['lib/linux_boot_publish.py'])
    probe = module('probe',files['rotation_home_probe.py'])
    builder = module('builder',files['prepare_linux_boot.py'])
    reference = files['lib/linux_node_runtime.py'].encode()
    provider = files['lib/linux_boot_credential.py'].encode()
    builder.candidate = lambda raw,pin: builder.assemble(raw,pin,reference,provider)
    need(probe.BOOT_BUILDS.get(before['original_sha'])==before['target_sha'], 'unknown_program')
    source = probe.protected_root_bytes(adoption.RUNTIME)
    if before['program']=='original':
        source = builder.candidate(source,before['original_sha'])
    need(sha(source)==before['target_sha'], 'unknown_program')
    runtime = installer.load_runtime(source)
    _,_,reg = owner.confirm_stage(adoption,runtime,before)
    uid = pwd.getpwnam(reg['username']).pw_uid
    need(uid>0 and str(uid)==os.environ.get('SUDO_UID') and reg['username']==os.environ.get('SUDO_USER'),
         'owner_changed')
    window = owner.window_id(before,runtime)
    # Always make this query as the enrolled account, with a clean session
    # environment. No command, path or configuration comes from the plan.
    def authorized(identity, chosen, end):
        if identity!=window or action!=chosen or not foreground() or time.monotonic()>=end:
            return False
        reply = adoption.run(runtime.session(reg)+['/usr/bin/python3','-I','-B','-','inspect-link',before['revision']],
                             data=files['adopt_home_linux_node.py'].encode(),timeout=runtime.boot_timeout(6,end))
        return (digest(json.loads(reply))==before['management'] and idle()==stamp
                and time.monotonic()<end and foreground())
    result = owner.system_step(before,action,installer=installer,adoption=adoption,runtime=runtime,
                               builder=builder,publisher=publisher,probe=probe,authorize=authorized)
    need(digest(result)==digest(system_result(action,before)), 'system_result_unconfirmed')


# Only the owner can authenticate. Leave all three terminal descriptors attached.
# sudo sees a short fixed verifier and the payload pin, never source text or secrets.
VERIFY = """import hashlib,os,stat,sys
try:
    uid=int(os.environ['SUDO_UID'])
    parent=os.stat('.')
    if uid<=0 or parent.st_uid!=uid or stat.S_IMODE(parent.st_mode)!=0o700:
        raise ValueError()
    fd=os.open('boot-owner.py',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_nlink!=1
                or stat.S_IMODE(info.st_mode)!=0o400 or not 0<info.st_size<=524288):
            raise ValueError()
        raw=f.read(info.st_size+1)
    if len(raw)!=info.st_size or hashlib.sha256(raw).hexdigest()!=sys.argv[1]:
        raise ValueError()
    exec(compile(raw,'<owner-maintenance>','exec'),{'__name__':'owner_window'})
except Exception:
    raise SystemExit('BOOT_SYSTEM_UNCONFIRMED') from None
"""


def terminal_step(files, before, action, idle, source):
    need(foreground() and os.getuid()==os.geteuid()!=0, 'owner_required')
    need(worker(files,before['revision'],before['generation'])==before,'window_changed')
    stamp = idle()
    need(stamp is not None, 'idle_unconfirmed')
    raw = (source+'\nfiles='+repr(files)+'\nowner_system(files,'+repr(before)+','+repr(action)
           +',idle,'+repr(stamp)+')\n').encode()
    need(0<len(raw)<=524288,'package_too_large')
    with tempfile.TemporaryDirectory(prefix='rpn-boot-owner-') as path:
        with (Path(path)/'boot-owner.py').open('xb') as stream:
            os.fchmod(stream.fileno(),0o400)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        need(foreground() and idle()==stamp,'window_changed')
        child = subprocess.run(['/usr/bin/sudo','/usr/bin/python3','-I','-S','-B','-c',VERIFY,sha(raw)],
                               cwd=path,timeout=360)
        need(child.returncode==0 and idle()==stamp,'inspect_system_before_retry')


def terminal_call(registry, transport, before, action, idle_source):
    """The trusted Mac owner entry supplies its reviewed project-idle function by value."""
    need(sys.platform=='darwin' and foreground() and os.getuid()==os.geteuid()!=0, 'owner_required')
    revision,generation,ssh = destination(registry,transport)
    need((revision,generation)==(before['revision'],before['generation']) and ssh.count('-T')==1,
         'management_changed')
    ssh[ssh.index('-T')] = '-t'
    source = program_text()+'\n'+idle_source
    body = ("__name__='owner_handoff'\n"+source+'\nfiles='+repr(contents(SYSTEM))
            +'\nterminal_step(files,'+repr(before)+','+repr(action)+',idle,'+repr(source)+')')
    data = base64.b64encode(zlib.compress(body.encode(),9))
    need(len(data)<96000, 'package_too_large')
    code = ("import base64,zlib,sys\ntry:\n exec(compile(zlib.decompress(base64.b64decode("+repr(data)+
            ")), '<owner-handoff>', 'exec'))\nexcept Exception:\n sys.exit('BOOT_HANDOFF_UNCONFIRMED')")
    command = shlex.join(['/usr/bin/python3','-I','-S','-B','-c',code])
    child = subprocess.run(ssh+[command],timeout=390)
    need(child.returncode==0 and foreground() and registry.load()[1]==revision, 'inspect_system_before_retry')
    # The foreground verifier returns zero only for the exact checked system
    # result. The caller will also obtain a fresh independent disk observation.
    return VERIFIED_TERMINAL_EXIT


# This sentinel records the checked foreground exit. It must never be
# serialized or represented as a raw response from the system worker.
VERIFIED_TERMINAL_EXIT = object()


def owner_maintenance(registry, transport, *, receipt, direction, authorize, authenticated):
    """One authorized foreground operation. Authentication is supplied only by the owner launcher."""
    need(direction in ('upgraded','restored'), 'unknown_direction')
    before = inspect(registry,transport)
    need(digest(before)==receipt, 'window_changed')
    if direction=='upgraded':
        need(before['next_step']!='check_before_inverse', 'check_original_transaction')
        action = 'install' if before['program']=='original' else 'verify'
        program, schema = 'upgraded', 2
    else:
        action, program, schema = 'restore', 'original', 1
    files = contents((*INSPECT, 'rotation_home_protocol.py'))
    helpers = digest({name:sha(files[name].encode()) for name in
                      ('rotation_home_probe.py','rotation_home_protocol.py')})
    need(authorize(receipt,direction) is True, 'owner_required')
    try:
        result = authenticated(dict(before),action)
    except Exception:
        raise Unconfirmed('inspect_system_before_retry') from None
    expected = system_result(action,before)
    need(result is VERIFIED_TERMINAL_EXIT or result==expected and digest(result)==digest(expected),
         'inspect_system_before_retry')
    current = inspect(registry,transport)
    need(same_window(before,current) and current['program']==program
         and all(before[k]==current[k] for k in ('binding','publication','helpers')), 'window_changed')
    changed = current['binding']!=schema or current['helpers']!=helpers
    if changed:
        need(authorize(receipt,direction) is True, 'owner_required')
        try:
            publish(registry,transport,current,direction,files)
        except Exception:
            raise Unconfirmed('check_publication_before_retry') from None
        current = inspect(registry,transport)
    need(same_window(before,current) and current['program']==program and current['binding']==schema
         and current['helpers']==helpers, 'check_publication_before_retry')
    return dict(state='boot_files_and_binding_verified',program=program,system_step=action,
                publication_changed=changed,activation='not_performed',headless_verified=False)


def main():
    need(sys.argv[1:] == ['--inspect'], 'inspection_only')
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from lib import patrol_transport, vps_registry
    data = inspect(vps_registry, patrol_transport)
    print(json.dumps(dict(state='enrollment_checked', program=data['program'], binding=data['binding'],
                          next_step=data['next_step'], receipt=digest(data), management_verified=True,
                          system_verified=False, changed=False)))


if __name__ == '__main__':
    try:
        main()
    except Unconfirmed as error:
        print(json.dumps(dict(state='unconfirmed', reason=str(error))))
        raise SystemExit(2)
    except Exception:
        print(json.dumps(dict(state='unconfirmed', reason='inspection_unconfirmed')))
        raise SystemExit(2)
