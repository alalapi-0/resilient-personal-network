"""System half of a reviewed Linux owner window. No CLI, service restart or privilege launcher."""
import fcntl
import json
import os
import re
import time


class Stop(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Stop(reason)


def window_id(request, adapter):
    # The service invocation is intentionally included. Never recalculate a
    # fresh rollback authorization after a service restart or node change.
    fields = ('transaction', 'revision', 'generation', 'invocation', 'original_sha',
              'target_sha', 'manifest_sha', 'family', 'management', 'normal_service')
    return adapter.sha(adapter.canonical({key:request[key] for key in fields}))


def confirm_stage(adoption, runtime, request):
    name = request['transaction']
    need(isinstance(name,str) and re.fullmatch('[0-9a-f]{64}',name), 'BOOT_STAGE_INVALID')
    folder = adoption.BASE/name
    raw = runtime.protected(folder/'plan.json')
    family = request['family']
    need(family in ('ipv4','ipv6') and runtime.sha(raw)==name and
         runtime.protected(folder/'status')==('confirmed-'+family).encode('ascii'), 'BOOT_STAGE_CHANGED')
    plan = json.loads(raw)
    reg = runtime.validate_registration(plan['profiles'][family])
    manifest = runtime.canonical(reg)
    need(plan['schema']==1 and plan['runtime_sha']==request['original_sha']
         and runtime.sha(plan['addresses'][0].encode('ascii'))==request['generation']
         and runtime.protected(folder/(family+'.json'))==manifest
         and runtime.protected(adoption.MANIFEST)==manifest
         and runtime.sha(manifest)==request['manifest_sha'], 'BOOT_REGISTRATION_CHANGED')
    return folder, plan, reg


def route_pin(adoption, publisher, runtime, request, action, guard):
    """Keep just the approved adapted digest with the existing protected transaction.

    Only a first, authorized original image may measure the expected route.
    A resumed verification or inverse must reuse that exact input even if
    the session has gone away. The digest alone never grants permission.
    """
    folder, plan, reg = confirm_stage(adoption, runtime, request)
    identity = window_id(request, runtime)
    parent = publisher._transaction_directory(adoption.BASE)
    directory = publisher._transaction_directory(folder)
    name = 'boot-route.json'
    with os.fdopen(os.open(adoption.BASE/'lock', os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK),'r+b') as lock:
        stamp = publisher._lock_stamp(os.fstat(lock.fileno()))
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX|fcntl.LOCK_NB)
        base = os.open(adoption.BASE, os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
        try:
            fd = os.open(request['transaction'],os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY,dir_fd=base)
            try:
                def check():
                    guard()
                    need(os.path.samestat(parent,os.fstat(base)) and os.path.samestat(directory,os.fstat(fd))
                         and os.path.samestat(directory,publisher._transaction_directory(folder))
                         and publisher._lock_stamp(publisher._stat(base,'lock'))==stamp
                         and publisher._lock_stamp(os.fstat(lock.fileno()))==stamp, 'BOOT_LOCK_CHANGED')
                    need(confirm_stage(adoption,runtime,request)==(folder,plan,reg), 'BOOT_STAGE_CHANGED')
                    publisher._rotation_idle(base,runtime,deadline)
                deadline = time.monotonic()+90
                check()
                if publisher._stat(fd,name) is None:
                    need(action=='install' and request['program']=='original' and request['binding']==1,
                         'BOOT_ORIGINAL_RECEIPT_REQUIRED')
                    publisher._probe_binding(runtime,deadline,check)
                    address = plan['addresses'][0 if request['family']=='ipv4' else 1]
                    # Exercise the checked route using only the enrolled named credential.
                    expected = adoption.check_profile(runtime,reg,address,plan['management'],plan['addresses'])
                    need(re.fullmatch('[0-9a-f]{64}',expected), 'BOOT_ROUTE_UNCONFIRMED')
                    raw = runtime.canonical(dict(window=identity,expected=expected))
                    check()
                    publisher._publish(fd,name,raw,check)
                raw = runtime.protected(folder/name)
                need(len(raw)<256, 'BOOT_ROUTE_UNCONFIRMED')
                publisher._image(fd,name,raw,0o600)
                value = json.loads(raw)
                need(set(value)=={'window','expected'} and value['window']==identity
                     and re.fullmatch('[0-9a-f]{64}',value['expected'])
                     and runtime.canonical(value)==raw, 'BOOT_ROUTE_APPROVAL_CHANGED')
                check()
                return value['expected'], raw
            finally:
                os.close(fd)
        finally:
            os.close(base)


def system_step(request, action, *, installer, adoption, runtime, builder, publisher, probe, authorize):
    """Called after owner authentication by the approved loader with its live window guard.

    authorize must independently enforce owner, current physical management,
    approved action and idle/backup checks for the remaining deadline.
    """
    publisher._require_root()
    need(action in ('install','verify','restore') and runtime.BOOT_SOURCE=='systemd-host-tpm2-v1' and
         type(request['binding']) is int and request['binding'] in (1,2) and
         request['program'] in ('original','upgraded') and
         probe.BOOT_BUILDS.get(request['original_sha'])==request['target_sha']
         and (action!='verify' or request['program']=='upgraded')
         and (action!='install' or request['binding']==1 and request['program']=='original'),
         'BOOT_ACTION_CHANGED')
    identity = window_id(request,runtime)
    limit = time.monotonic()+270
    def permitted(end):
        need(time.monotonic()<min(limit,end) and authorize(identity,action,min(limit,end)) is True,
             'BOOT_AUTHORITY_CHANGED')
        need(probe.active_service()==request['invocation'], 'BOOT_SERVICE_CHANGED')
        components = probe.service_components()
        expected = [*components[:-1],[components[-1][0],request['original_sha']]]
        need(probe.service_digest(expected)==request['normal_service'] and
             components[-1][1] in (request['original_sha'],request['target_sha']), 'BOOT_SERVICE_CHANGED')
        return True
    def before():
        permitted(limit)
        selected = request['original_sha'] if request['program']=='original' else request['target_sha']
        need(runtime.sha(runtime.protected(adoption.RUNTIME))==selected, 'BOOT_PROGRAM_CHANGED')
    before()
    expected, receipt = route_pin(adoption,publisher,runtime,request,action,before)
    before()
    route = adoption.BASE/request['transaction']/'boot-route.json'
    def approved(end):
        permitted(end)
        confirm_stage(adoption,runtime,request)
        need(runtime.protected(route)==receipt, 'BOOT_ROUTE_APPROVAL_CHANGED')
        return time.monotonic()<min(end,limit)
    if request['program']=='original':
        original = runtime.protected(adoption.RUNTIME)
    else:
        pin = runtime.sha(runtime.canonical([request['original_sha'],request['target_sha'],
                         request['manifest_sha'],request['invocation'],expected]))
        original = runtime.protected(adoption.BASE/('boot-'+pin+'.original'))
    need(runtime.sha(original)==request['original_sha'], 'BOOT_BACKUP_CHANGED')
    opts = dict(original=original, original_sha=request['original_sha'], target_sha=request['target_sha'],
                invocation=request['invocation'], manifest_sha=request['manifest_sha'],
                expected=dict(previous=expected), authorize=approved)
    operation = {'install':builder.install_reviewed, 'verify':builder.recheck_reviewed,
                 'restore':builder.restore_reviewed}[action]
    answer = operation(installer,adoption,publisher,**opts)
    need(approved(limit), 'BOOT_AUTHORITY_CHANGED')
    result_sha = request['original_sha'] if action=='restore' else request['target_sha']
    need(runtime.sha(runtime.protected(adoption.RUNTIME))==result_sha, 'BOOT_PROGRAM_CHANGED')
    return answer
