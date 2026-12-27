"""Bind adapted home routes across rotations. No CLI, credential export or activation.

The Mac can retain the measured stage. Only an independently authorized owner
maintenance loader may invoke system_step with its reviewed modules and backup.
An ordinary activation signature is never a preparation authorization.
"""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import time


FAMILIES = ('ipv4','ipv6')


def require(ok, code='BOOT_ROTATION_CHANGED'):
    if not ok:
        raise ValueError(code)


def digest(value):
    return isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) is not None


def checked_routes(record, transaction, revision):
    """The only part of a staging result retained in the Mac order journal."""
    require(type(record) is dict and set(record)=={'transaction','runtime','source',*FAMILIES}
            and record['transaction']==transaction and record['source']==revision
            and all(digest(record[k]) for k in ('transaction','runtime','source')))
    for family in FAMILIES:
        row=record[family]
        require(type(row) is dict and set(row)=={'config','adapted','manifest'}
                and all(digest(value) for value in row.values()))
    require(all(record['ipv4'][k]!=record['ipv6'][k] for k in record['ipv4']))
    return record


def match_plan(adapter, record, raw):
    plan=json.loads(raw)
    require(adapter.canonical(plan)==raw and adapter.sha(raw)==record['transaction']
            and plan['runtime_sha']==record['runtime'] and plan['source']==record['source']
            and set(plan['profiles'])==set(FAMILIES))
    for role in FAMILIES:
        reg=adapter.validate_registration(plan['profiles'][role])
        require(record[role]['config']==reg['config_sha256']
                and record[role]['manifest']==adapter.sha(adapter.canonical(reg)))
    return plan


def receipt_name(transaction):
    require(digest(transaction))
    return 'boot-rotation-'+transaction+'.json'


def previous_route(adapter, adoption, request):
    """A preparation becomes a rollback reference only after protected confirmation."""
    tx=request['previous']
    require(digest(tx))
    folder=adoption.BASE/tx
    read=adapter.protected
    status=read(folder/'status')
    require(status in (b'confirmed-ipv4',b'confirmed-ipv6'),'BOOT_PREVIOUS_UNCONFIRMED')
    family=status.decode().split('-')[1]
    raw=read(folder/'plan.json')
    plan=json.loads(raw)
    require(adapter.sha(raw)==tx and adapter.canonical(plan)==raw and plan['schema']==1)
    reg=adapter.validate_registration(plan['profiles'][family])
    manifest=adapter.canonical(reg)
    require(adapter.sha(manifest)==request['manifest']
            and read(folder/(family+'.json'))==manifest==read(adoption.MANIFEST),
            'BOOT_PREVIOUS_REGISTRATION')
    if plan['runtime_sha']==request['original']:
        # The first installed generation has a protected owner-window receipt.
        # Its old invocation is evidence, never a new authorization.
        proof=read(folder/'boot-route.json')
        row=json.loads(proof)
        require(set(row)=={'window','expected'} and all(digest(v) for v in row.values())
                and adapter.canonical(row)==proof,'BOOT_ORIGINAL_RECEIPT')
        return row['expected']
    require(plan['runtime_sha']==request['routes']['runtime'],'BOOT_PREVIOUS_RUNTIME')
    proof=read(adoption.BASE/receipt_name(tx))
    row=json.loads(proof)
    require(adapter.canonical(row)==proof and set(row)=={'schema','scope','routes'}
            and row['schema']=='rpn.boot-rotation.v1' and digest(row['scope']))
    routes=checked_routes(row['routes'],tx,plan['source'])
    match_plan(adapter,routes,raw)
    return routes[family]['adapted']


@contextmanager
def transaction_lock(parent, publisher):
    flags=os.O_RDWR|os.O_NONBLOCK|os.O_NOFOLLOW
    with os.fdopen(os.open('lock',flags,dir_fd=parent),'r+b') as lock:
        stamp=publisher._lock_stamp(os.fstat(lock.fileno()))
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        def check():
            require(publisher._lock_stamp(publisher._stat(parent,'lock'))==stamp
                    and publisher._lock_stamp(os.fstat(lock.fileno()))==stamp,'BOOT_LOCK_CHANGED')
        check()
        yield check
        check()


def references(request):
    """One identity for the current authority and one for the immutable receipt."""
    import hashlib
    def encoded(item):
        return (json.dumps(item,sort_keys=True,separators=(',',':'),ensure_ascii=False)+'\n').encode()
    stable=encoded({k:v for k,v in request.items() if k!='invocation'})
    return (hashlib.sha256(b'rpn.boot-rotation.v1\n'+encoded(request)).hexdigest(),
            hashlib.sha256(b'rpn.boot-receipt.v1\n'+stable).hexdigest())


def system_step(request, action, *, installer, adoption, builder, publisher, probe,
                original, authorize):
    """Prepare once, or independently verify all three sealed files before launch.

    The caller supplies the trust-checked original backup, verifies the exact
    machine, order, management path and idle window throughout, and binds a
    distinct authority to (scope, action). Never load code from the staged user.
    """
    publisher._require_root()
    require(action in ('prepare','verify') and callable(authorize))
    require(type(request) is dict and set(request)=={
        'order','machine','previous','manifest','invocation','original','routes'})
    require(all(digest(request[k]) for k in ('order','previous','manifest','original'))
            and all(re.fullmatch('[0-9a-f]{32}',request[k]) and int(request[k],16)
                    for k in ('machine','invocation')))
    # Freeze the caller's values. A change of window requires a new decision.
    encoded=adoption.encode(request)
    request=json.loads(encoded)
    scope,binding=references(request)
    routes=request['routes']
    checked_routes(routes,routes['transaction'],routes['source'])
    txn=routes['transaction']
    require(txn!=request['previous'] and probe.BOOT_BUILDS.get(request['original'])==routes['runtime']
            and adoption.sha(original)==request['original'],'BOOT_BUILD_CHANGED')
    end=time.monotonic()+125
    def permit(deadline):
        limit=min(end,deadline)
        require(time.monotonic()<limit and authorize(scope,action,limit) is True
                and time.monotonic()<limit,'BOOT_ROTATION_UNAUTHORIZED')
    permit(end)
    adapter,_=builder._reviewed_adapter(installer,adoption,original,request['original'],routes['runtime'])
    require(adapter.BOOT_SOURCE=='systemd-host-tpm2-v1' and adapter.MANIFEST==adoption.MANIFEST)
    base=adoption.BASE
    identity=publisher._transaction_directory(base)
    name=receipt_name(txn)
    expected={k:routes[k]['adapted'] for k in FAMILIES}
    # Reusing an immutable preparation is distinct from authorizing this invocation.
    # Never derive the authority callback's scope from the stable receipt.
    receipt=adapter.canonical(dict(schema='rpn.boot-rotation.v1',scope=binding,routes=routes))
    parent=os.open(base,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        def guard(deadline):
            limit=min(deadline,end)
            permit(limit)
            require(os.path.samestat(identity,os.fstat(parent))
                    and os.path.samestat(identity,publisher._transaction_directory(base)))
            require(publisher._stat(parent,txn) is None,'BOOT_ALREADY_SUBMITTED')
            publisher._rotation_idle(parent,adapter,limit)
            publisher._transaction_directory(base/request['previous'])
            prior=previous_route(adapter,adoption,request)
            require(expected.setdefault('previous',prior)==prior,'BOOT_PREVIOUS_CHANGED')
            adapter.boot_timeout(1,limit)
            return True

        def stage():
            old=adapter.validate_registration(json.loads(adapter.protected(adoption.MANIFEST)))
            user=publisher.pwd.getpwnam(old['username'])
            require(user.pw_uid>0 and user.pw_name==old['username'])
            path=adoption.user_dir(Path(user.pw_dir))/txn/'plan.json'
            plan=match_plan(adapter,routes,adoption.own_file(path,user.pw_uid))
            adoption.validate_plan(plan,old,adapter)
            return dict(previous=old,**plan['profiles'])

        with transaction_lock(parent,publisher) as locked:
            guard(end)
            profiles=stage()
            existing=publisher._stat(parent,name) is not None
            if existing:
                publisher._image(parent,name,receipt,0o600)
            elif action=='verify':
                raise ValueError('BOOT_ROTATION_RECEIPT_MISSING')
            locked()
        if not existing:
            def authorized(deadline):
                guard(deadline)
                require(publisher._stat(parent,name) is None,'BOOT_ROTATION_RECEIPT_CHANGED')
                return True
            result=builder.prepare_reviewed(installer,adoption,publisher,original=original,
                original_sha=request['original'],target_sha=routes['runtime'],generation=txn,
                invocation=request['invocation'],manifest_sha=request['manifest'],
                expected=expected,authorize=authorized)
            require(result['state']=='boot_profiles_verified' and result['activated'] is False
                    and result['created']+result['reused']==3)
        # The publisher released the adoption lock. Rejoin it, then independently
        # prove the old and both new routes before publishing an exclusive receipt.
        deadline=min(end,time.monotonic()+30)
        with transaction_lock(parent,publisher) as locked:
            def current():
                guard(deadline)
                locked()
                require(adapter.sha(adapter.protected(adoption.RUNTIME))==routes['runtime'])
                publisher._check_service(adoption,adapter,request['invocation'],deadline)
                require(stage()==profiles)
                adapter.boot_timeout(1,deadline)
            current()
            with_vault=adapter.boot_vault()
            vault=os.open(with_vault,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                fcntl.flock(vault,fcntl.LOCK_EX|fcntl.LOCK_NB)
                stamps={}
                def verify_files():
                    current()
                    require(os.path.samestat(os.fstat(vault),adapter.boot_vault().lstat()))
                    for filename,before in stamps.items():
                        require(publisher._stamp(publisher._stat(vault,filename))==before,'BOOT_FILE_CHANGED')
                for role in ('previous',*FAMILIES):
                    verify_files()
                    reg=profiles[role]
                    filename=adapter.boot_name(reg)+'.cred'
                    stamps[filename]=publisher._stamp(publisher._stat(vault,filename))
                    require(adapter.sha(adapter.boot_check(reg,deadline=deadline))==expected[role],
                            'BOOT_ROTATION_ROUTE_DRIFT')
                verify_files()
                if not existing:
                    publisher._publish(parent,name,receipt,verify_files)
                publisher._image(parent,name,receipt,0o600)
                verify_files()
                os.fsync(parent)
            finally:
                os.close(vault)
        return dict(state='boot_rotation_verified',scope=scope,transaction=txn,
                    reused_receipt=existing,activated=False)
    finally:
        os.close(parent)
