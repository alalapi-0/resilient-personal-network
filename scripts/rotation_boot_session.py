"""Read the confirmed home selection and the independent management link for one rotation.

The public command only observes metadata. No keyring, signing, activation, or
privileged command is available through it.
"""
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


def need(value):
    if not value:
        raise ValueError('boot_session_unconfirmed')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) is not None


def identity(value):
    return sha(json.dumps(value,sort_keys=True,separators=(',',':')).encode())


def snapshot(probe,publication,adoption,runtime,account,revision,previous,managed):
    """Read as the enrolled user. Never infer the active proxy from a migrated SSH endpoint."""
    need(all(digest(key) for key in (revision,previous,managed)))
    home=Path(account.pw_dir)
    folder=home/'.local/lib/rpn-rotation'
    journal=folder/'home-publication.json'
    lock=folder/'home-install.lock'
    need(probe.file_bytes(lock,32)==b'')
    with os.fdopen(os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        st=os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_uid==account.pw_uid==os.getuid()
             and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1)
        fcntl.flock(stream,fcntl.LOCK_SH|fcntl.LOCK_NB)

        def confirmed():
            need(not os.path.lexists(journal) and os.path.samestat(st,lock.lstat())
                 and st.st_ctime_ns==lock.lstat().st_ctime_ns)
            invocation=probe.active_service()
            hashes,files=publication.verified_publication(folder,probe.file_bytes)
            need(set(hashes)==publication.NAMES-{'home-install.json'})
            enrolled=probe.check_binding(json.loads(files[folder/'home-binding.json']),previous)
            txn=enrolled['transaction']
            plan=probe.stage_plan(home,txn)
            addresses=plan['addresses']
            need(plan['schema']==1 and len(addresses)==2 and sha(addresses[0].encode('ascii'))==previous)
            status=probe.file_bytes(adoption.user_dir(home)/txn/'reply/status',32)
            need(status in (b'confirmed-ipv4',b'confirmed-ipv6'))
            family=status.decode().split('-')[1]
            reg=runtime.validate_registration(plan['profiles'][family])
            need(reg['username']==account.pw_name and reg['profile']=='home-'+reg['config_sha256'][:24])
            components=probe.service_components()
            active=components[-1][1]
            expected,_,_=probe.binding_options(previous,enrolled['proxy_port'],txn,plan['runtime_sha'],components)
            need(expected==enrolled)
            builds=probe.BOOT_BUILDS
            if active in builds:
                original=active
                need(plan['runtime_sha']==original and enrolled['schema']==1)
            else:
                original,=[before for before,after in builds.items() if active==after]
                need((enrolled['schema']==2 and plan['runtime_sha']==original)
                     or (enrolled['schema']==1 and plan['runtime_sha']==active))
            return dict(previous=txn,manifest=sha(adoption.encode(reg)),invocation=invocation,
                        runtime=active,original=original,family=family,binding=enrolled['schema'],
                        publication=identity(hashes),service=enrolled['service_sha256'],
                        interface=plan['management']['device'],addresses=addresses)

        first=confirmed()
        link=adoption.old_link(revision)
        need(link['device']==first['interface'] and digest(link['release'])
             and sha(link['addresses'][0].encode('ascii'))==managed
             and (link['addresses']==first['addresses'] if previous==managed
                  else not set(link['addresses']).intersection(first['addresses'])))
        need(first==confirmed() and not os.path.lexists(journal)
             and os.path.samestat(st,lock.lstat()) and st.st_ctime_ns==lock.lstat().st_ctime_ns)
    first.pop('interface')
    first.pop('addresses')
    machine=probe.protected_root_bytes(Path('/etc/machine-id')).strip()
    need(re.fullmatch(b'[0-9a-f]{32}',machine) and int(machine,16))
    return dict(first,source=revision,management=identity(link),machine=sha(machine)[:32],
                prior_egress=previous,management_egress=managed)


def remote(files,revision,previous,managed):
    # module() is part of the reviewed inspection bootstrap and takes only the
    # four fixed program sources supplied by the local maintenance package.
    publication=module('publication',files['rotation_home_install.py'])
    publication.verify_host()
    return snapshot(module('probe',files['rotation_home_probe.py']),publication,
                    module('adoption',files['adopt_home_linux_node.py']),
                    module('runtime',files['lib/linux_node_runtime.py']),
                    pwd.getpwuid(os.getuid()),revision,previous,managed)


def validate(view,revision,previous,managed,builds):
    hashes={'previous','manifest','runtime','original','publication','service',
            'source','management','prior_egress','management_egress'}
    need(type(view) is dict and set(view)==hashes|{'machine','invocation','family','binding'}
         and all(digest(view[k]) for k in hashes)
         and all(isinstance(view[k],str) and re.fullmatch('[0-9a-f]{32}',view[k]) and int(view[k],16)
                 for k in ('invocation','machine'))
         and view['source']==revision and view['prior_egress']==previous
         and view['management_egress']==managed and view['family'] in ('ipv4','ipv6')
         and type(view['binding']) is int and view['binding'] in (1,2)
         and view['original'] in builds
         and (view['runtime']==builds[view['original']]
              or view['runtime']==view['original'] and view['binding']==1))
    return view


def inspect(registry,transport,*,previous=None,managed=None):
    import maintain_linux_boot as maintenance
    import rotation_home_probe as probe
    revision,current,ssh=maintenance.destination(registry,transport)
    if previous is None and managed is None:
        previous=managed=current
    need(digest(previous) and managed==current)
    args=','.join(repr(x) for x in (revision,previous,managed))
    # Isolate this reader from the inspection bootstrap's names.
    source=Path(__file__).read_text()
    entry=("session=module('session',"+repr(source)+")\nsession.module=module\n"
           "print(json.dumps(session.remote(files,"+args+")))")
    program=maintenance.pack(maintenance.contents(maintenance.INSPECT),entry)
    result=subprocess.run(ssh+['/usr/bin/python3 -ISB -'],input=program.encode(),capture_output=True,timeout=50)
    need(result.returncode==0 and 0<len(result.stdout)<2048)
    need(maintenance.destination(registry,transport)==(revision,current,ssh))
    return validate(json.loads(result.stdout),revision,previous,current,probe.BOOT_BUILDS)



def order_view(state,registry,transport):
    """Read the old proxy generation separately from the current management generation."""
    from rotation_boot_transition import checked_routes
    import rotation_home_probe as probe
    old=state['previous_egress_sha256']
    active,revision=registry.load()
    managed=sha(active['endpoint'].encode('ascii'))
    need(type(state['management_first']) is bool and digest(old)
         and state['management_first']==(old!=managed))
    routes=checked_routes(state['home_routes'],state['home_txn'],revision)
    need(routes['runtime'] in probe.BOOT_BUILDS.values())
    view=inspect(registry,transport,previous=old,managed=managed)
    validate(view,revision,old,managed,probe.BOOT_BUILDS)
    need(view['runtime']==routes['runtime'] and view['previous']!=state['home_txn']
         and registry.load()==(active,revision))
    return view


def request_for(state,view):
    """Return only the non-secret inputs of the existing owner preparation function."""
    from rotation_boot_transition import checked_routes
    import rotation_home_probe as probe
    routes=checked_routes(state['home_routes'],state['home_txn'],view['source'])
    validate(view,routes['source'],state['previous_egress_sha256'],view['management_egress'],probe.BOOT_BUILDS)
    need(state['stage']=='home_apply' and digest(state['generation'])
         and routes['runtime']==view['runtime']==probe.BOOT_BUILDS[view['original']]
         and routes['transaction']!=view['previous']
         and type(state['management_first']) is bool
         and state['management_first']==(view['prior_egress']!=view['management_egress']))
    return dict(order=state['generation'],routes=routes,
                **{k:view[k] for k in ('machine','previous','manifest','invocation','original')})


def context_for(view):
    # The stable reference can survive a new service instance. Authorization
    # for the current instance is separately bound to the full request scope.
    return identity({k:v for k,v in view.items() if k!='invocation'})


def reconcile(deploy,root,folder,receipt,state,peer):
    """Inside advance.lock. Only a separately authorized owner channel may submit.

    The channel is supplied by the trusted calling program, never the CLI, user
    plan or progress journal. It owns authentication and fresh permission checks.
    Unknown results only allow verification against the same protected receipt.
    """
    import rotation_boot_transition as transition
    from finish_home_linux_node import read_status

    txn=state['home_txn']
    need(state['stage']=='home_apply' and deploy.launch_time(state) is None
         and state['generation']==deploy.trust.generation(receipt['order_tag']))
    def guard(progress):
        need(deploy.current(root)==receipt and deploy.read(folder,'progress.json')==progress)
    guard(state)
    view=order_view(state,deploy.reg,deploy.patrol_transport)
    request=request_for(state,view)
    scope,binding=transition.references(request)
    context=context_for(view)
    marker=dict(transaction=txn,binding=binding,context=context)
    prior=state.get('home_preparation')
    if prior==dict(state='unclaimed',order=state['generation'],transaction=txn):
        need(view['invocation']==state['home_invocation'])
        action='prepare'
    else:
        need(type(prior) is dict and prior.get('state') in ('claimed','verified')
             and digest(prior.get('scope')) and prior==dict(marker,state=prior['state'],scope=prior['scope']))
        action='verify'
    def idle():
        transport=deploy.patrol_transport.verified_backup_argv()
        need(read_status(transport,txn,'',0)=='pending')
        need(deploy.service_state(transport,txn)==dict(inactive=True,invocation=view['invocation']))
        deploy.owner_clear(transport)
    idle()
    need(peer.permitted(scope,context,action) is True)
    guard(state)
    if action=='prepare':
        state=dict(state,home_preparation=dict(marker,state='claimed',scope=scope))
        deploy.store(folder,'progress.json',state)
    guard(state)
    # Pass immutable copies. Never persist a signature, transport handle or input configuration.
    answer=peer.exchange(json.loads(json.dumps(request)),json.loads(json.dumps(view)),action)
    need(type(answer) is dict and set(answer)=={'state','scope','transaction','activated','reused_receipt'}
         and answer['state']=='boot_rotation_verified' and answer['scope']==scope
         and answer['transaction']==txn and answer['activated'] is False
         and type(answer['reused_receipt']) is bool
         and (action!='verify' or answer['reused_receipt']))
    guard(state)
    need(order_view(state,deploy.reg,deploy.patrol_transport)==view)
    idle()
    need(peer.permitted(scope,context,action) is True)
    guard(state)
    verified=dict(state,home_preparation=dict(marker,state='verified',scope=scope))
    if verified!=state:
        deploy.store(folder,'progress.json',verified)
    guard(verified)
    return dict(status='verified',stage='home_preparation',generation=state['generation'],
                action=action,activated=False)



def retained_program(adoption,publisher,view):
    """Use only the unique, identical protected swap/backup pair from the installed upgrade."""
    from contextlib import ExitStack
    directory=adoption.RUNTIME.parent
    root=adoption.BASE
    with ExitStack() as cleanup:
        def opened(path):
            expected=publisher._transaction_directory(path)
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            cleanup.callback(os.close,fd)
            need(os.path.samestat(expected,os.fstat(fd)))
            return fd
        live=opened(directory)
        saved=opened(root)
        slot,=[n for n in os.listdir(live) if re.fullmatch(r'\.boot-[0-9a-f]{64}\.swap',n)]
        backup=slot[1:-len('.swap')]+'.original'
        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
        with os.fdopen(os.open(backup,flags,dir_fd=saved),'rb') as file:
            stamp=publisher._stamp(os.fstat(file.fileno()))
            original=file.read(131073)
        need(0<len(original)<=131072 and sha(original)==view['original'])
        need(publisher._image(saved,backup,original,0o600)==stamp)
        other=publisher._image(live,slot,original)
        need(other[:2]!=stamp[:2])
        return original,(stamp,other)


def system_exchange(request,view,action,*,modules,authority):
    """System-side call for a separately authenticated program, never a command shell.

    The loader provides reviewed modules, not module paths from an order. It must
    own a live order/idle/management guard. This function cannot grant authority,
    install software, alter a service, or activate the prepared network.
    """
    import time
    publisher=modules.publisher
    publisher._require_root()
    probe=modules.probe
    adoption=modules.adoption
    transition=modules.transition
    need(action in ('prepare','verify'))
    view=json.loads(json.dumps(view))
    request=json.loads(json.dumps(request))
    routes=request['routes']
    validate(view,routes['source'],view['prior_egress'],view['management_egress'],probe.BOOT_BUILDS)
    need(routes['runtime']==view['runtime']==probe.BOOT_BUILDS[view['original']]
         and all(request[k]==view[k] for k in ('machine','previous','manifest','invocation','original')))
    scope,_=transition.references(request)
    context=context_for(view)
    limit=time.monotonic()+125

    def current(deadline):
        bound=min(deadline,limit)
        need(time.monotonic()<bound and authority.permitted(scope,context,action,bound) is True)
        need(sha(probe.protected_root_bytes(Path('/etc/machine-id')).strip())[:32]==view['machine'])
        need(probe.active_service()==view['invocation'])
        components=probe.service_components()
        need(components[-1][1]==view['runtime'] and probe.service_digest(components)==view['service'])
        # This is an independently measured view, including the SSH path, user
        # publication and selected family. Never echo values out of the request.
        need(authority.observe(bound)==view and time.monotonic()<bound)

    current(limit)
    original,stamps=retained_program(adoption,publisher,view)
    def authorize(identity,chosen,deadline):
        need((identity,chosen)==(scope,action))
        current(deadline)
        need(retained_program(adoption,publisher,view)==(original,stamps))
        return time.monotonic()<min(limit,deadline)
    result=transition.system_step(request,action,installer=modules.installer,adoption=adoption,
        builder=modules.builder,publisher=publisher,probe=probe,original=original,authorize=authorize)
    need(authorize(scope,action,limit))
    return result


if __name__=='__main__':
    if sys.argv[1:]!=['--inspect'] or sys.platform!='darwin' or not os.geteuid()==os.getuid()>0:
        raise SystemExit('Expected Mac owner account with --inspect')
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from lib import patrol_transport,vps_registry
    try:
        view=inspect(vps_registry,patrol_transport)
    except Exception:
        print(json.dumps(dict(state='unconfirmed',changed=False)))
        raise SystemExit(2)
    print(json.dumps(dict(state='selection_matched',binding=view['binding'],
                     reader='original' if view['original']==view['runtime'] else 'sealed',
                     management_verified=True,system_verified=False,changed=False)))
