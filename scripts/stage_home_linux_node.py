#!/usr/bin/env python3
"""Stage both verified families in the home user's Secret Service, preserving the old tunnel."""
import argparse
import base64
import json
import os
from pathlib import Path
import pwd
import re
import resource
import shlex
import subprocess
import sys
import zlib


def packet_sources(adopt):
    program = ('import base64,zlib;exec(compile(zlib.decompress(base64.b64decode('+
               repr(base64.b64encode(zlib.compress(Path(__file__).read_bytes())).decode())+
               ')),"<stage>","exec"))')
    return program, base64.b64encode(adopt).decode()


class LinkInterrupted(RuntimeError):
    """A management connection dropped without returning a worker reply."""


def check_connection(result):
    # ssh also exits 255 on authentication and trust errors. Never classify
    # those, an application error, or a partial receipt as a retryable read.
    if result.returncode==255 and not result.stdout:
        lines=result.stderr.lower().splitlines()
        if lines and any(reason in lines[-1] for reason in (
                b'broken pipe', b'connection reset by peer', b'connection timed out')):
            raise LinkInterrupted('HOME_CONNECTION_INTERRUPTED')


def hidden_remote(data, args=('stage',)):
    from lib import patrol_transport
    return exchange(patrol_transport.verified_backup_argv(),args,data,145)


def exchange(ssh,args,data,timeout):
    code, adopt = packet_sources(Path(__file__).with_name('adopt_home_linux_node.py').read_bytes())
    command=shlex.join(['/usr/bin/python3','-I','-B','-c',code,'--worker',*args])
    result=subprocess.run(ssh+[command], input=json.dumps(dict(data,adopt=adopt)).encode(),
                          capture_output=True,timeout=timeout,
                          env=dict(os.environ,SSH_ASKPASS_REQUIRE='never'),start_new_session=True)
    check_connection(result)
    if result.returncode or len(result.stdout)>1024*1024:
        safe=result.stderr.decode(errors='ignore').splitlines()
        reason=next((s for s in reversed(safe) if re.fullmatch('HOME_[A-Z_]{1,70}',s)), 'HOME_STAGE_FAILED')
        raise RuntimeError(reason)
    report=json.loads(result.stdout)
    if not isinstance(report,dict) or not re.fullmatch('[0-9a-f]{64}',report.get('generation','')):
        raise RuntimeError('HOME_RECEIPT_INVALID')
    return report


def local(args):
    from check_home_candidate import candidate_addresses,read_object
    from lib import secure_client,vps_registry
    if args.confirm:
        return hidden_remote({},('confirm',args.confirm))
    if sys.stdin.isatty() or not args.candidate:
        raise RuntimeError('HOME_CANDIDATE_PIPE_REQUIRED')
    addresses=candidate_addresses(args.candidate)
    node=secure_client.validate_node(read_object(sys.stdin.buffer))
    if node['host']!=addresses[0]:
        raise RuntimeError('HOME_ENDPOINT_CHANGED')
    _,registry_sha=vps_registry.load()
    cfg=secure_client.derive_profiles(node)['profiles']['singbox-linux-tun']
    return hidden_remote(dict(config=cfg,addresses=addresses,registry=registry_sha))


def worker(action, token=None):
    packet=json.load(sys.stdin.buffer)
    source=base64.b64decode(packet.pop('adopt'),validate=True)
    ns={'__name__':'home_adoption'}
    exec(compile(source,'<home-adoption>','exec'),ns)
    need,encode,sha,write=map(ns.get,['need','encode','sha','write'])
    need(os.getuid()!=0 and bool(os.environ.get('SSH_CONNECTION')),'OWNER_SSH_REQUIRED')
    account=pwd.getpwuid(os.getuid())
    root=ns['user_dir'](Path(account.pw_dir))
    if action=='confirm':
        need(re.fullmatch('[0-9a-f]{64}',token) and not packet,'INVALID_TRANSACTION')
        folder=root/token
        plan=ns['own_file'](folder/'plan.json',os.getuid())
        need(sha(plan)==token,'STAGE_DRIFT')
        p=json.loads(plan)
        need(ns['old_link'](p['source'])==p['management'],'OLD_MANAGEMENT_CHANGED')
        reply=folder/'reply'
        uid=os.getuid()
        def pending():
            state=ns['own_file'](reply/'status',uid)
            need(state in (b'awaiting-ipv4',b'awaiting-ipv6'),'NO_PENDING_CONFIRMATION')
            challenge=ns['own_file'](reply/'challenge',uid)
            need(re.fullmatch(b'[0-9a-f]{40}',challenge),'NO_PENDING_CONFIRMATION')
            return state,challenge
        state,challenge=pending()
        ns['verify_network'](p['addresses'][0])
        need(pending()==(state,challenge),'CONFIRMATION_CHANGED')
        accepted=reply/'accepted'
        if not os.path.lexists(accepted):
            write(accepted,challenge)
        need(ns['own_file'](accepted,uid)==challenge,'CONFIRMATION_CHANGED')
        print(json.dumps({'generation':token,'external_check':'passed','confirmation':'delivered'}))
        return
    need(action=='stage' and token is None,'INVALID_TRANSACTION')
    adapter=ns['runtime']()
    addr=packet['addresses']
    need(len(addr)==2 and [ns['ipaddress'].ip_address(a).version for a in addr]==[4,6] and
         all(ns['ipaddress'].ip_address(a).is_global for a in addr),'INVALID_ADDRESSES')
    old=ns['old_link'](packet['registry'])
    if packet.get('management_first') is True:
        # The independently verified new management tunnel was adopted before
        # this plan because the predecessor was unreachable on both families.
        need(addr==old['addresses'],'NEW_MANAGEMENT_GENERATION_MISMATCH')
    else:
        need(not set(addr).intersection(old['addresses']),'CANDIDATE_EQUALS_PRODUCTION')
    plan=dict(schema=1,addresses=addr,source=packet['registry'],management=old,profiles={},
              runtime_sha=sha(ns['RUNTIME'].read_bytes()))
    adapted={}
    for k,address in zip(('ipv4','ipv6'),addr):
        cfg=ns['routed_profile'](packet['config'],address,old['addresses']+addr,old['device'])
        digest=sha(encode(cfg))
        reg=dict(schema='rpn.linux-node.v1', username=account.pw_name,profile='home-'+digest[:24],
                 config_sha256=digest,bootstrap_sha256=sha(adapter.protected(adapter.BOOTSTRAP)),
                 binary_sha256=sha(adapter.protected(adapter.BINARY)))
        status=adapter.keyring_status(adapter.session(reg),reg)
        if status=='absent':
            adapter.store(reg,encode(cfg))
        else:
            need(status=='one_unlocked','CREDENTIAL_UNVERIFIED')
        adapted[k]=ns['check_profile'](adapter,reg,address,old,addr)
        plan['profiles'][k]=reg
    raw=encode(plan); generation=sha(raw)
    root.mkdir(mode=0o700,exist_ok=True)
    folder=root/generation
    folder.mkdir(mode=0o700,exist_ok=True)
    (folder/'reply').mkdir(mode=0o700,exist_ok=True)
    for path in (root,folder,folder/'reply'):
        need(path.resolve()==path and path.stat().st_uid==os.getuid() and path.stat().st_mode & 0o777==0o700,
             'UNSAFE_STAGE')
    write(folder/'plan.json',raw)
    write(folder/'adopt.py',source)
    # Bind the exact reviewed source that will be frozen in root-owned storage at launch.
    loader=("from pathlib import Path;import hashlib,sys;p=Path(sys.argv.pop(1));s=p.read_bytes();"
            "assert hashlib.sha256(s).hexdigest()=="+repr(sha(source))+";"
            "exec(compile(s,str(p),'exec'),dict(__name__='__main__',REVIEWED_SOURCE=s))")
    command=['/usr/bin/sudo','-p','请输入家庭 Linux 用户 %p 的登录密码（输入隐藏，按回车）：','/usr/bin/python3','-I','-B','-c',loader,str(folder/'adopt.py'),'launch',generation]
    # The wrapper is a convenience for the owner; sudo itself still verifies the frozen digest.
    wrapper=folder/'activate.sh'
    write(wrapper,('#!/bin/sh\nset -eu\n'+shlex.join(command)+
                  '\nprintf \'%s\\n\' \'已提交切换，正在等待 Mac 验证。\'\n').encode())
    wrapper.chmod(0o700)
    result={'generation':generation,'profiles':'checked','production':'unchanged'}
    if packet.get('measure_routes') is True:
        # Do not change the activation plan or export the adapted configuration.
        # The coordinator must bind these measurements to the exact staged bytes.
        result['routes']=dict(transaction=generation,source=plan['source'],runtime=plan['runtime_sha'],
            **{k:dict(adapted=adapted[k],config=reg['config_sha256'],manifest=sha(encode(reg)))
               for k,reg in plan['profiles'].items()})
    print(json.dumps(result))


if __name__=='__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try:
        if sys.argv[1:2]==['--worker']:
            worker(*sys.argv[2:])
        else:
            sys.path.insert(0,str(Path(__file__).resolve().parent))
            parser=argparse.ArgumentParser(description=__doc__)
            group=parser.add_mutually_exclusive_group(required=True)
            group.add_argument('--candidate',type=Path)
            group.add_argument('--confirm')
            print(json.dumps(local(parser.parse_args())))
    except Exception as exc:
        name=str(exc)
        print('HOME_'+name.removeprefix('HOME_') if re.fullmatch('[A-Z_]{1,70}',name) else 'HOME_STAGE_FAILED',
              file=sys.stderr)
        sys.exit(1)
