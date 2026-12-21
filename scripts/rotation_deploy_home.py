#!/usr/bin/python3 -I
"""Root-owned lab-root helper. Accept one signed, short-lived, exact home adoption plan."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time

BASE=Path('/usr/local/lib/rpn-home-rotation')
ENTRY=Path('/usr/local/sbin/rpn-rotation-activate')
RULE=Path('/etc/sudoers.d/rpn-home-rotation')
NAMESPACE='rpn.home.rotate.v1'


def require(ok):
    if not ok:
        raise ValueError('home_authority_validation')


def message(txn, issued, machine):
    if not re.fullmatch('[a-f0-9]{64}',txn) or not re.fullmatch('[0-9a-f]{32}',machine) or type(issued)!=int:
        raise ValueError('invalid_authorization_scope')
    return ('rpn.home.rotate.v1\n'+machine+'\n'+txn+'\n'+str(issued)+'\n').encode()


def match_file(path, wanted, mode):
    require(all(p.resolve()==p and p.stat().st_uid==0 and not p.stat().st_mode&0o022 for p in path.parents))
    if path.exists() or path.is_symlink():
        meta=path.lstat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and meta.st_nlink==1
                and stat.S_IMODE(meta.st_mode)==mode and path.read_bytes()==wanted)
        return
    with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode),'wb') as f:
        f.write(wanted)
        os.fchmod(f.fileno(),mode)
        f.flush()
        os.fsync(f.fileno())


def install(packet):
    # This branch is only invoked by the owner's one-time, interactive sudo. The
    # fixed sudoers command cannot reach it or supply Python code.
    require(os.geteuid()==0 and socket.gethostname().split('.')[0]=='lab-root')
    owner=os.environ['SUDO_USER']
    require(re.fullmatch('[a-z_][a-z0-9_-]{0,30}',owner) and pwd.getpwnam(owner).pw_uid>0)
    key=packet['public_key']
    require(re.fullmatch(r'(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9/+]+=*',key))
    BASE.mkdir(mode=0o755,exist_ok=True)
    require(BASE.resolve()==BASE and BASE.stat().st_uid==0 and not BASE.stat().st_mode&0o022)
    match_file(BASE/'adopt.py',base64.b64decode(packet['adopt'],validate=True),0o600)
    match_file(BASE/'allowed_signers',(owner+' namespaces="'+NAMESPACE+'" '+key+'\n').encode(),0o600)
    match_file(ENTRY,base64.b64decode(packet['helper'],validate=True),0o755)
    rule=(owner+' ALL=(root) NOPASSWD: '+str(ENTRY)+' ""\n').encode()
    with tempfile.NamedTemporaryFile(dir=BASE) as test:
        test.write(rule);test.flush()
        subprocess.run(['/usr/sbin/visudo','-c','-f',test.name],capture_output=True,check=True)
    match_file(RULE,rule,0o440)
    print('home_rotation_authority_installed')


def authorize(packet):
    require(os.getuid()==0 and socket.gethostname().split('.')[0]=='lab-root' and len(sys.argv)==1)
    user=os.environ['SUDO_USER']
    require(set(packet)=={'generation','issued','signature'} and pwd.getpwnam(user).pw_uid>0)
    generation, issued=packet['generation'],packet['issued']
    signed=message(generation,issued,Path('/etc/machine-id').read_text().strip())
    require(abs(time.time()-issued)<240)
    raw=base64.b64decode(packet['signature'],validate=True)
    require(len(raw)<16384 and raw.startswith(b'-----BEGIN SSH SIGNATURE-----'))
    with tempfile.NamedTemporaryFile(dir='/run') as sig:
        sig.write(raw);sig.flush()
        subprocess.run(['/usr/bin/ssh-keygen','-Y','verify','-f',str(BASE/'allowed_signers'),
                        '-I',user,'-n',NAMESPACE,'-s',sig.name],input=signed,capture_output=True,check=True,timeout=5)
    entry=BASE/'adopt.py'
    spec=importlib.util.spec_from_file_location('rpn_home_adoption',entry)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    stage=module.user_dir(Path(pwd.getpwnam(user).pw_dir))/generation
    plan=module.own_file(stage/'plan.json',pwd.getpwnam(user).pw_uid)
    require(hashlib.sha256(plan).hexdigest()==generation)
    prior=module.BASE/generation
    if prior.exists():
        require((prior/'plan.json').read_bytes()==plan and (prior/'adopt.py').read_bytes()==entry.read_bytes()
                and (prior/'status').read_text() not in ('restored','prepared'))
    else:
        module.root_action('launch',generation,entry.read_bytes())
    print('home_transaction_launched')


if __name__=='__main__':
    try:
        os.umask(0o077)
        raw=sys.stdin.buffer.read(49153);require(len(raw)<=49152)
        authorize(json.loads(raw))
    except Exception:
        sys.exit('home_rotation_authority_refused')
