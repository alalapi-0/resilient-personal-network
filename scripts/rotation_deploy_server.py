"""First deployment worker, delivered over a freshly pinned root SSH session."""
import base64
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tarfile
import urllib.request

FILES = ('lib/secure_vps.py', 'switch_new_vps_backend.py', 'harden_new_vps.py',
         'xray_server_vless_reality.json.template', 'rpn-xray.service.template')
STATE = Path('/var/lib/resilient-personal-network/secure-install.json')


def need(value):
    if not value:
        raise ValueError('deployment_preimage_or_ownership_changed')


def run(args, timeout=60, env=None):
    r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
                       env=env, check=True)
    return r.stdout


def write_once(path, raw):
    if path.exists() or path.is_symlink():
        need(path.is_file() and not path.is_symlink() and path.read_bytes() == raw)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent) as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
        os.link(f.name,path)


def validate_release(policy):
    need(isinstance(policy,dict) and set(policy)=={'xray','xray_sha256','singbox','singbox_sha256','server_name'})
    need(re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+',policy['xray']) and
         re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',policy['singbox']))
    for k in ('xray_sha256','singbox_sha256'):
        need(re.fullmatch('[a-f0-9]{64}',policy[k]))
    need(re.fullmatch(r'(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}',policy['server_name']))
    return policy


def archive(path, url, expected):
    if not path.exists():
        temp=path.with_suffix('.part')
        # Only this private root-owned deployment directory can contain a stale download.
        temp.unlink(missing_ok=True)
        total=0
        hasher=hashlib.sha256()
        with urllib.request.urlopen(url,timeout=20) as src, temp.open('xb') as out:
            while True:
                chunk=src.read(1024*1024)
                if not chunk: break
                total+=len(chunk)
                need(total<=160*1024*1024)
                out.write(chunk)
                hasher.update(chunk)
        need(hasher.hexdigest()==expected)
        os.replace(temp,path)
    need(not path.is_symlink() and hashlib.sha256(path.read_bytes()).hexdigest()==expected)


def worker(packet):
    gen=packet['generation']
    need(os.getuid()==0 and re.fullmatch('[a-f0-9]{64}',gen))
    local=os.environ['SSH_CONNECTION'].split()[2]
    need(ipaddress.ip_address(local)==ipaddress.IPv4Address(packet['ipv4']))
    p=validate_release(packet['release'])
    os.umask(0o077)
    root=Path('/root/.local/share/rpn-rotation-deploy')/gen
    root.mkdir(parents=True,exist_ok=True,mode=0o700)
    need(all(x.resolve()==x and x.stat().st_uid==0 and not x.stat().st_mode & 0o022 for x in (root,*root.parents)))
    import fcntl
    with (root/'worker.lock').open('ab') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        phase(root,gen,p,packet)


def phase(root,gen,p,packet):
    files=packet['files']
    need(set(files)==set(FILES))
    (root/'lib').mkdir(mode=0o700,exist_ok=True)
    for name,encoded in files.items():
        raw=base64.b64decode(encoded,validate=True);need(0<len(raw)<=200000)
        write_once(root/name,raw)
    write_once(root/'release.json',json.dumps(p,sort_keys=True).encode())
    receipt=root/'preflight.json'
    if not receipt.exists():
        run(['/usr/bin/python3','-I','-B',str(root/'lib/secure_vps.py'),'preflight'])
        need(not STATE.exists())
        backup=root/'firewall-and-ssh.before.tar'
        if not backup.exists():
            with tempfile.NamedTemporaryFile(dir=root) as temp:
                with tarfile.open(fileobj=temp,mode='w') as tar:
                    for path in ('/etc/ufw','/etc/default/ufw','/etc/ssh/sshd_config','/etc/ssh/sshd_config.d'):
                        tar.add(path,arcname=path.lstrip('/'))
                temp.flush()
                os.fsync(temp.fileno())
                os.link(temp.name,backup)
        with tarfile.open(backup) as tar:
            need(all(tar.getmember(k).isfile() for k in ('etc/ssh/sshd_config','etc/default/ufw','etc/ufw/user.rules','etc/ufw/user6.rules')))
        # Backup checksum binds all subsequent re-entry to this candidate's baseline.
        write_once(receipt,hashlib.sha256(backup.read_bytes()).hexdigest().encode())
    need(receipt.read_text()==hashlib.sha256((root/'firewall-and-ssh.before.tar').read_bytes()).hexdigest())
    if not STATE.exists():
        xray=root/'xray.zip'
        archive(xray,'https://github.com/XTLS/Xray-core/releases/download/'+p['xray']+'/Xray-linux-64.zip',p['xray_sha256'])
        env=dict(os.environ)
        env['NODE_HOST']=packet['ipv4']
        env['NODE_NAME']='rpn-'+gen[:12]
        env['XRAY_SERVER_NAME']=p['server_name']
        run(['/usr/bin/python3','-I','-B',str(root/'lib/secure_vps.py'),'apply','--dual-stack',
             '--archive',str(xray),'--version',p['xray'],'--sha256',p['xray_sha256'],
             '--server-template',str(root/FILES[-2]),'--unit-template',str(root/FILES[-1])],timeout=140,env=env)
    installed=json.loads(STATE.read_bytes())
    need(installed['archive_sha256']==p['xray_sha256'] and installed['version']==p['xray'])
    # The deployed image can ship either enabled (with SSH already allowed) or pristine inactive UFW.
    import shutil
    ufw=shutil.which('ufw',path='/usr/sbin:/sbin')
    need(ufw)
    if run([ufw,'status']).strip()==b'Status: inactive':
        # Refuse to enable an existing user's custom inactive firewall.
        existing=run([ufw,'show','added']).decode().splitlines()
        need(not any(l.startswith('ufw ') and l!='ufw allow 22/tcp' for l in existing))
        run([ufw,'allow','22/tcp'])
        run([ufw,'--force','enable'])
    hardened=STATE.parent/'hardening/applied.json'
    if not hardened.exists():
        run(['/usr/bin/python3','-I','-B',str(root/'harden_new_vps.py'),'--publickey-login-verified'])
    if 'active_backend' not in installed:
        sb=root/'singbox.tar.gz'
        archive(sb,'https://github.com/SagerNet/sing-box/releases/download/v'+p['singbox']+'/sing-box-'+p['singbox']+'-linux-amd64.tar.gz',p['singbox_sha256'])
        run(['/usr/bin/python3','-I','-B',str(root/'switch_new_vps_backend.py'),'--archive',str(sb),
             '--version',p['singbox'],'--sha256',p['singbox_sha256']],timeout=130)
    installed=json.loads(STATE.read_bytes())
    need(installed['active_backend']=='sing-box' and installed['active_archive_sha256']==p['singbox_sha256'])
    node=json.loads(run(['/usr/bin/python3','-I','-B',str(root/'lib/secure_vps.py'),'export-client']))
    need(node['host']==packet['ipv4'] and node['name']=='rpn-'+gen[:12])
    port=str(node['port'])
    run([ufw,'allow','proto','tcp','from','::/0','to','::/0','port',port,'comment','rpn-proxy-v6'])
    firewall=run([ufw,'status','verbose']).decode()
    need(any(l.startswith(port+'/tcp') and '(v6)' in l and 'ALLOW IN' in l for l in firewall.splitlines()))
    spec=importlib.util.spec_from_file_location('rpn_secure',root/'lib/secure_vps.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    module.verify_dual_stack(node['port'])
    print('dual_stack_verified')


if __name__=='__main__':
    try:
        worker(json.load(sys.stdin.buffer))
    except Exception:
        sys.exit('candidate_server_unconfirmed')
