#!/usr/bin/env python3
"""Pin a verified server release recipe or enroll the restrictive lab-root activation helper."""
import argparse
import base64
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import zlib

SCRIPTS=Path(__file__).resolve().parent
sys.path.insert(0,str(SCRIPTS))
import rotation_deploy_home as home
import rotation_deploy_transport as transport
from rotation_deploy_server import validate_release
from check_home_candidate import candidate_addresses
from lib import patrol_transport, vps_registry as registry


def command(source, args=()):
    boot='import base64,zlib;exec(compile(zlib.decompress(base64.b64decode('+repr(base64.b64encode(zlib.compress(source)).decode())+')),"<rpn-rotation>","exec"))'
    return shlex.join(['/usr/bin/python3','-I','-B','-c',boot,*args])


def strict_ssh(candidate, known=None):
    ip,_=candidate_addresses(candidate)
    obj=json.loads(registry.read_public(candidate))
    entry,_=registry.load()
    trust=known or candidate.parent/'known_hosts'
    pins=registry.read_public(trust)
    port=obj['ssh_port']
    host=ip if port==22 else '['+ip+']:'+str(port)
    if not any(row.startswith((host+' ssh-ed25519 ').encode()) for row in pins.splitlines()):
        raise ValueError('candidate_pin_missing')
    return ['/usr/bin/ssh',*transport.ssh_options(ip,port),'-F','/dev/null','-T','-o','StrictHostKeyChecking=yes',
            '-o','UserKnownHostsFile="'+str(registry.safe_path(trust))+'"','-o','GlobalKnownHostsFile=/dev/null',
            '-o','HostKeyAlgorithms=ssh-ed25519','-o','IdentityAgent=none','-o','IdentitiesOnly=yes',
            '-o','CertificateFile=none','-o','UseKeychain=yes','-o','PreferredAuthentications=publickey',
            '-o','BatchMode=yes','-o','UpdateHostKeys=no','-o','ClearAllForwardings=yes',
            '-o','ConnectTimeout=8','-o','ConnectionAttempts=1','-i',entry['identity_file'],
            '-p',str(port),'root@'+ip]


def capture(argv,data=None,timeout=30):
    proc=subprocess.run(argv,input=b'' if data is None else data,capture_output=True,timeout=timeout,
                        env=dict(os.environ,SSH_ASKPASS_REQUIRE='never'),start_new_session=True)
    if proc.returncode or len(proc.stdout)>1024*1024:
        raise ValueError('operation_unverified')
    return proc.stdout


def export_node(candidate):
    from lib import secure_client
    source=(SCRIPTS/'lib/secure_vps.py').read_bytes()
    node=secure_client.validate_node(json.loads(capture(strict_ssh(candidate)+[command(source,['export-client'])])))
    if node['host']!=candidate_addresses(candidate)[0]:
        raise ValueError('export_identity_changed')
    return node


def pin_release(candidate):
    node=export_node(candidate)
    raw=capture(strict_ssh(candidate)+[command(b"""import json
from pathlib import Path
s=json.loads(Path('/var/lib/resilient-personal-network/secure-install.json').read_bytes())
assert s['status']=='active' and s['active_backend']=='sing-box'
print(json.dumps(dict(xray=s['version'],xray_sha256=s['archive_sha256'],singbox=s['active_backend_version'],
                      singbox_sha256=s['active_archive_sha256'])))""")])
    policy=validate_release(dict(json.loads(raw),server_name=node['server_name']))
    with registry.locked(registry.default_root()) as root:
        registry.replace(root,'rotation-release.json',registry.encode(policy))
    return 'verified_server_release_pinned'


def install_home(via_management=False):
    entry,_=registry.load()
    p=registry.safe_path(entry['identity_file']+'.pub')
    key=' '.join(p.read_text().strip().split()[:2])
    helper=(SCRIPTS/'rotation_deploy_home.py').read_bytes()
    payload={'public_key':key,'helper':base64.b64encode(helper).decode(),
             'adopt':base64.b64encode((SCRIPTS/'adopt_home_linux_node.py').read_bytes()).decode()}
    source=helper.split(b"if __name__=='__main__':")[0]+b'install('+repr(payload).encode()+b')'
    ssh=patrol_transport.verified_backup_argv() if via_management else patrol_transport.ssh_argv()
    script=command(source)
    noninteractive=ssh+['/usr/bin/sudo -n '+script]
    if subprocess.run(noninteractive,stdin=subprocess.DEVNULL,capture_output=True,timeout=40).returncode:
        if not sys.stdin.isatty():
            raise ValueError('owner_linux_authentication_required')
        print('请输入家庭 Linux 用户的 sudo 登录密码以安装本项目的受限签名验证程序。',flush=True)
        interactive=['-tt' if v=='-T' else v for v in ssh]
        prompt=shlex.quote('家庭 Linux 用户 %p 的 sudo 登录密码（隐藏输入）：')
        if subprocess.run(interactive+['/usr/bin/sudo -p '+prompt+' '+script]).returncode:
            raise ValueError('enrollment_failed')
    return 'home_rotation_authority_installed'


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    sub=cli.add_subparsers(dest='task',required=True)
    sub.add_parser('pin-release').add_argument('--candidate',type=Path,required=True)
    sub.add_parser('install-home').add_argument('--via-managed-ssh',action='store_true')
    args=cli.parse_args()
    try:
        print(pin_release(args.candidate) if args.task=='pin-release' else install_home(args.via_managed_ssh))
    except Exception as exc:
        print('owner_linux_authentication_required' if str(exc)=='owner_linux_authentication_required'
              else 'setup_unverified',file=sys.stderr)
        sys.exit(1)
