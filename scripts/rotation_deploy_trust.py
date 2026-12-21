"""Authenticate a fresh SSH host key against an enrollment delivered with its cloud order."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile

if __package__:
    from .lib import secure_client
    from . import rotation_deploy_transport as transport
else:
    from lib import secure_client
    import rotation_deploy_transport as transport


def generation(order):
    if not isinstance(order, str) or not re.fullmatch(r'rpn-order-[0-9a-f]{32}', order):
        raise ValueError('invalid_order')
    return hashlib.sha256(order.encode('ascii')).hexdigest()


def enrollment_secret(order, store, create):
    account = 'boot-' + generation(order)[:57]
    try:
        secret = store.read(account)
    except secure_client.ClientError:
        if not create:
            raise
        # Add-only Keychain operation. A process competing to enroll the very same
        # order must read back the winner, never replace it.
        try:
            store.add(account, secrets.token_bytes(32))
        except secure_client.ClientError:
            pass
        secret = store.read(account)
    if not isinstance(secret, bytes) or len(secret) != 32:
        raise ValueError('boot_enrollment_unavailable')
    return secret


def signature(order, kind, blob, secret):
    if kind != 'ssh-ed25519':
        raise ValueError('host_key_type')
    raw = base64.b64decode(blob, validate=True)
    if len(raw) != 51 or not raw.startswith(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'):
        raise ValueError('host_key_wire')
    message = ('rpn-boot-v1\n' + generation(order) + '\n' + kind + ' ' + blob).encode('ascii')
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


BOOT_PY = """import base64,hashlib,hmac,os,pathlib,subprocess
os.umask(0o077)
P=pathlib.Path
pub=P('/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()[:2]
assert len(pub)==2 and pub[0]=='ssh-ed25519'
blob=base64.b64decode(pub[1],validate=True)
assert len(blob)==51 and blob[4:15]==b'ssh-ed25519'
msg=('rpn-boot-v1\\n'+GEN+'\\n'+' '.join(pub)).encode('ascii')
mac=hmac.new(bytes.fromhex(SECRET),msg,hashlib.sha256).hexdigest()
banner=P('/etc/ssh/rpn-boot-proof')
drop=P('/etc/ssh/sshd_config.d/00-rpn-boot-proof.conf')
for path,raw in ((banner,'RPN-BOOT-V1 '+GEN+' '+mac+'\\n'),(drop,'Banner /etc/ssh/rpn-boot-proof\\n')):
    with path.open('x') as f: f.write(raw)
    path.chmod(0o644)
subprocess.run(['/usr/sbin/sshd','-t'],check=True)
subprocess.run(['/usr/bin/systemctl','reload','ssh.service'],check=True)
"""


def prepare_order(root, order_tag):
    """Create only an enrollment credential, never the candidate's SSH private key."""
    del root
    gen = generation(order_tag)
    secret = enrollment_secret(order_tag, secure_client.MacKeychain(), True)
    script = "GEN=" + repr(gen) + "\nSECRET=" + repr(secret.hex()) + "\n" + BOOT_PY
    # cloud-init natively accepts this JSON mapping as a YAML document. write_files
    # never expands or logs the bootstrap token. The installer is ephemeral.
    temporary = '/run/rpn-cloud-host-enroll.py'
    config = dict(write_files=[dict(path=temporary, owner='root:root', permissions='0600',
                                   content=script)],
                  runcmd=[['/usr/bin/python3', '-I', '-B', temporary], ['/usr/bin/rm', '-f', temporary]])
    return base64.b64encode(('#cloud-config\n' + json.dumps(config)).encode()).decode()


def handshake(address, port, order, secret):
    """Get the public banner using zero credentials; authenticate the scanned key before use."""
    import ipaddress
    parsed = ipaddress.ip_address(address)
    if parsed.version != 4 or not parsed.is_global or type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('invalid_candidate')
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
    scan=transport.scan_host(address,port,env)
    records = [s.split() for s in scan.decode('ascii').splitlines() if s and not s.startswith('#')]
    if len(records) != 1 or len(records[0]) != 3:
        raise ValueError('host_not_available')
    host, kind, key = records[0]
    target = address if port == socket.getservbyname('ssh','tcp') else f'[{address}]:{port}'
    if host != target:
        raise ValueError('host_not_available')
    expected = ('RPN-BOOT-V1 ' + generation(order) + ' ' + signature(order, kind, key, secret)).encode()
    with tempfile.TemporaryDirectory(prefix='rpn-ssh-proof-') as td:
        check = Path(td) / 'unverified'
        with os.fdopen(os.open(check,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:
            f.write((' '.join(records[0])+'\n').encode())
        args = ['/usr/bin/ssh','-F','/dev/null','-T','-n','-p',str(port),
                '-o','UserKnownHostsFile='+str(check),'-o','GlobalKnownHostsFile=/dev/null',
                '-o','StrictHostKeyChecking=yes','-o','HostKeyAlgorithms=ssh-ed25519',
                '-o','UpdateHostKeys=no','-o','ConnectTimeout=5','-o','ConnectionAttempts=1',
                '-o','PreferredAuthentications=none','-o','PubkeyAuthentication=no',
                '-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no',
                '-o','HostbasedAuthentication=no','-o','GSSAPIAuthentication=no',
                '-o','IdentityAgent=none','-o','BatchMode=yes','-o','ClearAllForwardings=yes',
                'rpn-enrollment@'+address,'false']
        args[1:1]=transport.ssh_options(address,port)
        response = subprocess.run(args, capture_output=True,env=env,timeout=10)
    if not any(hmac.compare_digest(line, expected) for line in response.stderr.splitlines()):
        raise ValueError('boot_proof_unverified')
    return kind+' '+key
