#!/usr/bin/env python3
"""Convert only our newly installed node to an official compatible server core."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import resource
import subprocess
import tarfile

BASE = Path('/var/lib/resilient-personal-network')
BINARY = Path('/usr/local/lib/resilient-personal-network/sing-box')
CREDENTIAL = Path('/etc/credstore.encrypted/rpn-singbox-config')
UNIT = Path('/etc/systemd/system/rpn-xray.service')
STATE = BASE / 'secure-install.json'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def convert(server):
    inbound = server['inbounds'][0]
    if inbound.get('listen') not in ('0.0.0.0', '::'):
        raise ValueError('unsupported candidate listener')
    reality = inbound['streamSettings']['realitySettings']
    users = inbound['settings']['clients']
    assert len(users) == 1 and len(reality['serverNames']) == 1
    return {
        'log': {'disabled': True},
        'dns': {'servers': [{'type': 'local', 'tag': 'local'}],
                'final': 'local', 'strategy': 'ipv4_only'},
        'inbounds': [{'type': 'vless', 'tag': 'vless-reality-in', 'listen': inbound['listen'],
            'listen_port': inbound['port'], 'users': [{'name': users[0]['email'],
                'uuid': users[0]['id'], 'flow': users[0]['flow']}],
            'tls': {'enabled': True, 'server_name': reality['serverNames'][0],
                'reality': {'enabled': True,
                    'handshake': {'server': reality['serverNames'][0], 'server_port': 443},
                    'private_key': reality['privateKey'], 'short_id': reality['shortIds']}}}],
        'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        'route': {'default_domain_resolver': {'server': 'local', 'strategy': 'ipv4_only'},
            'rules': [{'action': 'resolve', 'strategy': 'ipv4_only'},
                      {'ip_cidr': server['routing']['rules'][0]['ip'], 'action': 'reject'}],
            'final': 'direct'}}


def apply(args):
    spec = importlib.util.spec_from_file_location('secure_vps', Path(__file__).parent / 'lib/secure_vps.py')
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    assert os.geteuid() == 0
    before_state = helper.protected_file(STATE)
    state = json.loads(before_state)
    before_unit = helper.protected_file(UNIT, private=False)
    assert digest(before_unit) == state['unit_sha256'] and 'active_backend' not in state
    assert not BINARY.exists() and not CREDENTIAL.exists()
    backup = BASE / 'backend-recovery'
    assert not backup.exists()
    assert helper.run(['systemctl', 'is-active', helper.UNIT]).stdout.strip() == b'active'
    encrypted_before = helper.protected_file(helper.SERVER_CRED)
    assert digest(encrypted_before) == state['server_credential_sha256']
    server = json.loads(helper.run(['systemd-creds', 'decrypt', '--name=xray.json', '-', '-'], data=encrypted_before).stdout)
    config = json.dumps(convert(server)).encode()
    archive = args.archive.read_bytes()
    assert digest(archive) == args.sha256
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as tar:
        entry = tar.getmember('sing-box-' + args.version + '-linux-amd64/sing-box')
        assert entry.isfile() and entry.size < 256 * 1024 * 1024
        binary = tar.extractfile(entry).read()
    assert binary.startswith(b'\x7fELF')
    txn = helper.Transaction()
    txn.write(BINARY, binary, 0o755)
    version = helper.run([str(BINARY), 'version']).stdout.decode().splitlines()[0]
    assert version == 'sing-box version ' + args.version
    helper.run([str(BINARY), 'check', '-c', 'stdin'], data=config)
    encrypted = helper.encrypt_credential('singbox.json', config)
    assert helper.run(['systemd-creds', 'decrypt', '--name=singbox.json', '-', '-'], data=encrypted).stdout == config
    txn.write(CREDENTIAL, encrypted, 0o600)
    helper.run(['systemd-run', '--unit=rpn-singbox-check', '--wait', '--collect', '--quiet',
        '--property=DynamicUser=yes', '--property=User=rpn-xray', '--property=LimitCORE=0',
        '--property=StandardOutput=null', '--property=StandardError=null',
        '--property=LoadCredentialEncrypted=singbox.json:' + str(CREDENTIAL),
        '/bin/sh', '-c', 'case "$(stat -f -c %T "$CREDENTIALS_DIRECTORY")" in ramfs|tmpfs) ;; *) exit 78;; esac; '
        'exec /usr/local/lib/resilient-personal-network/sing-box check -c "$CREDENTIALS_DIRECTORY/singbox.json"'])
    unit = before_unit.replace(b'Description=RPN Xray node', b'Description=RPN compatible VLESS node')
    unit = unit.replace(b'LoadCredentialEncrypted=xray.json:/etc/credstore.encrypted/rpn-xray-config',
                        b'LoadCredentialEncrypted=singbox.json:/etc/credstore.encrypted/rpn-singbox-config')
    unit = unit.replace(b'ExecStart=/usr/local/lib/resilient-personal-network/xray run -config %d/xray.json',
                        b'ExecStart=/usr/local/lib/resilient-personal-network/sing-box run -c %d/singbox.json')
    # sing-box observes interfaces through netlink even in server-only mode.
    # This adds the socket family, not CAP_NET_ADMIN or route-changing authority.
    unit = unit.replace(b'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6',
                        b'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK')
    assert unit != before_unit and b'CAP_NET_ADMIN' not in unit
    backup.mkdir(mode=0o700)
    txn.write(backup / 'unit.before', before_unit, 0o600)
    txn.write(backup / 'state.before.json', before_state, 0o600)
    assert helper.protected_file(UNIT, private=False) == before_unit and helper.protected_file(STATE) == before_state
    try:
        UNIT.write_bytes(unit)
        helper.run(['systemd-analyze', 'verify', str(UNIT)])
        helper.run(['systemctl', 'daemon-reload'])
        helper.run(['systemctl', 'restart', helper.UNIT])
        assert helper.run(['systemctl', 'is-active', helper.UNIT]).stdout.strip() == b'active'
        if server['inbounds'][0]['listen'] == '::':
            helper.verify_dual_stack(server['inbounds'][0]['port'])
        state.update(active_backend='sing-box', active_backend_version=args.version,
            active_binary_sha256=digest(binary), active_credential_sha256=digest(encrypted),
            active_archive_sha256=args.sha256, unit_sha256=digest(unit))
        STATE.write_text(json.dumps(state))
    except BaseException:
        if UNIT.read_bytes() == unit and STATE.read_bytes() == before_state:
            UNIT.write_bytes(before_unit)
            helper.run(['systemctl', 'daemon-reload'])
            helper.run(['systemctl', 'restart', helper.UNIT])
        raise
    return {'backend': 'sing-box', 'version': args.version, 'service': 'active',
            'credential_identity': 'preserved', 'storage': 'systemd_encrypted_credentials'}


if __name__ == '__main__':
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive', type=Path, required=True)
    p.add_argument('--sha256', required=True)
    p.add_argument('--version', required=True)
    try:
        print(json.dumps(apply(p.parse_args())))
    except Exception:
        raise SystemExit('backend conversion failed; inspect exact owned recovery state') from None
