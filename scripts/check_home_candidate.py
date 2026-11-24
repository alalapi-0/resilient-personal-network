#!/usr/bin/env python3
"""Check one verified candidate from the existing Linux host, without adopting it.

Pipe the candidate's securely exported rpn.node.v1 object to stdin. The separate
owner-approved candidate file supplies both literal addresses. Its SSH port is
never used as a proxy port. The existing Linux management SSH carries the test.
"""
import argparse
import base64
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
import zlib

BINARY = Path('/usr/local/bin/sing-box')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
MAX_INPUT = 65536


def require(value):
    if not value:
        raise ValueError('unverified')


def read_object(stream):
    data = stream.read(MAX_INPUT + 1)
    require(len(data) <= MAX_INPUT)
    obj = json.loads(data)
    require(isinstance(obj, dict))
    return obj


def candidate_addresses(path):
    parent = path.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.getuid()
            and stat.S_IMODE(parent.st_mode) == 0o700)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600)
        obj = read_object(stream)
    require(set(obj) == {'schema', 'ipv4', 'ipv6', 'ssh_port'} and type(obj['schema']) is int
            and obj['schema'] == 1 and type(obj['ssh_port']) is int and 1 <= obj['ssh_port'] <= 65535)
    out = []
    for name, version in (('ipv4', 4), ('ipv6', 6)):
        require(type(obj[name]) is str and '%' not in obj[name])
        ip = ipaddress.ip_address(obj[name])
        require(ip.version == version and ip.is_global and not ip.is_multicast)
        out.append(str(ip))
    return out


def prepare(node, addresses):
    from lib import secure_client
    node = secure_client.validate_node(node)
    require(node['host'] == addresses[0])
    cfg = secure_client.derive_profiles(node, mixed_port=1024)['profiles']['singbox-mixed-test']
    require(len(cfg['outbounds']) == 1 and cfg['outbounds'][0]['type'] == 'vless'
            and cfg['outbounds'][0]['server'] == addresses[0] and cfg['outbounds'][0]['server_port'] == node['port']
            and cfg['outbounds'][0]['tag'] == cfg['route']['final'] == 'proxy'
            and not cfg['outbounds'][0].get('detour') and not cfg['route'].get('rules')
            and len(cfg['inbounds']) == 1 and cfg['inbounds'][0]['listen'] == '127.0.0.1'
            and cfg['inbounds'][0]['type'] == 'mixed' and cfg['log'].get('disabled') is True
            and all(d.get('detour') == 'proxy' for d in cfg['dns']['servers']))
    return {'config': cfg, 'addresses': addresses, 'egress': addresses[0]}


def system(args, timeout=3):
    return subprocess.run(args, env=ENV, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=timeout, check=True).stdout


def checked_binary():
    require(BINARY.resolve(strict=True) == BINARY and BINARY.is_file())
    for path in (BINARY, *BINARY.parents):
        meta = path.stat()
        require(meta.st_uid == 0 and not meta.st_mode & 0o022)
    version = system([str(BINARY), 'version']).decode().splitlines()[0]
    require(re.fullmatch(r'sing-box version [0-9]+\.[0-9]+\.[0-9]+', version))
    return version.rsplit(' ', 1)[1]


def stop_with_parent(parent_pid):
    # The Linux worker stays single-threaded. A lost SSH worker cannot orphan its test client.
    if ctypes.CDLL(None).prctl(1, signal.SIGTERM, 0, 0, 0) or os.getppid() != parent_pid:
        os._exit(125)


def owner_listener(pid, port):
    rows = system(['ss', '-4', '-Hlntp', 'sport', '=', ':' + str(port)]).decode().splitlines()
    return len(rows) == 1 and rows[0].split()[3] == '127.0.0.1:' + str(port) and f'pid={pid},' in rows[0]


def owned_dial(pid, addr, port, device, locals_):
    target = '[' + addr + ']' if ipaddress.ip_address(addr).version == 6 else addr
    args = ['ss', '-Hntp', 'state', 'established', 'dst', target, 'dport', '=', ':' + str(port)]
    for row in system(args, 2).decode().splitlines():
        fields = row.split()
        if len(fields) < 5 or f'pid={pid},' not in row:
            continue
        source = fields[2].rsplit(':', 1)[0].replace('[', '').replace(']', '')
        ip, sep, interface = source.partition('%')
        if sep and interface == device and ip in locals_:
            return True
    return False


def https(url, listener, max_bytes, dial):
    # No curl defaults, inherited proxy environment, local DNS for the destination, or redirects.
    args = ['/usr/bin/curl', '-q', '-s', '--proto', '=https', '--noproxy', '',
            '--proxy', f'socks5h://127.0.0.1:{listener}', '--connect-timeout', '5', '--max-time', '8']
    if max_bytes:
        args += ['--max-filesize', str(max_bytes)]
    else:
        args += ['-o', '/dev/null']
    args += ['-w', '\n%{http_code} %{ssl_verify_result} %{time_appconnect}', url]
    proof = False
    with subprocess.Popen(args, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as curl:
        while curl.poll() is None:
            if not proof:
                proof = dial()
            time.sleep(.04)
        body, _, suffix = curl.communicate()[0].rpartition(b'\n')
        fields = suffix.split()
        http = int(fields[0]) if fields and re.fullmatch(rb'[0-9]{3}', fields[0]) else 0
        tls = len(fields) == 3 and fields[1] == b'0' and float(fields[2]) > 0
        return {'curl_exit': curl.returncode, 'http': http, 'tls_verified': bool(tls and not curl.returncode)}, body, proof


def assess(result):
    return (result.get('config_check') is True and result.get('listener_owned') is True and
            result.get('physical_socket') is True and result.get('cleanup') == 'complete' and
            result.get('egress_ipv4', {}).get('matched') is True and
            all(result.get(k, {}).get('tls_verified') is True for k in ('egress_ipv4', 'openai_api', 'chatgpt')) and
            result['openai_api']['http'] == 401 and result['chatgpt']['http'] in (200, 301, 302, 307, 308, 403))


def family(payload, address, device, locals_):
    result = {'address_family': ipaddress.ip_address(address).version, 'physical_socket': False}
    process = None
    try:
        cfg = payload['config']
        out = cfg['outbounds'][0]
        out.update(server=address, bind_interface=device)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        cfg['inbounds'][0]['listen_port'] = port
        raw = json.dumps(cfg).encode()
        checked = subprocess.run([str(BINARY), 'check', '-c', 'stdin'], input=raw, env=ENV,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=6)
        result['config_check'] = checked.returncode == 0
        require(result['config_check'])
        parent = os.getpid()
        process = subprocess.Popen([str(BINARY), 'run', '-c', 'stdin'], env=ENV, stdin=subprocess.PIPE,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   preexec_fn=lambda: stop_with_parent(parent))
        process.stdin.write(raw)
        process.stdin.close()
        deadline = time.monotonic() + 3
        while process.poll() is None and time.monotonic() < deadline:
            if owner_listener(process.pid, port):
                break
            time.sleep(.08)
        result['listener_owned'] = process.poll() is None and owner_listener(process.pid, port)
        require(result['listener_owned'])

        def dial():
            return owned_dial(process.pid, address, out['server_port'], device, locals_)

        for label, url, body_limit in [('egress_ipv4', 'https://api.ipify.org/', 64),
                                       ('openai_api', 'https://api.openai.com/v1/models', 0),
                                       ('chatgpt', 'https://chatgpt.com/', 0)]:
            require(process.poll() is None and owner_listener(process.pid, port))
            fact, body, proof = https(url, port, body_limit, dial)
            require(process.poll() is None)
            if label == 'egress_ipv4':
                fact['matched'] = (fact['tls_verified'] and fact['http'] == 200
                                   and body.strip() == payload['egress'].encode('ascii'))
            result[label] = fact
            result['physical_socket'] |= proof
        result['tests_finished'] = True
    except (ValueError, OSError, subprocess.SubprocessError):
        result['tests_finished'] = False
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                process.kill()  # This exact Popen child belongs only to the isolated test.
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
        result['cleanup'] = 'complete' if process is None or process.poll() is not None else 'unconfirmed'
    result['passed'] = assess(result)
    return result


def remote():
    require('SSH_CONNECTION' in os.environ and os.getuid() > 0 and system(['hostname', '-s']).strip() == b'lab-root')
    data = read_object(sys.stdin.buffer)
    wifi = [p.name for p in Path('/sys/class/net').iterdir() if (p/'wireless').is_dir()
            and (p/'operstate').read_text().strip() == 'up']
    require(len(wifi) == 1)
    locals_ = {a['local'] for link in json.loads(system(['ip','-j','addr','show','dev',wifi[0]])) for a in link['addr_info']}
    version = checked_binary()
    results = []
    for addr in data['addresses']:
        results.append(family(data, addr, wifi[0], locals_))
        if results[-1]['cleanup'] != 'complete':
            break
    print(json.dumps({'core': 'sing-box '+version, 'physical_interface': 'wifi',
                      'address_families': results, 'account_authentication': 'not_tested'}))
    return len(results) == 2 and all(f['passed'] for f in results)


def local(candidate, mesh):
    from lib import patrol_transport
    require(not sys.stdin.isatty())
    data = prepare(read_object(sys.stdin.buffer), candidate_addresses(candidate))
    # Only reviewed program text is passed in argv. Credentials travel solely over SSH stdin.
    code = base64.b64encode(zlib.compress(Path(__file__).read_bytes())).decode('ascii')
    program = 'import base64,zlib;exec(compile(zlib.decompress(base64.b64decode("' + code + '")),"<home-check>","exec"))'
    command = shlex.join(['/usr/bin/python3','-I','-B','-c',program,'--home-worker'])
    ssh = patrol_transport.ssh_argv() if mesh else patrol_transport.verified_backup_argv()
    proc = subprocess.run(ssh + [command], input=json.dumps(data).encode(),
                          env={k:v for k,v in os.environ.items() if k not in ('SSH_AUTH_SOCK','SSH_AGENT_PID')},
                          capture_output=True, timeout=105)
    require(proc.returncode in (0, 1) and len(proc.stdout) <= 8192)
    report = json.loads(proc.stdout)
    require(isinstance(report, dict) and 'address_families' in report)
    print(json.dumps(report, ensure_ascii=False))
    return proc.returncode == 0


if __name__ == '__main__':
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    try:
        if sys.argv[1:] == ['--home-worker']:
            ok = remote()
        else:
            sys.path.insert(0,str(Path(__file__).resolve().parent))
            parser = argparse.ArgumentParser(description=__doc__)
            parser.add_argument('--candidate', type=Path, required=True)
            parser.add_argument('--tailscale', action='store_true', help='Use independently verified Tailscale management.')
            args = parser.parse_args()
            ok = local(args.candidate,args.tailscale)
        sys.exit(0 if ok else 1)
    except Exception:
        print('CANDIDATE_CHECK_UNVERIFIED',file=sys.stderr)
        sys.exit(2)
