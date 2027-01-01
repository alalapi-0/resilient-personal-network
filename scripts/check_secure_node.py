#!/usr/bin/env python3
"""Bounded node check from a named Keychain item, without system proxy changes."""
import argparse
import importlib.util
import json
from pathlib import Path
import resource
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


class RuntimeUnverified(RuntimeError):
    """The registered local validator could not be verified."""


class ConfigUnverified(RuntimeError):
    """The local validator did not accept the isolated configuration."""


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts/lib' / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def run_check(name):
    return _check(lambda client: client.load_keychain(name)['node'])


def run_check_node(node):
    """Check a freshly exported node in memory before any client-store write."""
    return _check(lambda client: node)


def _check(read_node):
    # Fail before requesting Keychain access or opening a listener.
    try:
        binary = module('registered_runtime').verify(ROOT)[1]
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        raise RuntimeUnverified from None
    client = module('secure_client')
    bundle = {'node': client.validate_node(read_node(client))}
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
    config = client.derive_profiles(bundle['node'], mixed_port=port)['profiles']['singbox-mixed-test']
    payload = json.dumps(config).encode()
    try:
        check = subprocess.run([str(binary), 'check', '-c', 'stdin'], input=payload,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    except (OSError, subprocess.SubprocessError):
        raise ConfigUnverified from None
    if check.returncode:
        raise ConfigUnverified
    process = subprocess.Popen([str(binary), 'run', '-c', 'stdin'], stdin=subprocess.PIPE,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        process.stdin.write(payload)
        process.stdin.close()
        for attempt in range(30):
            if process.poll() is not None:
                raise RuntimeError('isolated proxy failed to start')
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.2):
                    break
            except OSError:
                time.sleep(.1)
        else:
            raise RuntimeError('isolated proxy listener timed out')

        def request(url, extra=()):
            # -q must be first to disable curl's default configuration file.
            args = ['/usr/bin/curl', '-q', '--silent', '--show-error', '--noproxy', '',
                    '--proxy', 'socks5h://127.0.0.1:' + str(port), '--connect-timeout', '8',
                    '--max-time', '18', '--max-filesize', '1048576',
                    '--write-out', '\n%{http_code}', *extra, url]
            result = subprocess.run(args, capture_output=True, timeout=22)
            if result.returncode or process.poll() is not None:
                raise RuntimeError('proxied HTTPS request failed')
            body, code = result.stdout.rsplit(b'\n', 1)
            return body, int(code)

        body, code = request('https://api.ipify.org')
        if code != 200 or body.decode().strip() != bundle['node']['host']:
            raise RuntimeError('egress did not match the new node')
        body, code = request('https://cloudflare-dns.com/dns-query?name=api.openai.com&type=A',
                             ('-H', 'accept: application/dns-json'))
        dns = json.loads(body)
        if code != 200 or dns.get('Status') != 0 or not dns.get('Answer'):
            raise RuntimeError('proxied DNS check failed')
        _, api_code = request('https://api.openai.com/v1/models')
        if api_code != 401:
            raise RuntimeError('OpenAI API path requires investigation')
        _, chat_code = request('https://chatgpt.com')
        if chat_code not in (200, 301, 302, 307, 308, 403):
            raise RuntimeError('ChatGPT HTTPS path requires investigation')
        return {'binary_config': 'pass', 'egress_match': True, 'proxied_dns': 'pass',
                'openai_api_http': api_code, 'chatgpt_http': chat_code,
                'account_authentication': 'not_tested', 'system_proxy_changes': 'none'}
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                raise RuntimeError('owned test process did not stop; inspect exact child') from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('name', nargs='?', help='override the published current Keychain reference')
    args = parser.parse_args(argv)
    try:
        if not args.name:
            sys.path.insert(0, str(ROOT / 'scripts'))
            from refresh_device_profiles import selected_keychain_account
            args.name = selected_keychain_account()
        print(json.dumps(run_check(args.name)))
    except RuntimeUnverified:
        print('[error] registered local runtime unverified, node not tested', file=sys.stderr)
        return 78
    except ConfigUnverified:
        print('[error] local configuration check did not pass, node not tested', file=sys.stderr)
        return 78
    except Exception:
        print('[error] isolated node check incomplete, credential diagnostics suppressed', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    sys.exit(main())
