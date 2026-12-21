#!/usr/bin/env python3
"""Prepare private local files for a manual Shadowrocket import; stdin is rpn.node.v1."""
import argparse
import ipaddress
import os
from pathlib import Path
import secrets
import shutil
import stat
import sys
import tempfile
from urllib.parse import parse_qsl, urlsplit, urlunsplit

if __package__:
    from . import check_home_candidate as candidate
    from .lib import secure_client, vps_registry
else:
    import check_home_candidate as candidate
    from lib import secure_client, vps_registry


def render(node, addresses, management, label):
    node = secure_client.validate_node(node)
    v4, v6 = map(ipaddress.ip_address, addresses)
    candidate.require(v4.version == 4 and v6.version == 6 and str(v4) == node['host'])
    link = urlsplit(secure_client.derive_profiles(node)['profiles']['vless-link'])
    fields = dict(encryption='none', flow=node['flow'], security='reality', sni=node['server_name'],
                  fp='chrome', pbk=node['public_key'], sid=node['short_id'], type='tcp', headerType='none')
    candidate.require(link.scheme == 'vless' and link.username == node['uuid'] and link.password is None
                      and link.hostname == node['host'] and link.port == node['port'] and not link.path
                      and link.fragment == node['name'] and sorted(parse_qsl(link.query)) == sorted(fields.items()))
    template = (secure_client.ROOT/'templates/shadowrocket_macos_ai_workflow.conf.template').read_text()
    general, remainder = template.split('\n[Proxy]\n')
    _, rules = remainder.split('\n[Rule]\n')
    candidate.require(rules.rstrip().endswith('FINAL,PROXY') and general.count('ipv6 = true') == 1)
    bypass = ['100.64.0.0/10','fd7a:115c:a1e0::/48']
    for address in dict.fromkeys([ipaddress.ip_address(management), v4, v6]):
        bypass.append(f'{address}/{address.max_prefixlen}')
    direct = [f'{"IP-CIDR6" if ":" in net else "IP-CIDR"},{net},DIRECT,no-resolve' for net in bypass]
    files = {}
    for address in (v4, v6):
        family = f'IPv{address.version}'
        name = f'RPN-{label}-{family}'
        host = f'[{address}]' if address.version == 6 else str(address)
        uri = urlunsplit(link._replace(netloc=f'{node["uuid"]}@{host}:{node["port"]}', fragment=name))
        check = urlsplit(uri)
        candidate.require(check.hostname == str(address) and check.username == node['uuid']
                          and check.port == node['port'] and check.fragment == name and check.query == link.query)
        settings = general if address.version == 6 else general.replace('ipv6 = true','ipv6 = false')
        settings = '\n'.join(x for x in settings.splitlines() if not x.startswith('#'))
        profile = (settings+'\n\n[Proxy Group]\nproxy = select, '+name+', direct\n\n[Rule]\n'
                   +'\n'.join(direct)+'\n'+rules)
        candidate.require('[Proxy]\n' not in profile and '${' not in profile)
        files[family+'-node.txt'] = (uri+'\n').encode()
        files[name+'-rules.conf'] = profile.encode()
    files['手动导入说明.txt'] = (
        '每个地址族对应一个节点和一份分流配置。保留原有节点及配置，先选一个已验通的地址族。\n'
        '1. 在本机打开对应 IPv4-node.txt 或 IPv6-node.txt，复制完整单行，在 Shadowrocket '
        '首页手动从剪贴板或 URL 添加节点。链接含连接凭据，请勿发送或截图。\n'
        '2. 在新节点详情核对 VLESS、TCP、Vision、REALITY、SNI、公钥和 Short ID 均已识别。'
        '字段缺失时保留原连接，勿切换。\n'
        '3. 在配置页手动从本地文件导入与节点同名并以 -rules.conf 结尾的配置。'
        '需要切换时，由本人选择匹配的节点和配置，并使用配置分流。\n'
        '4. 回退时选择原有配置和原节点。另一地址族需另行导入，不会自动切换。\n'
    ).encode()
    return files


def write_private(root, files):
    root = Path(root)
    meta = root.lstat()
    candidate.require(root.resolve() == root and stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.getuid()
                      and stat.S_IMODE(meta.st_mode) == 0o700)
    folder = Path(tempfile.mkdtemp(prefix='Shadowrocket-', dir=root))
    try:
        for name, data in files.items():
            path = folder / name
            with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), 'wb') as out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            candidate.require(stat.S_IMODE(path.stat().st_mode) == 0o600 and path.read_bytes() == data)
    except BaseException:
        shutil.rmtree(folder)
        raise
    return folder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True, help='approved private dual-stack address file')
    args = parser.parse_args()
    try:
        candidate.require(not sys.stdin.isatty())
        node = candidate.read_object(sys.stdin.buffer)
        addresses = candidate.candidate_addresses(args.candidate)
        entry, _ = vps_registry.load()
        files = render(node, addresses, entry['endpoint'], secrets.token_hex(4))
        directory = write_private(vps_registry.default_root(), files)
    except (OSError, TypeError, ValueError, KeyError, secure_client.ClientError):
        print('Shadowrocket export failed; check the private inputs and output permissions.',file=sys.stderr)
        return 1
    print(directory)
    return 0


if __name__ == '__main__':
    sys.exit(main())
