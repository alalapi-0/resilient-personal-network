"""Interactive route diagnostics for the Mac's adopted daily SSH roles."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import shlex
import subprocess
import sys
import time

import manage_daily_ssh as roles
from lib import patrol_transport, vps_registry as registry


def now():
    return datetime.now(timezone.utc).isoformat()


def mesh(d, remote_network):
    args = patrol_transport.ssh_argv()
    user = args[args.index('-l') + 1]
    check = d['REMOTE_CHECK']
    if remote_network:
        check += '; /usr/bin/python3 -I -B -c ' + shlex.quote(d['REMOTE_NETWORK_CHECK']) + '; :'
    # Bind local validation to the user and hostname of the command's actual peer.
    command = ('test "$(hostname -s)" = lab-root && test "$(id -u)" -gt 0 && '
               'test "$(id -un)" = ' + shlex.quote(user) +
               ' && exec "${SHELL:-/bin/sh}" -lc ' + shlex.quote(check))
    code, out, err = d['run_backup']([args[0], '-v', *args[1:], command], timeout=25)
    ssh = d['parse_remote'](code, out, err)
    if code == 124:
        ssh['status'] = 'diagnostic_deadline'
    if 'LAB_DIAG_CLEANUP=unconfirmed' in err.splitlines():
        ssh['status'] = 'diagnostic_cleanup'
    if ssh['status'] == 'ok' and (ssh.get('host', '').split('.')[0], ssh.get('user')) != ('lab-root', user):
        ssh = {'status': 'unexpected_response', 'last_stage': 'remote_command', 'exit_code': code}
    item = {'alias': args[-1], 'transport': 'tailscale', 'status': 'ok', 'ssh': ssh}
    if remote_network:
        item['remote_network'] = (d['parse_remote_network'](out) if ssh['status'] == 'ok'
                                  else {'status': 'not_collected'})
    return item


def vps(d, remote_network, ssh_config):
    approved = Path(registry.current_backup_config())
    roles.verify_primary(ssh_config, approved)
    entry, _ = registry.load()
    source = d['reviewed_bytes'](d['ROOT'] / 'backup_doctor_v2.py', d['BACKUP_V2_MODULE_SHA'])
    module = {'__name__': 'approved_backup_doctor', '__file__': str(d['ROOT'] / 'backup_doctor_v2.py')}
    exec(compile(source, module['__file__'], 'exec'), module)
    check = d['REMOTE_CHECK']
    observed = {}
    if remote_network:
        check += '; /usr/bin/python3 -I -B -c ' + shlex.quote(d['REMOTE_NETWORK_CHECK']) + '; :'

    def parse(code, out, err):
        if remote_network and not code:
            observed.update(d['parse_remote_network'](out))
        return d['parse_remote'](code, out, err)

    item = module['backup_endpoint'](d['ROOT'], d['BACKUP_V2_MANIFEST_SHA'], d['run_backup'], parse, check)
    item.update(alias=roles.PRIMARY, transport='vps_ssh', address_family=ipaddress.ip_address(entry['endpoint']).version)
    if remote_network:
        item['remote_network'] = observed if item.get('ssh', {}).get('status') == 'ok' else {'status': 'not_collected'}
    return item


def main(d, arguments=None):
    args = list(sys.argv[1:] if arguments is None else arguments)
    if '--backup' in args:
        return d['main']()
    ssh_config = registry.default_root().parents[2] / '.ssh' / 'config'
    is_daily = roles.managed(ssh_config.read_bytes())
    if not is_daily and '--tailscale' not in args and not {'-h', '--help'}.intersection(args):
        return d['main']()
    cli = argparse.ArgumentParser(description='检查当前 Mac 到 Linux 的 SSH 入口')
    cli.add_argument('--tailscale', action='store_true', help='通过独立的 Tailscale 路径核对 Linux 身份')
    cli.add_argument('--backup', action='store_true', help='使用原 VPS 诊断接口及其兼容报告')
    cli.add_argument('--lan', action='store_true', help='另查已配置的本地局域网入口')
    cli.add_argument('--save', action='store_true', help='覆盖脱敏 latest-report.json')
    cli.add_argument('--json', action='store_true', help='输出 JSON 报告')
    cli.add_argument('--remote-network', action='store_true', help='在同一登录中查看 Linux 回程')
    cli.add_argument('--open-settings', action='store_true', help='检查后打开应用的 SSH 设置')
    opts = cli.parse_args(args)
    start = time.monotonic()
    since = now()
    route = 'tailscale' if opts.tailscale else 'vps_ssh'
    alias = (roles.MESH if is_daily else roles.PRIMARY) if opts.tailscale else roles.PRIMARY
    try:
        item = mesh(d, opts.remote_network) if opts.tailscale else vps(d, opts.remote_network, ssh_config)
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        item = {'alias': alias, 'transport': route, 'status': 'unverified_route'}
    ssh = item.get('ssh', {})
    ssh.pop('host', None)
    ssh.pop('user', None)
    item.update(started_at=since, finished_at=now(), elapsed_seconds=round(time.monotonic() - start, 3))
    key = item['alias']
    status = d['diagnosis'](item)
    item['failure_record'] = d['persist_failure']({'checked_at': item['finished_at'], 'endpoints': {key: item}})
    endpoints = {key: item}
    if opts.lan:
        endpoints['lab-root-lan'] = d['check_endpoint']('lab-root-lan')
    report = {'schema_version': 1, 'checked_at': now(), 'diagnosis': status, 'transport': route,
              'endpoints': endpoints, 'failure_records': [x['failure_record'] for x in endpoints.values()
                                                          if x['failure_record']['status'] != 'not_needed'],
              'app_server': 'not_tested', 'remote_control': 'not_tested_independent_transport',
              'elapsed_seconds': round(time.monotonic() - start, 3)}
    if opts.save:
        try:
            d['save_report'](report)
            report['latest_report_status'] = 'saved'
        except OSError:
            report['latest_report_status'] = 'storage_error'
    if opts.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for name, record in endpoints.items():
            diagnostic = record.get('ssh', {})
            print(f"{name}  {record.get('transport', 'lan')}  "
                  f"{diagnostic.get('status', record['status'])}  "
                  f"{diagnostic.get('last_stage', 'configuration')}")
            if 'backup' in record:
                facts = record['backup']
                print(f"VPS 路径 {facts['route']}，VPS 认证 {facts['vps_authenticated']}，"
                      f"Linux 认证 {facts['linux_authenticated']}，地址族 IPv{record['address_family']}")
            if opts.remote_network and 'remote_network' in record:
                print('Linux 回程', json.dumps(record['remote_network'], ensure_ascii=False))
        print(d['GUIDANCE'][status][0])
        if opts.save:
            print('最新报告', report['latest_report_status'])
        for evidence in report['failure_records']:
            print('故障记录', evidence.get('path', evidence['status']))
    if opts.open_settings:
        code, _, _ = d['run'](['/usr/bin/open', 'codex://settings/connections/ssh'], 4)
        if code:
            print('无法打开 SSH 设置。', file=sys.stderr)
    return 0 if status == 'ssh_ready' else 1
