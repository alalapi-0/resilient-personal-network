"""Run the staged transaction from a Mac terminal and confirm over a fresh SSH connection."""
import argparse
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

from lib.patrol_transport import verified_backup_argv
from stage_home_linux_node import hidden_remote


def read_status(ssh, generation, previous, seconds):
    program = """
from pathlib import Path
import sys, time
p = Path.home()/'.local/state/rpn-home-node'/sys.argv[1]/'reply/status'
end = time.monotonic() + int(sys.argv[3])
while True:
    value = p.read_text() if p.exists() else 'pending'
    if value != sys.argv[2] or time.monotonic() >= end:
        print(value)
        break
    time.sleep(0.5)
"""
    cmd = shlex.join(['/usr/bin/python3', '-I', '-B', '-c', program, generation, previous, str(seconds)])
    result = subprocess.run(ssh + [cmd], stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds + 25)
    state = result.stdout.decode().strip()
    if result.returncode or state not in {'pending', 'awaiting-ipv4', 'awaiting-ipv6',
                                           'confirmed-ipv4', 'confirmed-ipv6', 'restored'}:
        raise RuntimeError('无法通过管理 SSH 核实切换状态。')
    return state


def finish(generation):
    ssh = verified_backup_argv()
    state = read_status(ssh, generation, '', 0)
    if state == 'pending':
        if not sys.stdin.isatty():
            raise RuntimeError('请在 Mac 的交互式终端运行，以便向家庭 Linux 的 sudo 输入登录密码。')
        interactive = ['-tt' if a == '-T' else a for a in ssh]
        print('将通过 SSH 连接家庭 Linux。出现 sudo 中文提示时，请输入家庭 Linux 用户的登录密码。', flush=True)
        subprocess.run(interactive + [f'exec "$HOME/.local/state/rpn-home-node/{generation}/activate.sh"'],
                       check=True)
    deadline = time.monotonic() + 330
    acknowledged = False
    while time.monotonic() < deadline:
        if state.startswith('confirmed-'):
            print('家庭 Linux 生产切换和管理回程已确认，当前代理入口为 IPv' + state[-1])
            return
        if state == 'restored':
            raise RuntimeError('切换事务已恢复旧登记。')
        try:
            if state.startswith('awaiting-') and not acknowledged:
                reply = hidden_remote({}, ('confirm', generation))
                acknowledged = reply.get('confirmation') == 'delivered'
            state = read_status(ssh, generation, state, 3 if not acknowledged else 8)
        except (RuntimeError, subprocess.TimeoutExpired):
            time.sleep(2)
    raise RuntimeError('管理回程未完成验收，需检查家庭 Linux 的切换和回退结果。')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('generation')
    args = parser.parse_args()
    if not re.fullmatch(r'[a-f0-9]{64}', args.generation):
        parser.error('无效的候选登记摘要')
    try:
        finish(args.generation)
        patrol = Path(__file__).with_name('refresh_home_patrol.py')
        update = subprocess.run([sys.executable, '-I', '-B', str(patrol), 'apply', args.generation],
                                capture_output=True, timeout=155)
        if update.returncode:
            raise RuntimeError('家庭 Linux 已确认切换。半小时巡检的出口复核尚未完成。')
        sample = json.loads(update.stdout)['formal_sample']
        print('家庭 Linux 的正式巡检已运行，结果为 ' + sample['category'] + '。')
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(str(exc) if isinstance(exc, RuntimeError) else '家庭 Linux 认证或 SSH 连接未完成。', file=sys.stderr)
        sys.exit(1)
