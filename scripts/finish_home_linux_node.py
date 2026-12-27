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
from stage_home_linux_node import LinkInterrupted, check_connection, hidden_remote


def read_status(ssh, generation, previous, seconds):
    if (not re.fullmatch(r'[a-f0-9]{64}', generation) or type(seconds) is not int
            or not 0 <= seconds <= 30):
        raise ValueError('invalid_status_request')
    # Bind an existing reply to the staged plan before it can release an order.
    # A missing status is pending only for an intact, untouched reply directory.
    program = """
from pathlib import Path
import hashlib, os, stat, sys, time
folder = Path.home()/'.local/state/rpn-home-node'/sys.argv[1]
reply = folder/'reply'
def check(ok):
    if not ok:
        raise ValueError('unverified_home_reply')
def private_file(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
        st = os.fstat(src.fileno())
        check(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
              and not st.st_mode & 0o077 and 0 < st.st_size <= limit)
        body = src.read(st.st_size+1)
        after = path.lstat()
        check(len(body) == st.st_size and os.path.samestat(st, after) and st.st_ctime_ns == after.st_ctime_ns)
        return body
def check_stage():
    for path in (folder.parent, folder, reply):
        info = path.lstat()
        check(stat.S_ISDIR(info.st_mode) and path.resolve(strict=True) == path
              and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700)
    check(hashlib.sha256(private_file(folder/'plan.json', 65536)).hexdigest() == sys.argv[1])
check_stage()
end = time.monotonic() + int(sys.argv[3])
while True:
    try:
        value = private_file(reply/'status', 32).decode('ascii')
        check(value in ('awaiting-ipv4','awaiting-ipv6','confirmed-ipv4','confirmed-ipv6','restored'))
    except FileNotFoundError:
        check(not any(reply.iterdir()))
        value = 'pending'
    if value != sys.argv[2] or time.monotonic() >= end:
        check_stage()
        print(value)
        break
    time.sleep(0.5)
"""
    cmd = shlex.join(['/usr/bin/python3', '-I', '-B', '-c', program, generation, previous, str(seconds)])
    result = subprocess.run(ssh + [cmd], stdin=subprocess.DEVNULL, capture_output=True, timeout=seconds + 25)
    check_connection(result)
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
    attempted = None
    interruptions = 0
    while time.monotonic() < deadline:
        if state.startswith('confirmed-'):
            if attempted and state[-4:] != attempted[-4:]:
                raise RuntimeError('回执地址族与原确认不符。')
            print('家庭 Linux 生产切换和管理回程已确认，当前代理入口为 IPv' + state[-1])
            return
        if state == 'restored':
            raise RuntimeError('切换事务已恢复旧登记。')
        try:
            if attempted and state != attempted:
                raise RuntimeError('原确认与当前状态不符，已保留原事务。')
            if state.startswith('awaiting-') and not attempted:
                attempted = state
                reply = hidden_remote({}, ('confirm', generation))
                if (reply.get('generation') != generation or reply.get('external_check') != 'passed'
                        or reply.get('confirmation') != 'delivered'):
                    raise RuntimeError('原确认回执未通过核对。')
            state = read_status(ssh, generation, state, 3 if not attempted else 8)
        except (LinkInterrupted, subprocess.TimeoutExpired):
            interruptions += 1
            if interruptions > 2:
                break
            time.sleep(interruptions)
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
