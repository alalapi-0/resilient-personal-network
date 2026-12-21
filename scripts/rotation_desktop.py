#!/usr/bin/env python3
"""Restore only a home desktop verifiably closed by the same outage guard."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def verify(ok):
    if not ok:
        raise ValueError('desktop identity or generation unconfirmed')


def desktop_identity(probe):
    return {key: list(probe.trusted_binary(Path(path))) for key, path in (
        ('desktop', '/usr/lib/chatgpt/ChatGPT'), ('server', '/usr/lib/chatgpt/resources/codex'),
        ('launcher', '/usr/bin/chatgpt'))}


def owned_pair(identity):
    for proc in Path('/proc').glob('[0-9]*'):
        try:
            if proc.stat().st_uid != os.getuid():
                continue
            meta = (proc/'exe').stat()
            if [meta.st_dev, meta.st_ino] != identity['server']:
                continue
            with (proc/'cmdline').open('rb') as fp:
                argv = fp.read(32769)
            if len(argv) > 32768 or b'app-server' not in argv.split(b'\0'):
                continue
            parent = Path('/proc')/(proc/'stat').read_text().rsplit(')', 1)[1].split()[1]
            meta = (parent/'exe').stat()
            if parent.stat().st_uid == os.getuid() and [meta.st_dev, meta.st_ino] == identity['desktop']:
                return True
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return False


def restore(home, incident, generation, probe):
    import secrets
    import time
    verify(re.fullmatch('[a-f0-9]{64}', incident) and re.fullmatch('[a-f0-9]{64}', generation))
    receipt = home/'.local/state/rpn-rotation-owner'/incident/'desktop-quit.json'
    if not receipt.exists() and not receipt.is_symlink():
        return {'status': 'no_guard_exit'}
    evidence = json.loads(probe.file_bytes(receipt, 4096))
    identity = desktop_identity(probe)
    verify(evidence == dict(schema=1, incident_id=incident, had_running=True,
                            did_quit=True, method='normal_quit', binaries=identity))
    nonce = secrets.token_hex(16)
    result = probe.collect(dict(schema=1, generation=generation, nonce=nonce), home)
    verify(probe.validate_evidence(result, nonce, generation) == 'healthy')
    marker = receipt.with_name('desktop-restored')
    if marker.exists() or marker.is_symlink():
        verify(probe.file_bytes(marker, 65) == generation.encode())
        return {'status':'desktop_verified', 'receipt':'previously_completed'}
    if not owned_pair(identity):
        verify(probe.owner_process_state() == 'clear')
        # The user manager has the graphical login environment. The unit name
        # is incident-specific, which prevents duplicate launches after a lost reply.
        env = dict(os.environ, XDG_RUNTIME_DIR=f'/run/user/{os.getuid()}',
                   DBUS_SESSION_BUS_ADDRESS=f'unix:path=/run/user/{os.getuid()}/bus')
        base = ['/usr/bin/systemctl', '--user']
        manager = subprocess.check_output([*base, 'show-environment'], env=env, timeout=4)
        verify(any(x.startswith((b'DISPLAY=', b'WAYLAND_DISPLAY=')) and x.split(b'=', 1)[1]
                   for x in manager.splitlines()))
        unit = 'rpn-codex-restore-' + incident + '.service'
        result = subprocess.run(['/usr/bin/systemd-run', '--user', '--unit='+unit,
                                 '--property=Type=exec', '/usr/bin/chatgpt'],
                                env=env, capture_output=True, timeout=10)
        if result.returncode:
            verify(subprocess.run([*base, 'is-active', '--quiet', unit], env=env, timeout=4).returncode == 0)
        for _ in range(30):
            if owned_pair(identity):
                break
            time.sleep(1)
        verify(owned_pair(identity))
    # Write a durable singleton marker. A second call must never reopen a
    # desktop the owner subsequently chose to close.
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=receipt.parent)
    temp = Path(tmp)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(generation.encode())
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temp, marker)
        except FileExistsError:
            verify(marker.read_bytes() == generation.encode())
    finally:
        temp.unlink()
    return {'status':'desktop_verified','remote_control':'native_request_required'}


def main():
    import inspect
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['restore'])
    parser.add_argument('--incident', required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import rotation_home_probe as probe
    from check_home_candidate import candidate_addresses
    from lib import patrol_transport
    from rotate_backup_ssh import command
    ipv4, _ = candidate_addresses(args.candidate)
    generation = hashlib.sha256(ipv4.encode('ascii')).hexdigest()
    verify(re.fullmatch('[a-f0-9]{64}', args.incident))
    helpers = '\n'.join(inspect.getsource(fn) for fn in (verify, desktop_identity, owned_pair, restore))
    script = ("import os,json,re,subprocess,socket,sys,types\nfrom pathlib import Path\n"
              "assert os.getuid()!=0 and os.getenv('SSH_CONNECTION') and socket.gethostname().split('.')[0]=='lab-root'\n"
              "probe=types.ModuleType('home_probe')\n"
              "exec(" + repr(inspect.getsource(probe)) + ",probe.__dict__)\n" + helpers +
              "\nprint(json.dumps(restore(Path.home(),sys.argv[1],sys.argv[2],probe)))")
    response = subprocess.run([*patrol_transport.ssh_argv(), command(script, [args.incident, generation])],
                              capture_output=True, timeout=145, check=True)
    data = json.loads(response.stdout)
    verify(data.get('status') in ('no_guard_exit','desktop_verified'))
    print(json.dumps(data))


if __name__ == '__main__':
    try:
        main()
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError):
        print(json.dumps({'status': 'blocked', 'category': 'DESKTOP_RESTORE_UNCONFIRMED'}))
        sys.exit(78)
