"""Opt-in Linux test of the packaged worker, actual cooldown and one user service restart.
SSH runs on local pipes. The separate port test also forwards one loopback port.
The handoff notification and approval files are fixtures.
"""
import contextlib
import io
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


def imports():
    project = Path(__file__).resolve().parents[1]
    review = project.parent/'remote-project-review'
    sys.path[:0] = [str(project), str(review)]
    from scripts.lib import backup_family_linux as family, backup_release
    fixture = runpy.run_path(str(review/'tests/test_ssh_keepalive_linux.py'))
    return family, backup_release.generator(), fixture


def port_fixture():
    review = Path(__file__).resolve().parents[2]/'remote-project-review'
    sys.path[:0] = [str(review),str(review/'tests')]
    import test_ssh_reverse_port_linux
    return test_ssh_reverse_port_linux


def port_child(root, port):
    fixture = port_fixture()
    again = (root/'healthy').is_file()
    name = 'new' if again else 'old'
    with socket.socket(socket.AF_UNIX) as target:
        target.bind(str(root/'target'))
        target.listen(1)
        target.settimeout(3)
        try:
            with fixture.session(root,port,name,realtime=True) as (client,server,silent):
                fixture.exchange(client,target,port)
                if again:
                    (root/'verified').write_text(str(time.monotonic()))
                    return 0
                code = child(root,port=port,connected=(client,silent))
                if server.poll() is None or b'timeout, client' not in (root/'old.log').read_bytes().lower():
                    raise AssertionError('old server did not release on keepalive timeout')
                return code
        finally:
            (root/'target').unlink()


def child(root, *, port=23456, connected=None):
    family, engine, fixture = imports()
    if (root/'healthy').exists():
        return fixture['child'](root)
    native = Path(engine.__file__).with_name('ssh_backup_runtime.py')
    source = engine.linux_family_worker(Path(family.__file__).read_bytes(), native.read_bytes())
    ctx = dict(__name__='unit', __file__=family.__file__)
    exec(compile(source, '<isolated-worker>', 'exec'), ctx)
    ctx.update(owned_material=lambda *a: ({'runtime_sha':engine.DIAGNOSTIC_TUNNEL}, {}, native),
               home_for_uid=lambda:root)
    cfg = family.dump(dict(schema=1,endpoint='192.0.2.1',ssh_port=22,username='fixture',
        interface='dummy0',tcp_timeout=1,ssh_timeout=2,alive_interval=15 if connected else 1,alive_count=3,
        fallback=False,known_hosts=str(root/'known'),reverse_port=port,local_port=22))
    config = root/'transport.json'
    config.write_bytes(cfg)
    (root/'ssh-key').touch(exist_ok=False)
    os.environ['CREDENTIALS_DIRECTORY'] = str(root)
    start = time.monotonic()
    # Never execute the tunnel argv. Use only the isolated real OpenSSH process.
    launch = subprocess.Popen
    argv = fixture['connect_args'](root, interval=1, count=3)
    def only_fixture(command, **kw):
        if command[:3] != ['/usr/bin/ssh', '-F', 'none'] or 'LogVerbose=clientloop.c:server_alive_check():*' not in command:
            raise AssertionError('unexpected worker command')
        if connected:
            client, silent = connected
            if client.poll() is not None or 'ServerAliveInterval=15' not in command:
                raise AssertionError('wrong test client')
            silent.set()
            return client
        return launch(argv, **kw)
    with patch.object(subprocess, 'Popen', side_effect=only_fixture) as pop, contextlib.redirect_stdout(io.StringIO()) as out:
        code = ctx['run_tunnel']('tunnel', str(config), family.digest(cfg))
    pop.assert_called_once()
    elapsed = time.monotonic() - start
    dropped = connected[1].is_set() if connected else (root/'drop').exists()
    if (not dropped or code != 75 or elapsed < 120
            or out.getvalue().count('LAB_SSH_BACKUP_RELEASE_WAIT_V1') != 1):
        raise AssertionError('timeout or server grace not recognized')
    if not connected:
        (root/'drop').unlink()
    (root/'healthy').write_text(str(time.monotonic()))
    return code


@unittest.skipUnless(sys.platform.startswith('linux') and os.environ.get('RPN_TEST_SSH_RELEASE') == '1',
                     'opt-in Linux SSH and user service manager, approximately 140 seconds')
class ReleaseWindow(unittest.TestCase):
    def test_one_wait_automatic_restart_and_new_login(self):
        self.assertNotEqual(os.geteuid(), 0)
        _, _, fixture = imports()
        with tempfile.TemporaryDirectory(prefix='.ssh-window-',dir=Path.home()) as tmp:
            root = Path(tmp)
            fixture['prepare'](root, server_timer=True)
            relay = root/'relay.py'
            relay.write_text("import sys\nprint('lab-vps-connect: physical-direct',file=sys.stderr)\n" + relay.read_text())
            spec = ['Restart=no', 'RestartForceExitStatus=75', 'RestartSec=15s',
                    'StartLimitIntervalSec=300s', 'StartLimitBurst=2', 'RuntimeMaxSec=146s',
                    'NoNewPrivileges=yes', 'UMask=0077']
            args = ['/usr/bin/python3','-IB','-c',
                     'import sys,runpy,pathlib;sys.exit(runpy.run_path(sys.argv[1])["child"](pathlib.Path(sys.argv[2])))',
                     str(Path(__file__).resolve()), tmp]
            start = time.monotonic()
            result = fixture['transient_fixture'](spec, args, 180)
            elapsed = time.monotonic() - start
            self.assertEqual(result.returncode, 0)
            self.assertTrue((root/'verified').is_file())
            self.assertGreaterEqual(time.monotonic()-float((root/'healthy').read_text()), 14.9)
            self.assertGreaterEqual(elapsed, 135)
            print('worker_restart_login_seconds', round(elapsed,2), flush=True)


@unittest.skipUnless(sys.platform.startswith('linux') and os.environ.get('RPN_TEST_SSH_REBIND') == '1',
                     'opt-in Linux real-time port recovery, approximately 180 seconds')
class PortRecovery(unittest.TestCase):
    def test_worker_and_service_recover_the_same_loopback_forward(self):
        self.assertNotEqual(os.geteuid(), 0)
        fixture = port_fixture()
        with tempfile.TemporaryDirectory(prefix='.ssh-rebind-',dir=Path.home()) as tmp:
            root = Path(tmp)
            with socket.socket() as probe:
                probe.bind(('127.0.0.1',0))
                port = probe.getsockname()[1]
            fixture.prepare(root, port, realtime=True)
            spec = ['Restart=no', 'RestartForceExitStatus=75', 'RestartSec=15s',
                    'StartLimitIntervalSec=300s', 'StartLimitBurst=2', 'RuntimeMaxSec=205s',
                    'NoNewPrivileges=yes', 'UMask=0077']
            args = ['/usr/bin/python3','-IB','-c',
                    'import sys,runpy,pathlib;sys.exit(runpy.run_path(sys.argv[1])["port_child"]('
                    'pathlib.Path(sys.argv[2]),int(sys.argv[3])))',str(Path(__file__).resolve()),tmp,str(port)]
            start = time.monotonic()
            result = fixture.fixture.transient_fixture(spec,args,245)
            self.assertEqual(result.returncode,0,result.stderr[-512:])
            waited = float((root/'healthy').read_text())
            verified = float((root/'verified').read_text())
            self.assertGreaterEqual(waited-start,150)
            self.assertGreaterEqual(verified-waited,14.9)
            print('worker_exit_and_restored_seconds',round(waited-start,2),round(verified-start,2),flush=True)
