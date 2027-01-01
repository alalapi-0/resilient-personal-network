"""Exercise the desktop-only SSH window without connecting to a host."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_manage_daily_ssh as fixtures

daily = fixtures.daily


class DesktopRescue(unittest.TestCase):
    write = fixtures.DailyRoles.write
    adopt = fixtures.DailyRoles.adopt

    def setUp(self):
        fixtures.DailyRoles.setUp(self)
        self.mock(Path, 'home', return_value=self.root)
        (self.root / '.ssh').mkdir(mode=0o700)
        self.ssh = self.ssh.rename(self.root / '.ssh/config')
        self.mock(fixtures.mac, '_paths', return_value={'ssh': self.ssh})
        self.window = daily.state() / 'desktop-window.json'
        self.mock(os, 'execv', side_effect=AssertionError('unexpected transport execution'))
        run = subprocess.run
        self.online = True

        def local_only(command, *args, **kwargs):
            if command[0] == '/fixture/tailscale':
                self.assertEqual(command[1:], ['status', '--json'])
                result = run(command, *args, **kwargs)
                state = json.loads(result.stdout)
                state['Peer']['id']['Online'] = self.online
                result.stdout = json.dumps(state).encode()
                return result
            else:
                self.assertIn(command[0], ('/usr/bin/ssh', '/usr/bin/ssh-keygen'))
                if command[0] == '/usr/bin/ssh':
                    self.assertIn('-G', command)
                    option = '-F'
                else:
                    option = '-f'
                config = Path(command[command.index(option) + 1]).resolve()
                self.assertIn(self.root, config.parents)
            return run(command, *args, **kwargs)

        self.mock(subprocess, 'run', side_effect=local_only)

    def adopt_earlier_guard(self):
        script, registry = daily.tool_sources()
        with patch.object(daily, 'tool_sources', return_value=(script + b'\n# old fixture\n', registry)):
            self.adopt()
        self.assertEqual(daily.operate('preview')['status'], 'current')
        return self.ssh.read_bytes()

    def activate(self):
        before = self.adopt_earlier_guard()
        preview = daily.operate('rescue-preview')
        self.assertEqual(preview['status'], 'ready')
        self.assertEqual(self.ssh.read_bytes(), before)
        self.assertFalse(self.window.exists())
        applied = daily.operate('rescue-apply', preview['expected'])
        self.assertEqual(applied['status'], 'adopted')
        return before, applied['receipt']

    def test_refuse_unmanaged_and_already_current_guard(self):
        with self.assertRaisesRegex(ValueError, 'RESCUE_NEEDS_CURRENT'):
            daily.operate('rescue-preview')
        self.assertEqual(self.ssh.read_bytes(), self.before)
        self.adopt()
        before = self.ssh.read_bytes()
        with self.assertRaisesRegex(ValueError, 'RESCUE_SAME_GUARD'):
            daily.operate('rescue-preview')
        self.assertEqual(self.ssh.read_bytes(), before)
        self.assertFalse(self.window.exists())

    def test_only_guard_version_changes_and_rollback_restores_preimage(self):
        before, receipt = self.activate()
        after = self.ssh.read_bytes()
        old = daily.projected(before)[1]
        new = daily.projected(after)[1]
        self.assertNotEqual(old, new)
        self.assertEqual(before.replace(old.encode(), new.encode()), after)
        daily.verify_primary(self.ssh, self.approved)
        record = json.loads(daily.reg.read_public(self.window))
        self.assertEqual(record['config'], daily.reg.digest(after))
        self.assertEqual(record['version'], new)
        self.assertEqual(record['generation'], daily.reg.digest(self.approved.read_bytes()))
        self.assertEqual(daily.operate('rollback', receipt)['status'], 'rolled_back')
        self.assertEqual(self.ssh.read_bytes(), before)
        self.assertFalse(self.window.exists())
        daily.verify_primary(self.ssh, self.approved)

    def test_stale_apply_and_rollback_preserve_owner_changes(self):
        before = self.adopt_earlier_guard()
        stale = daily.operate('rescue-preview')
        edited = before + b'# owner changed config\n'
        self.write(self.ssh, edited)
        with self.assertRaisesRegex(ValueError, 'CAS_MISMATCH'):
            daily.operate('rescue-apply', stale['expected'])
        self.assertEqual(self.ssh.read_bytes(), edited)
        self.assertFalse(self.window.exists())
        current = daily.operate('rescue-preview')
        receipt = daily.operate('rescue-apply', current['expected'])['receipt']
        edited = self.ssh.read_bytes() + b'# concurrent edit\n'
        self.write(self.ssh, edited)
        with self.assertRaisesRegex(ValueError, 'ROLLBACK_DRIFT'):
            daily.operate('rollback', receipt)
        self.assertEqual(self.ssh.read_bytes(), edited)

    def test_failed_publication_retires_only_our_window(self):
        before = self.adopt_earlier_guard()
        expected = daily.operate('rescue-preview')['expected']
        swap = fixtures.mac._swap
        for step in ('before', 'after', 'concurrent'):
            def fail(path, original, replacement):
                if replacement == before:
                    return swap(path, original, replacement)
                if step == 'after':
                    swap(path, original, replacement)
                if step == 'concurrent':
                    self.write(path, before + b'# owner\n')
                raise OSError('injected publication failure')

            with self.subTest(step=step), patch.object(fixtures.mac, '_swap', side_effect=fail):
                with self.assertRaisesRegex(OSError, 'injected publication failure'):
                    daily.operate('rescue-apply', expected)
                self.assertFalse(self.window.exists())
                self.assertEqual(self.ssh.read_bytes(), before + (b'# owner\n' if step == 'concurrent' else b''))

    def test_unavailable_ps_does_not_intercept_an_ordinary_session(self):
        for error in (OSError(), UnicodeError(), subprocess.TimeoutExpired('ps', 2)):
            with patch.object(subprocess, 'run', side_effect=error):
                self.assertFalse(daily.desktop_parent())

    def test_desktop_only_and_bounded_lifetime(self):
        expected = daily.reg.digest(self.approved.read_bytes())
        primary = daily.effective(self.approved, daily.BACKUP)
        desktop = self.mock(daily, 'desktop_parent', return_value=True)
        self.assertIsNone(daily.desktop_transport(expected, primary))
        self.activate()
        record = json.loads(daily.reg.read_public(self.window))
        self.mock(daily, '__file__', new=str(daily.guard_path(record['version'])))
        desktop.return_value = False
        self.assertIsNone(daily.desktop_transport(expected, primary))
        desktop.return_value = True
        with patch('time.time', return_value=record['created'] + 1):
            self.assertEqual(daily.desktop_transport(expected, primary),
                             ['/fixture/tailscale', 'nc', '100.64.0.8', '22'])
            self.assertIsNone(daily.desktop_transport('0' * 64, primary))
            self.online = False
            with self.assertRaisesRegex(ValueError, 'MESH_PEER_UNVERIFIED'):
                daily.desktop_transport(expected, primary)
        for offset in (-1, 180):
            with patch('time.time', return_value=record['created'] + offset):
                self.assertIsNone(daily.desktop_transport(expected, primary))

    def test_parent_check_excludes_terminal_and_other_aliases(self):
        desktop = '/Applications/ChatGPT.app/Contents/MacOS/ChatGPT'
        helper = ('/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/'
                  'Versions/1.2/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)')
        self.mock(os, 'getppid', return_value=123)
        for owner, alias, allowed in (
                (desktop, daily.PRIMARY, True), ('/bin/zsh', daily.PRIMARY, False),
                (helper, '-v -o BatchMode=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=4 lab-linux', True),
                (helper, '-v -o ControlMaster=no -o ControlPath=none -o ExitOnForwardFailure=yes '
                         '-R /tmp/fixture/agent.sock:127.0.0.1:5000 lab-linux', True),
                (helper, '-R /tmp/fixture/agent.sock:fixture.invalid:5000 lab-linux', False),
                (helper, '-R /tmp/../agent.sock:localhost:5000 lab-linux', False),
                (helper, '-R /tmp/fixture/agent.sock:localhost:80000 lab-linux', False),
                (helper, 'other echo lab-linux', False), (helper, 'lab-linux-cursor echo lab-linux', False),
                (helper, 'lab-linux -F fixture', False), (helper, 'lab-linux -o BatchMode=no', False),
                (helper, '-o BatchMode=no lab-linux', False), (helper, '-F fixture lab-linux', False),
                ('/tmp' + helper, daily.PRIMARY, False),
                (desktop, daily.CURSOR, False), (desktop, daily.BACKUP, False),
                (desktop, daily.MESH, False)):
            with self.subTest(owner=owner, alias=alias):
                outputs = {'ppid=,comm=': '456 /usr/bin/ssh', 'comm=': owner,
                           'command=': '/usr/bin/ssh -T ' + alias}

                def ps(command, **kwargs):
                    self.assertEqual(command[0], '/bin/ps')
                    return subprocess.CompletedProcess(command, 0, outputs[command[-1]])

                with patch.object(subprocess, 'run', side_effect=ps):
                    self.assertEqual(daily.desktop_parent(), allowed)


if __name__ == '__main__':
    unittest.main()
