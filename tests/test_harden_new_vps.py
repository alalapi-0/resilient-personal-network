"""Offline hardening transactions; fake filesystem and commands only."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('hardening', ROOT / 'scripts/harden_new_vps.py')
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

BASE_STATUS = '''Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
'''
AFTER_STATUS = BASE_STATUS + '443/tcp                    ALLOW IN    Anywhere # rpn-xray-new-node\n'
BEFORE_SSH = dict(port='22', passwordauthentication='yes', kbdinteractiveauthentication='no',
                  permitrootlogin='yes', pubkeyauthentication='yes')
AFTER_SSH = {**BEFORE_SSH, 'passwordauthentication': 'no', 'permitrootlogin': 'without-password'}


class HardeningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='rpn-hardening-test-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dropin = self.root / 'sshd' / '00-rpn-key-only.conf'
        self.dropin.parent.mkdir(mode=0o700)
        self.rules = (self.root / 'user.rules', self.root / 'user6.rules')
        for path in self.rules:
            path.write_bytes(b'original rules\n')
            path.chmod(0o600)
        self.backup = self.root / 'hardening'
        self.commands = []
        self.added = False
        self.fail_validate = False
        self.concurrent = False
        self.fail_reload = False
        self.patches = [
            mock.patch.object(h, 'DROPIN', self.dropin),
            mock.patch.object(h, 'BACKUP', self.backup),
            mock.patch.object(h, 'RULE_FILES', self.rules),
            mock.patch.object(h, 'read_owned', side_effect=lambda path, **kwargs: path.read_bytes()),
            mock.patch.object(h, 'run', side_effect=self.fake_run),
            mock.patch.object(h, 'preflight', side_effect=self.fake_preflight),
        ]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)

    def fake_preflight(self, verified):
        if not verified:
            raise h.SafeError('not verified')
        if self.backup.exists() or self.dropin.exists():
            raise h.SafeError('already exists')
        return ('user=root,host=fixture,addr=192.0.2.10', BEFORE_SSH, 'ActiveState=active\n',
                BASE_STATUS, False, {p: p.read_bytes() for p in self.rules})

    def fake_run(self, args):
        self.commands.append(args)
        if args[:2] == ['ufw', 'allow']:
            self.added = True
            self.rules[0].write_bytes(b'original rules\nowned 443\n')
            return ''
        if args[:3] == ['ufw', '--force', 'delete']:
            self.added = False
            self.rules[0].write_bytes(b'original rules\n')
            return ''
        if args == ['ufw', 'status', 'verbose']:
            return AFTER_STATUS if self.added else BASE_STATUS
        if args == ['/usr/sbin/sshd', '-t']:
            if self.dropin.exists() and self.fail_validate:
                if self.concurrent:
                    self.rules[0].write_bytes(b'concurrent rules\n')
                    self.dropin.write_bytes(b'# concurrent owner edit\n')
                raise h.SafeError('syntax failure')
            return ''
        if args[:2] == ['/usr/sbin/sshd', '-T']:
            values = AFTER_SSH if self.dropin.exists() else BEFORE_SSH
            return '\n'.join(key + ' ' + value for key, value in values.items())
        if args == ['systemctl', 'reload', 'ssh.service']:
            if self.fail_reload:
                self.fail_reload = False
                raise h.SafeError('reload failure')
            return ''
        if args == ['systemctl', 'is-active', 'ssh.service']:
            return 'active\n'
        raise AssertionError(args)

    def test_no_verified_login_has_no_effect(self):
        with self.assertRaises(h.SafeError):
            h.apply(False)
        self.assertFalse(self.backup.exists())
        self.assertEqual(self.commands, [])

    def test_preexisting_dropin_refused(self):
        self.dropin.write_bytes(b'owner data')
        with self.assertRaises(h.SafeError):
            h.apply(True)
        self.assertEqual(self.dropin.read_bytes(), b'owner data')
        self.assertEqual(self.commands, [])

    def test_success_keeps_preimages_and_requires_new_connection(self):
        result = h.apply(True)
        self.assertEqual(result['independent_new_ssh_connection'], 'required')
        self.assertEqual(self.dropin.read_bytes(), h.DROPIN_BYTES)
        for path in self.rules:
            self.assertEqual((self.backup / path.name).read_bytes(), b'original rules\n')
        self.assertEqual(self.backup.stat().st_mode & 0o777, 0o700)
        self.assertTrue((self.backup / 'applied.json').exists())
        self.assertEqual(self.commands[0], ['ufw', *h.RULE])
        self.assertNotIn(['ufw', 'enable'], self.commands)

    def test_syntax_failure_rolls_back_only_own_changes(self):
        self.fail_validate = True
        with self.assertRaisesRegex(h.SafeError, 'rolled back'):
            h.apply(True)
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.added)
        self.assertTrue((self.backup / 'preimage.json').exists())
        self.assertNotIn(['systemctl', 'restart', 'ssh.service'], self.commands)

    def test_reload_failure_restores_prior_policy_without_restart(self):
        self.fail_reload = True
        with self.assertRaisesRegex(h.SafeError, 'rolled back'):
            h.apply(True)
        self.assertFalse(self.dropin.exists())
        self.assertFalse(self.added)
        self.assertEqual(self.commands.count(['systemctl', 'reload', 'ssh.service']), 2)

    def test_concurrent_edits_preserved(self):
        self.fail_validate = True
        self.concurrent = True
        with self.assertRaisesRegex(h.SafeError, 'preserved'):
            h.apply(True)
        self.assertEqual(self.dropin.read_bytes(), b'# concurrent owner edit\n')
        self.assertEqual(self.rules[0].read_bytes(), b'concurrent rules\n')
        self.assertNotIn(['ufw', '--force', 'delete', *h.RULE], self.commands)

    def test_ufw_inactive_or_unexpected_rules_refused(self):
        with mock.patch.object(h, 'run', return_value='Status: inactive\n'):
            with self.assertRaises(h.SafeError):
                h.firewall_status()
        with mock.patch.object(h, 'run', return_value=BASE_STATUS + 'OpenSSH ALLOW IN Anywhere\n'):
            with self.assertRaises(h.SafeError):
                h.firewall_status()

    def test_ufw_existing_443_recognized(self):
        with mock.patch.object(h, 'run', return_value=AFTER_STATUS):
            self.assertTrue(h.firewall_status()[1])


class PreflightBoundaryTests(unittest.TestCase):
    def test_unverified_or_nonroot_refused_before_commands(self):
        with mock.patch.object(h, 'run') as commands:
            with self.assertRaises(h.SafeError):
                h.preflight(False)
            with mock.patch.object(h.sys, 'platform', 'linux'), mock.patch.object(h.os, 'geteuid', return_value=1000):
                with self.assertRaises(h.SafeError):
                    h.preflight(True)
            commands.assert_not_called()

    def test_missing_management_connection_refused_before_commands(self):
        with mock.patch.object(h.sys, 'platform', 'linux'), mock.patch.object(h.os, 'geteuid', return_value=0), mock.patch.dict(h.os.environ, {}, clear=True), mock.patch.object(h, 'run') as commands:
            with self.assertRaises(h.SafeError):
                h.preflight(True)
            commands.assert_not_called()


if __name__ == '__main__':
    unittest.main()
