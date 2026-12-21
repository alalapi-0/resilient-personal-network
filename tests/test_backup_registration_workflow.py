import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import register_vps as app


class CombinedRegistrationTests(unittest.TestCase):
    old = 'a' * 64
    new = 'b' * 64

    def run_cli(self, activation):
        spec = Path('/fixture/private-owner-spec')
        arguments = ['register_vps.py', 'register', '--expected-sha256', self.old, '--backup-vps-spec', str(spec)]
        data = dict(sshd_config='/fixture/sshd_config', account_home='/fixture/account',
                    service='fixture.service', expected_sha256='c' * 64)
        stdin = mock.Mock()
        stdin.buffer.read.return_value = b'new registration fixture'
        output = io.StringIO()
        with mock.patch.object(sys, 'argv', arguments), mock.patch.object(sys, 'stdin', stdin), \
                mock.patch.object(sys, 'stdout', output), \
                mock.patch.object(app.vps_registry, 'read_public', return_value=json.dumps(data).encode()), \
                mock.patch.object(app.vps_registry, 'register', return_value={'status': 'registered', 'sha256': self.new}) as register, \
                mock.patch.object(app.backup_release, 'inspect', return_value={'candidate': 'verified'}) as prepare, \
                mock.patch.object(app, 'adopt_registered_backup', return_value=activation) as apply:
            result = app.main()
        register.assert_called_once_with(b'new registration fixture', self.old)
        prepare.assert_called_once_with(prepare=True, expected=self.new)
        apply.assert_called_once_with(self.new, spec)
        return result, json.loads(output.getvalue())

    def test_new_digest_follows_registration_into_actual_apply(self):
        code, result = self.run_cli(({'status': 'adopted'}, True))
        self.assertEqual(code, 0)
        self.assertEqual(result['backup_ssh']['activation']['status'], 'adopted')
        self.assertEqual(result['backup_ssh']['fresh_two_hop_login'], 'verified')

    def test_partial_adoption_does_not_hide_registry_commit(self):
        code, result = self.run_cli(({'status': 'stopped'}, False))
        self.assertEqual(code, 78)
        self.assertEqual(result['status'], 'registered')
        self.assertEqual(result['backup_ssh']['activation']['status'], 'stopped')
