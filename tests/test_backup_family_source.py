import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from lib import backup_family_source as source, backup_release, vps_registry as registry


class FamilySourceTests(unittest.TestCase):
    def setUp(self):
        self.v4 = '192.0.2.8'
        self.v6 = '2001:db8::8'
        self.port = 2022
        self.blob = source.SSH_KEY_PREFIX + bytes(range(32))
        self.key = hashlib.sha256(self.blob).hexdigest()
        # Documentation addresses can never become deployed candidates. Allow this one
        # only in tests of the later interface/socket/pin stages, which never launch SSH.
        self.valid = mock.patch.object(source, 'global_v6', side_effect=lambda s: self.v6 if s == self.v6 else None)

    def row(self, *extra):
        return {'flags': ['UP', 'LOWER_UP'], 'addr_info': [{'family': 'inet', 'local': self.v4}, *extra]}

    def v6_row(self, **extra):
        return dict({'family': 'inet6', 'scope': 'global', 'local': self.v6}, **extra)

    def reply(self):
        return dict(status='observed', ipv6=self.v6, ssh_port=self.port, ed25519_sha256=self.key)

    def test_global_filter_excludes_documents_private_scoped_and_transitions(self):
        for val in [self.v6, '3fff::2', 'fe80::1%eth0', '::1', 'fc00::1', '2002:c000:0208::1', self.v4, None]:
            self.assertIsNone(source.global_v6(val))

    def test_interface_requires_management_address_and_live_stable_gua(self):
        with self.valid:
            self.assertEqual(source.interface_v6([self.row(self.v6_row())], self.v4), ('candidate', self.v6))
            self.assertEqual(source.interface_v6([self.row(self.v6_row())], '192.0.2.9')[0], 'management_interface_unknown')
            self.assertEqual(source.interface_v6([self.row(), self.row()], self.v4)[0], 'management_interface_unknown')
            for values in [dict(flags=['deprecated']), dict(tentative=True), dict(temporary=True),
                           dict(dadfailed=True), dict(preferred_life_time=0), dict(scope='link')]:
                self.assertEqual(source.interface_v6([self.row(self.v6_row(**values))], self.v4),
                                 ('no_global_ipv6', None))
        with mock.patch.object(source, 'global_v6', side_effect=lambda s: s):
            self.assertEqual(source.interface_v6([self.row(self.v6_row(), self.v6_row(local='2001:db8::9'))],
                                                 self.v4)[0], 'ambiguous_global_ipv6')

    def test_same_interface_listener_and_real_protocol_required(self):
        listing = json.dumps([self.row(self.v6_row())]).encode()
        key = f'[{self.v6}]:{self.port} ssh-ed25519 '.encode() + base64.b64encode(self.blob) + b'\n'
        def answer(raw):
            return subprocess.CompletedProcess([], 0, stdout=raw)
        run = mock.Mock(side_effect=[answer(listing), answer(b'LISTEN 0 128 *:2022 *:*\n'), answer(key)])
        with self.valid:
            report = source.observe('192.0.2.1 12345 ' + self.v4 + ' 2022', run)
        self.assertEqual(report, self.reply())
        self.assertEqual(run.call_args_list[-1].args, ('ssh-keyscan', '-6', '-T', '3', '-p', '2022', '-t', 'ed25519', self.v6))
        self.assertFalse(source.has_listener('LISTEN 0 10 [::1]:2022 [::]:*', self.v6, 2022))
        self.assertFalse(source.has_listener('LISTEN 0 10 [::]:22 [::]:*', self.v6, 2022))
        self.assertIsNone(source.scanned_key(key.replace(b']:2022', b']:2222'), self.v6, self.port))

    def test_reply_cannot_enroll_a_key_or_override_port(self):
        with self.valid:
            self.assertEqual(source.verified(self.reply(), {self.blob}, self.port), ('verified', self.v6))
            self.assertEqual(source.verified(self.reply(), {b'another existing pin'}, self.port),
                             ('ipv6_host_key_mismatch', None))
            for change in [dict(ssh_port=22), dict(ssh_port=True), dict(extra='unexpected'), dict(ipv6='::1')]:
                self.assertEqual(source.verified(dict(self.reply(), **change), {self.blob}, self.port)[1], None)
            for status in source.UNAVAILABLE:
                self.assertEqual(source.verified({'status': status}, {self.blob}, self.port), (status, None))
                self.assertIsNone(source.verified({'status': status, 'ipv6': self.v6}, {self.blob}, self.port)[1])

    def test_discovery_uses_strict_snapshot_cleans_up_and_checks_current_generation_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp).resolve()
            public = (f'[{self.v4}]:{self.port} ssh-ed25519 '.encode() + base64.b64encode(self.blob) + b'\n')
            ident = folder / 'fixture-private-reference'
            pin = folder / 'vps_known_hosts'
            ident.touch(mode=0o600)
            pin.write_bytes(public)
            pin.chmod(0o600)
            gen = {'vps_registry_sha256': 'a' * 64, 'manifest_sha256': 'b' * 64}
            entry = dict(schema=1, endpoint=self.v4, ssh_port=self.port, username='fixture',
                         identity_file=str(ident), known_hosts_file=str(pin))
            config_path = []
            def fake_ssh(argv):
                config = Path(argv[argv.index('-F') + 1])
                config_path.append(config)
                contents = config.read_text()
                self.assertIn('StrictHostKeyChecking yes', contents)
                self.assertIn('ProxyCommand none', contents)
                self.assertIn('ControlPath none', contents)
                self.assertIn(self.v4, contents)
                self.assertEqual((config.parent / 'pins').read_bytes(), public)
                self.assertEqual(argv[-2], 'rpn-vps')
                self.assertNotIn(self.v4, repr(argv))
                return self.reply()
            with mock.patch.object(backup_release, 'current_candidate', return_value=(folder, gen)) as current, \
                    mock.patch.object(registry, 'load', return_value=(entry, gen['vps_registry_sha256'])), \
                    mock.patch.object(source, 'read_reply', side_effect=fake_ssh) as remote, self.valid:
                result = source.discover(folder, gen)
                self.assertEqual((result['status'], result['ipv6'], current.call_count), ('verified', self.v6, 2))
                self.assertFalse(config_path[0].parent.exists())
                remote.side_effect = lambda argv: None
                self.assertEqual(source.discover(folder, gen)['status'], 'management_ssh_unavailable')
                with mock.patch.object(backup_release, 'endpoint_keys', side_effect=ValueError):
                    remote.reset_mock()
                    self.assertEqual(source.discover(folder, gen)['status'], 'approved_ipv6_pin_unavailable')
                    remote.assert_not_called()
                current.side_effect = [(folder, gen), (folder, dict(gen, manifest_sha256='c' * 64))]
                with self.assertRaisesRegex(ValueError, 'STALE_FAMILY_SOURCE'):
                    source.discover(folder, gen)


if __name__ == '__main__':
    unittest.main()
