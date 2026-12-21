"""Private fixture for the Mac SSH Include and active doctor's two-file trust chain."""
import base64
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from scripts.lib import backup_mac_adoption as mac


class MacAdoptionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.paths = {k: self.root / k for k in mac.KEYS}
        self.old, self.new = [self.release(name, port) for name, port in
                              [('old', 2201), ('next directory', 2202)]]
        self.write(self.paths['manifest'], self.old[1])
        self.write(self.paths['doctor'], self.doctor(self.old[2]), 0o700)
        self.write(self.paths['ssh'], (f'Include "{self.old[0]}/ssh.conf"\n'
                                      'Host unrelated\n    HostName localhost\n').encode())
        self.candidate = self.new[0], dict(vps_registry_sha256='f' * 64,
                                            previous_manifest_sha256=self.old[2],
                                            manifest_sha256=self.new[2])
        self.patch(mac, '_paths', return_value=self.paths)
        self.patch(mac.reg, 'default_root', return_value=self.root)
        self.patch(mac.reg, 'approved_backup', side_effect=self.approved)
        self.patch(mac.reg, '_load', return_value=({}, 'f' * 64))
        self.patch(mac.backup_release, 'current_candidate', return_value=self.candidate)
        self.patch(mac.backup_release, 'candidate', return_value=self.candidate)
        self.patch(mac.backup_release, 'generator', return_value=None)

    def patch(self, obj, name, **kw):
        mock = patch.object(obj, name, **kw)
        self.addCleanup(mock.stop)
        return mock.start()

    def write(self, path, data, mode=0o600):
        path.write_bytes(data)
        path.chmod(mode)

    def doctor(self, pin):
        return ("# unrelated body\nBACKUP_V2_MANIFEST_SHA = '" + pin + "'\n").encode()

    def release(self, name, port):
        folder = self.root / name
        folder.mkdir(mode=0o700)
        conf = folder / 'ssh.conf'
        self.write(conf, f'Host lab-linux-backup\n    HostName localhost\n    Port {port}\n'.encode())
        manifest = json.dumps({'assets': {'ssh_config': {'path': str(conf)}}}).encode()
        self.write(folder / mac.backup_release.MANIFEST, manifest)
        return folder, manifest, mac._hash(manifest)

    def approved(self, root=None):
        path = self.paths['manifest']
        pin, = mac.PIN.findall(self.paths['doctor'].read_bytes())
        mac.reg.require(mac._hash(path.read_bytes()) == pin.decode(), 'PIN_MISMATCH')
        return path, pin.decode(), json.loads(path.read_bytes()), {}, {}

    def image(self):
        return {k: (p.read_bytes(), stat.S_IMODE(p.stat().st_mode)) for k, p in self.paths.items()}

    def adopt(self):
        return mac.apply(self.candidate, mac.preflight(self.candidate)['expected'])

    def test_change_uses_both_consumers_and_restores_bytes_and_modes(self):
        original = self.image()
        receipt = self.adopt()['receipt']
        self.assertEqual(mac.preflight(self.candidate)['status'], 'current')
        self.assertIn(b'Host unrelated\n    HostName localhost\n', self.paths['ssh'].read_bytes())
        self.assertEqual(self.paths['doctor'].read_bytes(), self.doctor(self.new[2]))
        self.assertEqual(self.paths['manifest'].read_bytes(), self.new[1])
        self.assertEqual(self.adopt()['status'], 'current')
        self.assertIsNone(mac.pending())
        mac.rollback(receipt)
        self.assertEqual(self.image(), original)

    def test_public_role_projection_is_in_the_same_receipt(self):
        old_conf = self.old[0] / 'ssh.conf'
        new_conf = self.new[0] / 'ssh.conf'
        roles = mac._roles()
        pins = self.root / 'pins'
        blob = base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'+bytes(range(32)))
        self.write(pins, b'lab-root-verified ssh-ed25519 '+blob+b'\n')
        common = (f'    User owner\n    HostKeyAlias lab-root-verified\n'
                  f'    UserKnownHostsFile "{pins}"\n    HostKeyAlgorithms ssh-ed25519\n'
                  f'    IdentityFile "{self.root}/identity-reference"\n'
                  '    StrictHostKeyChecking yes\n    IdentitiesOnly yes\n')
        for conf, port in ((old_conf, 2201), (new_conf, 2202)):
            self.write(conf, (f'Host lab-linux-backup\n    HostName localhost\n    Port {port}\n'+common+
                              '    ProxyCommand /usr/bin/false\n').encode())
        ssh = self.paths['ssh']
        source = (f'# BEGIN fixture TAILSCALE\nHost lab-linux\n    HostName 100.64.0.1\n'+common+
                  f'# END fixture TAILSCALE\nHost *\nInclude "{old_conf}"\n').encode()
        with patch.object(roles.reg, 'default_root', return_value=self.root), \
                patch.object(roles, 'mesh_binary', return_value='/usr/bin/false'), \
                patch.object(mac.reg, 'current_backup_config', return_value=str(old_conf)):
            roles.state().mkdir(mode=0o700)
            version = roles.tool_version(roles.tool_sources())
            roles.install_guard(version)
            self.write(ssh, roles.initial(source, old_conf, version, '/usr/bin/false'))
            old = self.image()
            self.assertEqual(mac.daily_vps_alias(), 'lab-linux')
            receipt = self.adopt()['receipt']
            self.assertEqual(mac.preflight(self.candidate)['status'], 'current')
            roles.verify_primary(ssh, new_conf)
            self.assertEqual(roles.single(roles.effective(ssh, 'lab-linux'), 'port'), '2202')
            for alias in ('lab-linux-backup','lab-linux-tailscale'):
                self.assertEqual(roles.single(roles.effective(ssh, alias), 'hostname'), '100.64.0.1')
            mac.rollback(receipt)
            self.assertEqual(self.image(), old)
            roles.verify_primary(ssh, old_conf)

    def test_rejects_failed_preflight_or_superseded_revision(self):
        expected = mac.preflight(self.candidate)['expected']
        self.paths['ssh'].write_bytes(self.paths['ssh'].read_bytes() + b'# concurrent\n')
        before = self.image()
        with self.assertRaisesRegex(ValueError, 'MAC_PREFLIGHT_CHANGED'):
            mac.apply(self.candidate, expected)
        with self.assertRaisesRegex(ValueError, 'STALE_MAC_CANDIDATE'):
            mac.preflight((self.old[0], self.candidate[1]))
        self.assertEqual(self.image(), before)

    def test_detects_shadowed_daily_alias(self):
        ssh = self.paths['ssh']
        ssh.write_bytes(b'Host lab-linux-backup\n    Port 2223\nHost *\n' + ssh.read_bytes())
        with self.assertRaisesRegex(ValueError, 'EFFECTIVE_ALIAS_DRIFT'):
            mac.preflight(self.candidate)

    def test_rollback_preserves_external_drift(self):
        receipt = self.adopt()['receipt']
        path = self.paths['doctor']
        path.write_bytes(path.read_bytes() + b'# external change\n')
        before = self.image()
        with self.assertRaisesRegex(ValueError, 'ROLLBACK_DRIFT'):
            mac.rollback(receipt)
        self.assertEqual(self.image(), before)

    def test_failure_after_first_write_reverts_before_returning(self):
        before = self.image()
        original_swap = mac._swap

        def injected(path, expected, data):
            if path == self.paths['manifest'] and data == self.new[1]:
                raise OSError('injected write failure')
            return original_swap(path, expected, data)

        with patch.object(mac, '_swap', side_effect=injected):
            with self.assertRaisesRegex(OSError, 'injected'):
                self.adopt()
        self.assertEqual(self.image(), before)
        self.assertIsNone(mac.pending())

    def test_pending_receipt_repairs_partial_write_without_active_doctor(self):
        before = self.image()
        swap = mac._swap

        def interrupt(path, expected, data):
            if path == self.paths['doctor']:
                raise InterruptedError('interrupt')
            return swap(path, expected, data)

        with patch.object(mac, '_swap', side_effect=interrupt), \
                patch.object(mac, '_undo', side_effect=InterruptedError('shutdown')):
            with self.assertRaises(InterruptedError):
                self.adopt()
        receipt = mac.pending()
        self.assertIsNotNone(receipt)
        self.assertNotEqual(before, self.image())
        with self.assertRaisesRegex(ValueError, 'PENDING_MAC_ROLLBACK'):
            mac.preflight(self.candidate)
        mac.rollback(receipt)
        self.assertIsNone(mac.pending())
        self.assertEqual(before, self.image())
