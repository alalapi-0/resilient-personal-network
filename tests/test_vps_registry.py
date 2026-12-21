import importlib.util
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / 'scripts/lib/vps_registry.py'
spec = importlib.util.spec_from_file_location('vps_registry', SOURCE)
registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registry)


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='rpn-vps-fixture-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        for name in ('placeholder identity', 'placeholder known hosts'):
            path = self.root / name
            path.write_text('public-placeholder-only\n')
            path.chmod(0o600)
        self.value = dict(schema=1, endpoint='192.0.2.10', ssh_port=22, username='fixture',
                          identity_file=str(self.root / 'placeholder identity'),
                          known_hosts_file=str(self.root / 'placeholder known hosts'))

    def raw(self, **changes):
        return json.dumps(dict(self.value, **changes)).encode()

    def register(self, **changes):
        return registry.register(self.raw(**changes), root=self.root)

    def test_initial_and_status_do_not_expose_values(self):
        result = self.register()
        self.assertEqual(registry.status(self.root)['sha256'], result['sha256'])
        for secret in (self.value['endpoint'], str(self.root), self.value['username']):
            self.assertNotIn(secret, json.dumps(result))
        for name in (registry.REGISTRY, registry.SSH_CONFIG, '.vps-registry.lock'):
            self.assertEqual((self.root / name).stat().st_mode & 0o777, 0o600)

    def test_update_requires_exact_current_hash(self):
        first = self.register()
        for expected in (None, '0' * 64):
            with self.assertRaisesRegex(registry.RegistryError, 'CAS_MISMATCH'):
                registry.register(self.raw(endpoint='203.0.113.20'), expected, self.root)
        registry.register(self.raw(endpoint='203.0.113.20'), first['sha256'], self.root)
        self.assertEqual(registry.load(self.root)[0]['endpoint'], '203.0.113.20')

    def test_stale_writer_cannot_overwrite_new_registration(self):
        first = self.register()
        registry.register(self.raw(endpoint='203.0.113.20'), first['sha256'], self.root)
        with self.assertRaisesRegex(registry.RegistryError, 'CAS_MISMATCH'):
            registry.register(self.raw(endpoint='203.0.113.30'), first['sha256'], self.root)

    def test_concurrent_cas_allows_only_one_writer(self):
        first = self.register()
        def update(endpoint):
            try:
                registry.register(self.raw(endpoint=endpoint), first['sha256'], self.root)
                return 'written'
            except registry.RegistryError as error:
                return str(error)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(update, ('203.0.113.20', '203.0.113.30')))
        self.assertCountEqual(results, ['written', 'CAS_MISMATCH'])
        self.assertEqual(registry.status(self.root)['status'], 'consistent')

    def test_cli_isolated_help_does_not_register(self):
        command = ['/usr/bin/python3', '-I', '-B', str(SOURCE.parent.parent / 'register_vps.py'), '--help']
        result = subprocess.run(command, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertFalse((self.root / registry.REGISTRY).exists())

    def test_torn_update_fails_closed_and_recovers_new_commit(self):
        first = self.register()
        real_replace = registry.replace
        def interrupted(root, name, raw):
            if name == registry.SSH_CONFIG:
                raise OSError('synthetic interruption')
            real_replace(root, name, raw)
        with mock.patch.object(registry, 'replace', side_effect=interrupted):
            with self.assertRaises(OSError):
                registry.register(self.raw(endpoint='203.0.113.20'), first['sha256'], self.root)
        with self.assertRaisesRegex(registry.RegistryError, 'PROJECTION_MISMATCH'):
            registry.load(self.root)
        checksum = registry.digest((self.root / registry.REGISTRY).read_bytes())
        with self.assertRaisesRegex(registry.RegistryError, 'CAS_MISMATCH'):
            registry.recover(first['sha256'], self.root)
        registry.recover(checksum, self.root)
        self.assertEqual(registry.load(self.root)[0]['endpoint'], '203.0.113.20')

    def test_torn_first_registration_is_recoverable(self):
        real_replace = registry.replace
        def interrupted(root, name, raw):
            if name == registry.SSH_CONFIG:
                raise OSError('synthetic interruption')
            real_replace(root, name, raw)
        with mock.patch.object(registry, 'replace', side_effect=interrupted):
            with self.assertRaises(OSError):
                self.register()
        checksum = registry.digest((self.root / registry.REGISTRY).read_bytes())
        registry.recover(checksum, self.root)
        self.assertEqual(registry.status(self.root)['status'], 'consistent')

    def test_extra_secret_fields_and_duplicate_fields_rejected(self):
        for raw in (self.raw(token='not-a-real-token'),
                    self.raw(uuid='placeholder'), self.raw(private_key='placeholder'),
                    b'{"schema":1,"schema":1}'):
            with self.assertRaises(registry.RegistryError):
                registry.register(raw, root=self.root)

    def test_bounded_and_deep_input_rejected(self):
        for raw in (b' ' * (registry.MAX_BYTES + 1), b'[' * 2000 + b']' * 2000, b'\xff'):
            with self.assertRaises(registry.RegistryError):
                registry.register(raw, root=self.root)

    def test_endpoint_validation(self):
        for endpoint in ('vps.example.invalid', '2001:db8::10'):
            self.assertEqual(registry.decode(self.raw(endpoint=endpoint))['endpoint'], endpoint)
        for endpoint in ('bad\nHost evil', '-oProxyCommand=evil', '127.999.1.1',
                         'a..invalid', 'host;false', 'fe80::1%en0'):
            with self.assertRaises(registry.RegistryError):
                registry.decode(self.raw(endpoint=endpoint))
        for port in (True, 0, 65536, '22'):
            with self.assertRaises(registry.RegistryError):
                registry.decode(self.raw(ssh_port=port))

    def test_private_identity_never_opened(self):
        original = os.open
        def checked(path, *args, **kwargs):
            self.assertNotEqual(str(path), self.value['identity_file'])
            return original(path, *args, **kwargs)
        with mock.patch.object(registry.os, 'open', side_effect=checked):
            self.register()
            registry.load(self.root)

    def test_unsafe_reference_and_directory_rejected(self):
        path = Path(self.value['known_hosts_file'])
        path.chmod(0o644)
        with self.assertRaises(registry.RegistryError):
            self.register()
        path.chmod(0o600)
        self.root.chmod(0o755)
        with self.assertRaises(registry.RegistryError):
            self.register()

    def test_symlink_and_hardlink_rejected(self):
        path = Path(self.value['known_hosts_file'])
        link = self.root / 'link'
        link.symlink_to(path)
        with self.assertRaises(registry.RegistryError):
            registry.decode(self.raw(known_hosts_file=str(link)))
        link.unlink()
        os.link(path, link)
        with self.assertRaises(registry.RegistryError):
            self.register()

    def test_ssh_path_expansion_injection_rejected(self):
        for character in ('%', '$', '~', '\n', '"', '\\'):
            path = self.root / ('bad' + character + 'path')
            path.write_text('placeholder')
            path.chmod(0o600)
            with self.assertRaises(registry.RegistryError):
                registry.decode(self.raw(identity_file=str(path)))

    def test_load_fails_closed_after_projection_tampering(self):
        self.register()
        (self.root / registry.SSH_CONFIG).write_bytes(b'Host corrupted\n')
        with self.assertRaisesRegex(registry.RegistryError, 'PROJECTION_MISMATCH'):
            registry.load(self.root)

    @unittest.skipUnless(os.uname().sysname == 'Darwin', 'Mac SSH UseKeychain syntax')
    def test_real_ssh_parser_without_network(self):
        self.register()
        command = ['/usr/bin/ssh', '-G', '-F', str(self.root / registry.SSH_CONFIG), 'rpn-vps']
        parsed = subprocess.run(command, capture_output=True, timeout=5)
        self.assertEqual(parsed.returncode, 0, 'SSH config parsing failed')
        self.assertIn(b'hostname 192.0.2.10\n', parsed.stdout)
        for option in (b'stricthostkeychecking true\n', b'identityagent none\n',
                       b'identitiesonly yes\n', b'forwardagent no\n'):
            self.assertIn(option, parsed.stdout)
        self.assertNotIn(b'Match ', (self.root / registry.SSH_CONFIG).read_bytes())


if __name__ == '__main__':
    unittest.main()
