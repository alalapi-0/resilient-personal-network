import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import types
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('secure_vps', ROOT / 'scripts/lib/secure_vps.py')
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
PRIVATE = 'B' * 43
PUBLIC = 'A' * 43
PAIR = {'private': PRIVATE, 'public': PUBLIC}
KEY_OUTPUT = ('PrivateKey: ' + PRIVATE + '\nPassword (PublicKey): ' + PUBLIC + '\n').encode()


class SecureVpsTests(unittest.TestCase):
    def test_template_and_client_have_one_identity(self):
        server_raw, client_raw = mod.build_configs(
            (ROOT / 'templates/xray_server_vless_reality.json.template').read_text(),
            PAIR, '203.0.113.1', 'fixture', 'www.example.com')
        server, client = json.loads(server_raw), json.loads(client_raw)
        inbound = server['inbounds'][0]
        self.assertEqual(inbound['settings']['clients'][0]['id'], client['uuid'])
        self.assertEqual(inbound['streamSettings']['realitySettings']['shortIds'], [client['short_id']])
        self.assertNotIn(PRIVATE, client_raw.decode())
        self.assertEqual(client['schema'], 'rpn.node.v1')
        self.assertEqual(inbound['listen'], '0.0.0.0')
        self.assertEqual(server['log'], {'loglevel': 'none', 'access': 'none', 'error': 'none'})
        self.assertEqual(server['outbounds'][0]['settings']['domainStrategy'], 'UseIPv4')
        self.assertIn('169.254.0.0/16', server['routing']['rules'][0]['ip'])

    def test_dual_stack_survives_backend_conversion(self):
        spec = importlib.util.spec_from_file_location('backend', ROOT / 'scripts/switch_new_vps_backend.py')
        backend = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(backend)
        for dual, expected in ((True, '::'), (False, '0.0.0.0')):
            raw, client = mod.build_configs(
                (ROOT / 'templates/xray_server_vless_reality.json.template').read_text(),
                PAIR, '203.0.113.1', 'fixture', 'www.example.com', dual_stack=dual)
            converted = backend.convert(json.loads(raw))
            self.assertEqual(converted['inbounds'][0]['listen'], expected)
            self.assertEqual(converted['inbounds'][0]['users'][0]['uuid'], json.loads(client)['uuid'])
            self.assertEqual(converted['route']['default_domain_resolver']['strategy'], 'ipv4_only')
        bad = json.loads(raw)
        bad['inbounds'][0]['listen'] = '127.0.0.1'
        with self.assertRaises(ValueError):
            backend.convert(bad)

    def test_dual_stack_probe_requires_both_families_from_exact_unit(self):
        good = types.SimpleNamespace(stdout=b'LISTEN 0 64 *:443 *:* users:(("fixture",pid=44,fd=5))')
        pid = types.SimpleNamespace(stdout=b'44')
        with mock.patch.object(mod, 'run', side_effect=[pid, good]), mock.patch.object(mod.socket, 'socket') as sock:
            mod.verify_dual_stack(443)
            self.assertEqual(sock.call_args_list, [mock.call(mod.socket.AF_INET, mod.socket.SOCK_STREAM),
                                                    mock.call(mod.socket.AF_INET6, mod.socket.SOCK_STREAM)])
            self.assertEqual(sock.return_value.__enter__.return_value.connect.call_count, 2)
        for wrong_pid, fail_v6 in ((True, False), (False, True)):
            candidate = types.SimpleNamespace(stdout=b'33') if wrong_pid else pid
            with mock.patch.object(mod, 'run', side_effect=[candidate, good]), mock.patch.object(mod.socket, 'socket') as sock, \
                    mock.patch.object(mod.time, 'sleep'), mock.patch.object(mod.time, 'monotonic', side_effect=[0,1,20]):
                if fail_v6:
                    sock.return_value.__enter__.return_value.connect.side_effect = [None, OSError()]
                with self.assertRaises(mod.SafeError):
                    mod.verify_dual_stack(443)
                if wrong_pid:
                    sock.assert_not_called()

    def test_current_and_legacy_key_labels(self):
        for private_label, public_label in [('Private key', 'Public key'),
                                           ('PrivateKey', 'PublicKey'),
                                           ('PrivateKey', 'Password (PublicKey)')]:
            output = f'{private_label}: {PRIVATE}\n{public_label}: {PUBLIC}\n'.encode()
            self.assertEqual(mod.parse_keypair(output), PAIR)

    def test_key_parser_rejects_missing_ambiguous_and_bad_keys(self):
        for output in (b'PrivateKey: secret\n', KEY_OUTPUT + b'PublicKey: ' + PUBLIC.encode(),
                       b'unsupported output', b'\xff'):
            with self.assertRaises((mod.SafeError, UnicodeError)):
                mod.parse_keypair(output)

    def test_metadata_rejects_private_ipv4_and_shell_metacharacters(self):
        good = {'NODE_HOST': '1.1.1.1', 'NODE_NAME': 'fixture-node', 'XRAY_SERVER_NAME': 'www.example.com'}
        self.assertEqual(mod.metadata(good), ('1.1.1.1', 'fixture-node', 'www.example.com'))
        for key, value in [('NODE_HOST', '127.0.0.1'), ('NODE_HOST', '::1'),
                           ('NODE_NAME', 'bad;name'), ('XRAY_SERVER_NAME', 'bad;hostname')]:
            with self.assertRaises(mod.SafeError):
                mod.metadata(dict(good, **{key: value}))

    def archive(self, root, mode=stat.S_IFREG | 0o755, duplicate=False):
        path = root / 'archive.zip'
        with zipfile.ZipFile(path, 'w') as package:
            info = zipfile.ZipInfo('xray')
            info.external_attr = mode << 16
            package.writestr(info, b'\x7fELFfixture-binary')
            package.writestr('../do-not-extract', b'not extracted')
        return path, hashlib.sha256(path.read_bytes()).hexdigest()

    def test_archive_pinned_digest_and_no_extractall(self):
        with tempfile.TemporaryDirectory() as directory:
            path, expected = self.archive(Path(directory))
            self.assertEqual(mod.archive_binary(path, expected), b'\x7fELFfixture-binary')
            self.assertEqual(list(Path(directory).iterdir()), [path])
            with self.assertRaises(mod.SafeError):
                mod.archive_binary(path, '0' * 64)

    def test_archive_symlink_binary_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path, expected = self.archive(Path(directory), stat.S_IFLNK | 0o777)
            with self.assertRaises(mod.SafeError):
                mod.archive_binary(path, expected)

    def test_subprocess_failure_does_not_expose_diagnostics(self):
        result = subprocess.CompletedProcess(['fixture'], 1, b'fixture-secret', b'fixture-secret')
        with mock.patch.object(mod.subprocess, 'run', return_value=result):
            with self.assertRaises(mod.SafeError) as error:
                mod.run(['fixture'])
        self.assertNotIn('fixture-secret', str(error.exception))

    def test_encrypt_secret_only_in_stdin(self):
        with mock.patch.object(mod, 'run', return_value=types.SimpleNamespace(stdout=b'ciphertext')) as run:
            self.assertEqual(mod.encrypt_credential('xray.json', b'fixture-secret'), b'ciphertext')
        args, kwargs = run.call_args
        self.assertNotIn('fixture-secret', repr(args))
        self.assertEqual(kwargs['data'], b'fixture-secret')

    def test_parent_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'real').mkdir()
            (root / 'link').symlink_to(root / 'real')
            with self.assertRaises(mod.SafeError):
                mod.safe_parent(root / 'link')

    def test_executable_remains_accessible_with_private_umask(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(mod, 'safe_parent'):
            root = Path(directory) / 'runtime'
            previous = os.umask(0o077)
            try:
                transaction = mod.Transaction()
                transaction.mkdir(root, 0o755)
                transaction.write(root / 'binary', b'fixture', 0o755)
                transaction.write(root / 'credential', b'ciphertext', 0o600)
            finally:
                os.umask(previous)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((root / 'binary').stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((root / 'credential').stat().st_mode), 0o600)

    def test_write_never_overwrites(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(mod, 'safe_parent'):
            path = Path(directory) / 'protected'
            path.write_bytes(b'original')
            transaction = mod.Transaction()
            with self.assertRaises(FileExistsError):
                transaction.write(path, b'replacement', 0o600)
            self.assertEqual(path.read_bytes(), b'original')

    def test_rollback_preserves_concurrent_change(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(mod, 'safe_parent'), \
                mock.patch.object(mod, 'run', return_value=types.SimpleNamespace(stdout=b'')):
            path = Path(directory) / 'owned'
            transaction = mod.Transaction()
            transaction.write(path, b'original', 0o600)
            path.write_bytes(b'concurrent')
            self.assertTrue(transaction.rollback())
            self.assertEqual(path.read_bytes(), b'concurrent')

    def test_rollback_will_not_stop_changed_service(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(mod, 'safe_parent'):
            path = Path(directory) / 'unit'
            with mock.patch.object(mod, 'UNIT_PATH', path), mock.patch.object(mod, 'run') as run:
                transaction = mod.Transaction()
                transaction.write(path, b'original', 0o644)
                path.write_bytes(b'concurrent')
                with self.assertRaises(mod.SafeError):
                    transaction.rollback()
                run.assert_not_called()

    def test_failed_config_validation_never_starts_service_and_retains_only_ciphertext(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = {'BINARY': root / 'lib' / 'xray', 'STORE': root / 'store',
                     'UNIT_PATH': root / 'rpn-xray.service',
                     'SERVER_CRED': root / 'store' / 'server',
                     'CLIENT_CRED': root / 'store' / 'client',
                     'STATE': root / 'state' / 'install.json'}
            args = types.SimpleNamespace(dual_stack=False, archive=root/'unused.zip', sha256='0'*64, version='v1.2.3',
                server_template=ROOT/'templates/xray_server_vless_reality.json.template',
                unit_template=ROOT/'templates/rpn-xray.service.template')
            calls, ciphertext = [], {}
            def fake_encrypt(name, data):
                output = ('encrypted-' + name).encode()
                ciphertext[output] = data
                return output
            def fake_run(command, **kwargs):
                calls.append(command)
                if command[-1] == 'version':
                    return types.SimpleNamespace(stdout=b'Xray 1.2.3 fixture\n')
                if command[-1] == 'x25519':
                    return types.SimpleNamespace(stdout=KEY_OUTPUT)
                if command[0] == 'systemd-creds':
                    return types.SimpleNamespace(stdout=ciphertext[kwargs['data']])
                if command[0] == 'systemd-run':
                    raise mod.SafeError('fixture check failure')
                return types.SimpleNamespace(stdout=b'')
            with mock.patch.multiple(mod, **paths), mock.patch.object(mod, 'preflight'), \
                    mock.patch.object(mod, 'safe_parent'), mock.patch.object(mod, 'metadata',
                    return_value=('203.0.113.1', 'fixture', 'www.example.com')), \
                    mock.patch.object(mod, 'archive_binary', return_value=b'\x7fELFfixture'), \
                    mock.patch.object(mod, 'encrypt_credential', side_effect=fake_encrypt), \
                    mock.patch.object(mod, 'run', side_effect=fake_run):
                with self.assertRaises(mod.SafeError):
                    mod.apply(args)
            self.assertFalse(any(command[:2] == ['systemctl', 'enable'] for command in calls))
            self.assertFalse(paths['UNIT_PATH'].exists())
            self.assertFalse(paths['BINARY'].exists())
            self.assertEqual(paths['SERVER_CRED'].read_bytes(), b'encrypted-xray.json')
            self.assertEqual(paths['CLIENT_CRED'].read_bytes(), b'encrypted-client.json')
            for path in root.rglob('*'):
                if path.is_file():
                    self.assertNotIn(PRIVATE.encode(), path.read_bytes())

    def test_export_to_terminal_refused_before_decryption(self):
        with mock.patch.object(mod.sys, 'platform', 'linux'), \
                mock.patch.object(mod.os, 'geteuid', return_value=0), \
                mock.patch.object(mod.sys.stdout, 'isatty', return_value=True), \
                mock.patch.object(mod, 'run') as run:
            with self.assertRaises(mod.SafeError):
                mod.export_client()
            run.assert_not_called()

    def test_client_export_checks_active_server_and_never_exports_private_key(self):
        server_raw, client_raw = mod.build_configs(
            (ROOT / 'templates/xray_server_vless_reality.json.template').read_text(),
            PAIR, '203.0.113.1', 'fixture', 'www.example.com')
        blobs = {mod.CLIENT_CRED: b'client-cipher', mod.SERVER_CRED: b'server-cipher',
                 mod.UNIT_PATH: b'unit', mod.BINARY: b'binary'}
        state = {'client_credential_sha256': mod.digest(blobs[mod.CLIENT_CRED]),
                 'server_credential_sha256': mod.digest(blobs[mod.SERVER_CRED]),
                 'unit_sha256': mod.digest(blobs[mod.UNIT_PATH]),
                 'binary_sha256': mod.digest(blobs[mod.BINARY])}
        blobs[mod.STATE] = json.dumps(state).encode()
        output = types.SimpleNamespace(isatty=lambda: False, buffer=io.BytesIO())
        def fake_run(command, **kwargs):
            if command[0] == 'systemctl':
                return types.SimpleNamespace(stdout=b'active\n')
            return types.SimpleNamespace(stdout=client_raw if '--name=client.json' in command else server_raw)
        with mock.patch.object(mod.sys, 'platform', 'linux'), \
                mock.patch.object(mod.os, 'geteuid', return_value=0), \
                mock.patch.object(mod.sys, 'stdout', output), \
                mock.patch.object(mod, 'safe_parent'), \
                mock.patch.object(mod, 'protected_file', side_effect=lambda path, **kwargs: blobs[path]), \
                mock.patch.object(mod, 'run', side_effect=fake_run):
            mod.export_client()
            self.assertEqual(output.buffer.getvalue(), client_raw)
            self.assertNotIn(PRIVATE.encode(), output.buffer.getvalue())
            output.buffer = io.BytesIO()
            tampered = json.loads(client_raw)
            tampered['uuid'] = 'mismatched-fixture'
            client_raw = json.dumps(tampered).encode()
            with self.assertRaises(mod.SafeError):
                mod.export_client()
            self.assertEqual(output.buffer.getvalue(), b'')

    def test_service_has_only_bind_capability_and_credential_runtime(self):
        unit = (ROOT / 'templates/rpn-xray.service.template').read_text()
        self.assertIn('DynamicUser=yes', unit)
        self.assertNotIn('CAP_NET_ADMIN', unit)
        self.assertIn('LoadCredentialEncrypted=xray.json:', unit)
        self.assertIn('-config %d/xray.json', unit)
        self.assertIn('ramfs|tmpfs', unit)
        self.assertIn('LimitCORE=0', unit)
        self.assertIn('StandardError=null', unit)


if __name__ == '__main__':
    unittest.main()
