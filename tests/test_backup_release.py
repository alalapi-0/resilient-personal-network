import base64
import json
import runpy
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
from lib import backup_release as releases, vps_registry as registry
import register_vps


@unittest.skipUnless((SCRIPTS.parents[1] / 'remote-project-review/native/vps_transport_release.py').is_file(),
                     'RPR release generator checkout required for integration')
class BackupReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve()
        self.root = root / 'registry with spaces'
        self.root.mkdir(mode=0o700)
        self.old = root / 'original'
        self.old.mkdir(mode=0o700)
        self.engine = releases.generator()
        self.config = dict(schema=1, endpoint='192.0.2.5', ssh_port=2022, username='fixture',
                           interface='en-fixture', tcp_timeout=4, ssh_timeout=12, alive_interval=15,
                           alive_count=3, fallback=True, known_hosts=str(self.old / 'vps_known_hosts'),
                           reverse_port=23456, local_port=22)
        self.idpath = root / 'key reference with spaces'
        self.write(self.idpath, b'must never be read')
        identity = dict(file=str(self.idpath), linux_known_hosts=str(self.old / 'linux_known_hosts'),
                        linux_alias='fixture-linux', linux_user='fixture', linux_host='fixture-host',
                        outer_timeout=15, diagnostic_timeout=50)
        old_pins = self.pin(self.config['endpoint'], self.config['ssh_port'], 1)
        runtime = Path(self.engine.__file__).with_name('ssh_backup_runtime.py').read_bytes()
        values = {'runtime': ('runtime.py', runtime),
                  'transport': ('transport.json', registry.encode(self.config)),
                  'vps_known_hosts': ('vps_known_hosts', old_pins),
                  'linux_known_hosts': ('linux_known_hosts', b'fixture linux public key\n')}
        text = self.engine.doctor.render(self.config, identity, self.old / 'runtime.py',
                                         self.old / 'transport.json', registry.digest(values['transport'][1]))
        values['ssh_config'] = ('ssh.conf', text.encode())
        assets = {}
        for name, (filename, content) in values.items():
            file = self.old / filename
            self.write(file, content)
            assets[name] = dict(path=str(file), sha256=registry.digest(content))
        self.manifest = self.old / releases.MANIFEST
        content = registry.encode(dict(schema=2, assets=assets, identity=identity))
        self.write(self.manifest, content)
        pin = registry.digest(content)
        self.approval = (self.manifest, pin, *self.engine.doctor.load(self.manifest, pin))
        self.entry = dict(schema=1, endpoint='198.51.100.12', ssh_port=2202, username='fixture',
                          identity_file=str(self.idpath), known_hosts_file=str(root / 'new-pins'))
        self.write(Path(self.entry['known_hosts_file']), self.pin(self.entry['endpoint'], 2202, 2))
        for name, kwargs in [('default_root', {'return_value': self.root}),
                             ('backup_doctor_root', {'return_value': self.old}),
                             ('approved_backup', {'side_effect': lambda *args: self.approval})]:
            patcher = mock.patch.object(registry, name, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.sha = registry.register(registry.encode(self.entry))['sha256']

    @staticmethod
    def write(path, content):
        path.write_bytes(content)
        path.chmod(0o600)

    @staticmethod
    def pin(host, port, octet):
        blob = b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + bytes([octet]) * 32
        target = host if port == 22 else f'[{host}]:{port}'
        return f'{target} ssh-ed25519 '.encode() + base64.b64encode(blob) + b'\n'

    def test_candidate_is_not_adoption_and_adopted_retry_remains_same(self):
        self.assertEqual(releases.inspect()['mac_doctor'], 'stale')
        with self.assertRaisesRegex(ValueError, 'BACKUP_NOT_CURRENT'):
            registry.current_backup_config()
        self.assertFalse((self.root / releases.RELEASES).exists())
        with self.assertRaisesRegex(ValueError, 'CAS_MISMATCH'):
            releases.inspect(prepare=True, expected='0' * 64)
        ready = releases.inspect(prepare=True, expected=self.sha)
        folder, gen = releases.current_candidate()
        self.assertEqual(ready['candidate'], 'verified')
        self.assertEqual(ready['fresh_two_hop_login'], 'not_verified')
        self.assertEqual(releases.inspect(prepare=True), ready)
        before = self.manifest.read_bytes()
        self.assertNotEqual(folder, self.old)
        pin = gen['manifest_sha256']
        current = self.engine.doctor.load(folder / releases.MANIFEST, pin)
        self.assertTrue(registry.matches_backup(self.entry, *current))
        if sys.platform == 'darwin':
            import shlex
            parsed = subprocess.run(['/usr/bin/ssh', '-G', '-F', str(folder / 'ssh.conf'), 'lab-linux-backup'],
                                    capture_output=True, timeout=3, check=True)
            options = dict(line.split(' ', 1) for line in parsed.stdout.decode().splitlines() if ' ' in line)
            self.assertEqual(options['identityfile'], str(self.idpath))
            self.assertEqual(options['userknownhostsfile'], str(folder / 'linux_known_hosts'))
            # Expand the two outer tokens as OpenSSH does before parsing the nested SSH command.
            command = options['proxycommand'].replace('%h', options['hostname']).replace('%p', options['port'])
            inner = shlex.split(command)
            inner_g = subprocess.run([inner[0], '-G', *inner[1:]], capture_output=True, timeout=3, check=True)
            inner_options = dict(line.split(' ', 1) for line in inner_g.stdout.decode().splitlines() if ' ' in line)
            self.assertEqual(inner_options['identityfile'], str(self.idpath))
            self.assertEqual(inner_options['userknownhostsfile'], str(folder / 'vps_known_hosts'))
            helper = shlex.split(inner_options['proxycommand'])
            self.assertEqual(helper[:6], ['/usr/bin/python3', '-I', '-B', str(folder / 'runtime.py'),
                                          'fdpass', '--config'])
            self.assertEqual(helper[6], str(folder / 'transport.json'))
        self.assertEqual(current[2]['linux_known_hosts'], self.approval[-1]['linux_known_hosts'])
        self.approval = (folder / releases.MANIFEST, pin, *current)
        self.assertEqual(releases.current_candidate(), (folder, gen))
        self.assertEqual(releases.inspect()['mac_doctor'], 'candidate_adopted')
        self.assertEqual(registry.current_backup_config(), str(folder / 'ssh.conf'))
        self.assertEqual(self.manifest.read_bytes(), before)
        registry.register(registry.encode(dict(self.entry, username='different')), self.sha)
        with self.assertRaises(ValueError):
            releases.current_candidate()
        with self.assertRaisesRegex(ValueError, 'BACKUP_NOT_CURRENT'):
            registry.current_backup_config()

    def test_existing_pointer_drift_is_not_silently_ignored(self):
        releases.inspect(prepare=True)
        folder, _ = releases.current_candidate()
        (folder / 'ssh.conf').write_text('fixture drift')
        with self.assertRaises(ValueError):
            releases.inspect(prepare=True)

    def test_new_host_cannot_reuse_previous_host_key_even_at_different_path(self):
        self.write(Path(self.entry['known_hosts_file']), self.pin(self.entry['endpoint'], 2202, 1))
        with self.assertRaisesRegex(ValueError, 'PREVIOUS_VPS_KEY_REUSED'):
            releases.inspect(prepare=True)
        self.assertFalse((self.root / releases.POINTER).exists())

    def test_register_committed_but_consumer_failure_is_explicit_and_retryable(self):
        replacement = dict(self.entry, endpoint='203.0.113.20')
        mock_stdin = mock.Mock()
        mock_stdin.buffer.read.return_value = registry.encode(replacement)
        from io import StringIO
        output = StringIO()
        with mock.patch.object(sys, 'argv', ['register_vps.py', 'register', '--expected-sha256', self.sha]), \
                mock.patch.object(sys, 'stdin', mock_stdin), mock.patch.object(sys, 'stdout', output):
            self.assertEqual(register_vps.main(), 78)
        result = json.loads(output.getvalue())
        self.assertEqual(result['status'], 'registered')
        self.assertEqual(result['backup_ssh']['candidate'], 'prepare_failed')
        self.assertNotIn(replacement['endpoint'], output.getvalue())
        self.write(Path(self.entry['known_hosts_file']), self.pin(replacement['endpoint'], 2202, 3))
        self.assertEqual(releases.inspect(prepare=True, expected=result['sha256'])['candidate'], 'verified')

    def test_successful_register_prepares_without_opening_private_identity(self):
        from io import StringIO
        original = registry.os.open
        raw_open = Path.open
        def checked(path, *args, **kwargs):
            self.assertNotEqual(str(path), str(self.idpath))
            return original(path, *args, **kwargs)
        def checked_path(path, *args, **kwargs):
            self.assertNotEqual(path, self.idpath)
            return raw_open(path, *args, **kwargs)
        mock_input = mock.Mock()
        mock_input.buffer.read.return_value = registry.encode(dict(self.entry, username='newfixture'))
        with mock.patch.object(sys, 'argv', ['register_vps.py', 'register', '--expected-sha256', self.sha]), \
                mock.patch.object(sys, 'stdin', mock_input), mock.patch.object(sys, 'stdout', StringIO()) as out, \
                mock.patch.object(registry.os, 'open', side_effect=checked), mock.patch.object(Path, 'open', checked_path):
            self.assertEqual(register_vps.main(), 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result['backup_ssh']['candidate'], 'verified')
        self.assertEqual(result['backup_ssh']['mac_doctor'], 'stale')
        self.assertNotIn(str(self.idpath), out.getvalue())
        self.assertEqual(releases.current_candidate()[1]['vps_registry_sha256'], result['sha256'])

    def test_interrupted_unpublished_folder_is_preserved_and_retry_uses_a_fresh_release(self):
        def incomplete(entry, sha, previous, previous_sha, destination):
            destination.mkdir(mode=0o700)
            (destination / 'partial').touch(mode=0o600)
            raise OSError('interrupted')
        with mock.patch.object(self.engine, 'prepare', side_effect=incomplete), self.assertRaises(OSError):
            releases.inspect(prepare=True)
        self.assertFalse((self.root / releases.POINTER).exists())
        self.assertEqual(releases.inspect(prepare=True)['candidate'], 'verified')
        self.assertEqual(len(list((self.root / releases.RELEASES).glob('*/partial'))), 1)

    def test_adopted_material_cannot_run_if_generation_origin_is_stale(self):
        releases.inspect(prepare=True)
        folder, gen = releases.current_candidate()
        pin = gen['manifest_sha256']
        self.approval = (folder / releases.MANIFEST, pin, *self.engine.doctor.load(folder / releases.MANIFEST, pin))
        self.write(folder / releases.GENERATION, registry.encode(dict(gen, vps_registry_sha256='1' * 64)))
        with self.assertRaisesRegex(ValueError, 'BACKUP_GENERATION_STALE'):
            registry.current_backup_config()

    def test_installer_package_worker_uses_its_own_registry_and_rejects_stale_route(self):
        import install_patrol
        payload = install_patrol.repository_payload(SCRIPTS.parent, True)
        files = install_patrol.decode_files(True, payload)
        fake_install = self.root / 'installed patrol'
        fake_install.mkdir(mode=0o700)
        (fake_install / 'lib').mkdir(mode=0o700)
        for name in install_patrol.CODE:
            self.write(fake_install / name, files[name])
        # Real isolated interpreter import at the installed CLI entry; help never starts the job.
        subprocess.run(['/usr/bin/python3', '-I', '-B', str(fake_install / 'patrol.py'), '--help'],
                       cwd=fake_install, capture_output=True, timeout=4, check=True)
        worker = runpy.run_path(str(fake_install / 'lib/patrol_transport.py'))
        real_run_path = runpy.run_path
        def load_installed_registry(source):
            self.assertEqual(Path(source), fake_install / 'lib/vps_registry.py')
            loaded = real_run_path(source)
            # Keep the real package code and registry validator. Redirect only the installation-specific roots.
            env = loaded['current_backup_config'].__globals__
            env.update(default_root=lambda: self.root, approved_backup=lambda: self.approval)
            return loaded
        with mock.patch.object(runpy, 'run_path', side_effect=load_installed_registry), \
                mock.patch.object(worker['export_worker'].__globals__['os'], 'execv') as launch:
            with self.assertRaisesRegex(ValueError, 'BACKUP_NOT_CURRENT'):
                worker['export_worker']('verified_backup', None)
            launch.assert_not_called()
            releases.inspect(prepare=True)
            folder, gen = releases.current_candidate()
            pin = gen['manifest_sha256']
            self.approval = (folder / releases.MANIFEST, pin, *self.engine.doctor.load(folder / releases.MANIFEST, pin))
            worker['export_worker']('verified_backup', None)
            self.assertEqual(launch.call_args.args[1][:3], ['/usr/bin/ssh', '-F', str(folder / 'ssh.conf')])
            launch.reset_mock()
            registry.register(registry.encode(dict(self.entry, ssh_port=2244)), self.sha)
            with self.assertRaisesRegex(ValueError, 'BACKUP_NOT_CURRENT'):
                worker['export_worker']('verified_backup', None)
            launch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
