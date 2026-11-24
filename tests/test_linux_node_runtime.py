import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

runtime = module('runtime', 'scripts/lib/linux_node_runtime.py')
installer = module('installer', 'scripts/activate_linux_node.py')


def fixture():
    return {'inbounds': [{'type': 'tun', 'route_exclude_address': ['100.64.0.0/10', 'fd7a:115c:a1e0::/48']}],
            'outbounds': [{'type': 'vless', 'server': '192.0.2.10'}]}


def registration(source=None):
    return dict(schema='rpn.linux-node.v1', username='fixture', profile='fixture-node',
                bootstrap_sha256='a' * 64, binary_sha256='b' * 64,
                config_sha256=runtime.sha(runtime.canonical(source or fixture())))


def result(stdout=b'', code=0):
    return subprocess.CompletedProcess([], code, stdout, b'')


class Helper:
    def adapt_config(self, source, management):
        out = copy.deepcopy(source)
        out['inbounds'][0]['route_exclude_address'].append('192.0.2.0/24')
        return out


class RuntimeTests(unittest.TestCase):
    def test_registration_rejects_unknown_fields_and_injection(self):
        for change in ({'profile': "x';unsafe"}, {'username': 'root;bad'}, {'binary_sha256': 'bad'}, {'extra': 'x'}):
            candidate = dict(registration(), **change)
            with self.assertRaises(runtime.Rejected): runtime.validate_registration(candidate)

    def test_dependency_hash_drift_rejected_before_import(self):
        with patch.object(runtime, 'protected', return_value=b'raise Exception("not executed")'):
            with self.assertRaisesRegex(runtime.Rejected, 'BOOTSTRAP_DRIFT'):
                runtime.load_helper(registration())

    def test_config_identity_and_management_exclusions(self):
        source = fixture()
        original, adapted = runtime.parse_source(runtime.canonical(source), registration(), Helper())
        self.assertEqual(original, source)
        self.assertIn('192.0.2.0/24', adapted['inbounds'][0]['route_exclude_address'])
        self.assertIn('fd7a:115c:a1e0::/48', adapted['inbounds'][0]['route_exclude_address'])
        source['inbounds'][0]['route_exclude_address'] = []
        with self.assertRaisesRegex(runtime.Rejected, 'CONFIG_IDENTITY_MISMATCH'):
            runtime.parse_source(runtime.canonical(source), registration(), Helper())
        with self.assertRaisesRegex(runtime.Rejected, 'TAILSCALE_EXCLUSION_REQUIRED'):
            runtime.parse_source(runtime.canonical(source), registration(source), Helper())

    def test_keyring_metadata_only_named_item(self):
        with patch.object(runtime, 'run', return_value=result(b'(@ao [], @ao [])')) as call:
            self.assertEqual(runtime.keyring_status([], registration()), 'absent')
            args = call.call_args.args[0]
            self.assertIn('SearchItems', args[-2])
            self.assertIn('resilient-personal-network', args[-1])
            self.assertNotIn('linux-agent-bootstrap', args[-1])
        for raw in (b"(@ao [], [objectpath '/locked'])", b"([objectpath '/one', '/two'], @ao [])"):
            with patch.object(runtime, 'run', return_value=result(raw)):
                with self.assertRaises(runtime.Rejected):runtime.keyring_status([], registration())

    def test_existing_item_never_stored(self):
        with patch.object(runtime.os, 'geteuid', return_value=1000), \
             patch.object(runtime, 'load_helper', return_value=Helper()), \
             patch.object(runtime, 'session', return_value=[]), \
             patch.object(runtime, 'keyring_status', return_value='one_unlocked'), \
             patch.object(runtime, 'run') as execute:
            with self.assertRaisesRegex(runtime.Rejected, 'KEYRING_ITEM_EXISTS'):
                runtime.store(registration(), runtime.canonical(fixture()))
            execute.assert_not_called()

    def test_store_secret_only_stdin_and_roundtrip(self):
        payload = runtime.canonical(fixture())
        responses = [result(b'(<false>,)'), result(), result(payload)]
        with patch.object(runtime.os, 'geteuid', return_value=1000), \
             patch.object(runtime, 'load_helper', return_value=Helper()), \
             patch.object(runtime, 'session', return_value=[]), \
             patch.object(runtime, 'keyring_status', side_effect=['absent', 'one_unlocked']), \
             patch.object(runtime, 'run', side_effect=responses) as execute:
            self.assertEqual(runtime.store(registration(), payload)['activation'], 'not_performed')
            store_call = execute.call_args_list[1]
            self.assertEqual(store_call.kwargs['data'], payload)
            self.assertNotIn(payload.decode(), ' '.join(store_call.args[0]))

    def test_locked_collection_never_prompts_or_stores(self):
        with patch.object(runtime.os, 'geteuid', return_value=1000), \
             patch.object(runtime, 'load_helper', return_value=Helper()), \
             patch.object(runtime, 'session', return_value=[]), \
             patch.object(runtime, 'keyring_status', return_value='absent'), \
             patch.object(runtime, 'run', return_value=result(b'(<true>,)')) as execute:
            with self.assertRaisesRegex(runtime.Rejected, 'KEYRING_COLLECTION_LOCKED'):
                runtime.store(registration(), runtime.canonical(fixture()))
            self.assertEqual(execute.call_count, 1)

    def test_singbox_check_stdin_no_config_file(self):
        payload = runtime.canonical(fixture())
        with patch.object(runtime, 'configuration', return_value=payload), patch.object(runtime, 'run', return_value=result()) as execute:
            self.assertEqual(runtime.check(registration()), payload)
            self.assertEqual(execute.call_args.args[0][-3:], ['check', '-c', 'stdin'])
            self.assertEqual(execute.call_args.kwargs['data'], payload)

    def test_runtime_diagnostics_never_return_secret_text(self):
        raw = b'failed rule-set request secret-value-not-for-output'
        self.assertEqual(runtime.error_category(raw), 'RUNTIME_RULESET')
        self.assertEqual(runtime.error_category(b'arbitrary secret'), 'SING_BOX_RUNTIME_EXIT')

    def test_redirected_dependency_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            real = Path(temp) / 'real'; real.write_text('public fixture')
            link = Path(temp) / 'link'; link.symlink_to(real)
            with self.assertRaises(runtime.Rejected):runtime.protected(link, owner=os.getuid())


class ActivationTests(unittest.TestCase):
    def test_verified_desktop_present_refuses_without_termination(self):
        with patch.object(installer.Path, 'exists', return_value=True), \
             patch.object(installer, 'run') as execute:
            with self.assertRaisesRegex(installer.Rejected, 'VERIFIED_CODEX_PROCESS_NOT_ABSENT'):
                installer.desktops_absent(1234, 5678)
            execute.assert_not_called()

    def test_ambiguous_verified_identities_refused(self):
        for desktop, app_server in ((1234, 1234), (None, 5678), (1234, 1), ('1234', 5678)):
            with patch.object(installer.Path, 'exists', return_value=False), \
                 patch.object(installer, 'run') as execute:
                with self.assertRaisesRegex(installer.Rejected, 'VERIFIED_CODEX_PROCESS_ID_REQUIRED'):
                    installer.desktops_absent(desktop, app_server)
                execute.assert_not_called()

    def test_verified_app_server_absence_required_without_termination(self):
        with patch.object(installer.Path, 'exists', side_effect=[False, True]), \
             patch.object(installer, 'run') as execute:
            with self.assertRaisesRegex(installer.Rejected, 'VERIFIED_CODEX_PROCESS_NOT_ABSENT'):
                installer.desktops_absent(1234, 5678)
            execute.assert_not_called()

    def test_absent_verified_pair_preserves_unrelated_processes(self):
        with patch.object(installer.Path, 'exists', return_value=False), \
             patch.object(installer.Path, 'iterdir', return_value=[]), \
             patch.object(installer, 'run') as execute:
            installer.desktops_absent(1234, 5678)
            execute.assert_not_called()

    def test_preserved_unit_sections_detect_other_dropin_changes(self):
        old = b'# /etc/systemd/system/example.service\n[Service]\nExecStart=old\n\n'
        new = old + b'# ' + str(installer.DROPIN).encode() + b'\n' + installer.DROPIN_BYTES
        self.assertTrue(installer.baseline_unchanged(new, old))
        self.assertFalse(installer.baseline_unchanged(new.replace(b'ExecStart=old', b'ExecStart=other'), old))

    def test_route_requires_tailscale(self):
        with patch.object(installer, 'run', return_value=result(b'[{"dev":"labtun0"}]')):
            with self.assertRaisesRegex(installer.Rejected, 'MANAGEMENT_ROUTE_UNSAFE'):
                installer.management('100.64.0.1')
        with self.assertRaises(installer.Rejected):installer.management('192.0.2.10')

    def test_network_probe_rejects_direct_egress_and_auth_failure(self):
        payload = runtime.canonical(fixture())
        with patch.object(installer, 'run', return_value=result(b'192.0.2.11\n200')):
            with self.assertRaisesRegex(installer.Rejected, 'NEW_NODE_EGRESS_MISMATCH'):
                installer.network_probe(payload)
        with patch.object(installer, 'run', side_effect=[result(b'192.0.2.10\n200'),result(b'{}\n403')]):
            with self.assertRaisesRegex(installer.Rejected, 'OPENAI_PATH_NOT_VERIFIED'):
                installer.network_probe(payload)
        with patch.object(installer, 'run', side_effect=[result(b'192.0.2.10\n200'),result(b'{}\n401')]) as execute:
            self.assertEqual(installer.network_probe(payload)['account_auth'], 'not_tested')
            self.assertIn('--noproxy', execute.call_args.args[0])

    def test_rollback_does_not_stop_concurrently_changed_dropin(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(installer, 'safe_parent'):
            path = Path(temp) / 'override.conf'
            owned = installer.OwnedFiles()
            owned.write(path, b'ours', 0o600)
            path.write_bytes(b'other')
            with patch.object(installer, 'DROPIN', path), patch.object(installer, 'run') as execute:
                with self.assertRaisesRegex(installer.Rejected, 'ROLLBACK_CONCURRENT_DROPIN'):
                    owned.rollback(b'old', True)
                execute.assert_not_called()
            self.assertEqual(path.read_bytes(), b'other')

    def test_rollback_preserves_changed_base_unit(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(installer, 'safe_parent'):
            path = Path(temp) / 'override.conf'
            owned = installer.OwnedFiles()
            owned.write(path, b'ours', 0o600)
            old = b'# /etc/example.service\n[Service]\nExecStart=old\n'
            changed = old.replace(b'ExecStart=old', b'ExecStart=other')
            with patch.object(installer, 'DROPIN', path), \
                 patch.object(installer, 'composition', return_value=changed), \
                 patch.object(installer, 'run') as execute:
                with self.assertRaisesRegex(installer.Rejected, 'ROLLBACK_BASELINE_DRIFT'):
                    owned.rollback(old, True)
                execute.assert_not_called()
            self.assertTrue(path.exists())

    def test_rollback_only_removes_owned_dropin_and_restores_original_service(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(installer, 'safe_parent'):
            path = Path(temp) / 'override.conf'
            owned = installer.OwnedFiles()
            owned.write(path, b'ours', 0o600)
            old = b'# /etc/example.service\n[Service]\nExecStart=old\n'
            current = old + b'\n# ' + str(path).encode() + b'\nours\n'
            with patch.object(installer, 'DROPIN', path), \
                 patch.object(installer, 'composition', side_effect=[current, old]), \
                 patch.object(installer, 'run', return_value=result()) as execute:
                owned.rollback(old, True)
                commands = [call.args[0] for call in execute.call_args_list]
                self.assertEqual(commands, [['systemctl','stop',installer.SERVICE],
                    ['systemctl','daemon-reload'],['systemctl','start',installer.SERVICE]])
            self.assertFalse(path.exists())

    def test_config_failure_happens_before_mutation_or_restart(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / 'source.py'; source.write_bytes(b'fixture runtime')
            fake = SimpleNamespace(validate_registration=lambda x:x, check=lambda x:(_ for _ in ()).throw(RuntimeError('check failed')))
            args = SimpleNamespace(runtime_source=source, runtime_sha256=installer.sha(source.read_bytes()),
                    username='fixture', profile='fixture-node', bootstrap_sha256='a'*64,
                    binary_sha256='b'*64, config_sha256='c'*64, management_peer='100.64.0.1',
                    closed_desktop_pid=1234, closed_app_server_pid=5678)
            with patch.object(installer.os, 'geteuid', return_value=0), \
                 patch.object(installer.sys, 'platform', 'linux'), \
                 patch.multiple(installer, ROOT=base/'runtime', CONFIG_DIR=base/'config', STATE_DIR=base/'state', DROPIN=base/'dropin'), \
                 patch.object(installer, 'safe_parent'), patch.object(installer, 'load_runtime', return_value=fake), \
                 patch.object(installer, 'desktops_absent'), patch.object(installer, 'management', return_value={}), \
                 patch.object(installer, 'composition', return_value=b'baseline'), \
                 patch.object(installer, 'properties', return_value={'LoadState':'loaded','UnitFileState':'enabled'}), \
                 patch.object(installer, 'run') as execute:
                with self.assertRaises(RuntimeError):installer.activate(args)
                execute.assert_not_called()
                self.assertFalse((base/'runtime').exists())
                self.assertFalse((base/'dropin').exists())


if __name__ == '__main__':unittest.main()
