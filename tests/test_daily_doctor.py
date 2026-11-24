from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import manage_daily_doctor as installer
from lib import daily_doctor as daily


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.doc, self.root = base / 'doctor', base / 'state'
        self.doc.mkdir(mode=0o700)
        self.root.mkdir(mode=0o700)
        self.path = self.doc / 'doctor.py'
        # Include just the stable extension points, never a copy of an owner's SSH identity.
        self.before = (f"BACKUP_V2_MANIFEST_SHA = '{'1' * 64}'\n"
                       'ALIASES = ()\nFAILURE_STATUSES = set()\n'
                       'def failure_snapshot(report):\n'
                       f'{installer.OLD_ALIASES}\n        item = report[alias]\n'
                       f'{installer.OLD_CLEAN}\n        return clean\n'
                       'def diagnosis(primary):\n    tcp = None\n'
                       f'{installer.OLD_TCP}\n        return "unavailable"\n'
                       'def main():\n    print("legacy")\n    return 0\n' + installer.ORIGINAL).encode()
        self.path.write_bytes(self.before)
        self.path.chmod(0o700)
        self.data = installer.payload()

    def op(self, verb, token=None):
        return installer.install(verb, token, self.doc, self.root, self.data)

    def test_preview_apply_legacy_import_and_rollback(self):
        expected = self.op('preview')['expected']
        self.assertEqual(self.path.read_bytes(), self.before)
        with self.assertRaisesRegex(ValueError, 'PREIMAGE_CHANGED'):
            self.op('apply', '0' * 64)
        receipt = self.op('apply', expected)['receipt']
        self.assertEqual(self.op('status')['status'], 'current')
        imported = runpy.run_path(str(self.path), run_name='adopted_lab_doctor')
        self.assertEqual(imported['BACKUP_V2_MANIFEST_SHA'], '1' * 64)
        out = io.StringIO()
        with patch.object(sys, 'argv', ['doctor.py', '--backup', '--json']), redirect_stdout(out):
            with self.assertRaises(SystemExit) as call:
                runpy.run_path(str(self.path), run_name='__main__')
        self.assertEqual((call.exception.code, out.getvalue()), (0, 'legacy\n'))
        self.assertEqual(self.op('rollback', receipt)['status'], 'rolled_back')
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o700)

    def test_rollback_preserves_only_an_independently_verified_new_manifest_pin(self):
        expected = self.op('preview')['expected']
        self.op('apply', expected)
        modified = self.path.read_bytes().replace(b'1' * 64, b'2' * 64)
        self.path.write_bytes(modified + b'# unrelated edit\n')
        with self.assertRaisesRegex(ValueError, 'UNRELATED_DOCTOR_CHANGE'):
            self.op('rollback', expected)
        self.path.write_bytes(modified)
        with patch.object(installer.reg, 'approved_backup', return_value=()) as verified:
            self.op('rollback', expected)
        verified.assert_called_once_with(self.doc)
        self.assertEqual(self.path.read_bytes(), self.before.replace(b'1' * 64, b'2' * 64))


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        home = Path(self.tmp.name)
        (home / '.ssh').mkdir()
        self.config = home / '.ssh/config'
        self.config.write_text('Host lab-linux\n')
        stub = patch.object(daily.registry, 'default_root',
                            return_value=home / 'Library/Application Support/resilient-personal-network')
        stub.start()
        self.addCleanup(stub.stop)
        self.d = {'main': Mock(return_value=7), 'save_report': Mock(), 'run': Mock(return_value=(0, '', '')),
                  'persist_failure': Mock(return_value={'status': 'not_needed'}),
                  'diagnosis': lambda item: 'ssh_ready' if item.get('ssh', {}).get('status') == 'ok' else 'configuration',
                  'GUIDANCE': {'ssh_ready': ('ok',), 'configuration': ('configuration',)}}

    def test_inactive_default_uses_existing_main_and_legacy_always_works(self):
        self.assertEqual(daily.main(self.d, []), 7)
        self.config.write_text(daily.roles.START + daily.roles.END)
        self.assertEqual(daily.main(self.d, ['--backup']), 7)

    def test_active_primary_json_save_and_gui_without_mesh_probe(self):
        self.config.write_text(daily.roles.START + daily.roles.END)
        sample = {'alias': 'lab-linux', 'transport': 'vps_ssh', 'status': 'ok',
                  'ssh': {'status': 'ok', 'user': 'fixture', 'host': 'fixture'}}
        stream = io.StringIO()
        with patch.object(daily, 'vps', return_value=sample), patch.object(daily, 'mesh') as mesh, redirect_stdout(stream):
            self.assertEqual(daily.main(self.d, ['--json', '--save', '--open-settings']), 0)
        self.assertEqual(json.loads(stream.getvalue())['transport'], 'vps_ssh')
        self.assertNotIn('fixture', stream.getvalue())
        mesh.assert_not_called()
        self.d['run'].assert_called_once_with(['/usr/bin/open', 'codex://settings/connections/ssh'], 4)
        self.d['save_report'].assert_called_once()

    def test_explicit_mesh_verifies_peer_and_preserves_failure_stage(self):
        argv = ['/usr/bin/ssh', '-T', '-l', 'fixture', 'lab-linux-tailscale']
        run = Mock(return_value=(255, '', 'timed out'))
        self.d.update(REMOTE_CHECK='echo fixture', run_backup=run,
                      parse_remote=Mock(return_value={'status': 'timeout', 'last_stage': 'banner'}))
        with patch.object(daily.patrol_transport, 'ssh_argv', return_value=argv):
            result = daily.mesh(self.d, False)
        command = run.call_args.args[0]
        self.assertIn('hostname -s', command[-1])
        self.assertIn('id -u', command[-1])
        self.assertIn('id -un', command[-1])
        self.assertEqual(result['ssh']['last_stage'], 'banner')
        self.assertEqual(result['alias'], argv[-1])
        self.assertEqual(result['transport'], 'tailscale')

    def test_mesh_wrong_peer_cannot_pass(self):
        self.d.update(REMOTE_CHECK='echo fixture', run_backup=Mock(return_value=(0, '', '')),
                      parse_remote=Mock(return_value={'status': 'ok', 'host': 'lab-root', 'user': 'other'}))
        with patch.object(daily.patrol_transport, 'ssh_argv', return_value=['ssh', '-l', 'fixture', 'lab-linux']):
            self.assertEqual(daily.mesh(self.d, False)['ssh']['status'], 'unexpected_response')


if __name__ == '__main__':
    unittest.main()
