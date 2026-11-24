"""Task-owned unprivileged filesystem fixtures, never native Root/service effects."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('rpn_rule_detail_installer_fixture',
                                            ROOT / 'scripts/install_linux_rule_detail.py')
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)
AFTER = (ROOT / 'scripts/lib/linux_node_runtime.py').read_bytes()
start, stop = AFTER.index(b'def rule_set_detail(raw):'), AFTER.index(b'def serve(registration):')
BEFORE = (AFTER[:start] + AFTER[stop:]).replace(
    b"            detail = rule_set_detail(bytes(tail))\n"
    b"            if detail is not None:\n"
    b"                print('NETWORK_DETAIL:' + detail, file=sys.stderr)\n", b'')
OLD = hashlib.sha256(BEFORE).hexdigest()
NEW = hashlib.sha256(AFTER).hexdigest()


class InstallFixture(unittest.TestCase):
    def setUp(self):
        self.home = Path.home().resolve()
        self.temp = tempfile.TemporaryDirectory(prefix='.rpn-detail-fixture-', dir=self.home)
        self.directory = Path(self.temp.name)
        self.assertEqual(self.directory.resolve(), self.directory)
        self.assertEqual(self.directory.parent, self.home)
        self.uid = os.getuid()
        self.target = self.directory / 'linux_node_runtime.py'
        self.target.write_bytes(BEFORE)
        self.target.chmod(0o644)
        self.candidate = self.directory / 'candidate.py'
        self.candidate.write_bytes(AFTER)
        self.candidate.chmod(0o600)
        self.prefix = self.directory / ('rule-detail-' + OLD)

    def tearDown(self):
        self.assertEqual(self.directory.resolve(), self.directory)
        self.assertEqual(self.directory.parent, self.home)
        self.assertEqual(self.directory.stat().st_uid, self.uid)
        self.temp.cleanup()

    def operate(self, action, after=NEW, candidate=None):
        return installer.operate(action, OLD, after, candidate,
                                 binding=lambda: self.target, owner=self.uid,
                                 bootstrap_sha='d' * 64, authorize=lambda *args: None)

    def record(self, suffix):
        return Path(str(self.prefix) + suffix)

    def test_fixture_is_exact_externally_observed_public_before_image(self):
        self.assertEqual(OLD, 'aa998ecb8da65b32a715c80d8e5496c8db62d81a7f069ed476ac1f677088fdff')
        installer.audit_delta(BEFORE, AFTER)

    def test_apply_inspect_and_explicit_restore_are_source_only(self):
        result = self.operate('apply', candidate=self.candidate)
        self.assertEqual(result['status'], 'source_installed')
        self.assertFalse(result['loaded_generation_proven'])
        self.assertFalse(result['service_operation_performed'])
        self.assertEqual(self.target.read_bytes(), AFTER)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.record('.preimage.py').read_bytes(), BEFORE)
        self.assertEqual(self.record('.preimage.py').stat().st_mode & 0o777, 0o600)
        state = self.operate('inspect')
        self.assertEqual(state['target_state'], 'after')
        self.assertTrue(state['matching_records']['intent'])
        self.assertTrue(state['matching_records']['receipt'])
        self.assertFalse(state['temporary_present'])
        self.assertEqual(self.operate('restore')['status'], 'source_restored')
        self.assertEqual(self.target.read_bytes(), BEFORE)
        state = self.operate('inspect')
        self.assertEqual(state['target_state'], 'before')
        self.assertTrue(state['matching_records']['restore_intent'])
        self.assertTrue(state['matching_records']['restored'])

    def test_critical_program_change_is_rejected_before_intent(self):
        altered = AFTER.replace(b"MAX_INPUT = 1024 * 1024", b"MAX_INPUT = 2 * 1024 * 1024")
        self.candidate.write_bytes(altered)
        with self.assertRaisesRegex(installer.Rejected, '^DELTA_REJECTED$'):
            self.operate('apply', hashlib.sha256(altered).hexdigest(), self.candidate)
        self.assertEqual(self.target.read_bytes(), BEFORE)
        self.assertFalse(self.record('.intent.json').exists())

    def test_wrong_digest_and_nonprivate_candidate_have_zero_target_effect(self):
        with self.assertRaisesRegex(installer.Rejected, '^CANDIDATE_DIGEST_REJECTED$'):
            self.operate('apply', '0' * 64, self.candidate)
        self.candidate.chmod(0o644)
        with self.assertRaisesRegex(installer.Rejected, '^CANDIDATE_NOT_PRIVATE$'):
            self.operate('apply', candidate=self.candidate)
        self.assertEqual(self.target.read_bytes(), BEFORE)
        self.assertFalse(self.record('.intent.json').exists())

    def test_same_before_image_intent_cannot_be_escaped_by_new_candidate(self):
        original_record = {'schema': 'rpn.rule-detail.v1', 'before_sha256': OLD, 'after_sha256': NEW}
        installer.write_record(self.record('.intent.json'), original_record)
        alternative = AFTER.replace(b"'RULESET_DNS'", b"'RULESET_DNS_ALTERNATIVE'")
        self.candidate.write_bytes(alternative)
        with self.assertRaisesRegex(installer.Rejected, '^APPEND_ONLY_PATH_EXISTS$'):
            self.operate('apply', hashlib.sha256(alternative).hexdigest(), self.candidate)
        self.assertEqual(self.target.read_bytes(), BEFORE)
        self.assertEqual(json.loads(self.record('.intent.json').read_bytes()), original_record)

    def test_unknown_result_after_atomic_replace_is_inspectable_not_retried(self):
        real = installer.write_record
        def fail_result(path, value):
            if str(path).endswith('.result.json'):
                raise OSError('PRIVATE_FIXTURE_FAILURE')
            return real(path, value)
        with mock.patch.object(installer, 'write_record', side_effect=fail_result):
            with self.assertRaises(OSError):
                self.operate('apply', candidate=self.candidate)
        state = self.operate('inspect')
        self.assertEqual(state['target_state'], 'after')
        self.assertTrue(state['matching_records']['intent'])
        self.assertFalse(state['matching_records']['receipt'])
        with self.assertRaises(installer.Rejected):
            self.operate('apply', candidate=self.candidate)
        # A later explicit inverse is bound to actual after bytes, original durable intent and backup.
        self.assertEqual(self.operate('restore')['status'], 'source_restored')
        self.assertEqual(self.target.read_bytes(), BEFORE)

    def test_created_empty_or_partial_result_is_inspectable_and_explicitly_reversible(self):
        for index, raw in enumerate((b'', b'{')):
            with self.subTest(fragment=raw):
                case = self.directory / ('receipt-case-' + str(index))
                case.mkdir(mode=0o700)
                self.target = case / 'linux_node_runtime.py'
                self.target.write_bytes(BEFORE)
                self.target.chmod(0o644)
                self.prefix = case / ('rule-detail-' + OLD)
                self.operate('apply', candidate=self.candidate)
                self.record('.result.json').write_bytes(raw)
                state = self.operate('inspect')
                self.assertEqual(state['target_state'], 'after')
                self.assertEqual(state['record_states']['receipt'], 'incomplete')
                self.assertFalse(state['matching_records']['receipt'])
                self.assertEqual(self.operate('restore')['status'], 'source_restored')
                self.assertEqual(self.target.read_bytes(), BEFORE)
                self.assertEqual(self.record('.result.json').read_bytes(), raw)

    def test_incomplete_intent_is_observable_and_cannot_be_replayed(self):
        self.record('.intent.json').write_bytes(b'{')
        self.record('.intent.json').chmod(0o644)
        state = self.operate('inspect')
        self.assertEqual(state['target_state'], 'before')
        self.assertEqual(state['record_states']['intent'], 'incomplete')
        with self.assertRaisesRegex(installer.Rejected, '^APPEND_ONLY_PATH_EXISTS$'):
            self.operate('apply', candidate=self.candidate)
        self.assertEqual(self.target.read_bytes(), BEFORE)
        self.assertEqual(self.record('.intent.json').read_bytes(), b'{')

    def test_complete_conflicting_result_is_not_treated_as_an_interruption(self):
        self.operate('apply', candidate=self.candidate)
        conflict = b'{"schema":"different-complete-fixture"}'
        self.record('.result.json').write_bytes(conflict)
        self.assertEqual(self.operate('inspect')['record_states']['receipt'], 'conflict')
        with self.assertRaisesRegex(installer.Rejected, '^RESTORE_BINDING_REJECTED$'):
            self.operate('restore')
        self.assertEqual(self.target.read_bytes(), AFTER)
        self.assertEqual(self.record('.result.json').read_bytes(), conflict)

    def test_empty_record_exception_never_relaxes_source_or_link_guards(self):
        empty = self.directory / 'empty.json'
        empty.touch(mode=0o600)
        self.assertEqual(installer.record_value(empty, self.uid), ('incomplete', None))
        with self.assertRaises(installer.Rejected):
            installer.protected(empty, self.uid)
        hard = self.directory / 'empty-linked.json'
        hard.hardlink_to(empty)
        with self.assertRaises(installer.Rejected):
            installer.record_value(empty, self.uid)

    def test_unrelated_target_change_is_never_overwritten_or_restored(self):
        self.operate('apply', candidate=self.candidate)
        other = AFTER + b'\n# independently changed fixture\n'
        self.target.write_bytes(other)
        with self.assertRaisesRegex(installer.Rejected, '^RESTORE_BINDING_REJECTED$'):
            self.operate('restore')
        self.assertEqual(self.target.read_bytes(), other)
        self.assertEqual(self.operate('inspect')['target_state'], 'other')

    def test_symlink_and_hardlink_targets_are_rejected(self):
        link = self.directory / 'reference.py'
        link.symlink_to(self.target)
        with self.assertRaises(installer.Rejected):
            installer.protected(link, self.uid)
        hard = self.directory / 'hard.py'
        hard.hardlink_to(self.target)
        with self.assertRaises(installer.Rejected):
            installer.protected(self.target, self.uid)

    def test_failed_native_host_authorization_precedes_every_owned_write(self):
        with self.assertRaisesRegex(installer.Rejected, '^FIXTURE_HOST_REJECTED$'):
            installer.operate('apply', OLD, NEW, self.candidate, binding=lambda: self.target,
                              owner=self.uid, bootstrap_sha='d' * 64,
                              authorize=mock.Mock(side_effect=installer.Rejected('FIXTURE_HOST_REJECTED')))
        self.assertEqual(self.target.read_bytes(), BEFORE)
        self.assertFalse(self.record('.intent.json').exists())

    def test_preexisting_temporary_asset_is_not_overwritten(self):
        temporary = self.record('.temporary.py')
        temporary.write_bytes(b'owned-existing-fixture')
        temporary.chmod(0o644)
        with self.assertRaisesRegex(installer.Rejected, '^APPEND_ONLY_PATH_EXISTS$'):
            self.operate('apply', candidate=self.candidate)
        self.assertEqual(self.target.read_bytes(), BEFORE)
        self.assertEqual(temporary.read_bytes(), b'owned-existing-fixture')


class EntryBoundaryTests(unittest.TestCase):
    def args(self):
        return ['apply', '--before-sha256', OLD, '--candidate-sha256', NEW,
                '--bootstrap-sha256', 'd' * 64, '--candidate', '/not-opened-fixture.py']

    def test_all_four_native_Root_ids_and_TTY_are_required_before_any_operation(self):
        for index in range(5):
            values = [0, 0, 0, 0]
            if index < 4:
                values[index] = 1
            captured = io.StringIO()
            with mock.patch.object(installer.sys, 'platform', 'linux'), \
                    mock.patch.object(installer.os, 'getuid', return_value=values[0]), \
                    mock.patch.object(installer.os, 'geteuid', return_value=values[1]), \
                    mock.patch.object(installer.os, 'getgid', return_value=values[2]), \
                    mock.patch.object(installer.os, 'getegid', return_value=values[3]), \
                    mock.patch.object(installer.sys.stdin, 'isatty', return_value=index != 4), \
                    mock.patch.object(installer, 'operate') as operation, \
                    contextlib.redirect_stderr(captured):
                self.assertEqual(installer.main(self.args()), 78)
            operation.assert_not_called()
            self.assertEqual(json.loads(captured.getvalue())['status'],
                             'OWNER_NATIVE_ROOT_TERMINAL_REQUIRED')

    def test_unexpected_exceptions_and_invalid_arguments_never_echo_values(self):
        for invalid in (False, True):
            captured = io.StringIO()
            with mock.patch.object(installer.sys, 'platform', 'linux'), \
                    mock.patch.object(installer.os, 'getuid', return_value=0), \
                    mock.patch.object(installer.os, 'geteuid', return_value=0), \
                    mock.patch.object(installer.os, 'getgid', return_value=0), \
                    mock.patch.object(installer.os, 'getegid', return_value=0), \
                    mock.patch.object(installer.sys.stdin, 'isatty', return_value=True), \
                    mock.patch.object(installer, 'operate', side_effect=OSError('PRIVATE_FIXTURE_SECRET')), \
                    contextlib.redirect_stderr(captured):
                args = self.args() + (['--PRIVATE_FIXTURE_SECRET'] if invalid else [])
                self.assertEqual(installer.main(args), 78)
            self.assertNotIn('PRIVATE_FIXTURE_SECRET', captured.getvalue())
            self.assertFalse(json.loads(captured.getvalue())['automatic_retry_allowed'])

    def test_property_value_must_not_have_the_call_reply_extra_tuple(self):
        def wrapped(args):
            if 'GetUnit' in args:
                return json.dumps({'type': 'o', 'data': ['/org/freedesktop/systemd1/unit/fixture']}).encode()
            return json.dumps({'type': 'a(sasbttttuii)', 'data': [[
                ['/usr/bin/python3', ['/usr/bin/python3', '-I', '-B', '/fixture/linux_node_runtime.py', 'run'],
                 False, 0, 0, 0, 0, 0, 0, 0]]]}).encode()
        with mock.patch.object(installer, 'native', side_effect=wrapped):
            with self.assertRaisesRegex(installer.Rejected, '^EXEC_BINDING_REJECTED$'):
                installer.unit_binding()

    def test_typed_manager_binding_has_no_mutating_native_command(self):
        target = '/usr/local/lib/fixture/linux_node_runtime.py'
        def fake(args):
            if 'GetUnit' in args:
                return json.dumps({'type': 'o', 'data': ['/org/freedesktop/systemd1/unit/fixture']}).encode()
            if 'get-property' in args:
                return json.dumps({'type': 'a(sasbttttuii)', 'data': [
                    ['/usr/bin/python3', ['/usr/bin/python3', '-I', '-B', target, 'run'],
                     False, 0, 0, 0, 0, 0, 0, 0]]}).encode()
            self.assertIn('show', args)
            self.assertFalse(set(args) & {'start', 'stop', 'restart', 'reset-failed', 'daemon-reload'})
            return b'LoadState=loaded\nNeedDaemonReload=no\n'
        with mock.patch.object(installer, 'native', side_effect=fake):
            self.assertEqual(installer.unit_binding(), Path(target))


class NativeAuthorityFixtureTests(unittest.TestCase):
    def source(self, physical=True):
        method = 'return None' if physical else "raise RuntimeError('PRIVATE_FIXTURE_DEVICE')"
        return ("from pathlib import Path\n"
                "MANIFEST = Path('/never-read-fixture')\n"
                "def protected(path): return b'{\"bootstrap_sha256\":\"" + 'd' * 64 + "\"}'\n"
                "def validate_registration(data): return data\n"
                "class Helper:\n"
                "    def validate_physical_host(self): " + method + "\n"
                "def load_helper(registration): return Helper()\n"
                "def configuration(registration): raise AssertionError('credential lookup forbidden')\n").encode()

    def test_registered_public_policy_can_authorize_without_credential_lookup(self):
        installer.registered_host(self.source(), Path('/fixture.py'), 'd' * 64)

    def test_external_bootstrap_and_physical_identity_mismatch_are_fixed_rejections(self):
        for raw, pin in ((self.source(), 'e' * 64), (self.source(False), 'd' * 64)):
            with self.assertRaisesRegex(installer.Rejected, '^REGISTERED_HOST_BINDING_REJECTED$'):
                installer.registered_host(raw, Path('/fixture.py'), pin)


if __name__ == '__main__':
    unittest.main()
