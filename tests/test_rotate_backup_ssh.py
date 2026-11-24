"""No subprocess here is connected to an actual host."""
import json
import contextlib
import io
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import rotate_backup_ssh as rotation
import manage_backup_family as families
from lib import backup_family_linux as family_linux


class EntryRoleTests(unittest.TestCase):
    def test_candidate_is_always_the_immutable_alias_and_daily_tracks_adoption(self):
        entry = rotation.Entry.__new__(rotation.Entry)
        entry.directory = Path('/fixture')
        entry.identity = {'linux_host':'fixture','linux_user':'owner'}
        answer = subprocess.CompletedProcess([], 0, json.dumps(['fixture','owner','a'*64,True]).encode(),
                                             b'lab-vps-connect: physical-direct\n')
        with patch.object(rotation, 'capture', return_value=answer) as capture, \
                patch.object(rotation.mac, 'daily_vps_alias', side_effect=['lab-linux-backup','lab-linux']) as alias:
            entry.login('candidate')
            candidate = capture.call_args.args[0]
            self.assertEqual(candidate[1:3], ['-F', '/fixture/ssh.conf'])
            self.assertEqual(candidate[-2], 'lab-linux-backup')
            alias.assert_not_called()
            for target in ('lab-linux-backup','lab-linux'):
                entry.login('daily')
                argv = capture.call_args.args[0]
                self.assertNotIn('-F', argv)
                self.assertEqual(argv[-2], target)


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.account = Mock()
        self.account.state.side_effect = ['absent', 'listening', 'absent']
        self.entry = Mock(candidate=(Path('/release-fixture'), {'schema': 1}))
        self.entry.login.return_value = ('fixture', 'owner', 'fingerprint')
        statuses = dict(prepare='prepared', apply='adopted', verify='current', rollback='rolled_back')
        self.linux = Mock(side_effect=lambda _, __, action: dict(status=statuses[action],
                         live_exec=True, physical_socket=True, linger=True))
        mac = patch.object(rotation, 'mac')
        self.mac = mac.start()
        self.addCleanup(mac.stop)
        self.mac.preflight.return_value = {'expected': 'snapshot', 'status': 'change_required'}
        self.mac.apply.return_value = {'receipt': 'fixture-id'}
        self.calls = Mock()
        for label, obj in [('linux', self.linux), ('mac', self.mac), ('account', self.account), ('entry', self.entry)]:
            self.calls.attach_mock(obj, label)

    def run_rotation(self, action='apply'):
        return rotation.rotate(self.entry, self.account, self.linux, action)

    def test_early_linux_read_failure_reports_fixed_stage_without_values(self):
        from contextlib import ExitStack
        generation = {'vps_registry_sha256':'a'*64}
        spec = {'sshd_config':'private','account_home':'private','service':'private','expected_sha256':'private'}
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            argv = ['rotate','verify','--via-current-backup','--expected-sha256','a'*64,'--vps-spec',str(root/'spec')]
            for obj, name, value in [
                    (rotation.sys,'argv', argv), (rotation.signal,'signal',Mock()),
                    (rotation.registry,'default_root',Mock(return_value=root)),
                    (rotation.backup_release,'current_candidate',Mock(return_value=(root,generation))),
                    (rotation.registry,'load',Mock(return_value=({},'a'*64))),
                    (rotation.registry,'read_public',Mock(return_value=json.dumps(spec))),
                    (rotation,'linux_public_inputs',Mock(side_effect=rotation.LinuxAdoptionError('linux_operation_unconfirmed')))]:
                stack.enter_context(patch.object(obj,name,value))
            output = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(rotation.main(),78)
            self.assertEqual(json.loads(output.getvalue()), {'status':'stopped', 'stage':'LINUX_PUBLIC_INPUTS',
                                                           'category':'LINUX_OPERATION_UNCONFIRMED'})

    def test_success_after_standalone_and_daily_logins(self):
        self.assertEqual(self.run_rotation()['status'], 'adopted')
        self.assertEqual([c.args[0] for c in self.entry.login.call_args_list], ['management', 'candidate', 'daily'])
        history = [c[0] for c in self.calls.mock_calls]
        self.assertLess(history.index('account.begin'), history.index('mac.apply'))
        self.assertLess(history.index('entry.doctor'), history.index('account.commit'))
        self.mac.rollback.assert_not_called()

    def test_reused_account_is_audited_and_never_created(self):
        self.account.state.side_effect = ['current', 'listening']
        self.assertEqual(self.run_rotation()['status'], 'adopted')
        self.account.begin.assert_not_called()
        self.account.commit.assert_not_called()

    def test_verify_calls_only_read_only_remote_stages(self):
        self.account.state.side_effect = ['listening']
        self.mac.preflight.return_value['status'] = 'current'
        self.assertEqual(self.run_rotation('verify')['status'], 'verified')
        self.linux.assert_called_once_with(*self.entry.candidate, 'verify')
        self.assertEqual([c.args[0] for c in self.entry.login.call_args_list], ['management', 'candidate', 'daily'])
        self.entry.doctor.assert_called_once()
        self.account.begin.assert_not_called()
        self.mac.apply.assert_not_called()

    def test_verify_fails_on_unadopted_mac(self):
        self.account.state.side_effect = ['listening']
        with self.assertRaisesRegex(rotation.RotationError, 'VERIFY_FAILED'):
            self.run_rotation('verify')
        self.mac.apply.assert_not_called()
        self.linux.assert_not_called()

    def test_prepare_stops_before_writes(self):
        self.assertEqual(self.run_rotation('prepare')['status'], 'prepared')
        self.account.begin.assert_not_called()
        self.mac.apply.assert_not_called()
        self.assertEqual(self.linux.call_count, 1)

    def test_drift_before_first_mutation(self):
        self.entry.guard.side_effect = [None, ValueError()]
        with self.assertRaisesRegex(rotation.RotationError, 'VPS_FAILED'):
            self.run_rotation()
        self.account.begin.assert_not_called()
        self.mac.apply.assert_not_called()

    def test_wrong_daily_host_rolls_back_exact_changes(self):
        self.entry.login.side_effect = ['same', 'same', 'different']
        with self.assertRaisesRegex(rotation.RotationError, 'DAILY_LOGIN_FAILED'):
            self.run_rotation()
        self.mac.rollback.assert_called_once_with('fixture-id')
        self.assertEqual(self.linux.call_args.args[-1], 'rollback')
        history = [c[0] for c in self.calls.mock_calls]
        self.assertLess(history.index('mac.rollback'), history.index('account.close'))
        self.account.commit.assert_not_called()

    def test_commit_ack_unknown_never_undoes_accepted_live_entry_blindly(self):
        self.account.commit.side_effect = OSError()
        with self.assertRaisesRegex(rotation.RotationError, 'VPS_COMMIT_ACK_UNKNOWN'):
            self.run_rotation()
        self.mac.rollback.assert_not_called()

    def test_interrupt_rolls_back_only_changed_clients_before_account(self):
        self.entry.doctor.side_effect = KeyboardInterrupt
        with self.assertRaisesRegex(rotation.RotationError, 'DAILY_LOGIN_FAILED'):
            self.run_rotation()
        self.mac.rollback.assert_called_once_with('fixture-id')
        self.assertEqual(self.linux.call_args.args[-1], 'rollback')
        self.account.commit.assert_not_called()

    def test_indeterminate_mac_write_requires_recovery(self):
        self.mac.apply.side_effect = KeyboardInterrupt
        self.mac.pending.return_value = 'private-receipt'
        with self.assertRaisesRegex(rotation.RotationError, 'MAC_RECOVERY_REQUIRED'):
            self.run_rotation()
        self.account.commit.assert_not_called()

    def test_reused_linux_state_survives_later_failure(self):
        def linux(_directory, _generation, action):
            self.assertIn(action, ('prepare', 'apply', 'verify'))
            return dict(status='current', physical_socket=True, linger=True, live_exec=True)
        self.linux.side_effect = linux
        self.entry.doctor.side_effect = OSError()
        self.account.state.side_effect = ['listening', 'listening']
        with self.assertRaisesRegex(rotation.RotationError, 'DAILY_LOGIN_FAILED'):
            self.run_rotation()

    def test_previous_uncommitted_account_prevents_ready_result(self):
        self.account.state.side_effect = OSError('busy')
        with self.assertRaisesRegex(rotation.RotationError, 'PREFLIGHT_FAILED'):
            self.run_rotation()
        self.account.begin.assert_not_called()
        self.mac.apply.assert_not_called()
        self.linux.assert_not_called()

    def test_linux_lost_reply_does_not_blindly_undo_another_worker(self):
        self.linux.side_effect = [{'status': 'prepared'}, OSError('SSH ended')]
        with self.assertRaisesRegex(rotation.RotationError, 'LINUX_RECOVERY_REQUIRED'):
            self.run_rotation()
        self.assertEqual([c.args[-1] for c in self.linux.call_args_list], ['prepare', 'apply'])

    def test_same_user_same_remote_mutex_different_user_distinct(self):
        prefix = rotation.account_lock('fixture_a')
        with patch('socket.socket') as socket:
            exec(prefix, {})
            first = socket.return_value.bind.call_args.args[0]
            exec(rotation.account_lock('fixture_a'), {})
            self.assertEqual(first, socket.return_value.bind.call_args.args[0])
            exec(rotation.account_lock('fixture_b'), {})
            self.assertNotEqual(first, socket.return_value.bind.call_args.args[0])
            self.assertTrue(first.startswith(b'\0'))

    def test_serialized_worker_retains_standard_input(self):
        cmd = rotation.command('import json,sys;print(json.load(sys.stdin)[sys.argv[1]])', ['field'])
        argv = shlex.split(cmd)
        result = subprocess.run([sys.executable, *argv[1:]], input=b'{"field":"fixture"}',
                                capture_output=True, check=True)
        self.assertEqual(result.stdout, b'fixture\n')

    def test_existing_worker_protocol_with_real_pipe(self):
        source = """import sys,json
assert sys.argv[1:] == ['--approved-adoption']
assert json.loads(sys.stdin.readline())['username'] == 'fixture'
print(json.dumps({'event':'backup-verified'}),flush=True)
pin='a'*64
print(json.dumps({'event':'awaiting-new-tunnel-login','candidate_sha256':pin}),flush=True)
if sys.stdin.readline().strip() == 'commit ' + pin:
    print(json.dumps({'event':'committed','candidate_sha256':pin}),flush=True)
"""
        account = rotation.Account(['/bin/sh','-c'], {'username': 'fixture'}, source)
        self.addCleanup(account.close)
        # This test runs on Mac as well; the remote guard uses Linux abstract sockets.
        with patch.object(rotation, 'account_lock', return_value=''):
            account.begin()
        self.assertEqual(account.pin, 'a' * 64)
        account.commit()
        account.close()
        self.assertIsNone(account.proc)

    def test_doctor_checks_deployed_envelope_and_both_authentications(self):
        facts = dict(vps_authenticated=True, linux_authenticated=True, route='physical-direct',
                     cleanup_status='completed')
        fixture = {'endpoints': {'lab-linux-backup': {'backup': facts, 'ssh': {'status': 'ok'}}}}
        with patch.object(rotation, 'capture') as capture:
            capture.return_value.stdout = json.dumps(fixture)
            rotation.Entry.doctor(None)
            facts['vps_authenticated'] = False
            capture.return_value.stdout = json.dumps(fixture)
            with self.assertRaisesRegex(rotation.RotationError, 'DOCTOR_TWO_HOP'):
                rotation.Entry.doctor(None)


class FamilyManagementTests(unittest.TestCase):
    def setUp(self):
        self.candidate = (Path('/fixture'), dict(vps_registry_sha256='a'*64, manifest_sha256='b'*64))
        self.entry = Mock(candidate=self.candidate)
        self.entry.login.return_value = ('fixture', 'user', 'volume')
        self.stage = Mock()
        latest = patch.object(families, 'latest')
        latest.start()
        self.addCleanup(latest.stop)
        self.token = 'f'*32

    def test_guarded_apply_waits_for_switch_and_new_login_before_confirmation(self):
        events = []
        self.entry.login.side_effect = lambda route: (events.append(route), 'same')[1]
        self.entry.doctor.side_effect = lambda: events.append('doctor')
        def stage(_d, _g, action, **kwargs):
            events.append(action)
            self.assertEqual(kwargs.get('management'), 'current-backup')
            if action in ('apply', 'confirm'):
                self.assertEqual(kwargs['expected'], self.token)
            return {'status': {'prepare':'prepared', 'apply':'pending', 'status':'switched',
                              'verify':'verified','confirm':'confirmed'}[action],
                    'expected': self.token, 'family':'ipv6'}
        with patch.object(rotation.mac, 'preflight', return_value={'status':'current'}):
            result = families.run('apply',self.candidate,self.entry,stage,via_current_backup=True)
        self.assertEqual(result['status'],'confirmed')
        self.assertEqual(events, ['daily','prepare','apply','status','verify','daily','doctor','confirm'])

    def test_async_rollback_proves_original_ipv4_and_login(self):
        self.stage.side_effect = [dict(status='rollback_pending', expected=self.token),
                                  dict(status='rolled_back',expected=self.token,family='ipv4')]
        result = families.run('rollback',self.candidate,self.entry,self.stage,self.token)
        self.assertEqual(result['family'],'ipv4')
        self.assertEqual([call.args[0] for call in self.entry.login.call_args_list], ['management','daily'])

    def test_prepared_rollback_reports_current_socket_for_its_receipt(self):
        for actual in ('ipv6', 'ipv4'):
            with self.subTest(family=actual):
                self.stage.reset_mock()
                self.stage.side_effect = [dict(status='unchanged', family='ipv4'),
                                          dict(status='prepared', expected=self.token, family=actual)]
                result = families.run('rollback', self.candidate, self.entry, self.stage, self.token)
                self.assertEqual(result, dict(status='unchanged', expected=self.token, family=actual))
                self.assertEqual([c.args[2] for c in self.stage.call_args_list], ['rollback', 'status'])

    def test_prepared_rollback_rejects_changed_receipt_stage_or_unknown_socket(self):
        for state, receipt, family in [('prepared','b'*32,'ipv4'), ('pending',self.token,'ipv4'),
                                       ('prepared',self.token,'unknown')]:
            with self.subTest(state=state, receipt=receipt, family=family):
                self.stage.side_effect = [dict(status='unchanged', family='ipv4'),
                                          dict(status=state, expected=receipt, family=family)]
                with self.assertRaises(families.FamilyManagementError):
                    families.restore(self.stage, self.candidate, self.token)

    def test_confirm_ack_lost_is_never_rolled_back(self):
        self.stage.side_effect = [dict(status='prepared',expected=self.token),
            dict(status='switched'),dict(status='verified',family='ipv6'),OSError('lost reply')]
        with self.assertRaisesRegex(families.FamilyManagementError,'CONFIRM_ACK_UNKNOWN'):
            families.run('apply',self.candidate,self.entry,self.stage)
        self.assertNotIn('rollback',[call.args[2] for call in self.stage.call_args_list])

    def test_lost_confirm_reply_can_be_reconciled_only_by_same_live_receipt(self):
        self.stage.side_effect = [dict(status='prepared',expected=self.token),
            dict(status='switched'),dict(status='verified',family='ipv6'),OSError('lost reply'),
            dict(status='confirmed',expected=self.token,family='ipv6')]
        result = families.run('apply',self.candidate,self.entry,self.stage)
        self.assertEqual((result['status'], result['expected']),('confirmed',self.token))
        self.assertNotIn('rollback',[call.args[2] for call in self.stage.call_args_list])

    def test_family_optional_on_new_registered_ipv4_only_after_fresh_login(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            entry = self.entry
            with patch.object(rotation, 'rotate', side_effect=[
                    dict(status='adopted',home_tunnel_family='ipv4'),dict(status='verified',home_tunnel_family='ipv4')
                ]) as ordinary, patch.object(rotation,'family_enabled',return_value=True), patch.object(
                    families,'run',return_value={'status':'unavailable','family':'ipv4'}), patch.object(
                    family_linux,'family_stage',return_value={'status':'legacy','family':'ipv4'}), patch.object(
                    rotation.registry,'read_public',side_effect=lambda p:p.read_bytes()):
                result = rotation.rotate_with_family(entry,Mock(),'apply',root)
            self.assertEqual(result['family_adoption'], 'unavailable_on_current_vps')
            self.assertEqual([call.args[-1] for call in ordinary.call_args_list], ['apply','verify'])
            self.assertFalse((root/'family-migration.json').exists())

    def test_old_family_preference_persists_across_interrupted_normal_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with patch.object(rotation,'family_enabled',return_value=True), patch.object(
                    rotation,'rotate',side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    rotation.rotate_with_family(self.entry,Mock(),'apply',root)
            self.assertEqual(json.loads((root/'family-migration.json').read_bytes()),self.candidate[1])
            with patch.object(rotation,'family_enabled',return_value=False), patch.object(
                    rotation,'rotate',return_value={'status':'adopted'}), patch.object(
                    families,'run',return_value={'status':'confirmed','family':'ipv6'}), patch.object(
                    rotation.registry,'read_public',side_effect=lambda p:p.read_bytes()):
                result = rotation.rotate_with_family(self.entry,Mock(),'apply',root)
            self.assertEqual(result['home_tunnel_family'],'ipv6')

    def test_unavailable_management_cannot_start_cross_generation_change(self):
        with self.assertRaises(rotation.RotationError):
            rotation.rotate(self.entry, Mock(), Mock(), 'apply', via_current_backup=True)
        self.entry.login.assert_not_called()

    def test_pending_transactions_never_become_successful_ipv4_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            with patch.object(rotation, 'rotate',return_value={'status':'adopted'}), patch.object(
                    rotation,'family_enabled',return_value=True), patch.object(families,'run',side_effect=OSError), patch.object(
                    family_linux,'family_stage',return_value={'status':'pending','family':'ipv4'}):
                with self.assertRaisesRegex(rotation.RotationError, 'FAMILY_RECOVERY_REQUIRED'):
                    rotation.rotate_with_family(self.entry,Mock(),'apply',root)
            self.assertTrue((root/'family-migration.json').exists())


if __name__ == '__main__':
    unittest.main()
