import importlib.util
from pathlib import Path
import sys
import json
import types
import tempfile
from contextlib import nullcontext
import unittest
from unittest.mock import Mock, mock_open, patch

spec = importlib.util.spec_from_file_location('rental_wifi', Path(__file__).resolve().parents[1] / 'scripts/rental_wifi.py')
wifi = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = wifi
spec.loader.exec_module(wifi)


def ap_values(**updates):
    values = dict(Ssid=b'Ziroom-Example', HwAddress='02:00:00:00:00:01', Mode=2,
                  Flags=1, LastSeen=90, RsnFlags=0x188)
    values.update(updates)
    return values


def native(ap, user, active=True):
    return {'connection': {'id': 'RPN rental ' + wifi.identity(ap, user)[:8], 'type': wifi.WIFI,
                           'uuid': wifi.identity(ap, user), 'permissions': ['user:' + user + ':'],
                           'autoconnect-priority': -50, 'autoconnect': active},
            'user': {'data': {wifi.TAG: 'v1'}},
            wifi.WIFI: {'ssid': ap.ssid, 'bssid': bytes.fromhex(ap.bssid.replace(':', '')),
                        'mode': 'infrastructure'},
            wifi.SEC: {'psk-flags': 1, 'proto': ['rsn'], 'key-mgmt': ap.mode}}


class RentalWifiTests(unittest.TestCase):
    def setUp(self):
        self.ap = wifi.candidate(ap_values(), 100)
        self.ap2 = wifi.candidate(ap_values(HwAddress='02:00:00:00:00:02'), 100)
        self.desktop = Mock(user='fixture')
        self.desktop.authorize_add.return_value = False
        self.desktop.project_ap.side_effect = lambda p, d, **kw: wifi.owned(d, 'fixture')
        self.desktop.visible.return_value = [self.ap, self.ap2]
        self.desktop.profiles.return_value = []
        self.desktop.matches.return_value = ([], [])
        self.password = Mock(return_value=object())
        patcher = patch('builtins.print')
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_security_and_freshness(self):
        self.assertEqual(self.ap.ssid, b'Ziroom-Example')
        self.assertEqual(self.ap.mode, 'wpa-psk')
        self.assertEqual(wifi.candidate(ap_values(RsnFlags=0x588), 100).mode, 'sae')
        for args in [dict(Mode=1), dict(Flags=0), dict(Ssid=b'other'), dict(Ssid=b'ZIROOM\x1b'),
                     dict(LastSeen=-100), dict(LastSeen=101), dict(RsnFlags=0x1),
                     dict(RsnFlags=0x308), dict(RsnFlags=0x808), dict(HwAddress='ff:ff:ff:ff:ff:ff')]:
            self.assertIsNone(wifi.candidate(ap_values(**args), 100))

    def test_explicit_selection(self):
        self.assertEqual(wifi.chosen([self.ap, self.ap2], ' 2 2 '), [self.ap2])
        self.assertEqual(wifi.chosen([self.ap], ' '), [])
        with self.assertRaises(wifi.Gap):
            wifi.chosen([self.ap], '1 9')

    def test_password_prompt_once_and_both_verified(self):
        self.desktop.add.side_effect = ['path1', 'path2']
        wifi.enroll(self.desktop, [self.ap, self.ap2], self.password)
        self.password.assert_called_once()
        self.assertEqual([c.args[-1] for c in self.desktop.verify.call_args_list],
                         [False, True, False, True])
        self.assertEqual(self.desktop.enable.call_count, 2)

    def test_idempotent_or_preexisting_never_modified(self):
        self.desktop.profiles.return_value = [('old', native(self.ap, 'fixture'))]
        self.desktop.stored.return_value = True
        wifi.enroll(self.desktop, [self.ap], self.password)
        self.desktop.profiles.return_value = [('daily', {'connection': {'uuid': 'user-owned'},
                                                       wifi.WIFI: {'ssid': self.ap.ssid}})]
        wifi.enroll(self.desktop, [self.ap], self.password)
        self.password.assert_not_called()
        self.desktop.enable.assert_not_called()
        self.desktop.delete.assert_not_called()

    def test_stale_and_orphan_either_fail_before_input(self):
        self.desktop.visible.return_value = []
        with self.assertRaises(wifi.Gap):
            wifi.enroll(self.desktop, [self.ap], self.password)
        self.desktop.visible.return_value = [self.ap]
        self.desktop.matches.return_value = ([], ['/locked/item'])
        with self.assertRaises(wifi.Gap):
            wifi.enroll(self.desktop, [self.ap], self.password)
        self.password.assert_not_called()
        self.desktop.add.assert_not_called()

    def test_failed_agent_rolls_back_only_new_profile(self):
        self.desktop.add.return_value = 'new'
        self.desktop.verify.side_effect = wifi.Gap('native secret missing')
        with self.assertRaises(wifi.Gap):
            wifi.enroll(self.desktop, [self.ap], self.password)
        self.desktop.delete.assert_called_once_with('new', self.ap)
        self.desktop.enable.assert_not_called()

    def test_delete_checks_owner_scope_and_active(self):
        session = object.__new__(wifi.Desktop)
        session.user = 'fixture'
        session.profile = Mock()
        profile = session.profile.return_value
        profile.GetSettings.return_value = native(self.ap, 'fixture')
        session.active = Mock(return_value=True)
        with self.assertRaises(wifi.Gap):
            session.delete('p', self.ap)
        session.active.return_value = False
        profile.GetSettings.return_value[wifi.SEC]['psk-flags'] = 0
        with self.assertRaises(wifi.Gap):
            session.delete('p', self.ap)
        profile.Delete.assert_not_called()

    def test_locked_default_collection_stops(self):
        session = object.__new__(wifi.Desktop)
        session.session = Mock()
        service, collection = Mock(), Mock()
        session.dbus = Mock()
        session.dbus.Interface.side_effect = [service, collection, Mock()]
        service.ReadAlias.return_value = '/default'
        collection.Get.return_value = True
        with self.assertRaises(wifi.Gap):
            session.keyring()
        service.SearchItems.assert_not_called()


    def test_project_password_add_idempotence_change_and_verify(self):
        state = {}
        store = Mock()
        store.read.side_effect = lambda: state.get('value')
        store.write.side_effect = lambda value, previous: state.update(value=value)
        old, new = 'fixture old', 'fixture new'
        no_prompt = Mock(side_effect=AssertionError)
        wifi.save_password(store, lambda: old, no_prompt)
        wifi.save_password(store, lambda: old, no_prompt)
        wifi.save_password(store, lambda: new, lambda msg: '')
        self.assertEqual(state['value'], old)
        self.assertEqual(store.write.call_count, 1)
        result = wifi.save_password(store, lambda: new, lambda msg: 'UPDATE')
        self.assertEqual(state['value'], new)
        self.assertNotIn(new, result)
        self.assertEqual(store.write.call_count, 2)
        store.read.side_effect = [None, None]
        with self.assertRaises(wifi.Gap):
            wifi.save_password(store, lambda: new)

    def test_out_of_collection_and_ambiguous_items_never_opened(self):
        desktop = Mock()
        desktop.collection.Get.return_value = ['/owned']
        store = wifi.SharedPassword(desktop, '/session')
        for matches in [(['/foreign'], []), (['/owned', '/extra'], []), ([], ['/locked'])]:
            desktop.service.SearchItems.return_value = matches
            with self.assertRaises(wifi.Gap):
                store.read()
        desktop.session.get_object.assert_not_called()

    def test_credential_command_does_not_require_nm(self):
        from contextlib import nullcontext
        with patch.object(wifi.sys, 'argv', ['script', 'save-password']), \
                patch.object(wifi.sys, 'platform', 'linux'), patch.object(wifi.os, 'getuid', return_value=1), \
                patch.object(wifi.sys.stdin, 'isatty', return_value=True), \
                patch.object(wifi.sys.stdout, 'isatty', return_value=True), \
                patch.object(wifi.resource, 'setrlimit'), patch.object(wifi, 'Desktop') as desktop, \
                patch.object(wifi, 'shared_session', return_value=nullcontext(Mock())), \
                patch.object(wifi, 'save_password') as save:
            wifi.main()
            desktop.assert_called_once_with(network=False)
            save.assert_called_once()
            desktop.return_value.visible.assert_not_called()


    def test_saved_candidates_requires_matching_identity_and_safe_security(self):
        raw = {'connection': {'uuid': 'original'}, wifi.WIFI: {'ssid': self.ap.ssid},
               wifi.SEC: {'key-mgmt': 'wpa-psk'}}
        profiles = [('original', raw)]
        self.assertFalse(wifi.saved_candidates(profiles, []))
        self.assertEqual(wifi.saved_candidates(profiles, [self.ap]), [self.ap])
        raw[wifi.WIFI]['seen-bssids'] = [self.ap2.bssid]
        self.assertEqual(wifi.saved_candidates(profiles, []), [self.ap2])
        raw[wifi.WIFI]['bssid'] = bytes.fromhex(self.ap.bssid.replace(':', ''))
        self.assertEqual(wifi.saved_candidates(profiles, [self.ap2]), [self.ap])
        raw[wifi.SEC]['proto'] = ['wpa']
        self.assertFalse(wifi.saved_candidates(profiles, []))
        raw[wifi.SEC]['proto'] = ['rsn']
        raw['connection']['autoconnect-priority'] = -60
        self.assertFalse(wifi.saved_candidates(profiles, []))

    def test_saved_enrollment_creates_only_one_lower_priority_fallback(self):
        original = {'connection': {'uuid': 'original'},
                    wifi.WIFI: {'ssid': self.ap.ssid, 'seen-bssids': [self.ap.bssid]},
                    wifi.SEC: {'key-mgmt': 'wpa-psk', 'psk-flags': 0}}
        self.desktop.visible.return_value = []
        self.desktop.profiles.return_value = [('original', original)]
        self.desktop.add.return_value = 'added'
        wifi.enroll(self.desktop, [self.ap], self.password, saved=True)
        self.desktop.enable.assert_called_once_with('added', self.ap, self.password.return_value)
        self.assertFalse('autoconnect' in original['connection'])
        self.desktop.profiles.return_value += [('added', native(self.ap, 'fixture'))]
        self.desktop.stored.return_value = True
        wifi.enroll(self.desktop, [self.ap], self.password, saved=True)
        self.desktop.add.assert_called_once()
        self.desktop.verify.assert_called_with('added', self.ap, self.password.return_value, True)
        self.desktop.delete.assert_not_called()


    def test_keyring_item_changed_during_confirmation(self):
        desktop = Mock()
        store = wifi.SharedPassword(desktop, '/session')
        item = Mock()
        store.item = Mock(return_value=item)
        item.GetSecret.return_value = ('/session', b'', b'concurrent fixture', 'text/plain')
        for prior in [None, 'prior fixture']:
            with self.assertRaises(wifi.Gap):
                store.write('new fixture', prior)
        item.SetSecret.assert_not_called()
        desktop.writer.CreateItem.assert_not_called()



    def dbus_failure(self, name):
        class Fault(Exception):
            def get_dbus_name(self):
                return name
        return Fault('sensitive-fixture-error')

    def test_add_timeout_late_creation_reviews_only_metadata(self):
        self.desktop.profiles.side_effect = [[], [('path', native(self.ap, 'fixture', active=False))]]
        self.desktop.add.side_effect = self.dbus_failure('org.freedesktop.DBus.Error.NoReply')
        self.desktop.stored.return_value = False
        with self.assertRaises(wifi.Gap) as failure:
            wifi.enroll(self.desktop, [self.ap], self.password)
        note = str(failure.exception)
        self.assertIn('add，类别 no_reply', note)
        self.assertIn('自动连接已关闭', note)
        self.assertNotIn('sensitive-fixture-error', note)
        self.desktop.enable.assert_not_called()
        self.desktop.delete.assert_not_called()
        self.desktop.verify.assert_not_called()

    def test_preexisting_partial_only_reviews_metadata(self):
        self.desktop.profiles.return_value = [('p', native(self.ap, 'fixture', active=False))]
        with self.assertRaisesRegex(wifi.Gap, 'existing.review.*自动连接已关闭'):
            wifi.enroll(self.desktop, [self.ap], self.password)
        self.desktop.add.assert_not_called()
        self.desktop.delete.assert_not_called()
        self.password.assert_not_called()

    def test_original_phase_and_rollback_failure_are_both_reported(self):
        self.desktop.add.return_value = 'new'
        self.desktop.enable.side_effect = self.dbus_failure(wifi.NM + '.Settings.PermissionDenied')
        self.desktop.delete.side_effect = self.dbus_failure('org.freedesktop.DBus.Error.Disconnected')
        with self.assertRaises(wifi.Gap) as failure:
            wifi.enroll(self.desktop, [self.ap], self.password)
        note = str(failure.exception)
        self.assertIn('enable，类别 permission_denied', note)
        self.assertIn('回退失败', note)
        self.assertIn('rollback，类别 bus_disconnected', note)
        self.assertNotIn('sensitive-fixture-error', note)
        self.assertNotIn(self.ap.ssid.decode(), note)
        self.assertNotIn(self.ap.bssid, note)

    def test_final_verify_unknown_error_suppresses_messages_and_names(self):
        self.desktop.verify.side_effect = [None, self.dbus_failure('private.sensitive.Error')]
        with self.assertRaises(wifi.Gap) as failure:
            wifi.enroll(self.desktop, [self.ap], self.password)
        note = str(failure.exception)
        self.assertIn('verify.enabled，类别 dbus_other', note)
        self.assertIn('已回退', note)
        self.assertNotIn('sensitive', note)


    def test_authorization_yes_no_and_unavailable_never_launch_agent(self):
        desk = object.__new__(wifi.Desktop)
        desk.nm = Mock()
        with patch.object(wifi.subprocess, 'run') as run:
            for reply in ('yes', 'unknown', None):
                desk.nm.GetPermissions.return_value = {wifi.MODIFY_OWN: reply}
                self.assertFalse(desk.authorize_add())
            desk.nm.GetPermissions.return_value = {wifi.MODIFY_OWN: 'no'}
            with self.assertRaisesRegex(wifi.EnrollmentError, 'permission_denied'):
                desk.authorize_add()
            desk.nm.GetPermissions.side_effect = RuntimeError('private')
            self.assertFalse(desk.authorize_add())
            run.assert_not_called()

    def test_auth_challenge_requests_only_own_for_current_process(self):
        desk = object.__new__(wifi.Desktop)
        desk.nm = Mock()
        desk.nm.GetPermissions.return_value = {wifi.MODIFY_OWN: 'auth'}
        stat = mock_open(read_data=b'123 (a ) b) ' + b'S ' + b'0 ' * 18 + b'8765')
        terminal = mock_open()
        with patch('builtins.open', side_effect=[stat(), terminal()]), \
                patch.object(wifi.os, 'getpid', return_value=123), \
                patch.object(wifi.os, 'getuid', return_value=456), \
                patch.object(wifi.sys.stdin, 'isatty', return_value=True), \
                patch.object(wifi.sys.stdout, 'isatty', return_value=True), \
                patch.object(wifi.subprocess, 'run', return_value=Mock(returncode=0)) as run:
            self.assertTrue(desk.authorize_add())
            self.assertEqual(run.call_args.args[0], ['/usr/bin/pkcheck', '--action-id',
                             'org.freedesktop.NetworkManager.settings.modify.own', '--process',
                             '123,8765,456', '--allow-user-interaction', '--enable-internal-agent'])
            channels = run.call_args.kwargs
            self.assertIs(channels['stdin'], channels['stdout'])
            self.assertIs(channels['stdin'], channels['stderr'])

    def test_auth_challenge_requires_terminal_and_reports_native_cancel(self):
        desk = object.__new__(wifi.Desktop)
        desk.nm = Mock()
        desk.nm.GetPermissions.return_value = {wifi.MODIFY_OWN: 'auth'}
        with patch.object(wifi.sys.stdin, 'isatty', return_value=False), patch.object(wifi.subprocess, 'run') as run:
            with self.assertRaisesRegex(wifi.EnrollmentError, 'tty_required'):
                desk.authorize_add()
            run.assert_not_called()
        stat = mock_open(read_data=b'123 (test) S ' + b'0 ' * 18 + b'1')
        with patch('builtins.open', side_effect=[stat(), mock_open()()]), \
                patch.object(wifi.sys.stdin, 'isatty', return_value=True), \
                patch.object(wifi.sys.stdout, 'isatty', return_value=True), \
                patch.object(wifi.subprocess, 'run', return_value=Mock(returncode=3)):
            with self.assertRaisesRegex(wifi.EnrollmentError, 'cancelled'):
                desk.authorize_add()

    def test_no_prompt_if_unselected_or_already_enrolled_or_input_fails(self):
        wifi.enroll(self.desktop, [], self.password)
        self.desktop.profiles.return_value = [('p', native(self.ap, 'fixture'))]
        self.desktop.stored.return_value = True
        wifi.enroll(self.desktop, [self.ap], self.password)
        self.desktop.profiles.return_value = []
        self.password.side_effect = wifi.Gap('project password unavailable')
        with self.assertRaises(wifi.Gap):
            wifi.enroll(self.desktop, [self.ap], self.password)
        self.desktop.authorize_add.assert_not_called()

    def test_challenge_only_once_and_rechecks_target_before_write(self):
        self.desktop.authorize_add.return_value = True
        wifi.enroll(self.desktop, [self.ap, self.ap2], self.password)
        self.desktop.authorize_add.assert_called_once()
        self.assertEqual(self.desktop.add.call_count, 2)
        self.desktop.reset_mock()
        self.desktop.visible.side_effect = [[self.ap], []]
        with self.assertRaisesRegex(wifi.Gap, '认证期间'):
            wifi.enroll(self.desktop, [self.ap], self.password)
        self.desktop.add.assert_not_called()

    def test_auth_cancel_does_not_touch_connections(self):
        self.desktop.authorize_add.side_effect = wifi.EnrollmentError('authorize', 'cancelled')
        with self.assertRaisesRegex(wifi.EnrollmentError, 'cancelled'):
            wifi.enroll(self.desktop, [self.ap, self.ap2], self.password)
        self.desktop.authorize_add.assert_called_once()
        self.desktop.add.assert_not_called()
        self.desktop.delete.assert_not_called()


    def netplan_case(self):
        desk = object.__new__(wifi.Desktop)
        desk.user = 'fixture'
        desk.props = Mock(return_value={'Filename': '/run/NetworkManager/system-connections/netplan-NM-'
                                        + wifi.identity(self.ap, 'fixture') + '-fixture.nmconnection',
                                        'Unsaved': False, 'Flags': 0})
        desk.active = Mock(return_value=False)
        data = native(self.ap, 'fixture', active=False)
        del data['user']
        return desk, data

    def test_untagged_needs_independent_proof_and_selective_receipt(self):
        desk, data = self.netplan_case()
        ident = wifi.identity(self.ap, desk.user)
        self.assertIsNone(wifi.owned(data, desk.user))
        with patch.object(wifi, 'trusted_netplan', return_value=True), \
                patch.object(wifi, 'receipt', return_value=False) as receipt, \
                patch.object(wifi, 'journal_created', return_value=False) as journal:
            self.assertIsNone(desk.project_ap('path', data))
            journal.assert_not_called()
            self.assertIsNone(desk.project_ap('path', data, selected=self.ap))
            self.assertEqual(desk.project_ap('path', data, selected=self.ap, added=True), self.ap)
            self.assertEqual(receipt.call_args.args, (ident, 'record'))
            journal.return_value = True
            self.assertEqual(desk.project_ap('path', data, selected=self.ap), self.ap)
            data['connection']['autoconnect'] = True
            self.assertIsNone(desk.project_ap('path', data, selected=self.ap))
            receipt.return_value = True
            self.assertEqual(desk.project_ap('path', data), self.ap)
            data['connection']['id'] = 'foreign'
            self.assertIsNone(desk.project_ap('path', data))

    def test_active_or_partial_foreign_never_adopted(self):
        desk, data = self.netplan_case()
        with patch.object(wifi, 'trusted_netplan', return_value=True), \
                patch.object(wifi, 'receipt', return_value=False) as receipt, \
                patch.object(wifi, 'journal_created', return_value=True):
            desk.active.return_value = True
            self.assertIsNone(desk.project_ap('path', data, selected=self.ap, added=True))
            self.assertTrue(all(len(c.args) == 1 for c in receipt.call_args_list))
            desk.active.return_value = False
            data['user'] = {'data': {wifi.TAG: 'foreign'}}
            self.assertIsNone(desk.project_ap('path', data, selected=self.ap, added=True))

    def test_runtime_path_and_immutable_root_ancestry(self):
        desk, _ = self.netplan_case()
        props = desk.props.return_value
        ident = wifi.identity(self.ap, 'fixture')
        regular = types.SimpleNamespace(st_mode=0o100600, st_uid=0, st_nlink=1)
        folder = types.SimpleNamespace(st_mode=0o40755, st_uid=0)
        def lstat(path):
            return regular if path.name.endswith('.nmconnection') else folder
        with patch.object(wifi.Path, 'lstat', lstat):
            self.assertTrue(wifi.trusted_netplan(props, ident))
            self.assertFalse(wifi.trusted_netplan(dict(props, Unsaved=True), ident))
            self.assertFalse(wifi.trusted_netplan(dict(props, Flags=1), ident))
            self.assertFalse(wifi.trusted_netplan(dict(props, Filename='/tmp/netplan-x'), ident))
            regular.st_mode = 0o120777
            self.assertFalse(wifi.trusted_netplan(props, ident))
            regular.st_mode = 0o100600
            folder.st_mode = 0o40777
            self.assertFalse(wifi.trusted_netplan(props, ident))

    def test_machine_scoped_private_receipt_lifecycle_and_no_follow(self):
        ident = wifi.identity(self.ap, 'fixture')
        with tempfile.TemporaryDirectory() as home, \
                patch.object(wifi.pwd, 'getpwuid', return_value=types.SimpleNamespace(pw_dir=home)), \
                patch('builtins.open', mock_open(read_data=b'f' * 32)):
            self.assertFalse(wifi.receipt(ident))
            self.assertTrue(wifi.receipt(ident, 'record'))
            self.assertTrue(wifi.receipt(ident))
            folder = Path(home, '.local/state/rpn-access-recovery/wifi-receipts')
            file, = folder.iterdir()
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            self.assertEqual(file.stat().st_size, 0)
            self.assertTrue(wifi.receipt(ident, 'forget'))
            file.symlink_to(Path(home, 'unrelated'))
            with self.assertRaises(wifi.Gap):
                wifi.receipt(ident, 'forget')
            self.assertTrue(file.is_symlink())

    def test_journal_proof_binds_unit_uid_id_and_latest_lifecycle(self):
        ident = wifi.identity(self.ap, 'fixture')
        def event(op='connection-add', uid=None, name=None):
            msg = f'audit: op="{op}" uuid="{ident}" name="{name or "RPN rental " + ident[:8]}" uid={wifi.os.getuid() if uid is None else uid} result="success"'
            return json.dumps({'_UID': '0', '_COMM': 'NetworkManager', '_SYSTEMD_UNIT': 'NetworkManager.service',
                               'MESSAGE': msg}).encode()
        with patch.object(wifi.subprocess, 'run') as run:
            run.return_value.returncode = 0
            for records, expected in [([event()], True), ([event(uid=-1)], False),
                                      ([event(name='foreign')], False),
                                      ([event('connection-delete'), event()], False)]:
                run.return_value.stdout = b'\n'.join(records)
                self.assertEqual(wifi.journal_created(ident), expected)

    def test_resume_selected_existing_disabled_never_deleted_on_conflict(self):
        original = {'connection': {'uuid': 'original'}, wifi.WIFI: {'ssid': self.ap.ssid, 'seen-bssids': [self.ap.bssid]},
                    wifi.SEC: {'key-mgmt': 'wpa-psk'}}
        partial = native(self.ap, 'fixture', active=False)
        self.desktop.profiles.return_value = [('orig', original), ('pending', partial)]
        self.desktop.active.return_value = False
        self.desktop.verify.side_effect = wifi.EnrollmentError('native.verify', 'existing_secret_differs')
        with self.assertRaisesRegex(wifi.Gap, '已保留'):
            wifi.enroll(self.desktop, [self.ap], self.password, saved=True)
        self.desktop.add.assert_not_called()
        self.desktop.enable.assert_not_called()
        self.desktop.delete.assert_not_called()

    def test_ssh_secret_unavailable_reports_native_and_ssh_separately(self):
        desk = object.__new__(wifi.Desktop)
        desk.user, desk.guard, desk.profile = 'fixture', Mock(), Mock()
        desk.profile.return_value.GetSecrets.return_value = {wifi.SEC: {}}
        with patch.object(wifi, 'provision_native') as provision:
            self.assertFalse(desk.verify('path', self.ap, 'fixture', True))
            provision.assert_called_once()
            self.assertFalse(provision.call_args.kwargs['allow_create'])
            desk.profile.return_value.GetSecrets.return_value = {wifi.SEC: {'psk': 'different'}}
            with self.assertRaisesRegex(wifi.EnrollmentError, 'nm_secret_mismatch'):
                desk.verify('path', self.ap, 'fixture', True)


class Keyring:
    def __init__(self):
        self.path = 'fixture-session'
        self.items = {}
        self.reads = []
        self.creates = 0
        self.locked = set()
        self.other_collection = set()
        self.guard_calls = 0
        self.session = self
        self.service = self
        self.collection = self
        self.writer = self
        self.dbus = types.SimpleNamespace(Interface=lambda obj, interface: obj, ByteArray=bytes,
                                    Dictionary=lambda d, signature: d, Struct=lambda s, signature: s)

    def guard(self):
        self.guard_calls += 1

    def add(self, path='entry', secret='example', **more):
        attrs = {'setting-name': wifi.SEC, 'setting-key': 'psk', 'connection-uuid': 'fixture'}
        attrs.update(more)
        self.items[path] = (attrs, secret)
        return path

    def SearchItems(self, attrs, timeout):
        assert attrs == {'connection-uuid': 'fixture'}
        keys = [k for k,(a,_) in self.items.items() if a['connection-uuid'] == 'fixture']
        return [k for k in keys if k not in self.locked], [k for k in keys if k in self.locked]

    def Get(self, interface, name, timeout):
        assert name == 'Items'
        return [p for p in self.items if p not in self.other_collection]

    def get_object(self, service, path):
        return types.SimpleNamespace(path=path, Get=lambda interface, name, timeout: self.items[path][0])

    def read_item(self, obj):
        self.reads.append(obj.path)
        return self.items[obj.path][1]

    def CreateItem(self, props, secret, replace, timeout):
        assert replace is False
        self.creates += 1
        return self.add('created', bytes(secret[2]).decode(), **props[wifi.ITEM + '.Attributes']), '/'

    def check(self, allow=False):
        return wifi.provision_native(self, 'fixture', 'example', guard=self.guard, allow_create=allow)


class NativeKeyringTests(unittest.TestCase):
    def setUp(self):
        for mocked in (patch.object(wifi, 'shared_session', side_effect=lambda desk: nullcontext(desk)),
                       patch.object(wifi.time, 'sleep')):
            mocked.start()
            self.addCleanup(mocked.stop)

    def test_create_and_reuse(self):
        desk = Keyring()
        desk.add('foreign', secret='unrelated', **{'connection-uuid': 'unrelated'})
        self.assertEqual(desk.check(True), 'created_and_matched')
        self.assertEqual(desk.check(True), 'matched')
        self.assertEqual(desk.creates, 1)
        self.assertEqual(desk.reads, ['created', 'created'])
        self.assertEqual(desk.items['created'][0]['xdg:schema'], wifi.NATIVE_SCHEMA)

    def test_refuse_unknown_or_ambiguous_before_read(self):
        for kind in ('extra', 'wrong-schema', 'wrong-key', 'locked', 'duplicate', 'other-collection'):
            with self.subTest(kind):
                desk = Keyring()
                path = desk.add()
                if kind == 'extra':
                    desk.items[path][0]['another-property'] = 'unknown'
                if kind == 'wrong-schema':
                    desk.items[path][0]['xdg:schema'] = 'unrelated'
                if kind == 'wrong-key':
                    desk.items[path][0]['setting-key'] = 'other'
                if kind == 'locked':
                    desk.locked.add(path)
                if kind == 'duplicate':
                    desk.add('another')
                if kind == 'other-collection':
                    desk.other_collection.add(path)
                with self.assertRaises(wifi.EnrollmentError):
                    desk.check(True)
                self.assertEqual((desk.creates, desk.reads), (0, []))

    def test_preserves_existing_different_secret(self):
        desk = Keyring()
        desk.add(secret='different')
        with self.assertRaises(wifi.EnrollmentError) as raised:
            desk.check(True)
        self.assertEqual(raised.exception.category, 'existing_secret_differs')
        self.assertEqual(desk.items['entry'][1], 'different')
        self.assertEqual(desk.creates, 0)

    def test_read_only_and_guard(self):
        desk = Keyring()
        with self.assertRaises(wifi.EnrollmentError):
            desk.check()
        self.assertEqual(desk.creates, 0)
        def changing():
            desk.guard_calls += 1
            if desk.guard_calls > 1:
                raise wifi.EnrollmentError('guard', 'changed')
        desk.guard_calls = 0
        with self.assertRaises(wifi.EnrollmentError):
            wifi.provision_native(desk, 'fixture', 'example', guard=changing, allow_create=True)
        self.assertEqual(desk.creates, 0)

    def test_concurrent_unknown_item(self):
        desk = Keyring()
        create = desk.CreateItem
        def racing(*args, **kw):
            result = create(*args, **kw)
            desk.add('another', **{'setting-key': 'foreign'})
            return result
        desk.CreateItem = racing
        with self.assertRaises(wifi.EnrollmentError):
            desk.check(True)
        self.assertEqual(desk.reads, [])
        self.assertEqual(set(desk.items), {'created', 'another'})


if __name__ == '__main__':
    unittest.main()
