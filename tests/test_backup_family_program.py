"""No live units, network, registration, credentials or production receipt."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts.lib import backup_family_linux as family, backup_release


class FamilyProgram(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.home = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.addCleanup(os.umask,os.umask(0o077))
        self.mock(family,'safe',side_effect=Path)
        self.mock(family.ipaddress.IPv6Address,'is_global',new=property(lambda _:True))
        self.system = self.mock(family,'system',side_effect=AssertionError('unexpected service operation'))
        self.preflight = self.mock(family,'hostkey_test')
        self.idle = self.mock(family,'tunnel_idle',return_value=True)
        self.mock(family,'socket_family',return_value='ipv6')
        self.mock(family,'background_material',return_value={})
        self.mock(family,'LEGACY_TUNNEL',new=family.digest(b'old inner'))
        self.mock(family,'LEGACY_WORKER',new=family.digest(b'old outer'))
        self.next = b'next outer'
        v4,v6,reg,gen = '192.0.2.40','2001:db8::1','3'*64,'4'*64
        root = family.source_root(self.home)
        units,self.drop,self.state = family.paths(self.home)
        self.receipt = self.state/'receipt.json'
        release = root/'releases'/('vps-'+reg[:20])
        family.atomic(release/'runtime.py',b'old inner')
        family.atomic(release/'known_hosts',b'fixture')
        cfg = family.dump(dict(endpoint=v4,ssh_port=22,known_hosts=str(release/'known_hosts')))
        family.atomic(release/'transport.json',cfg)
        self.packet = dict(registry_sha=reg,generation=gen,ipv4=v4,ssh_port=22,
            runtime_sha=family.LEGACY_TUNNEL,vps_pin_sha=family.digest(b'fixture'),
            worker_sha=family.digest(self.next),linux_host=family.socket.gethostname().split('.')[0],
            linux_user=family.pwd.getpwuid(os.getuid()).pw_name)
        self.discovery = dict(status='verified',vps_registry_sha256=reg,manifest_sha256=gen,
                              ssh_port=22,ipv6=v6)
        metadata = family.dump(dict(schema=1,ipv4=v4,ipv6=v6,ssh_port=22,vps_registry_sha256=reg,
            manifest_sha256=gen,worker_sha=family.LEGACY_WORKER,runtime_sha=family.LEGACY_TUNNEL,
            vps_pin_sha=self.packet['vps_pin_sha'],transport_sha=family.digest(cfg)))
        old = root/'family'/reg/family.digest(metadata)
        family.atomic(old/'family.json',metadata)
        family.atomic(old/'worker.py',b'old outer')
        before = ['/usr/bin/python3','-I','-B',str(release/'runtime.py'),'tunnel','--config',
                  str(release/'transport.json'),'--sha256',family.digest(cfg)]
        actual = before.copy()
        actual[3] = str(old/'worker.py')
        def unit(args):
            return family.MARKER+'[Service]\nExecStart=\nExecStart='+' '.join(args)+'\n'
        self.prior = dict(state='confirmed',expected='9'*32,before=unit(before),before_args=before,
            after=unit(actual),after_args=actual,worker=actual[3],background={},
            packet=dict(self.packet,worker_sha=family.LEGACY_WORKER))
        family.atomic(self.receipt,family.dump(self.prior))
        family.atomic(self.drop,unit(actual).encode())
        self.running = self.mock(family,'running',return_value=(actual,31,{}))
        self.instance = self.mock(family,'tunnel_instance',return_value=(actual,31,'e'*32,'45'))

    def mock(self,mod,name,**kwargs):
        return self.stack.enter_context(patch.object(mod,name,**kwargs))

    def action(self,action,expected=None):
        return family.control(self.home,action,self.packet,self.next,self.discovery,expected)

    def test_prepare_keeps_recovery_active_and_does_not_restart(self):
        self.assertEqual(self.action('inspect-runtime'),dict(status='predecessor_verified',family='ipv6',idle=True))
        self.assertEqual(self.action('status')['status'],'previously_adopted')
        proposal = self.action('prepare')
        self.assertEqual(proposal['status'],'prepared')
        self.assertEqual(self.action('prepare'),proposal)
        self.assertEqual(self.action('status'),proposal)
        self.assertEqual(self.action('rollback',proposal['expected'])['status'],'unchanged')
        with self.assertRaisesRegex(family.FamilyError,'successor_unconfirmed'):
            self.action('verify')
        self.assertEqual([call.args[-1] for call in self.preflight.call_args_list],['only6','only4'])
        self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))
        self.assertEqual(self.drop.read_text(),self.prior['after'])
        self.system.assert_not_called()

    def test_changed_candidate_receipt_or_approval_stops_before_guard(self):
        candidate = self.action('prepare')
        with self.assertRaisesRegex(family.FamilyError,'receipt_mismatch'):
            self.action('apply','5'*32)
        path = family.proposal_path(self.receipt,self.prior,self.packet)
        plan = json.loads(path.read_bytes())
        family.atomic(path,family.dump(dict(plan,after=plan['after']+'foreign')))
        with self.assertRaisesRegex(family.FamilyError,'proposal_drift'):
            self.action('apply',candidate['expected'])
        self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))
        self.system.assert_not_called()

    def test_unknown_prior_or_in_use_receipt_is_not_reinterpreted(self):
        family.atomic(self.receipt,family.dump(dict(self.prior,state='pending')))
        with self.assertRaisesRegex(family.FamilyError,'preimage_drift'):
            self.action('inspect-runtime')
        family.atomic(self.receipt,family.dump(dict(self.prior,packet=dict(self.prior['packet'],worker_sha='5'*64))))
        with self.assertRaisesRegex(family.FamilyError,'source_not_current'):
            self.action('prepare')
        self.preflight.assert_not_called()

    def test_prepared_files_never_outlive_preimage_checks(self):
        token = self.action('prepare')['expected']
        old = self.drop.read_bytes()
        family.atomic(self.drop,old+b'# changed\n')
        with self.assertRaisesRegex(family.FamilyError,'preimage_drift'):
            self.action('apply',token)
        self.system.assert_not_called()
        self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))

    def test_live_or_late_session_preserves_the_running_receipt(self):
        token = self.action('prepare')['expected']
        self.idle.return_value = False
        with self.assertRaisesRegex(family.FamilyError,'live_sessions'):
            self.action('apply',token)
        self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))
        plan = family.proposal(self.home,self.receipt,self.prior,self.packet)
        plan.update(state='switching',deadline=int(family.time.time())+30)
        family.atomic(self.receipt,family.dump(plan))
        self.mock(family,'properties',return_value={})
        self.mock(family,'cleanup_guard')
        result = family.rollback(self.home,plan,self.receipt)
        self.assertEqual(result['status'],'unchanged')
        self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))
        self.assertEqual(self.drop.read_text(),self.prior['after'])
        self.system.assert_not_called()

    def test_candidate_is_adopted_only_after_guard_and_confirmation(self):
        token = self.action('prepare')['expected']
        def arm(home,plan,receipt):
            self.assertEqual(receipt.read_bytes(),family.dump(self.prior))
            plan.update(state='pending',deadline=int(family.time.time())+300)
            family.atomic(receipt,family.dump(plan))
        self.mock(family,'arm_guard',side_effect=arm)
        self.system.side_effect = None
        self.assertEqual(self.action('apply',token)['status'],'pending')
        self.system.assert_called_once()
        plan = json.loads(self.receipt.read_bytes())
        self.assertEqual(plan['source_args'],self.prior['after_args'])
        self.assertEqual(plan['before_args'],self.prior['before_args'])
        with self.assertRaisesRegex(family.FamilyError,'not_confirmable'):
            self.action('confirm',token)
        family.atomic(self.drop,plan['after'].encode())
        self.running.return_value = (plan['after_args'],32,{})
        family.atomic(self.receipt,family.dump(dict(plan,state='switched')))
        self.mock(family,'cleanup_guard')
        self.assertEqual(self.action('confirm',token)['status'],'confirmed')
        self.assertEqual(self.action('inspect-runtime')['status'],'current')
        self.assertEqual(self.action('prepare')['status'],'current')

    def test_window_instance_must_still_match_before_arming(self):
        token=self.action('prepare')['expected']
        guard=self.mock(family,'arm_guard')
        with self.assertRaisesRegex(family.FamilyError,'family_instance_changed'):
            family.control(self.home,'apply',self.packet,self.next,self.discovery,token,
                           window_instance='0'*64)
        before=self.instance.return_value
        self.instance.side_effect=[before,before,(*before[:3],'46')]
        with self.assertRaisesRegex(family.FamilyError,'family_instance_changed'):
            self.action('apply',token)
        guard.assert_not_called()
        self.system.assert_not_called()
        self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))

    def guarded(self):
        token=self.action('prepare')['expected']
        def arm(home,plan,receipt):
            plan.update(state='pending',deadline=int(family.time.time())+300)
            family.atomic(receipt,family.dump(plan))
        self.mock(family,'arm_guard',side_effect=arm)
        self.system.side_effect=None
        self.assertEqual(self.action('apply',token)['status'],'pending')
        plan=json.loads(self.receipt.read_bytes())
        self.assertEqual(plan['source_instance'],family.digest(family.dump(self.instance.return_value)))
        self.mock(family,'__file__',new=plan['worker'])
        self.mock(family,'home_for_uid',return_value=self.home)
        self.mock(family.time,'sleep')
        self.mock(family,'properties',return_value={})
        self.mock(family,'cleanup_guard')
        self.ctl=self.mock(family,'ctl')
        return token,plan

    def test_reconnection_or_late_forward_during_guard_retains_live_service(self):
        token,plan=self.guarded()
        args,pid,inv,child=original=self.instance.return_value
        for changed in [(args,pid,'c'*32,child),(args,pid+1,inv,child),(args,pid,inv,'46'),
                        'missing','busy']:
            with self.subTest(change=changed):
                trial=plan.copy()
                if changed=='missing':
                    del trial['source_instance']
                family.atomic(self.receipt,family.dump(trial))
                self.instance.return_value=original if isinstance(changed,str) else changed
                self.idle.return_value=changed!='busy'
                with self.assertRaisesRegex(family.FamilyError,'family_live_sessions|family_instance_changed'):
                    family.local_job('guarded-switch',token)
                self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))
                self.assertEqual(self.drop.read_text(),self.prior['after'])
                self.assertEqual(list(self.drop.parent.iterdir()),[self.drop])
                self.assertNotIn('restart',[c.args[0] for c in self.ctl.call_args_list])
        self.system.assert_called_once()

    def test_guard_switches_once_when_original_instance_and_idle_survive(self):
        token,plan=self.guarded()
        with patch.object(family,'verify_current',return_value='ipv6'):
            self.assertEqual(family.local_job('guarded-switch',token)['status'],'switched')
        self.assertEqual(self.drop.read_text(),plan['after'])
        self.assertEqual([c.args for c in self.ctl.call_args_list if c.args[0]=='restart'],
                         [('restart',family.UNIT)])
        with self.assertRaisesRegex(family.FamilyError,'family_guard_expired'):
            family.local_job('guarded-switch',token)

    def test_exact_failed_predecessor_returns_to_regular_patrol_without_an_extra_start(self):
        token,plan=self.guarded()
        args,pid,inv,_=self.instance.return_value
        failed=dict(ActiveState='failed',SubState='failed',Result='exit-code',ExecMainCode='1',
                    ExecMainStatus='78',InvocationID=inv,ExecMainPID=str(pid),Job='0')
        family.properties.return_value=failed
        def current(home,allow_inactive=False):
            if not allow_inactive:
                raise family.FamilyError('family_main_process_unverified')
            return args,0,failed
        self.running.side_effect=current
        with self.assertRaisesRegex(family.FamilyError,'family_main_process_unverified'):
            family.local_job('guarded-switch',token)
        self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))
        self.assertEqual(self.drop.read_text(),self.prior['after'])
        family.cleanup_guard.assert_called_once()
        self.ctl.assert_not_called()
        self.system.assert_called_once()

    def test_different_or_ambiguous_failure_keeps_guard_and_pending_receipt(self):
        _,plan=self.guarded()
        args,pid,inv,_=self.instance.return_value
        failed=dict(ActiveState='failed',SubState='failed',Result='exit-code',ExecMainCode='1',
                    ExecMainStatus='78',InvocationID=inv,ExecMainPID=str(pid),Job='0')
        for change in (dict(InvocationID='4'*32),dict(ExecMainPID='44'),dict(ExecMainStatus='75'),
                       dict(Job='34'),dict(Result='signal'),dict(SubState='exited')):
            with self.subTest(change=change):
                props=dict(failed,**change)
                family.properties.return_value=props
                self.running.return_value=args,0,props
                with self.assertRaisesRegex(family.FamilyError,'family_failed_source_unconfirmed'):
                    family.repair_owned_guard(self.home,plan,self.receipt)
                self.assertEqual(self.receipt.read_bytes(),family.dump(plan))
                self.assertEqual(self.drop.read_text(),self.prior['after'])
        family.cleanup_guard.assert_not_called()
        self.ctl.assert_not_called()

    def test_write_failure_keeps_guard_and_cleanup_after_restore_is_idempotent(self):
        token,plan=self.guarded()
        plan.update(state='switching')
        family.atomic(self.receipt,family.dump(plan))
        with patch.object(family.os,'replace',side_effect=OSError('storage')):
            with self.assertRaises(OSError):
                family.rollback(self.home,plan,self.receipt)
        family.cleanup_guard.assert_not_called()
        self.assertEqual(self.receipt.read_bytes(),family.dump(plan))
        family.cleanup_guard.side_effect=OSError('cleanup interrupted')
        with self.assertRaises(OSError):
            family.rollback(self.home,plan,self.receipt)
        self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))
        family.cleanup_guard.reset_mock(side_effect=True)
        with self.assertRaisesRegex(family.FamilyError,'family_guard_receipt_drift'):
            family.local_job('guarded-rollback','f'*32,plan['deadline'])
        family.cleanup_guard.assert_not_called()
        self.assertEqual(family.local_job('guarded-rollback',token,plan['deadline']),
                         family.receipt_info(self.prior))
        family.cleanup_guard.assert_called_once()
        self.assertEqual(family.cleanup_guard.call_args.args[1]['expected'],token)
        self.assertEqual(self.receipt.read_bytes(),family.dump(self.prior))
        self.ctl.assert_not_called()


class PackagedProgram(unittest.TestCase):
    def test_only_wait_after_a_long_handed_off_transport_failure(self):
        from scripts.adopt_backup_ssh_account import CLIENT_ALIVE
        alive = int(CLIENT_ALIVE['clientaliveinterval']) * (1 + int(CLIENT_ALIVE['clientalivecountmax']))
        self.assertEqual(alive, 120)
        cfg = dict(ssh_timeout=20, alive_interval=15, alive_count=3)
        diag = dict(schema=1, ssh_returncode=255, ssh_exit_kind='exit-nonzero',
                    failure_class='timeout', fdpass_marker_observed=True, route_marker='physical-direct')
        def wait(code=75, reason='transport-disconnected', elapsed=60, **changes):
            return family.relay_release_delay(code, reason, {**diag, **changes}, cfg, elapsed)
        self.assertEqual(wait(), alive)
        self.assertEqual(wait(failure_class='disconnect'), alive)
        self.assertEqual(wait(failure_class='disconnect', reason='remote_closed'), 0)
        self.assertEqual(wait(failure_class='disconnect', elapsed=2), 0)
        self.assertEqual(wait(route_marker='default-route'), alive)
        for changes in (dict(code=78), dict(reason='remote_closed'), dict(elapsed=29),
                        dict(ssh_returncode=0), dict(schema=2), dict(ssh_exit_kind='other-signal'),
                        dict(fdpass_marker_observed=False), dict(route_marker='unknown')):
            self.assertEqual(wait(**changes), 0)
        for kind in ('host-pin','authentication','credential-unavailable','remote-forward',
                     'configuration','handoff','unclassified','tcp-unavailable'):
            self.assertEqual(wait(failure_class=kind), 0)

    def test_packaged_tunnel_delays_once_without_retrying_or_reclassifying(self):
        engine = backup_release.generator()
        native = Path(engine.__file__).with_name('ssh_backup_runtime.py').read_bytes()
        source = engine.linux_family_worker(Path(family.__file__).read_bytes(),native)
        ctx = dict(__name__='unit',__file__=family.__file__)
        exec(compile(source,'<worker>','exec'),ctx)
        ctx.update(owned_material=lambda *a: ({'runtime_sha':engine.DIAGNOSTIC_TUNNEL}, {}, Path('/fixture/runtime.py')),
                   home_for_uid=lambda: Path('/fixture'), read=lambda path: native)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,{'CREDENTIALS_DIRECTORY':tmp},clear=True):
            root = Path(tmp).resolve()
            (root/'ssh-key').touch()
            path = root/'transport.json'
            raw = family.dump(dict(schema=1,endpoint='192.0.2.1',ssh_port=22,username='fixture',
                interface='en7',tcp_timeout=7,ssh_timeout=20,alive_interval=15,alive_count=3,
                fallback=True,known_hosts=str(root/'known_hosts'),reverse_port=23456,local_port=22))
            path.write_bytes(raw)
            path.chmod(0o600)
            timeout = b'Timeout, server 192.0.2.1 not responding.\n'
            for message, code, wait in ((timeout,75,True), (b'',78,False),
                                        (timeout+b'remote port forwarding failed\n',78,False),
                                        (timeout+b'Host key verification failed\n',78,False),
                                        (b'Connection to 192.0.2.1 closed by remote host.\n',75,False),
                                        (b'Connection reset by peer\n',75,True),
                                        (b'Broken pipe\n',75,True)):
                ctx['time'] = clock = Mock()
                clock.monotonic.side_effect = [0,60]
                with contextlib.redirect_stdout(io.StringIO()) as output, patch.object(family.subprocess,'Popen') as pop:
                    def waiting(seconds):
                        self.assertEqual(output.getvalue().splitlines(),
                                         ['LAB_SSH_BACKUP_RELEASE_WAIT_V1 {"seconds": 120}'])
                    clock.sleep.side_effect = waiting
                    child = pop.return_value.__enter__.return_value
                    child.stderr = io.BytesIO(b'lab-vps-connect: physical-direct\n'+message)
                    child.wait.return_value = 255
                    self.assertEqual(ctx['run_tunnel']('tunnel', str(path),family.digest(raw)), code)
                pop.assert_called_once()
                child.wait.assert_called_once()
                lines = output.getvalue()
                self.assertTrue(lines.splitlines()[-2].startswith('LAB_SSH_BACKUP_DIAGNOSTIC_V1 '))
                self.assertTrue(lines.splitlines()[-1].startswith('LAB_SSH_BACKUP_FAILURE_V2 '))
                self.assertEqual(lines.count('LAB_SSH_BACKUP_RELEASE_WAIT_V1'), int(wait))
                self.assertNotIn('192.0.2.1',lines)
                if wait:
                    clock.sleep.assert_called_once_with(120)
                else:
                    clock.sleep.assert_not_called()

    def test_idle_tunnel_requires_single_connected_socket_and_stable_child(self):
        upstream = b'ESTAB 0 0 192.0.2.1:12000 192.0.2.2:22 users:(("ssh",pid=42,fd=3))\n'
        with patch.object(Path,'read_text',return_value='42') as children, patch.object(family,'system') as system:
            system.return_value.stdout = upstream
            self.assertTrue(family.tunnel_idle(15))
            for invalid in (b'',upstream*2,upstream.replace(b'ESTAB',b'SYN-SENT'),
                            upstream.replace(b'pid=42',b'pid=142')):
                system.return_value.stdout = invalid
                self.assertFalse(family.tunnel_idle(15))
            children.side_effect = ['42','43']
            system.return_value.stdout = upstream
            self.assertFalse(family.tunnel_idle(15))

    def test_real_bundle_only_uses_the_reviewed_program_and_emits_exit_diagnostics(self):
        engine = backup_release.generator()
        native = Path(engine.__file__).with_name('ssh_backup_runtime.py').read_bytes()
        source = engine.linux_family_worker(Path(family.__file__).read_bytes(),native)
        # Execute the actual generated worker with no credential directory.
        ctx = dict(__name__='unit',__file__=family.__file__)
        exec(compile(source,'<worker>','exec'),ctx)
        def material(*args):
            return ({'runtime_sha':engine.DIAGNOSTIC_TUNNEL}, {}, Path('/fixture/runtime.py'))
        ctx.update(owned_material=material,read=lambda path:native,home_for_uid=lambda:Path('/fixture'))
        real = ctx['run_tunnel']
        # Substitute only the on-disk config parser input. Do not touch SSH or a named credential.
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ,{},clear=True):
            root = Path(root).resolve()
            path = root/'transport.json'
            raw = family.dump(dict(schema=1,endpoint='192.0.2.1',ssh_port=22,username='fixture',
                interface='en7',tcp_timeout=7,ssh_timeout=20,alive_interval=17,alive_count=4,
                fallback=True,known_hosts=str(Path(root)/'known_hosts'),reverse_port=23456,local_port=22))
            path.write_bytes(raw)
            path.chmod(0o600)
            with contextlib.redirect_stdout(io.StringIO()) as out, patch.object(family.subprocess,'Popen',side_effect=AssertionError):
                self.assertEqual(real('tunnel',str(path),family.digest(raw)),78)
            lines = out.getvalue().splitlines()
            self.assertEqual(len(lines),2)
            self.assertIn('credential-unavailable',lines[0])
            self.assertIn('credential_unavailable',lines[1])
            self.assertNotIn(str(path),out.getvalue())
            before,after,body = ctx['BUNDLED_TUNNEL']
            ctx['BUNDLED_TUNNEL'] = before,after,body+b' '
            with self.assertRaisesRegex(ctx['FamilyError'],'program_drift'):
                real('tunnel',str(path),family.digest(raw))


class SingleAction(unittest.TestCase):
    def setUp(self):
        import manage_backup_family as manage
        import install_rotation_maintenance as install
        from lib import backup_mac_adoption as mac, backup_linux_adoption as linux, backup_family_linux
        from unittest.mock import Mock
        self.manage = manage
        self.candidate = ('folder',{'vps_registry_sha256':'a'*64})
        self.entry = Mock()
        self.entry.login.return_value = 'same'
        self.state = dict(status='predecessor_verified',idle=True,family='ipv6')
        self.after = dict(status='current',family='ipv6')
        self.stage = Mock(side_effect=[self.state,self.after])
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        def mock(module, name, value):
            return self.stack.enter_context(patch.object(module,name,return_value=value))
        mock(manage,'latest',None)
        mock(mac,'preflight',dict(status='current'))
        self.installed = mock(backup_family_linux,'maintenance_matches',True)
        self.update = mock(install,'manage',None)
        self.build = mock(install,'stage_tunnel_release','staged')
        self.adopt = mock(manage,'run',dict(status='confirmed'))
        self.verify = mock(linux,'linux_stage',dict(status='current',live_exec=True,physical_socket=True,
                                                  linger=True,address_family='ipv6'))

    def run_upgrade(self):
        return self.manage.upgrade_tunnel(self.candidate,self.entry,self.stage)

    def prepare_only(self, *answers):
        self.adopt.side_effect = answers
        try:
            return self.manage.stage_tunnel(self.candidate,self.entry,self.stage)
        finally:
            self.update.assert_not_called()
            actions = [c.args[0] for c in self.adopt.call_args_list]
            self.assertTrue(set(actions)<={'inspect-runtime','status','prepare'})
            self.assertLessEqual(actions.count('prepare'),1)
            for c in self.adopt.call_args_list:
                self.assertIs(c.kwargs['via_current_backup'],True)

    def test_busy_staging_uses_backup_and_leaves_current_runtime(self):
        before = dict(self.state,idle=False)
        planned = dict(status='prepared',family='ipv6',expected='1'*32)
        old = dict(status='previously_adopted',family='ipv6')
        self.assertEqual(self.prepare_only(before,old,planned,planned,before),
                         dict(status='prepared',family='ipv6',mac_maintenance='staged'))
        self.build.assert_called_once_with()
        self.assertEqual(self.adopt.call_count,5)

    def test_mac_staging_error_prevents_a_new_linux_proposal(self):
        self.build.side_effect = ValueError('fixture')
        with self.assertRaisesRegex(self.manage.FamilyManagementError,'MAC_STAGE_UNCONFIRMED'):
            self.prepare_only(self.state,dict(status='previously_adopted',family='ipv6'))
        self.assertEqual([c.args[0] for c in self.adopt.call_args_list],['inspect-runtime','status'])

    def test_current_linux_never_builds_and_peer_cannot_claim_mac_installation(self):
        self.assertEqual(self.prepare_only(dict(self.after,mac_maintenance='current')),self.after)
        self.build.assert_not_called()

    def test_staging_resumes_by_reading_existing_proposal(self):
        planned = dict(status='prepared',family='ipv6',expected='1'*32)
        self.prepare_only(self.state,planned,self.state)
        self.assertEqual([c.args[0] for c in self.adopt.call_args_list],
                         ['inspect-runtime','status','inspect-runtime'])

    def test_no_replay_after_lost_prepare_response(self):
        from lib.backup_family_linux import FamilyError
        old = dict(status='previously_adopted',family='ipv6')
        lost = FamilyError('family_delivery_unconfirmed')
        with self.assertRaisesRegex(self.manage.FamilyManagementError,'PROPOSAL_UNCONFIRMED'):
            self.prepare_only(self.state,old,lost,old)
        self.assertEqual(self.adopt.call_args.args[0],'status')

    def test_lost_acknowledgement_reconciled_on_same_generation(self):
        from lib.backup_family_linux import FamilyError
        old = dict(status='previously_adopted',family='ipv6')
        lost = FamilyError('family_delivery_unconfirmed')
        planned = dict(status='prepared',family='ipv6',expected='1'*32)
        self.assertEqual(self.prepare_only(self.state,old,lost,planned,self.state)['status'],'prepared')

    def test_staging_cannot_certify_changed_receipt(self):
        old = dict(status='previously_adopted',family='ipv6')
        planned = dict(status='prepared',family='ipv6',expected='1'*32)
        with self.assertRaisesRegex(self.manage.FamilyManagementError,'RECEIPT_CHANGED'):
            self.prepare_only(self.state,old,planned,dict(planned,expected='2'*32))

    def test_staging_stops_on_change_of_running_program(self):
        planned = dict(status='prepared',family='ipv6',expected='1'*32)
        with self.assertRaisesRegex(self.manage.FamilyManagementError,'SOURCE_CHANGED'):
            self.prepare_only(self.state,planned,self.after)

    def test_one_action_only_installs_the_scoped_update_before_cutover(self):
        self.installed.side_effect = [False,True,True]
        self.assertEqual(self.run_upgrade(),dict(status='confirmed',family='ipv6'))
        self.update.assert_called_once_with('upgrade-tunnel')
        self.adopt.assert_called_once_with('apply',self.candidate,self.entry,self.stage)
        self.verify.assert_called_once_with(*self.candidate,'verify')

    def test_foreign_login_or_active_session_prevents_install(self):
        self.state['idle'] = False
        with self.assertRaisesRegex(self.manage.FamilyManagementError,'LIVE_SESSIONS'):
            self.run_upgrade()
        self.entry.login.side_effect = ['one','two']
        with self.assertRaisesRegex(self.manage.FamilyManagementError,'DAILY_IDENTITY'):
            self.run_upgrade()
        self.update.assert_not_called()
        self.adopt.assert_not_called()

    def test_unverified_mac_adoption_prevents_linux_switch(self):
        self.installed.return_value = False
        with self.assertRaisesRegex(self.manage.FamilyManagementError,'MAC_MAINTENANCE_UNVERIFIED'):
            self.run_upgrade()
        self.adopt.assert_not_called()

    def test_current_never_restarts_and_missing_socket_cannot_pass(self):
        self.state.update(status='current',idle=False)
        self.verify.return_value['physical_socket'] = False
        with self.assertRaisesRegex(self.manage.FamilyManagementError,'RUNTIME_UNCONFIRMED'):
            self.run_upgrade()
        self.adopt.assert_not_called()
        self.update.assert_not_called()
        self.entry.doctor.assert_called_once()
