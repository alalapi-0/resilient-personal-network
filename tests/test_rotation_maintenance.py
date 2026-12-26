import json
import os
from pathlib import Path
import plistlib
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import rotation_maintenance as m
import install_rotation_maintenance as install


def snapshot(now):
    stream = 'a' * 32
    event_id = stream + '-1'
    return {'schema': 1, 'host': 'lab-root', 'test_id': None, 'current': {
        'time': now - 10, 'status': 'confirmed', 'category': 'proxy_https_failed', 'attempts': 2},
        'stream': stream, 'sequence': 1, 'open_event': event_id, 'events': [
            dict(id=event_id, host='lab-root', test_id=None, seq=1,
                 category='proxy_https_failed', time=now - 310)]}


class WorkflowTests(unittest.TestCase):
    def test_confirmed_production_event_unretimed(self):
        now = int(time.time())
        data = snapshot(now)
        self.assertEqual(m.incident(data, now), (data['open_event'], now - 310))
        for diff in ({'test_id': 'training'}, {'current': dict(data['current'], time=now - 1800)},
                     {'current': dict(data['current'], attempts=1)},
                     {'current': dict(data['current'], category='proxy_inactive')},
                     {'open_event': None}, {'host': 'Mac'}):
            self.assertIsNone(m.incident(dict(data, **diff), now))

    def test_only_independent_verified_home_data_is_eligible(self):
        now = int(time.time())
        current = snapshot(now)
        registry = {'endpoint': '192.0.2.1'}, 'e' * 64
        def verified_response(argv, request, timeout):
            self.assertEqual(argv, ['verified-mesh', m.HOME_COMMAND])
            round1 = dict(time=now-32, home_wifi='approved', service='adopted', direct_https='ok',
                          proxy_egress='transport_failed', openai='transport_failed',
                          entry4='unreachable', entry6='unreachable', family4='unusable', family6='unusable')
            return dict(request, host='lab-root', started_at=now-33, completed_at=now,
                        verdict='confirmed_path_failure', rounds=[round1, dict(round1, time=now)])
        with patch.object(m.patrol_transport, 'read_export', return_value=current) as read, \
                patch.object(m.patrol_transport,'ssh_argv',return_value=['verified-mesh']), \
                patch.object(m.vps_registry,'load',return_value=registry), \
                patch.object(m,'public_json',side_effect=verified_response):
            answer, home=m.collect()
            self.assertEqual(answer['started_at'], now-310)
            self.assertEqual(answer['registry_sha256'], registry[1])
            self.assertEqual(answer['category'], 'home_proxy_path_confirmed')
            self.assertTrue(all(c.args[:2] == ('tailscale',None) for c in read.call_args_list))
            read.side_effect=[current,None]
            self.assertIsNone(m.collect())
            read.side_effect=[None]
            with self.assertRaises(ValueError):
                m.collect()

    def test_existing_unverified_locked_or_pending_orders_cannot_purchase(self):
        for gate in ('previous_instance_present','candidate_adoption_pending','deletion_unverified',
                     'order_uncertain','order_accepted','enrollment_required'):
            cloud=Mock(return_value={'state':gate,'generation':'f'*64})
            evidence=Mock(side_effect=AssertionError)
            deploy=Mock(side_effect=AssertionError)
            self.assertEqual(m.tick(m.initial(), lambda _:None, cloud,evidence,deploy),gate)
            cloud.assert_called_once_with(None)
        cloud=Mock(return_value={'state':'armed'})
        self.assertEqual(m.tick(m.initial(),lambda _:None,cloud,lambda:None),'no_confirmed_home_incident')
        cloud.assert_called_once_with(None)

    def test_unavailable_deployment_or_owner_gate_leaves_order_unsubmitted(self):
        for reason in ('owner_exit_unconfirmed', 'deployment_preflight_unavailable'):
            cloud = Mock(return_value={'state': 'armed', 'generation': 'a'*64})
            preflight = Mock(return_value=reason)
            result = m.tick(m.initial(), lambda _: None, cloud, lambda: ({}, {'home': 'evidence'}),
                            deploy=Mock(side_effect=AssertionError), preflight=preflight)
            self.assertEqual(result, reason)
            cloud.assert_called_once_with(None)
            preflight.assert_called_once_with('a'*64, {'home': 'evidence'})

    def test_preflight_checks_exact_order_and_owner_before_paying(self):
        generation = 'a'*64
        okay = dict(generation=generation, status='ready', stage='preflight')
        home = dict(nonce='1'*32, generation='b'*64)
        with patch('rotation_home_probe.validate_evidence', return_value='confirmed_path_failure'), \
                patch.object(m.patrol_transport, 'ssh_argv', return_value=['mesh']), \
                patch.object(m, 'public_json') as request:
            request.side_effect = [dict(okay, generation='2'*64)]
            self.assertEqual(m.before_purchase(generation, home), 'deployment_preflight_unavailable')
            request.assert_called_once()
            request.reset_mock()
            request.side_effect = [okay, {'owner':'owner_exit_required'}, {'owner':'owner_exit_required'}]
            self.assertEqual(m.before_purchase(generation, home), 'owner_exit_unconfirmed')
            self.assertEqual(request.call_args_list[-1].args[0], ['mesh', m.HOME_COMMAND+' owner-normal-quit'])
            request.side_effect = [okay, {'owner':'clear'}]
            self.assertIsNone(m.before_purchase(generation, home))

    def test_coordinator_honors_real_cloud_journal_across_removed_old_instance(self):
        # Real enrollment, audited deletion, quote and POST reservation run against
        # an in-memory provider and private fixture registry. No cloud credentials.
        from test_vultr_maintenance import MaintenanceTests
        fixture = MaintenanceTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        state = m.initial()
        before = len(fixture.api.posts)
        def one():
            return m.tick(state, lambda _: None, fixture.tick, lambda: (fixture.evidence, {}),
                          deploy=Mock(side_effect=AssertionError), preflight=lambda *_: None)
        self.assertEqual(one(), 'previous_instance_present')
        self.assertEqual(len(fixture.api.posts), before)
        fixture.deletion()
        self.assertEqual(one(), 'order_accepted')
        self.assertEqual(len(fixture.api.posts), before + 1)
        self.assertEqual(one(), 'order_accepted')
        self.assertEqual(len(fixture.api.posts), before + 1)

    def test_resume_queue_is_removed_after_budget_or_non_pending_status(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            state = dict(m.initial(), fast_until=int(time.time()) + 60, status='order_accepted')
            m.resume_marker(root, state)
            marker = root / 'pending' / 'advance'
            self.assertEqual(marker.read_bytes(), b'1\n')
            self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
            m.resume_marker(root, dict(state, fast_until=0))
            self.assertFalse(marker.exists())
            m.resume_marker(root, state)
            m.resume_marker(root, dict(state, status='owner_exit_unconfirmed'))
            self.assertFalse(marker.exists())

    def test_end_to_end_resume_single_submit_and_notification(self):
        # No real network, secrets, scheduler or paid instance.
        gen='3'*64
        cloud_state={'value':'armed'}
        posted=[]
        evidence={'confirmed_at':int(time.time())}
        def cloud(record):
            if record:
                self.assertEqual(record,evidence)
                self.assertEqual(cloud_state['value'],'armed')
                posted.append(True)
                cloud_state['value']='order_accepted'
            return {'state':cloud_state['value'],'generation':gen}
        deployments=iter(['pending','ready'])
        def deploy(generation):
            self.assertEqual(generation,gen)
            status = next(deployments)
            return {'status':status,'stage':'ready' if status == 'ready' else 'boot_trust',
                    'generation':generation}
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'state.json'
            def save(s):
                path.write_text(json.dumps(m.check_state(s)))
            post=Mock(side_effect=[False,True])
            def step():
                state=m.check_state(json.loads(path.read_bytes())) if path.exists() else m.initial()
                return m.tick(state,save,cloud,lambda:(evidence,{}),deploy,post,lambda *_:None)
            self.assertEqual(step(),'order_accepted')
            cloud_state['value']='candidate_ready'
            self.assertEqual(step(),'deployment_pending_boot_trust')
            cloud_state['value']='previous_instance_present'
            self.assertEqual(step(),'completed')
            self.assertEqual(step(),'previous_instance_present')
            self.assertEqual(step(),'previous_instance_present')
            self.assertEqual(post.call_count,2)
            self.assertEqual(post.call_args_list[0], post.call_args_list[1])
            self.assertGreater(post.call_args.args[1], 0)
            self.assertEqual(posted,[True])
            end=json.loads(path.read_text())
            self.assertEqual(end['notified'],gen)
            self.assertIsNone(end['pending_notice'])

    def test_migrates_old_notification_receipt_and_keeps_cloud_independent(self):
        state = dict(m.initial(), updated_at=1700000000, pending_notice='f'*64)
        del state['notice_time']
        state = m.check_state(state)
        self.assertEqual(state['notice_time'], 1700000000)
        cloud = Mock(return_value={'state':'previous_instance_present'})
        post = Mock(side_effect=OSError('fixture'))
        result = m.tick(state, lambda _:None, cloud, post=post)
        self.assertEqual(result, 'previous_instance_present')
        self.assertEqual(state['pending_notice'], 'f'*64)
        post.assert_called_once_with('f'*64, 1700000000)
        cloud.assert_called_once_with(None)

    def test_completed_rotation_queues_one_real_outbox_record_without_smtp(self):
        from lib import rotation_mail_client as mail
        gen = 'd' * 64
        with tempfile.TemporaryDirectory() as folder, patch.object(mail, 'directory', return_value=Path(folder).resolve()):
            self.assertTrue(m.notify(gen, 1700000000))
            self.assertTrue(m.notify(gen, 1700000000))
            paths = mail.records(Path(folder).resolve())
            self.assertEqual(len(paths), 1)
            row = mail.read(paths[0])
            self.assertEqual(row['status'], 'local_pending')
            self.assertEqual(row['event']['kind'], 'node_updated')
            self.assertEqual(row['event']['host'], 'lab-root+Mac')
            self.assertEqual(row['event']['when'], 1700000000)

    def test_verified_update_is_queued_before_old_heartbeat_cleanup(self):
        gen = '9' * 64
        state = m.initial()
        cloud = Mock(return_value={'state':'candidate_ready','generation':gen})
        deploy = Mock(side_effect=[{'status':s,'stage':stage,'generation':gen} for s,stage in (
            ('pending','home_heartbeat'),('pending','heartbeat_retire'),
            ('blocked','heartbeat_retire'),('ready','ready'))])
        queue = Mock(return_value=True)
        def step():
            return m.tick(state, lambda _:None, cloud, deploy=deploy, post=queue)
        step()
        queue.assert_not_called()
        step()
        self.assertEqual(queue.call_args.args[0], gen)
        step()
        self.assertEqual(step(), 'completed')
        self.assertEqual(queue.call_count, 1)
        self.assertEqual(state['last_deployment'], gen)

    def test_generation_drift_never_adopts_another_candidate(self):
        state=dict(m.initial(), generation='1'*64)
        for gate in ('candidate_ready','armed','previous_instance_present'):
            self.assertEqual(m.tick(state,lambda _:None,lambda _:{'state':gate,'generation':'2'*64},
                                    Mock(side_effect=AssertionError),Mock(side_effect=AssertionError)),
                             'deployment_generation_unverified')
            self.assertEqual(state['generation'],'1'*64)

    def test_untrusted_deploy_output_and_failed_notification(self):
        gen='5'*64
        for result in ({'generation':'6'*64,'status':'ready','stage':'done'},
                       {'generation':gen,'status':'ready','stage':'boot_trust'},
                       {'generation':gen,'status':'ready','stage':'contains an endpoint!'}):
            with self.assertRaises(ValueError):
                m.tick(m.initial(), lambda _:None, lambda _:{'state':'candidate_ready','generation':gen},
                       deploy=lambda _:result,post=Mock(side_effect=AssertionError))

    def test_launch_agent_is_bounded_and_separate_from_patrol(self):
        plist=plistlib.loads(install.plist_for(Path('/fixture/release')))
        self.assertEqual(plist['StartCalendarInterval'],[{'Minute':20},{'Minute':50}])
        self.assertTrue(plist['RunAtLoad'])
        self.assertEqual(plist['ProgramArguments'][:3],['/usr/bin/python3','-I','-B'])
        self.assertEqual(plist['ProgramArguments'][-1],'run')
        self.assertNotIn('KeepAlive',plist)
        self.assertNotIn('patrol',plist['Label'])

    def test_bounded_subprocess_does_not_accept_oversized_or_errored_output(self):
        command=[sys.executable,'-I','-B','-c']
        self.assertEqual(m.public_json(command+["print('{}')"],None,2),{})
        with self.assertRaises(ValueError):
            m.public_json(command+["print('x'*500)"],None,2,16)
        with self.assertRaises(TimeoutError):
            m.public_json(command+['import time;time.sleep(1)'],None,.1)

    def test_narrow_tunnel_update_carries_forward_unrelated_installed_programs(self):
        before = {k:(b'old',False) for k in install.TUNNEL_FILES}
        before.pop('remote-project-review/native/ssh_backup_runtime.py')
        before['server'] = (b'installed',True)
        after = {k:(b'new',False) for k in install.TUNNEL_FILES}
        after.update(server=(b'unrelated',False), extra=(b'new file',False))
        built = install.tunnel_files(before,after)
        self.assertEqual(built['server'],before['server'])
        self.assertNotIn('extra',built)
        self.assertTrue(all(built[k]==after[k] for k in install.TUNNEL_FILES))
        self.assertEqual(install.tunnel_files(built,after),built)
        with self.assertRaises(ValueError):
            install.tunnel_files({},after)
        after.pop('remote-project-review/native/ssh_backup_runtime.py')
        with self.assertRaises(ValueError):
            install.tunnel_files(before,after)

    def test_pinned_release_preserves_sibling_generator_and_rejects_extra_code(self):
        with tempfile.TemporaryDirectory() as folder:
            owner = Path(folder).resolve()
            project = owner / install.PROJECT
            for key in install.REQUIRED:
                src = project / key
                src.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                src.write_text('# placeholder fixture\n')
            native = owner / 'remote-project-review/native'
            native.mkdir(mode=0o700, parents=True)
            for filename in ('__init__.py','vps_transport_release.py','ssh_backup_doctor.py','ssh_backup_runtime.py'):
                (native/filename).write_text('# placeholder fixture\n')
            root = owner / 'installed'
            root.mkdir(mode=0o700)
            mask = os.umask(0o077)
            try:
                release = install.release(root, install.collect_files(project))
            finally:
                os.umask(mask)
            self.assertTrue((release/'remote-project-review/native/ssh_backup_doctor.py').is_file())
            (release/install.PROJECT/'scripts/extra.so').touch(mode=0o600)
            with self.assertRaises(ValueError):
                install.verify_release(release, release.name)


class StagingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        mask = os.umask(0o077)
        self.addCleanup(os.umask,mask)
        self.root = self.home/'rotation-maintenance'
        self.root.mkdir(mode=0o700)
        agents = self.home/'Library/LaunchAgents'
        agents.mkdir(parents=True)
        self.plist = agents/install.PLIST
        self.record = self.root/install.INSTALL_RECEIPT
        project = self.home/'sources'/install.PROJECT
        native = self.home/'sources/remote-project-review/native'
        for file in ({project/key for key in install.REQUIRED}
                     | {project.parent/key for key in install.TUNNEL_FILES}
                     | {native/name for name in ('__init__.py','ssh_backup_doctor.py')}):
            file.parent.mkdir(parents=True,exist_ok=True)
            file.write_bytes(b'# original\n')
        self.old = install.release(self.root,install.collect_files(project,legacy=True))
        data = install.plist_for(self.old)
        self.plist.write_bytes(data)
        self.record.write_bytes(install.registry.encode(dict(schema=1,release=self.old.name,
                                  plist_sha256=install.hashlib.sha256(data).hexdigest())))
        self.before = self.snapshot()
        self.worker = native/'ssh_backup_runtime.py'
        self.worker.write_bytes(b'# candidate\n')
        (project/'scripts/vultr_candidate.py').write_bytes(b'# unrelated change\n')
        def only_print(action,service,check):
            self.assertEqual((action,service,check),('print','gui/'+str(os.getuid())+'/'+install.LABEL,False))
            return 0
        for guard in (patch.object(Path,'home',return_value=self.home),
                      patch.object(install.registry,'default_root',return_value=self.home),
                      patch.object(install,'__file__',str(project/'scripts/install_rotation_maintenance.py')),
                      patch.object(install,'ctl',side_effect=only_print),
                      patch.object(install,'stop_when_idle',side_effect=AssertionError)):
            guard.start()
            self.addCleanup(guard.stop)

    def snapshot(self):
        return [(p.stat().st_ino,p.read_bytes()) for p in (self.plist,self.record)]

    def test_reuses_identical_tree_and_never_reloads_the_active_job(self):
        self.assertEqual(install.stage_tunnel_release(),'staged')
        target, = set((self.root/'releases').iterdir())-{self.old}
        self.assertEqual((target/install.PROJECT/'scripts/vultr_candidate.py').read_bytes(),b'# original\n')
        worker = target/'remote-project-review/native/ssh_backup_runtime.py'
        self.assertEqual(worker.read_bytes(),b'# candidate\n')
        stamp = worker.stat().st_ino
        self.assertEqual(install.stage_tunnel_release(),'staged')
        self.assertEqual(worker.stat().st_ino,stamp)
        worker.write_bytes(b'# changed\n')
        with self.assertRaises(ValueError):
            install.stage_tunnel_release()
        self.assertEqual(worker.read_bytes(),b'# changed\n')
        self.assertEqual(self.before,self.snapshot())
        install.verify_release(self.old,self.old.name)

    def test_locked_or_changing_source_does_not_activate(self):
        with install.locked(self.root/'install') as idle:
            self.assertTrue(idle)
            with self.assertRaises(ValueError):
                install.stage_tunnel_release()
        self.assertEqual(list((self.root/'releases').iterdir()),[self.old])
        original = install.release
        def change(*args):
            target = original(*args)
            self.worker.write_bytes(b'# successor\n')
            return target
        with patch.object(install,'release',side_effect=change),self.assertRaises(ValueError):
            install.stage_tunnel_release()
        self.assertEqual(self.before,self.snapshot())


if __name__=='__main__':
    unittest.main()
