import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import rotation_deploy as d
import rotation_deploy_home as home
import rotation_deploy_trust as trust
import rotation_deploy_server as server


class RotationDeploymentTests(unittest.TestCase):
    order='rpn-order-'+'a'*32

    def test_household_runtime_must_support_the_actual_activation_helper(self):
        from rotation_home_probe import BOOT_BUILDS
        machine='1'*32
        def reply(runtime,helper=d.helper_digest(),**args):
            return json.dumps(dict(machine=machine,runtime=runtime,helper=helper,**args)).encode()
        for original,successor in BOOT_BUILDS.items():
            self.assertEqual(d.checked_home(reply(original)),machine)
            with self.assertRaises(d.BootPreparationRequired):
                d.checked_home(reply(successor))
        for mismatch in ('0'*64,None,False):
            with self.assertRaises(d.HomeHelperChanged):
                d.checked_home(reply(original,helper=mismatch))
        for unknown in [reply('f'*64),reply(None),reply(original,extra=True),b'{}',b'[]']:
            with self.assertRaises(d.Blocked):
                d.checked_home(unknown)

    def test_boot_preparation_missing_stops_before_purchase_and_before_launch(self):
        from rotation_home_probe import BOOT_BUILDS
        answer=json.dumps(dict(machine='1'*32,runtime=next(iter(BOOT_BUILDS.values())),helper=d.helper_digest())).encode()
        def pack(source):
            compile(source,'<isolated-home-inspection>','exec')
            self.assertIn(b'linux_node_runtime.py',source)
            self.assertNotIn(b'linux-node.json',source)
            return 'metadata'
        with patch.object(d.server,'validate_release'),patch.object(d,'read'), \
                patch.object(d,'management_mode'),patch.object(d.patrol_transport,'ssh_argv',return_value=['fixture']), \
                patch.object(d.setup,'command',side_effect=pack),patch.object(d.setup,'capture',return_value=answer) as capture, \
                patch.object(d,'sign') as sign,patch.object(d,'owner_clear'), \
                patch('finish_home_linux_node.read_status',return_value='pending'):
            with self.assertRaises(d.BootPreparationRequired):
                d.preflight(Path('/unused'))
            capture.assert_called_once_with(['fixture','metadata'])
            capture.reset_mock()
            with self.assertRaises(d.BootPreparationRequired):
                d.home_apply(None,None,{},dict(generation='1'*64,home_txn='2'*64,home_invocation='3'*32,
                                               home_launch=d.launch_record('1'*64,'2'*64,'3'*32)))
            capture.assert_called_once_with(['fixture','metadata'])
            sign.assert_not_called()

    def test_unprepared_boot_preflight_stops_coordinator_without_an_order_or_quit(self):
        from contextlib import redirect_stdout
        from io import StringIO
        import rotation_maintenance as maintenance
        gen=trust.generation(self.order)
        with patch.object(d.reg,'default_root',return_value=Path('/unused')), \
                patch.object(d,'current',return_value={'order_tag':self.order}), \
                patch.object(d,'preflight',side_effect=d.BootPreparationRequired), \
                patch.object(sys,'argv',['fixture','preflight','--generation',gen]), \
                redirect_stdout(StringIO()) as out:
            d.main()
        reply=json.loads(out.getvalue())
        self.assertEqual(reply,dict(stage='preflight',status='blocked',generation=gen,
                                   reason='home_boot_preparation_required'))
        cloud=MagicMock(return_value=dict(state='armed',generation=gen))
        with patch.object(maintenance,'public_json',return_value=reply) as request:
            result=maintenance.tick(maintenance.initial(),lambda _:None,cloud,lambda: ({},{}),
                                    deploy=MagicMock(side_effect=AssertionError))
        self.assertEqual(result,'home_boot_preparation_required')
        request.assert_called_once()
        self.assertIn('preflight',request.call_args.args[0])
        cloud.assert_called_once_with(None)

    @staticmethod
    def public(fill):
        wire=b'\0\0\0\x0bssh-ed25519\0\0\0 '+bytes([fill])*32
        return base64.b64encode(wire).decode()

    def test_boot_evidence_binds_generation_key_and_cloud_secret(self):
        key=self.public(1); secret=b's'*32
        first=trust.signature(self.order,'ssh-ed25519',key,secret)
        for order,pub,token in [(self.order,self.public(2),secret),('rpn-order-'+'c'*32,key,secret),
                                (self.order,key,b'q'*32)]:
            self.assertNotEqual(first,trust.signature(order,'ssh-ed25519',pub,token))
        with self.assertRaises(ValueError):trust.signature(self.order,'ssh-rsa',key,secret)
        with self.assertRaises(ValueError):trust.signature(self.order,'ssh-ed25519','bWFsZm9ybWVk',secret)
        with self.assertRaises(ValueError):trust.generation('../order')
        store=MagicMock();store.read.return_value=secret
        with patch.object(trust.secure_client,'MacKeychain',return_value=store):
            payload=trust.prepare_order(None,self.order)
            self.assertEqual(payload,trust.prepare_order(None,self.order))
        cloud_config=base64.b64decode(payload).decode()
        self.assertTrue(cloud_config.startswith('#cloud-config\n'))
        script=json.loads(cloud_config.split('\n',1)[1])['write_files'][0]
        self.assertEqual(script['permissions'],'0600')
        compile(script['content'],'<firstboot-test>','exec')
        self.assertNotIn('PRIVATE KEY',script['content'])

    def test_scan_is_insufficient_before_mac_identity_is_permitted(self):
        marker='rpn-order-'+'b'*32
        addr='9.9.9.9';key=self.public(3);secret=b'A'*32
        scan=subprocess.CompletedProcess([],0,(' '.join([addr,'ssh-ed25519',key])+'\n').encode(),b'')
        for message,correct in [(b'RPN-BOOT-V1 '+b'0'*64+b' '+b'0'*64,False),
                (('RPN-BOOT-V1 '+trust.generation(marker)+' '+trust.signature(marker,'ssh-ed25519',key,secret)).encode(),True)]:
            with patch.object(trust.transport,'scan_host',return_value=scan.stdout), patch.object(trust.subprocess,'run',return_value=subprocess.CompletedProcess([],255,b'',message)) as invoke:
                if correct:self.assertEqual(trust.handshake(addr,22,marker,secret),'ssh-ed25519 '+key)
                else:
                    with self.assertRaises(ValueError):trust.handshake(addr,22,marker,secret)
                argv=invoke.call_args.args[0]
                self.assertIn('PubkeyAuthentication=no',argv);self.assertIn('IdentityAgent=none',argv)
                self.assertIn('StrictHostKeyChecking=yes',argv)
                self.assertNotIn('-i',argv)

    def test_signed_home_request_excludes_other_devices_and_generations(self):
        tx='a'*64
        signed=home.message(tx,100,'b'*32)
        self.assertNotEqual(home.message(tx,100,'c'*32),signed)
        self.assertNotEqual(home.message('c'*64,100,'b'*32),signed)
        self.assertNotEqual(home.message(tx,101,'b'*32),signed)
        with self.assertRaises(ValueError):home.message('open shell',100,'b'*32)

    def test_progress_retries_same_stage_and_never_purchases(self):
        receipt=dict(order_tag=self.order, state='accepted', instance_id='fixture',
                     maintenance={'incident_id':'f'*64})
        seen=[]
        def worker(root,folder,received,st):
            seen.append(st['stage'])
            self.assertEqual(received,receipt)
            if len(seen)==2:raise d.Blocked()
            return dict(st,stage=d.STAGES[min(d.STAGES.index(st['stage'])+1,len(d.STAGES)-1)])
        with tempfile.TemporaryDirectory(dir=Path.home()) as td, patch.object(d,'current',return_value=receipt), \
                patch.object(d,'step',side_effect=worker),patch.object(d.cloud,'API',side_effect=AssertionError):
            root=Path(td)
            self.assertEqual(d.advance(root)['stage'],'server')
            self.assertEqual(d.advance(root)['status'],'blocked')
            self.assertEqual(d.advance(root)['stage'],'home_test')
            while d.advance(root)['status']!='ready':pass
            self.assertEqual(seen[:3],['boot_trust','server','server'])
            with self.assertRaises(d.Blocked):d.advance(root,'0'*64)
        with patch.object(d,'current',return_value=dict(receipt,maintenance={'incident_id':None})):
            self.assertEqual(d.advance(Path('/unused'))['stage'],'manual_generation')

    def test_total_loss_uses_only_authenticated_mesh_preflight(self):
        offline={'mode':'independent_mesh','status':'verified','previous_socket':'not_required'}
        with patch.object(d.reg,'load',return_value=({},'a'*64)),patch.object(d.patrol_transport,'ssh_argv',return_value=['mesh']), \
                patch.object(d.setup,'capture',side_effect=ValueError),patch.object(d,'cli',return_value=json.dumps(offline)) as pre:
            self.assertEqual(d.management_mode(),'independent_mesh')
            self.assertEqual(pre.call_args.args[:2],('rotation_management.py',['preflight-offline']))
            pre.return_value=b'{"status":"verified"}'
            with self.assertRaises(d.Blocked):d.management_mode()

    def test_both_home_probes_must_pass_before_management_first(self):
        receipt={'order_tag':self.order}
        probes=[{'passed':True,'cleanup':'complete'} for _ in range(2)]
        st={'stage':'home_test'}
        with patch.object(d.setup,'export_node',return_value={}),patch.object(d,'cli') as cli, \
                patch.object(d,'management_mode',return_value='independent_mesh') as mode, \
                patch.object(d.reg,'load',return_value=({'endpoint':'192.0.2.1'},'abc')), \
                patch.object(d,'read',return_value={'ipv4':'192.0.2.2'}):
            probes[1]['passed']=False
            cli.return_value=json.dumps({'address_families':probes})
            with self.assertRaises(d.Blocked):d.step(Path('/unused'),Path('/unused/generation'),receipt,st)
            mode.assert_not_called()
            probes[1]['passed']=True
            cli.return_value=json.dumps({'address_families':probes})
            staged=d.step(Path('/unused'),Path('/unused/generation'),receipt,st)
            self.assertEqual(staged['stage'],'early_management')
            self.assertTrue(staged['management_first'])
            self.assertNotIn('192.0.2.1',str(staged))
            mode.return_value='existing'
            self.assertEqual(d.step(Path('/unused'),Path('/unused/generation'),receipt,st)['stage'],'home_stage')

    def test_rollback_retries_same_order_with_different_household_transaction(self):
        receipt={'order_tag':self.order};st={'stage':'home_apply','home_txn':'b'*64,'home_staged_at':0,
                                             'home_invocation':'1'*32,'generation':'d'*64}
        with patch.object(d,'home_apply',side_effect=d.RolledBack):
            retry=d.step(None,Path('/unused'),receipt,st)
            self.assertEqual((retry['stage'],retry['attempt'],retry['generation']),('home_stage',1,st['generation']))
            with self.assertRaises(d.Blocked):d.step(None,Path('/unused'),receipt,dict(st,attempt=3))

    def test_old_pending_plan_without_receipt_is_never_released_by_age_or_inactivity(self):
        progress=dict(home_txn='a'*64,home_invocation='b'*32,generation='c'*64)
        with patch('finish_home_linux_node.read_status',return_value='pending') as status, \
                patch.object(d.patrol_transport,'ssh_argv',return_value=[]), \
                patch.object(d,'sign') as sign,patch.object(d.setup,'capture') as launch, \
                patch.object(d,'service_state',return_value=dict(inactive=True,invocation='b'*32)):
            for issue in [None,1,False,int(d.time.time())+3600]:
                if issue is not None:
                    progress['home_launch']=d.launch_record('c'*64,'a'*64,'b'*32,issue)
                with self.assertRaises(d.ActivationUnconfirmed):
                    d.home_apply(None,None,{},progress)
            sign.assert_not_called()
            launch.assert_not_called()
            status.return_value='restored'
            with self.assertRaises(d.RolledBack):
                d.home_apply(None,None,{},progress)
            status.return_value='confirmed-ipv6'
            d.home_apply(None,None,{},progress)

    def test_management_worker_lock_shared_across_polls(self):
        import fcntl
        with tempfile.TemporaryDirectory(dir=Path.home()) as td:
            root=Path(td)
            fd=os.open(root/'management.lock',os.O_RDWR|os.O_CREAT,0o600)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX)
                with patch.object(d.management.subprocess,'Popen') as create:
                    self.assertEqual(d.management.result(root,'a'*64),'pending')
                    create.assert_not_called()
            finally:os.close(fd)

    def test_management_first_patrol_requires_old_digest_and_matching_new_management(self):
        import refresh_home_patrol as patrol
        new=['192.0.2.2','2001:db8::2']
        old=patrol.digest(b'192.0.2.1'); expected=patrol.digest(new[0].encode())
        plan={'management':{'addresses':new},'addresses':new}
        self.assertEqual(patrol.addresses(plan,old),(old,expected))
        for digest in [expected,'malformed',None]:
            with self.assertRaises(ValueError):patrol.addresses(plan,digest)

    def test_heartbeat_requires_dedicated_sender_receipt_and_fresh_vps_confirmation(self):
        statuses=['timer_enabled','installed','heartbeat_accepted','received']
        with patch.object(d,'cli',side_effect=[json.dumps({'status':v,'linger':True}) for v in statuses]) as steps:
            d.new_heartbeat(Path('/fixture/candidate.json'))
            self.assertEqual([s.args[1][0] for s in steps.call_args_list],['install','install','check','verify'])
        with patch.object(d,'cli',side_effect=[b'{"status":"timer_enabled","linger":true}',b'{"status":"installed"}',b'{"status":"timer_enabled"}']) as steps:
            with self.assertRaises(d.Blocked):d.new_heartbeat(Path('/fixture/candidate.json'))
            self.assertEqual(steps.call_count,3)

    def test_offline_old_monitor_requires_exact_recorded_cloud_generation(self):
        fixture={'endpoint':'192.0.2.1','known_hosts_file':'/old/pin'}
        active={'endpoint':'192.0.2.2','known_hosts_file':'/new/pin'}
        receipt={'order_tag':self.order}
        with patch.object(d.reg,'read_public',return_value=b'fixture'),patch.object(d.reg,'decode',return_value=fixture), \
                patch.object(d.reg,'load',return_value=(active,'')),patch.object(d,'cli',side_effect=ValueError), \
                patch.object(d.cloud,'token'),patch.object(d.cloud,'API'),patch.object(d.cloud,'maintenance_tick') as check:
            check.return_value={'state':'previous_instance_present','generation':trust.generation(self.order)}
            with self.assertRaises(d.Pending):d.retire_heartbeat(None,Path('/fixture'),receipt)
            check.return_value={'state':'armed','generation':'a'*64}
            with self.assertRaises(d.Pending):d.retire_heartbeat(None,Path('/fixture'),receipt)
            check.return_value={'state':'armed','generation':trust.generation(self.order)}
            d.retire_heartbeat(None,Path('/fixture'),receipt)
            self.assertEqual(check.call_args.kwargs,{'inspect_only':True})

    def test_invalid_release_is_not_fetched(self):
        p=dict(xray='v1.2.3',xray_sha256='2'*64,singbox='1.2.3',singbox_sha256='4'*64,server_name='example.org')
        self.assertEqual(server.validate_release(p),p)
        for key,value in [('xray','latest'),('singbox','../malformed'),('server_name','--option'),('xray_sha256','bad')]:
            with self.assertRaises(ValueError):server.validate_release(dict(p,**{key:value}))

    def test_server_failure_prevents_household_mutation(self):
        packet={'stage':'server'}
        r=dict(order_tag=self.order)
        with patch.object(d,'install_server',side_effect=d.Blocked), patch.object(d,'home_apply') as apply:
            with self.assertRaises(d.Blocked):d.step(Path('/unused'),Path('/unused/candidate'),r,packet)
            apply.assert_not_called()

    def test_no_dangling_pin_or_recent_auth_proves_ssh(self):
        record={'ipv4':'9.9.9.9','ipv6':'2606:4700:4700::1111','ssh_port':22}
        with tempfile.TemporaryDirectory() as td,patch.object(d,'exact_candidate',return_value=record), \
                patch.object(d,'frozen'),patch.object(d.reg,'load',return_value=({},'unused')), \
                patch.object(d.trust,'enrollment_secret',return_value=b'k'*32), \
                patch.object(d.trust.secure_client,'MacKeychain'),patch.object(d.trust,'handshake',side_effect=ValueError), \
                patch.object(d,'login') as login:
            with self.assertRaises(ValueError):d.boot(Path(td),{'order_tag':self.order})
            login.assert_not_called()


class DispatchRecoveryTests(unittest.TestCase):
    """Exercise the real journal, lock, restart and generation checks without a network."""
    txn='d'*64
    invocation='a'*32

    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        receipt=dict(order_tag='rpn-order-'+'b'*32,instance_id='fixture',state='accepted',
                     maintenance={'incident_id':'f'*64})
        self.gen=trust.generation(receipt['order_tag'])
        self.folder=d.private_sub(d.private_sub(self.root,'rotation-deploy'),self.gen)
        d.store(self.folder,'progress.json',dict(stage='home_stage',generation=self.gen,management_first=True))
        def mock(target,**kwargs):
            p=patch(target,**kwargs)
            self.addCleanup(p.stop)
            return p.start()
        self.current=mock('rotation_deploy.current',return_value=receipt)
        mock('rotation_deploy.cloud.API',side_effect=AssertionError)
        mock('rotation_deploy.patrol_transport.ssh_argv',return_value=['fixture'])
        mock('rotation_deploy.patrol_transport.verified_backup_argv',return_value=['backup'])
        self.owner=mock('rotation_deploy.owner_clear')
        self.enrolled=mock('rotation_deploy.enrolled_home',return_value='a'*32)
        self.stage=mock('rotation_deploy.home_stage',return_value=self.txn)
        self.service=mock('rotation_deploy.service_state',return_value=dict(inactive=True,invocation=self.invocation))
        self.issued=int(d.time.time())
        self.sign=mock('rotation_deploy.sign',return_value=dict(generation=self.txn,issued=self.issued,signature='NEVER_PERSIST'))
        self.launch=mock('rotation_deploy.setup.capture',side_effect=AssertionError)
        self.confirm=mock('rotation_deploy.home_worker',return_value=dict(generation=self.txn,external_check='passed',
                                                                         confirmation='delivered'))
        self.status=mock('finish_home_linux_node.read_status',return_value='pending')
        self.assertEqual(d.advance(self.root)['stage'],'home_apply')
        self.assertIsNone(d.launch_time(self.read()))

    def read(self):
        return d.read(self.folder,'progress.json')

    def test_launch_timeout_then_immediate_confirmation_no_duplicate_acknowledgement(self):
        def timeout(*args):
            self.assertEqual(d.launch_time(self.read()),self.issued)
            self.assertNotIn('NEVER_PERSIST',json.dumps(self.read()))
            self.assertEqual(d.advance(self.root)['stage'],'running')
            raise subprocess.TimeoutExpired('fixture',35)
        self.launch.side_effect=timeout
        self.status.side_effect=['pending','awaiting-ipv6','awaiting-ipv6','confirmed-ipv6']
        self.assertEqual(d.advance(self.root)['stage'],'home_patrol')
        self.confirm.assert_called_once()
        self.assertEqual(self.confirm.call_args.args[:2],(['backup'],['confirm',self.txn]))
        self.sign.assert_called_once()
        self.launch.assert_called_once()
        self.assertIsNone(self.read()['home_launch'])

    def test_process_loss_after_claim_never_signs_twice_and_late_reply_recovers(self):
        self.launch.side_effect=SystemExit
        with self.assertRaises(SystemExit):
            d.advance(self.root)
        self.assertEqual(d.launch_time(self.read()),self.issued)
        self.status.side_effect=['pending']+[subprocess.TimeoutExpired('fixture',25)]*3
        with patch.object(d.time,'sleep') as sleep:
            self.assertEqual(d.advance(self.root)['status'],'pending')
        self.assertEqual([item.args for item in sleep.call_args_list],[(1,),(2,)])
        self.status.side_effect=None
        with patch.object(d.time,'time',return_value=self.issued+331):
            report=d.advance(self.root)
        self.assertEqual(report,dict(status='blocked',stage='home_apply',generation=self.gen,
                                     reason='home_activation_unconfirmed'))
        self.status.return_value='confirmed-ipv4'
        self.assertEqual(d.advance(self.root)['stage'],'home_patrol')
        self.launch.assert_called_once()
        self.sign.assert_called_once()
        self.stage.assert_called_once()

    def test_durable_claim_even_when_receipt_drifts_before_send(self):
        original=d.store
        def store(*args):
            original(*args)
            self.current.return_value=dict(self.current.return_value,instance_id='other')
        with patch.object(d,'store',side_effect=store):
            self.assertEqual(d.advance(self.root)['status'],'blocked')
        self.launch.assert_not_called()
        self.assertEqual(d.launch_time(self.read()),self.issued)

    def test_claim_write_failed_can_resume_when_nothing_was_sent(self):
        with patch.object(d,'store',side_effect=OSError):
            self.assertEqual(d.advance(self.root)['status'],'blocked')
        self.launch.assert_not_called()
        self.assertIsNone(d.launch_time(self.read()))
        self.launch.side_effect=ValueError
        self.status.side_effect=['pending','restored']
        self.assertEqual(d.advance(self.root)['stage'],'home_stage')
        self.assertEqual(self.read()['attempt'],1)
        self.assertEqual(d.advance(self.root)['status'],'blocked')  # refuse the same restored plan
        self.stage.return_value='f'*64
        self.assertEqual(d.advance(self.root)['stage'],'home_apply')
        self.assertEqual(self.read()['home_txn'],'f'*64)
        self.launch.assert_called_once()

    def test_mismatched_journal_or_invocation_prevents_signing(self):
        saved=self.read()
        for name,value in [('transaction','e'*64),('generation','e'*64),('invocation','e'*32),('issued',True)]:
            record=dict(saved['home_launch'],**{name:value})
            d.store(self.folder,'progress.json',dict(saved,home_launch=record))
            self.assertEqual(d.advance(self.root)['reason'],'home_activation_unconfirmed')
        d.store(self.folder,'progress.json',saved)
        for active,invocation in [(True,self.invocation),(False,'f'*32)]:
            self.service.return_value=dict(inactive=not active,invocation=invocation)
            self.assertEqual(d.advance(self.root)['status'],'blocked')
        self.sign.assert_not_called()
        self.launch.assert_not_called()

    def test_helper_drift_surfaces_in_scheduled_tick_without_another_order(self):
        import rotation_maintenance as maintenance
        self.enrolled.side_effect=d.HomeHelperChanged
        cloud=MagicMock(return_value=dict(state='candidate_ready',generation=self.gen))
        state=maintenance.initial()
        self.assertEqual(maintenance.tick(state,lambda _:None,cloud,
                                          deploy=lambda gen:d.advance(self.root,gen)),'home_helper_changed')
        self.assertEqual(state['generation'],self.gen)
        maintenance.resume_marker(self.root,state)
        self.assertFalse((self.root/'pending/advance').exists())
        cloud.assert_called_once_with(None)
        self.sign.assert_not_called()
        self.launch.assert_not_called()

    def test_mismatched_confirmation_cannot_conclude_a_transaction(self):
        self.record_launch()
        self.status.return_value='awaiting-ipv4'
        self.confirm.return_value['generation']='f'*64
        self.assertEqual(d.advance(self.root)['status'],'blocked')
        self.confirm.assert_called_once()
        self.assertEqual(self.read()['stage'],'home_apply')
        self.launch.assert_not_called()

    def record_launch(self):
        record=d.launch_record(self.gen,self.txn,self.invocation,self.issued)
        d.store(self.folder,'progress.json',dict(self.read(),home_launch=record))

    def test_read_interrupted_after_launch_and_confirmation_lost(self):
        from stage_home_linux_node import LinkInterrupted
        self.launch.side_effect=None
        self.status.side_effect=['pending',LinkInterrupted(),'awaiting-ipv6',
                                 'awaiting-ipv6',subprocess.TimeoutExpired('fixture',25),'confirmed-ipv6']
        def lost(*args):
            state=self.read()
            self.assertEqual(state['home_confirmation'],dict(launch=state['home_launch'],family='ipv6'))
            self.assertEqual(d.advance(self.root)['stage'],'running')
            raise LinkInterrupted()
        self.confirm.side_effect=lost
        with patch.object(d.time,'sleep') as sleep:
            self.assertEqual(d.advance(self.root)['stage'],'home_patrol')
        self.assertEqual([c.args for c in sleep.call_args_list],[(1,),(2,)])
        for fn in (self.sign,self.launch,self.confirm):fn.assert_called_once()
        self.assertIsNone(self.read()['home_confirmation'])

    def test_restart_after_confirmation_only_checks_the_original_family(self):
        self.record_launch()
        self.status.return_value='awaiting-ipv4'
        self.confirm.side_effect=SystemExit
        with self.assertRaises(SystemExit):d.advance(self.root)
        original=self.read()
        for state in ('pending','awaiting-ipv6','confirmed-ipv6'):
            self.status.return_value=state
            self.assertEqual(d.advance(self.root)['reason'],'home_activation_unconfirmed')
            self.assertEqual(self.read(),original)
        self.status.side_effect=['awaiting-ipv4','confirmed-ipv4']
        self.assertEqual(d.advance(self.root)['stage'],'home_patrol')
        self.confirm.assert_called_once()
        self.sign.assert_not_called()
        self.launch.assert_not_called()

    def test_confirmation_timeout_then_restore_releases_only_after_positive_receipt(self):
        self.record_launch()
        self.status.side_effect=['awaiting-ipv4','awaiting-ipv4','restored']
        self.confirm.side_effect=subprocess.TimeoutExpired('fixture',50)
        self.assertEqual(d.advance(self.root)['stage'],'home_stage')
        self.assertIsNone(self.read()['home_confirmation'])
        self.confirm.assert_called_once()
        self.launch.assert_not_called()

    def test_unissued_or_unprepared_claim_cannot_acknowledge_or_promote(self):
        saved=self.read()
        for prep,reason in [(None,'home_activation_unconfirmed'),('claimed','home_boot_receipt_unconfirmed'),
                            ('verified','home_boot_activation_required'),('unclaimed','home_boot_preparation_required')]:
            marker=dict(transaction=self.txn,state=prep) if prep else None
            d.store(self.folder,'progress.json',dict(saved,home_preparation=marker))
            for state in ('awaiting-ipv4','confirmed-ipv4'):
                self.status.return_value=state
                self.assertEqual(d.advance(self.root)['reason'],reason)
        self.confirm.assert_not_called()
        self.sign.assert_not_called()
        self.launch.assert_not_called()

    def test_authentication_failure_or_exhausted_deadline_never_retries_a_write(self):
        self.status.side_effect=RuntimeError('rejected')
        self.assertEqual(d.advance(self.root)['status'],'blocked')
        self.status.assert_called_once()
        self.status.side_effect=subprocess.TimeoutExpired('fixture',25)
        with patch.object(d.time,'sleep'),patch.object(d.time,'monotonic',side_effect=[0,1,280]):
            self.assertEqual(d.advance(self.root)['status'],'pending')
        self.assertEqual(self.status.call_count,2)
        self.sign.assert_not_called()
        self.launch.assert_not_called()
        self.confirm.assert_not_called()

    def test_unknown_or_old_reason_kept_out_of_owner_status(self):
        import rotation_maintenance as maintenance
        reply=dict(generation=self.gen,stage='preflight',status='blocked',reason='home_helper_changed')
        for changes in [{'generation':'f'*64},{'stage':'order'},{'reason':'untrusted'},{'reason':[]},
                        {'reason':'home_activation_unconfirmed'},{}]:
            with patch.object(maintenance,'public_json',return_value=dict(reply,**changes)) as request:
                result=maintenance.before_purchase(self.gen,{})
                self.assertEqual(result,'deployment_preflight_unavailable' if changes else 'home_helper_changed')
                request.assert_called_once()


class HomeReplyTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home=Path(tmp.name).resolve()
        self.raw=json.dumps(dict(source='fixture',management={},addresses=['fixture'])).encode()
        self.txn=hashlib.sha256(self.raw).hexdigest()
        self.folder=self.home/'.local/state/rpn-home-node'/self.txn
        self.reply=self.folder/'reply'
        self.reply.mkdir(mode=0o700,parents=True)
        self.folder.chmod(0o700)
        self.folder.parent.chmod(0o700)
        self.write(self.folder/'plan.json',self.raw)

    def write(self,path,body):
        path.write_bytes(body)
        path.chmod(0o600)

    def read(self):
        import finish_home_linux_node as finish
        import shlex
        run=subprocess.run
        def local(cmd,**kwargs):
            args=shlex.split(cmd[-1])
            self.assertEqual(args[:4],['/usr/bin/python3','-I','-B','-c'])
            # Execute the exact status reader against only our temporary home.
            args[0]=sys.executable
            args[4]="from pathlib import Path\nPath.home=lambda: Path("+repr(str(self.home))+")\n"+args[4]
            return run(args,**kwargs)
        with patch.object(finish.subprocess,'run',side_effect=local):
            return finish.read_status(['fixture'],self.txn,'',0)

    def test_only_connection_loss_without_payload_can_be_reobserved(self):
        import stage_home_linux_node as stage
        import finish_home_linux_node as finish
        for code,body,stderr,problem in [
            (255,b'',b'client_loop: send disconnect: Broken pipe',stage.LinkInterrupted),
            (255,b'',b'Connection reset by peer',stage.LinkInterrupted),
            (255,b'',b'Host key verification failed.',RuntimeError),
            (255,b'',b'Permission denied (publickey).',RuntimeError),
            (255,b'partial',b'broken pipe',RuntimeError),
            (1,b'',b'Connection reset by peer',RuntimeError)]:
            result=subprocess.CompletedProcess([],code,stdout=body,stderr=stderr)
            with patch.object(subprocess,'run',return_value=result):
                for action in (lambda: finish.read_status(['fixture'],self.txn,'',0),
                               lambda: d.home_worker(['fixture'],['confirm',self.txn],{})):
                    with self.assertRaises(RuntimeError) as err:action()
                    self.assertIs(type(err.exception),problem)

    def test_foreground_confirmation_also_observes_instead_of_resending(self):
        import finish_home_linux_node as finish
        for family in ('ipv4','ipv6'):
            with patch.object(finish,'verified_backup_argv',return_value=['fixture']), \
                    patch.object(finish,'hidden_remote',side_effect=finish.LinkInterrupted()) as send, \
                    patch.object(finish,'read_status',side_effect=['awaiting-ipv4','awaiting-ipv4','confirmed-'+family]), \
                    patch.object(finish.time,'sleep'),patch('builtins.print'):
                if family=='ipv4':
                    finish.finish(self.txn)
                else:
                    with self.assertRaises(RuntimeError):finish.finish(self.txn)
                send.assert_called_once()

    def test_remote_receipt_requires_protected_files_and_the_exact_plan(self):
        self.assertEqual(self.read(),'pending')
        status=self.reply/'status'
        for state in ('awaiting-ipv4','confirmed-ipv6','restored'):
            self.write(status,state.encode())
            self.assertEqual(self.read(),state)
        status.chmod(0o644)
        with self.assertRaises(RuntimeError):self.read()
        status.chmod(0o600)
        self.write(self.folder/'plan.json',b'{}')
        with self.assertRaises(RuntimeError):self.read()
        self.write(self.folder/'plan.json',self.raw)
        status.rename(self.home/'stale')
        status.symlink_to(self.home/'stale')
        with self.assertRaises(RuntimeError):self.read()
        status.unlink()
        self.write(self.reply/'challenge',b'a'*40)
        with self.assertRaises(RuntimeError):self.read()

    def confirm(self,network='pass'):
        from contextlib import redirect_stdout
        from io import StringIO,BytesIO
        import stage_home_linux_node as stage
        source=(d.SCRIPTS/'adopt_home_linux_node.py').read_bytes()
        source+=b'\ndef old_link(_):return {}\n'
        source+=('\ndef verify_network(_):'+network+'\n').encode()
        stream=MagicMock()
        stream.buffer=BytesIO(json.dumps(dict(adopt=base64.b64encode(source).decode())).encode())
        with patch.object(sys,'stdin',stream),patch.dict(os.environ,{'SSH_CONNECTION':'fixture'}), \
                patch.object(stage.pwd,'getpwuid',return_value=MagicMock(pw_dir=str(self.home))), \
                redirect_stdout(StringIO()) as output:
            stage.worker('confirm',self.txn)
            return json.loads(output.getvalue())

    def test_reconnect_never_overwrites_ack_or_confirms_a_changed_challenge(self):
        status=self.reply/'status'
        challenge=self.reply/'challenge'
        accepted=self.reply/'accepted'
        self.write(status,b'awaiting-ipv4')
        self.write(challenge,b'a'*40)
        with self.assertRaisesRegex(Exception,'CONFIRMATION_CHANGED'):
            self.confirm("Path("+repr(str(challenge))+").write_bytes(b'b'*40)")
        self.assertFalse(accepted.exists())
        self.assertEqual(self.confirm()['generation'],self.txn)
        before=accepted.stat()
        self.assertEqual(self.confirm()['confirmation'],'delivered')
        self.assertEqual((before.st_ino,before.st_ctime_ns),(accepted.stat().st_ino,accepted.stat().st_ctime_ns))
        self.write(challenge,b'c'*40)
        with self.assertRaisesRegex(Exception,'CONFIRMATION_CHANGED'):self.confirm()
        self.write(status,b'restored')
        with self.assertRaisesRegex(Exception,'NO_PENDING_CONFIRMATION'):self.confirm()
        self.assertEqual(accepted.read_bytes(),b'b'*40)


if __name__=='__main__':unittest.main()
