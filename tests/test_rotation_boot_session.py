"""Isolated maintenance window. Never contact a service, use sudo, or read real credentials."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch

import rotation_boot_session as session
import rotation_boot_transition as transition
import rotation_home_probe as probe
import rotation_home_install as publication
import rotation_deploy as deploy
import prepare_linux_boot as builder
import test_rotation_boot_transition as fixtures
from test_linux_node_runtime import module,registration


class Metadata(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home=Path(tmp.name).resolve()
        self.dest=self.home/'.local/lib/rpn-rotation'
        self.dest.mkdir(parents=True,mode=0o700)
        self.lock=self.dest/'home-install.lock'
        self.lock.touch(mode=0o600)
        self.account=SimpleNamespace(pw_dir=str(self.home),pw_name='fixture',pw_uid=os.getuid())
        self.adopt=module('adoption','scripts/adopt_home_linux_node.py')
        self.runtime=module('runtime','scripts/lib/linux_node_runtime.py')
        self.pr=module('probe','scripts/rotation_home_probe.py')
        self.first,self.target=next(iter(probe.BOOT_BUILDS.items()))
        self.components=[['unit','1'*64],['runtime',self.target]]
        self.pr.service_components=Mock(return_value=self.components)
        self.pr.active_service=Mock(return_value='2'*32)
        self.pr.protected_root_bytes=Mock(return_value=b'9'*32)
        self.old=['192.0.2.10','2001:db8::10']
        self.new=['192.0.2.20','2001:db8::20']
        self.gen=session.sha(self.old[0].encode())
        self.managed=self.gen
        self.link=dict(device='fixture',addresses=self.old,release='4'*64)
        self.adopt.old_link=Mock(return_value=self.link)
        self.revision='8'*64
        self.publish(self.first)

    def publish(self,program):
        reg=registration()
        reg['profile']='home-'+reg['config_sha256'][:24]
        plan=dict(schema=1,source=self.revision,management=dict(device='fixture'),
                  addresses=self.old,profiles=dict(ipv4=reg,ipv6=reg),runtime_sha=program)
        raw=self.adopt.encode(plan)
        self.txn=session.sha(raw)
        folder=self.adopt.user_dir(self.home)/self.txn
        (folder/'reply').mkdir(parents=True)
        self.status=folder/'reply/status'
        self.status.write_bytes(b'confirmed-ipv6')
        self.status.chmod(0o600)
        (folder/'plan.json').write_bytes(raw)
        (folder/'plan.json').chmod(0o600)
        signed=probe.binding_options(self.gen,5001,self.txn,program,self.components)[0]
        values={'home-binding.json':json.dumps(signed).encode(),'rotation_home_protocol.py':b'protocol',
                'rotation_home_probe.py':b'probe'}
        values['home-install.json']=json.dumps({k:session.sha(v) for k,v in values.items()}).encode()
        for name,data in values.items():
            (self.dest/name).write_bytes(data)
            (self.dest/name).chmod(0o600)

    def read(self):
        view=session.snapshot(self.pr,publication,self.adopt,self.runtime,self.account,
                              self.revision,self.gen,self.managed)
        return session.validate(view,self.revision,self.gen,self.managed,probe.BOOT_BUILDS)

    def test_original_migrated_and_next_generation(self):
        view=self.read()
        self.assertEqual(view['binding'],2)
        self.assertEqual(view['previous'],self.txn)
        self.assertEqual(view['family'],'ipv6')
        self.assertNotIn('fixture',json.dumps(view))
        self.assertNotIn(self.old[0],json.dumps(view))
        self.publish(self.target)
        self.assertEqual(self.read()['binding'],1)
        self.link['addresses']=self.new
        with self.assertRaises(ValueError):self.read()
        self.managed=session.sha(self.new[0].encode())
        view=self.read()
        self.assertNotEqual(view['prior_egress'],view['management_egress'])
        self.assertEqual(view['previous'],self.txn)
        self.link['addresses']=[self.new[0],self.old[1]]
        with self.assertRaises(ValueError):self.read()

    def test_busy_publication_drift_and_conflicting_history_stop(self):
        with self.lock.open('rb') as stream:
            fcntl.flock(stream,fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):self.read()
        self.pr.active_service.side_effect=['5'*32,'6'*32]
        with self.assertRaises(ValueError):self.read()
        self.pr.active_service.side_effect=None
        self.status.write_bytes(b'restored')
        with self.assertRaises(ValueError):self.read()
        self.status.write_bytes(b'confirmed-ipv6')
        (self.dest/'home-publication.json').write_bytes(b'{}')
        with self.assertRaises(ValueError):self.read()

    def test_read_only_packet_uses_only_verified_backup_and_bound_reply(self):
        reg,transport=Mock(),Mock()
        reg.load.return_value=({'endpoint':self.old[0]},self.revision)
        transport.verified_backup_argv.return_value=['/usr/bin/ssh','-T','-o','StrictHostKeyChecking=yes',
                                                     '-o','BatchMode=yes','lab-linux-backup']
        view=self.read()
        def local(args,*,input,capture_output,timeout):
            self.assertEqual(args[-2:],['lab-linux-backup','/usr/bin/python3 -ISB -'])
            self.assertIn('ForwardAgent=no',args)
            self.assertIn('ClearAllForwardings=yes',args)
            compile(input,'<inspection>','exec')
            return subprocess.CompletedProcess(args,0,json.dumps(view).encode())
        with patch.object(session.subprocess,'run',side_effect=local):
            self.assertEqual(session.inspect(reg,transport),view)
            view['unexpected']='extra'
            with self.assertRaises(ValueError):session.inspect(reg,transport)
        transport.ssh_argv.assert_not_called()


class OrderSession(unittest.TestCase):
    def setUp(self):
        self.fx=fx=fixtures.Rotation()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        tmp=tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).resolve()
        self.receipt=dict(order_tag='rpn-order-'+'b'*32,instance_id='fixture',state='accepted',
                          maintenance={'incident_id':'c'*64})
        self.gen=deploy.trust.generation(self.receipt['order_tag'])
        self.folder=deploy.private_sub(deploy.private_sub(self.base,'rotation-deploy'),self.gen)
        self.current=Mock(return_value=self.receipt)
        self.previous=session.sha(b'192.0.2.10')
        self.invocation=fx.fixture.invocation
        self.revision=fx.plan['source']
        self.details=dict(inactive=True,invocation=self.invocation)
        self.components=[['unit','e'*64],['runtime',fx.successor]]
        self.view=dict(invocation=self.invocation,previous=fx.previous,manifest=fx.request['manifest'],
            runtime=fx.successor,original=fx.first,family='ipv4',binding=2,publication='a'*64,
            machine=session.sha(b'7'*32)[:32],source=self.revision,management='b'*64,
            prior_egress=self.previous,management_egress=self.previous,service=probe.service_digest(self.components))
        self.slot=fx.tx.RUNTIME.parent/('.boot-'+'f'*64+'.swap')
        self.saved=fx.root/('boot-'+'f'*64+'.original')
        for path,mode in [(self.slot,0o644),(self.saved,0o600)]:
            path.write_bytes(fx.original)
            path.chmod(mode)
        pr=module('probe','scripts/rotation_home_probe.py')
        pr.protected_root_bytes=Mock(return_value=b'7'*32)
        pr.active_service=lambda:self.view['invocation']
        pr.service_components=lambda:self.components
        self.parts=SimpleNamespace(installer=fx.installer,builder=builder,transition=transition,
                                   publisher=fx.fixture.p,probe=pr,adoption=fx.tx)
        self.guard=Mock()
        self.guard.permitted.return_value=True
        self.guard.observe.return_value=self.view
        self.peer=Mock()
        self.peer.permitted.return_value=True
        self.peer.exchange.side_effect=self.process
        def stub(obj,name,**kw):
            item=patch.object(obj,name,**kw)
            self.addCleanup(item.stop)
            return item.start()
        stub(deploy,'current',new=self.current)
        stub(deploy.reg,'load',return_value=({'endpoint':'192.0.2.10'},self.revision))
        stub(deploy,'management_mode',return_value='existing')
        stub(deploy,'home_stage',side_effect=self.stage)
        stub(deploy,'service_state',return_value=self.details)
        stub(deploy.patrol_transport,'verified_backup_argv',return_value=['backup'])
        stub(deploy.patrol_transport,'ssh_argv',return_value=['mesh'])
        stub(deploy,'owner_clear')
        stub(session,'inspect',return_value=self.view)
        self.sign=stub(deploy,'sign',side_effect=AssertionError)
        self.launch=stub(deploy.setup,'capture',side_effect=AssertionError)
        self.cloud=stub(deploy.cloud,'API',side_effect=AssertionError)
        import finish_home_linux_node as finish
        self.status=stub(finish,'read_status',return_value='pending')
        deploy.store(self.folder,'progress.json',dict(stage='home_stage',generation=self.gen,
                        management_first=False,previous_egress_sha256=self.previous))
        self.assertEqual(deploy.advance(self.base)['stage'],'home_apply')
        self.assertEqual(self.progress()['home_preparation']['state'],'unclaimed')

    def stage(self,path,management_first,attempt,*,retain):
        retain(self.fx.request['routes'])
        return self.fx.txn

    def progress(self):
        return deploy.read(self.folder,'progress.json')

    def process(self,request,view,action):
        self.assertIn(self.progress()['home_preparation']['state'],('claimed','verified'))
        self.assertEqual(deploy.advance(self.base)['stage'],'running')
        return session.system_exchange(request,view,action,modules=self.parts,authority=self.guard)

    def prepare(self):
        return deploy.prepare_home(self.base,self.gen,self.peer)

    def tearDown(self):
        self.sign.assert_not_called()
        self.launch.assert_not_called()
        self.cloud.assert_not_called()

    def test_lost_reply_resumes_with_only_verification_and_never_activates(self):
        def lost(request,view,action):
            self.process(request,view,action)
            raise subprocess.TimeoutExpired('fixture',30)
        self.peer.exchange.side_effect=lost
        self.assertEqual(self.prepare()['status'],'pending')
        self.assertEqual(self.progress()['home_preparation']['state'],'claimed')
        self.assertFalse((self.fx.root/self.fx.txn).exists())
        self.assertEqual(self.fx.fixture.requested,['ipv6','ipv4'])
        self.peer.exchange.side_effect=self.process
        self.fx.a.session=Mock(side_effect=AssertionError)
        self.assertEqual(self.prepare(),dict(status='verified',stage='home_preparation',action='verify',
                                            generation=self.gen,activated=False))
        self.assertEqual(self.progress()['home_preparation']['state'],'verified')
        self.assertIsNone(deploy.launch_time(self.progress()))
        self.assertEqual([c.args[-1] for c in self.peer.exchange.call_args_list],['prepare','verify'])
        self.assertNotIn('fixture',json.dumps(self.progress()))
        self.assertEqual(self.progress()['stage'],'home_apply')

    def test_preparation_persists_when_service_restarts_with_new_permission(self):
        self.assertEqual(self.prepare()['action'],'prepare')
        first=self.progress()['home_preparation']
        new='3'*32
        self.view['invocation']=self.details['invocation']=new
        self.fx.tx.run.return_value=self.fx.tx.run.return_value.replace(self.invocation.encode(),new.encode())
        self.fx.fixture.requested.clear()
        self.peer.permitted.side_effect=lambda scope,*_:scope==first['scope']
        self.assertEqual(self.prepare()['status'],'blocked')
        self.peer.permitted.side_effect=None
        self.assertEqual(self.prepare()['action'],'verify')
        after=self.progress()
        self.assertNotEqual(first['scope'],after['home_preparation']['scope'])
        self.assertEqual(first['binding'],after['home_preparation']['binding'])
        self.assertEqual(after['home_invocation'],self.invocation)
        self.assertFalse(self.fx.fixture.requested)

    def test_missing_or_altered_evidence_stops_without_a_second_preparation(self):
        self.peer.exchange.side_effect=subprocess.TimeoutExpired('fixture',1)
        self.assertEqual(self.prepare()['status'],'pending')
        self.peer.exchange.side_effect=self.process
        self.assertEqual(self.prepare()['status'],'blocked')
        self.assertFalse(self.fx.fixture.requested)
        self.assertEqual(self.peer.exchange.call_args.args[-1],'verify')
        self.view['publication']='c'*64
        self.assertEqual(self.prepare()['status'],'blocked')
        self.assertEqual(self.peer.exchange.call_count,2)
        self.assertEqual(self.progress()['home_preparation']['state'],'claimed')

    def test_daily_coordinator_keeps_activation_independent_across_timeout_and_readback(self):
        import rotation_maintenance as maintenance
        cloud=Mock(return_value=dict(state='candidate_ready',generation=self.gen))
        state=maintenance.initial()
        def tick():
            return maintenance.tick(state,lambda _:None,cloud,deploy=lambda gen:deploy.advance(self.base,gen))
        self.assertEqual(tick(),'home_boot_preparation_required')
        def lost(request,view,action):
            self.process(request,view,action)
            raise subprocess.TimeoutExpired('fixture',30)
        self.peer.exchange.side_effect=lost
        self.assertEqual(self.prepare()['status'],'pending')
        self.assertEqual(tick(),'home_boot_receipt_unconfirmed')
        self.peer.exchange.side_effect=self.process
        self.assertEqual(self.prepare()['action'],'verify')
        self.assertEqual(tick(),'home_boot_activation_required')
        self.assertIsNone(state['last_deployment'])
        self.assertEqual([call.args for call in cloud.call_args_list],[(None,)]*3)
        self.assertIsNone(deploy.launch_time(self.progress()))

    def test_route_changes_during_preparation_keep_claim_but_never_sign(self):
        self.guard.observe.return_value=dict(self.view,management='f'*64)
        self.assertEqual(self.prepare()['status'],'blocked')
        self.assertFalse(self.fx.fixture.requested)
        self.assertEqual(self.progress()['home_preparation']['state'],'claimed')

    def test_backup_or_management_loss_stops_before_preparation(self):
        self.slot.write_bytes(b'changed')
        self.assertEqual(self.prepare()['status'],'blocked')
        self.assertFalse(self.fx.fixture.requested)
        self.assertFalse(self.fx.proof.exists())
        self.assertEqual(self.progress()['home_preparation']['state'],'claimed')

    def test_unauthorized_stage_legacy_journal_or_live_service_never_submits(self):
        saved=self.progress()
        for key,value in [('home_preparation',None),('stage','home_patrol'),('home_invocation','0'*32),
                          ('home_txn','0'*64),('management_first',True)]:
            deploy.store(self.folder,'progress.json',dict(saved,**{key:value}))
            self.assertEqual(self.prepare()['status'],'blocked')
        deploy.store(self.folder,'progress.json',saved)
        self.details['inactive']=False
        self.assertEqual(self.prepare()['status'],'blocked')
        self.details['inactive']=True
        self.status.return_value='confirmed-ipv4'
        self.assertEqual(self.prepare()['status'],'blocked')
        self.status.return_value='pending'
        self.peer.permitted.return_value=False
        self.assertEqual(self.prepare()['status'],'blocked')
        self.peer.exchange.assert_not_called()
        self.assertEqual(self.progress(),saved)
