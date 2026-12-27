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
        def reply(runtime,**args):
            return json.dumps(dict(machine=machine,runtime=runtime,**args)).encode()
        for original,successor in BOOT_BUILDS.items():
            self.assertEqual(d.checked_home(reply(original)),machine)
            with self.assertRaises(d.BootPreparationRequired):
                d.checked_home(reply(successor))
        for unknown in [reply('f'*64),reply(None),reply(original,extra=True),b'{}',b'[]']:
            with self.assertRaises(d.Blocked):
                d.checked_home(unknown)

    def test_boot_preparation_missing_stops_before_purchase_and_before_launch(self):
        from rotation_home_probe import BOOT_BUILDS
        answer=json.dumps(dict(machine='1'*32,runtime=next(iter(BOOT_BUILDS.values())))).encode()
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
                d.home_apply('2'*64,0,'3'*32)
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
        self.assertEqual(result,'deployment_preflight_unavailable')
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

    def test_prepared_retry_requires_expired_guard_and_unchanged_invocation(self):
        with patch('finish_home_linux_node.read_status',return_value='pending'), \
                patch.object(d.patrol_transport,'ssh_argv',return_value=[]),patch.object(d,'owner_clear'), \
                patch.object(d,'enrolled_home'),patch.object(d,'sign',return_value={}), \
                patch.object(d.setup,'capture',side_effect=ValueError),patch.object(d,'service_state') as observed:
            with self.assertRaises(d.Pending):d.home_apply('a'*64,d.time.time(), 'b'*32)
            observed.assert_not_called()
            observed.return_value={'inactive':False,'invocation':'b'*32}
            with self.assertRaises(ValueError):d.home_apply('a'*64,0, 'b'*32)
            observed.return_value={'inactive':True,'invocation':'b'*32}
            with self.assertRaises(d.RolledBack):d.home_apply('a'*64,0, 'b'*32)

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


if __name__=='__main__':unittest.main()
