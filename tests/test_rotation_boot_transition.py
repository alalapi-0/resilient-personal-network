"""Two rotations with disposable stand-ins for systemd, the owner, and credential storage."""
import fcntl
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

import test_linux_boot_publish as fixture
from test_linux_node_runtime import Helper,result
import rotation_boot_transition as boot
import rotation_home_probe as probe
import rotation_deploy as deploy
import prepare_linux_boot as builder


class Rotation(unittest.TestCase):
    def setUp(self):
        self.fixture=f=fixture.Publication()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.stage_owner()
        # Seed the single already verified rollback profile, then clear the
        # source history, so any repeated keyring access is observable.
        self.assertEqual(f.before()['created'],1)
        f.requested.clear()
        self.tx=tx=f.adoption
        self.a=a=f.a
        self.root=tx.BASE
        self.original=builder.ADAPTER.read_bytes()
        self.first=a.sha(self.original)
        self.program=builder.candidate(self.original,self.first)
        self.successor=a.sha(self.program)
        self.assertEqual(probe.BOOT_BUILDS[self.first],self.successor)
        tx.RUNTIME=self.root/'image.py'
        tx.RUNTIME.write_bytes(self.program)
        self.installer=SimpleNamespace(RUNTIME=tx.RUNTIME,MANIFEST=tx.MANIFEST,
            load_runtime=self.load_runtime)
        self.current=f.current
        a.protected=lambda p:self.current if p==a.MANIFEST else p.read_bytes()
        initial=dict(f.plan,runtime_sha=self.first,profiles={**f.regs,'ipv4':f.items['previous'][0]})
        self.previous=self.confirm(initial,'ipv4')
        (self.root/self.previous/'boot-route.json').write_bytes(
            a.canonical(dict(window='a'*64,expected=f.digests['previous'])))
        self.prepare_stage()
        self.allowed=Mock(return_value=True)

    def load_runtime(self,body):
        self.assertEqual(body,self.program)
        return self.a

    def prepare_stage(self):
        f=self.fixture
        a=self.a
        self.plan=dict(f.plan,profiles=f.regs,runtime_sha=self.successor)
        raw=self.tx.encode(self.plan)
        self.txn=a.sha(raw)
        self.path=f.stage.parent.parent/self.txn/'plan.json'
        self.path.parent.mkdir(mode=0o700)
        self.path.write_bytes(raw)
        self.path.chmod(0o600)
        self.proof=self.root/boot.receipt_name(self.txn)
        routes=dict(transaction=self.txn,runtime=self.successor,source=self.plan['source'])
        for role,reg in f.regs.items():
            routes[role]=dict(adapted=f.digests[role],config=reg['config_sha256'],
                              manifest=a.sha(a.canonical(reg)))
        self.request=dict(previous=self.previous,machine='a'*32,order='c'*64,original=self.first,
                          manifest=a.sha(self.current),invocation=f.invocation,routes=routes)

    def confirm(self,plan,role):
        raw=self.a.canonical(plan)
        prior=self.root/self.a.sha(raw)
        prior.mkdir(mode=0o700)
        self.current=self.a.canonical(plan['profiles'][role])
        for name,data in [('plan.json',raw),('status',('confirmed-'+role).encode()),(role+'.json',self.current)]:
            path=prior/name
            path.write_bytes(data)
            path.chmod(0o600)
        return prior.name

    def run_step(self,action='prepare'):
        return boot.system_step(self.request,action,installer=self.installer,adoption=self.tx,
            builder=builder,publisher=self.fixture.p,probe=probe,original=self.original,authorize=self.allowed)

    def test_real_publisher_verify_and_lost_reply_no_new_keyring_reads(self):
        f=self.fixture
        before=self.current
        with self.assertRaisesRegex(ValueError,'RECEIPT_MISSING'):
            self.run_step('verify')
        self.assertFalse(f.requested)
        first=self.run_step()
        self.assertFalse(first['activated'] or first['reused_receipt'])
        self.assertEqual(f.requested,['ipv6','ipv4'])
        stamp=self.proof.stat().st_ctime_ns
        f.a.session=Mock(side_effect=AssertionError)
        self.assertEqual(self.run_step('verify'),dict(first,reused_receipt=True))
        self.assertEqual(self.run_step(),dict(first,reused_receipt=True))
        self.assertEqual(self.proof.stat().st_ctime_ns,stamp)
        self.assertFalse((self.root/self.txn).exists())
        self.assertEqual(self.current,before)
        self.assertEqual(json.loads(self.proof.read_bytes())['routes'],self.request['routes'])
        self.assertNotIn(b'fixture',self.proof.read_bytes())
        self.tx.root_action.assert_not_called()

    def test_restarted_service_requires_fresh_scope_and_reuses_prepared_files(self):
        f=self.fixture
        first=self.run_step()
        raw=self.proof.read_bytes()
        self.a.session=Mock(side_effect=AssertionError)
        invocation='6'*32
        self.tx.run.return_value=self.tx.run.return_value.replace(f.invocation.encode(),invocation.encode())
        with self.assertRaisesRegex(f.p._Refused,'SERVICE_CHANGED'):
            self.run_step('verify')
        self.request['invocation']=invocation
        self.allowed.side_effect=lambda scope,action,end:scope==first['scope']
        with self.assertRaisesRegex(ValueError,'UNAUTHORIZED'):
            self.run_step('verify')
        self.allowed.side_effect=None
        verified=self.run_step('verify')
        self.assertNotEqual(first['scope'],verified['scope'])
        self.assertTrue(verified['reused_receipt'])
        self.assertEqual(self.proof.read_bytes(),raw)
        self.a.session.assert_not_called()

    def test_losing_management_during_readback_stops_before_next_file(self):
        self.run_step()
        check=self.a.boot_check
        def lost(*args,**kwargs):
            data=check(*args,**kwargs)
            self.allowed.return_value=False
            return data
        with patch.object(self.a,'boot_check',side_effect=lost) as observed:
            with self.assertRaisesRegex(ValueError,'UNAUTHORIZED'):self.run_step('verify')
            observed.assert_called_once()

    def test_second_rotation_uses_confirmed_family_after_restart(self):
        self.two_rotations()

    @unittest.skipUnless(os.environ.get('RPN_BOOT_FIXTURE')=='1','explicit Linux user TPM exercise only')
    def test_two_rotations_with_user_tpm(self):
        import subprocess
        import sys
        import time
        self.assertEqual(sys.platform,'linux')
        self.assertTrue(os.getuid()==os.geteuid()!=0)
        f=self.fixture
        a=self.a
        fake_run=a.run
        def user_command(args,*,data,timeout):
            self.assertTrue(os.getuid()==os.geteuid()!=0)
            self.assertEqual(args[:2],['/usr/bin/systemd-creds','--no-ask-password'])
            self.assertRegex(args[2],r'^--name=rpn-[0-9a-f]{64}$')
            self.assertIn(args[3:],(['--with-key=host+tpm2','encrypt','-','-'],['decrypt','-','-']))
            return subprocess.run(args[:1]+['--user']+args[1:],input=data,capture_output=True,timeout=timeout)
        def codec(action,reg,data,*,deadline):
            self.assertEqual(reg['username'],'fixture')
            proc=user_command(a.boot_command(action,reg),data=data,timeout=a.boot_timeout(12,deadline))
            self.assertEqual(proc.returncode,0)
            self.assertTrue(0<len(proc.stdout)<=a.BOOT_LIMIT)
            return proc.stdout
        def run(args,*,data=None,env=None,timeout):
            if args[0]=='/usr/bin/systemd-creds':
                return user_command(args,data=data,timeout=timeout)
            return fake_run(args,data=data,env=env,timeout=timeout)
        a.boot_codec=codec
        a.run=run
        # Replace the synthetic seed in the temporary vault only. Neither the
        # system credential store nor the login keyring is used by this test.
        current=f.path('previous')
        self.assertEqual(current.parent,Path(f.directory.name).resolve())
        current.write_bytes(codec('encrypt',*f.items['previous'],deadline=time.monotonic()+20))
        self.two_rotations()

    def two_rotations(self):
        f=self.fixture
        self.run_step()
        self.previous=self.confirm(self.plan,'ipv6')
        # New service instance and new transaction. No original enrollment
        # record is produced for this newly selected generation.
        changed='4'*32
        self.tx.run.return_value=self.tx.run.return_value.replace(f.invocation.encode(),changed.encode())
        f.invocation=changed
        f.items['previous']=f.items['ipv6']
        f.digests['previous']=f.digests['ipv6']
        f.regs={}
        for role,addr in zip(boot.FAMILIES,['192.0.2.40','2001:db8::40']):
            reg,raw=f.items[role]
            cfg=json.loads(raw)
            cfg['outbounds'][0]['server']=addr
            value=self.a.canonical(cfg)
            pin=self.a.sha(value)
            f.regs[role]=dict(reg,profile='home-'+pin[:24],config_sha256=pin)
            f.items[role]=(f.regs[role],value)
            f.digests[role]=self.a.sha(self.a.canonical(Helper().adapt_config(cfg,'auto')))
            f.responses[role]=result(value)
        f.plan.update(addresses=['192.0.2.40','2001:db8::40'],source='f'*64)
        self.prepare_stage()
        self.request['order']='7'*64
        f.requested.clear()
        self.assertEqual(self.run_step()['transaction'],self.txn)
        self.assertEqual(f.requested,['ipv6','ipv4'])
        self.assertTrue(self.run_step('verify')['reused_receipt'])
        self.tx.root_action.assert_not_called()

    def test_only_missing_family_after_interruption(self):
        f=self.fixture
        f.responses['ipv4']=result(code=1)
        with self.assertRaises(f.p.Unconfirmed):
            self.run_step()
        self.assertFalse(self.proof.exists())
        self.assertTrue(f.path('ipv6').exists())
        f.responses['ipv4']=result(f.items['ipv4'][1])
        f.requested.clear()
        self.assertFalse(self.run_step()['reused_receipt'])
        self.assertEqual(f.requested,['ipv4'])

    def test_legacy_or_rolled_back_selection_cannot_supply_rollback(self):
        f=self.fixture
        old=self.root/self.previous
        (old/'status').write_bytes(b'restored')
        with self.assertRaisesRegex(ValueError,'UNCONFIRMED'):self.run_step()
        (old/'status').write_bytes(b'confirmed-ipv4')
        (old/'boot-route.json').unlink()
        with self.assertRaises(FileNotFoundError):self.run_step()
        self.assertFalse(f.requested or self.proof.exists())

    def test_unfinished_transaction_and_busy_lock_stop_before_new_secrets(self):
        f=self.fixture
        with f.lock.open('rb') as rival:
            fcntl.flock(rival,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):self.run_step()
        guard=self.root/('2'*64)
        guard.mkdir(mode=0o700)
        (guard/'status').write_bytes(b'armed')
        (guard/'status').chmod(0o600)
        with self.assertRaisesRegex(f.p._Refused,'BOOT_UNFINISHED_ROTATION'):self.run_step()
        self.assertFalse(f.requested or self.proof.exists())

    def test_drift_before_second_check_and_after_receipt(self):
        f=self.fixture
        original=f.p._publish
        def publish(fd,name,data,guard):
            if name==self.proof.name:
                self.allowed.return_value=False
            original(fd,name,data,guard)
        with patch.object(f.p,'_publish',side_effect=publish):
            with self.assertRaisesRegex(ValueError,'UNAUTHORIZED'):self.run_step()
        self.assertFalse(self.proof.exists())
        self.allowed.return_value=True
        f.requested.clear()
        self.assertFalse(self.run_step()['reused_receipt'])
        self.assertFalse(f.requested)
        original=self.proof.read_bytes()
        self.request['order']='3'*64
        with self.assertRaises(f.p._Refused):self.run_step('verify')
        self.assertEqual(self.proof.read_bytes(),original)

    def test_changed_plan_invalid_shapes_and_prior_scope_stop_before_authority(self):
        routes=self.request['routes']
        for field,value in [('transaction','1'*64),('source','2'*64),('extra','unknown')]:
            with self.assertRaises(ValueError):
                boot.checked_routes(dict(routes,**{field:value}),self.txn,routes['source'])
        self.assertEqual(boot.checked_routes(routes,self.txn,routes['source']),routes)
        with patch.dict(routes['ipv4'],manifest='e'*64):
            with self.assertRaises(ValueError):self.run_step()
        with patch.dict(routes,runtime='7'*64):
            with self.assertRaisesRegex(ValueError,'BUILD'):self.run_step()
        self.allowed.return_value=False
        with self.assertRaisesRegex(ValueError,'UNAUTHORIZED'):self.run_step()
        self.assertFalse(self.fixture.requested or self.proof.exists())

    def test_no_receipt_repair_or_keyring_after_submitted_or_vault_loss(self):
        f=self.fixture
        self.run_step()
        f.requested.clear()
        f.path('ipv4').unlink()
        for action in ('verify','prepare'):
            with self.assertRaisesRegex(f.p._Refused,'BOOT_FILE_UNTRUSTED'):self.run_step(action)
        (self.root/self.txn).mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError,'ALREADY_SUBMITTED'):self.run_step()
        self.assertFalse(f.requested)

    def test_staging_exports_only_measurements_without_changing_the_transaction(self):
        import base64
        from contextlib import redirect_stdout
        from io import StringIO,BytesIO
        import stage_home_linux_node as stage
        from test_linux_node_runtime import fixture as config
        # Keep real route derivation, profile checking and stage writing.
        # Only simulate the session and the private network/device observations.
        extra=b"""
from types import SimpleNamespace
old_link=lambda _:dict(addresses=['192.0.2.1','2001:db8::1'],device='fixture')
import ipaddress as addresses
class Ip:
    ip_network=addresses.ip_network
    def ip_address(addr):
        value=addresses.ip_address(addr)
        class Wrapped:
            version=value.version
            is_global=True
            max_prefixlen=value.max_prefixlen
            def __str__(self):return str(value)
        return Wrapped()
ipaddress=Ip
stored={}
def store(reg,raw):
    stored[reg['profile']]=raw
def check(reg):
    payload=json.loads(stored[reg['profile']])
    payload['inbounds'][0]['route_exclude_address'].append('192.0.2.0/24')
    return encode(payload)
def runtime():
    return SimpleNamespace(BOOTSTRAP=b'x',BINARY=b'y',protected=lambda v:v,store=store,
                           session=lambda _:None,keyring_status=lambda *_:'absent',check=check)
"""
        extra+=('\nRUNTIME=Path('+repr(str(self.tx.RUNTIME))+')\n').encode()
        source=(deploy.SCRIPTS/'adopt_home_linux_node.py').read_bytes()+extra
        home=self.root.parent
        info=SimpleNamespace(pw_name='fixture',pw_dir=str(home))
        cfg=config()
        cfg['outbounds'][0]['tag']='node'
        cfg['outbounds'].append(dict(type='selector',tag='proxy',default='node',outbounds=['node']))
        def submit(flag):
            row=dict(config=cfg,registry=self.plan['source'],addresses=self.plan['addresses'],
                     adopt=base64.b64encode(source).decode(),measure_routes=flag)
            stream=SimpleNamespace(buffer=BytesIO(json.dumps(row).encode()))
            with patch.object(stage.sys,'stdin',stream),patch.dict(os.environ,{'SSH_CONNECTION':'fixture'}), \
                    patch.object(stage.pwd,'getpwuid',return_value=info),redirect_stdout(StringIO()) as out:
                stage.worker('stage')
                return json.loads(out.getvalue())
        old=submit(False)
        measured=submit(True)
        routes=measured.pop('routes')
        self.assertEqual(measured,old)
        checked=boot.checked_routes(routes,old['generation'],self.plan['source'])
        plan=boot.match_plan(self.a,checked,(self.tx.user_dir(home)/old['generation']/'plan.json').read_bytes())
        for role in boot.FAMILIES:
            self.assertEqual(routes[role]['config'],plan['profiles'][role]['config_sha256'])
            self.assertNotEqual(routes[role]['adapted'],routes[role]['config'])
        self.assertNotIn('fixture',json.dumps(routes))
        self.assertNotIn(self.plan['addresses'][0],json.dumps(routes))

    def test_drift_between_staging_and_dispatch_stops_before_signing(self):
        row=dict(machine='1'*32,runtime=self.first,helper=deploy.helper_digest())
        reply=json.dumps(row)
        self.assertEqual(deploy.checked_home(reply,expected_runtime=self.first),row['machine'])
        other,=[k for k in probe.BOOT_BUILDS if k!=self.first]
        with self.assertRaises(deploy.Blocked):
            deploy.checked_home(reply,expected_runtime=other)
        progress=dict(generation='c'*64,home_routes=self.request['routes'],home_txn=self.txn,
                      home_invocation=self.fixture.invocation)
        progress['home_launch']=deploy.launch_record('c'*64,self.txn,self.fixture.invocation)
        with patch.object(deploy,'owner_clear'),patch.object(deploy.reg,'load',return_value=({},'e'*64)), \
                patch.object(deploy,'sign') as sign,patch.object(deploy,'enrolled_home') as remote:
            with self.assertRaises(ValueError):
                deploy.dispatch(None,None,{},progress,['fixture'])
            sign.assert_not_called()
            remote.assert_not_called()

    def test_mac_coordinator_retains_only_bound_measurements(self):
        path=self.root/'candidate.json'
        report=dict(profiles='checked',production='unchanged',generation=self.txn,routes=self.request['routes'])
        with patch.object(deploy.setup,'export_node',return_value={'host':'new'}), \
                patch.object(deploy.secure_client,'derive_profiles',return_value={'profiles':{'singbox-linux-tun':{}}}), \
                patch.object(deploy,'read',return_value=dict(ipv4='fixture4',ipv6='fixture6')), \
                patch.object(deploy.reg,'load',return_value=({'endpoint':'old'},self.plan['source'])), \
                patch.object(deploy.patrol_transport,'ssh_argv',return_value=['fixture']), \
                patch.object(deploy,'home_worker',return_value=report) as worker:
            retained=[]
            self.assertEqual(deploy.home_stage(path,retain=retained.append),self.txn)
            self.assertTrue(worker.call_args.args[2]['measure_routes'])
            self.assertEqual(retained,[self.request['routes']])
            report['routes']=dict(report['routes'],extra='not allowed')
            with self.assertRaises(ValueError):deploy.home_stage(path,retain=retained.append)
            self.assertEqual(len(retained),1)
